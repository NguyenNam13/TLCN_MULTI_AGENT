# -*- coding: utf-8 -*-
"""Mixin telemetry scope, structured JSON/schema helpers, và transport delegates cho HybridLLMProvider."""

import contextvars
from typing import Any, Dict, Iterator, List, Optional, Tuple, Type, Union

import requests
from pydantic import BaseModel

from src.lib.llm_client import (
    build_chat_messages,
    build_default_structured_output,
    call_ollama,
    call_ollama_chat_completion,
    call_openrouter,
    call_openrouter_chat_completion,
    create_default_pydantic_instance,
    extract_ollama_usage,
    extract_openai_usage,
    normalize_tool_calls,
    parse_llm_json_to_model,
    resolve_default_field_value,
    serialize_structured_obj,
    stream_ollama_ndjson,
    stream_sse_chunks,
)
from src.lib.schemas import LLMCallTelemetry

from .deterministic_engine import build_deterministic_text, deterministic_cot_generate
from .resilience_and_health import compute_retry_delay, post_with_retry
from .telemetry_scope import (
    attach_telemetry_to_state,
    begin_telemetry_scope,
    build_telemetry_entry,
    end_telemetry_scope,
    estimate_tokens,
    summarize_telemetry_history,
    telemetry_scope,
)


class _HybridProviderTransportMixin:
    """Ủy quyền telemetry scope, JSON structured parser, retry và OpenRouter/Ollama/Deterministic transport."""

    def begin_telemetry_scope(
        self,
        state_or_agent: Optional[Any] = None,
        agent_name_or_node: Optional[str] = None,
        node_or_tier: Optional[str] = None,
        *,
        state: Optional[Any] = None,
        incident_state: Optional[Any] = None,
        agent_name: Optional[str] = None,
        node: Optional[str] = None,
        model_tier: Optional[str] = None,
    ) -> contextvars.Token:
        return begin_telemetry_scope(
            state_or_agent,
            agent_name_or_node,
            node_or_tier,
            state=state,
            incident_state=incident_state,
            agent_name=agent_name,
            node=node,
            model_tier=model_tier,
        )

    def end_telemetry_scope(self, token: Optional[contextvars.Token] = None) -> List[LLMCallTelemetry]:
        return end_telemetry_scope(token)

    def telemetry_scope(
        self,
        state_or_agent: Optional[Any] = None,
        agent_name_or_node: Optional[str] = None,
        node_or_tier: Optional[str] = None,
        *,
        state: Optional[Any] = None,
        incident_state: Optional[Any] = None,
        agent_name: Optional[str] = None,
        node: Optional[str] = None,
        model_tier: Optional[str] = None,
    ) -> Iterator[List[LLMCallTelemetry]]:
        return telemetry_scope(
            state_or_agent,
            agent_name_or_node,
            node_or_tier,
            state=state,
            incident_state=incident_state,
            agent_name=agent_name,
            node=node,
            model_tier=model_tier,
        )

    @staticmethod
    def _attach_telemetry_to_state(target_state: Any, entry: LLMCallTelemetry) -> None:
        attach_telemetry_to_state(target_state, entry)

    @staticmethod
    def _estimate_tokens(text: Optional[str]) -> int:
        return estimate_tokens(text)

    def _record_telemetry(self, **kwargs: Any) -> LLMCallTelemetry:
        entry, scope, target_state = build_telemetry_entry(**kwargs)
        with self._lock:
            self.last_telemetry = entry
            self.telemetry_history.append(entry)
            if len(self.telemetry_history) > 500:
                self.telemetry_history = self.telemetry_history[-500:]
        if scope is not None:
            scope["records"].append(entry)
        if target_state is not None:
            attach_telemetry_to_state(target_state, entry)
        return entry

    def get_telemetry(self) -> List[LLMCallTelemetry]:
        with self._lock:
            return list(self.telemetry_history)

    def get_telemetry_summary(self) -> Dict[str, Any]:
        with self._lock:
            records = list(self.telemetry_history)
        return summarize_telemetry_history(records, self.get_active_provider())

    @staticmethod
    def _extract_prompt_from_messages(
        prompt: Optional[str], messages: Optional[List[Dict[str, Any]]]
    ) -> str:
        if prompt:
            return prompt
        if not messages:
            return ""
        for msg in reversed(messages):
            if isinstance(msg, dict) and msg.get("role") == "user" and msg.get("content"):
                return str(msg.get("content", ""))
        return "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict) and m.get("content"))

    @staticmethod
    def _normalize_tool_calls(raw_tool_calls: Any) -> List[Dict[str, Any]]:
        return normalize_tool_calls(raw_tool_calls)

    @staticmethod
    def _serialize_structured_obj(obj: Any) -> str:
        return serialize_structured_obj(obj)

    def _parse_and_validate(self, schema_class: Any, raw_text: str) -> Any:
        return parse_llm_json_to_model(raw_text, schema_class)

    def _build_default_structured_output(
        self, schema_class: Any, incident_state: Optional[Any] = None
    ) -> Any:
        return build_default_structured_output(schema_class, incident_state)

    def _create_default_pydantic_instance(
        self, model_cls: Type[BaseModel], incident_state: Optional[Any] = None
    ) -> Any:
        return create_default_pydantic_instance(model_cls, incident_state)

    def _resolve_default_field_value(
        self, field_info: Any, field_name: str, incident_state: Optional[Any] = None
    ) -> Any:
        return resolve_default_field_value(field_info, field_name, incident_state)

    @staticmethod
    def _build_messages(
        prompt: str, system_prompt: str, messages: Optional[List[Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        return build_chat_messages(prompt, system_prompt, messages)

    def _compute_retry_delay(self, response: requests.Response, attempt: int) -> float:
        return compute_retry_delay(response, attempt, retry_base_delay=self.retry_base_delay)

    def _post_with_retry(self, url: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("max_retries", self.max_retries)
        kwargs.setdefault("retry_base_delay", self.retry_base_delay)
        return post_with_retry(url, **kwargs)

    @staticmethod
    def _extract_openai_usage(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return extract_openai_usage(data)

    @staticmethod
    def _extract_ollama_usage(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return extract_ollama_usage(data)

    def _resolve_openai_provider_label(self) -> str:
        mode = str(getattr(self, "provider_mode", "omnirouter") or "omnirouter").strip().lower()
        return {
            "gemini": "Gemini",
            "openrouter": "OpenRouter",
            "openai_compatible": "OpenAI-Compatible",
        }.get(mode, "OmniRouter")

    def _call_openrouter(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        response_format: Optional[Dict[str, Any]] = None,
        *,
        model_override: Optional[str] = None,
        api_key_override: Optional[str] = None,
        endpoint_override: Optional[str] = None,
        provider_label_override: Optional[str] = None,
        messages: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> Union[str, Iterator[str]]:
        return call_openrouter(
            endpoint=endpoint_override or self.endpoint,
            api_key=api_key_override if api_key_override is not None else self.api_key,
            model=model_override or self.model,
            prompt=prompt,
            system_prompt=system_prompt,
            stream=stream,
            response_format=response_format,
            messages=messages,
            temperature=self.default_temperature if temperature is None else float(temperature),
            max_tokens=self.default_max_tokens if max_tokens is None else int(max_tokens),
            timeout=self.timeout if timeout is None else float(timeout),
            provider_label=provider_label_override or self._resolve_openai_provider_label(),
            post_fn=self._post_with_retry,
            usage_callback=self._store_thread_usage,
        )

    def _call_openrouter_chat_completion(
        self,
        *,
        messages: List[Dict[str, Any]],
        model_override: Optional[str] = None,
        api_key_override: Optional[str] = None,
        endpoint_override: Optional[str] = None,
        provider_label_override: Optional[str] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        response_format: Optional[Dict[str, Any]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[str, List[Dict[str, Any]], Optional[str], Optional[Dict[str, Any]], Optional[str]]:
        return call_openrouter_chat_completion(
            endpoint=endpoint_override or self.endpoint,
            api_key=api_key_override if api_key_override is not None else self.api_key,
            model=model_override or self.model,
            messages=messages,
            tools=tools,
            tool_choice=tool_choice,
            response_format=response_format,
            temperature=self.default_temperature if temperature is None else float(temperature),
            max_tokens=self.default_max_tokens if max_tokens is None else int(max_tokens),
            timeout=self.timeout if timeout is None else float(timeout),
            provider_label=provider_label_override or self._resolve_openai_provider_label(),
            post_fn=self._post_with_retry,
        )

    def _stream_sse_chunks(self, response: requests.Response) -> Iterator[str]:
        return stream_sse_chunks(response)

    def _call_ollama(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        response_format: Optional[Dict[str, Any]] = None,
        *,
        model_override: Optional[str] = None,
        messages: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> Union[str, Iterator[str]]:
        return call_ollama(
            ollama_url=self.ollama_url,
            model=model_override or self.ollama_model,
            prompt=prompt,
            system_prompt=system_prompt,
            stream=stream,
            response_format=response_format,
            messages=messages,
            temperature=self.default_temperature if temperature is None else float(temperature),
            max_tokens=self.default_max_tokens if max_tokens is None else int(max_tokens),
            timeout=self.timeout if timeout is None else float(timeout),
            post_fn=self._post_with_retry,
            usage_callback=self._store_thread_usage,
        )

    def _call_ollama_chat_completion(
        self,
        *,
        messages: List[Dict[str, Any]],
        model_override: Optional[str] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        response_format: Optional[Dict[str, Any]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[str, List[Dict[str, Any]], Optional[str], Optional[Dict[str, Any]], Optional[str]]:
        return call_ollama_chat_completion(
            ollama_url=self.ollama_url,
            model=model_override or self.ollama_model,
            messages=messages,
            tools=tools,
            response_format=response_format,
            temperature=self.default_temperature if temperature is None else float(temperature),
            max_tokens=self.default_max_tokens if max_tokens is None else int(max_tokens),
            timeout=self.timeout if timeout is None else float(timeout),
            post_fn=self._post_with_retry,
        )

    def _stream_ollama_ndjson(self, response: requests.Response) -> Iterator[str]:
        return stream_ollama_ndjson(response)

    def _deterministic_cot_generate(
        self,
        prompt: str,
        system_prompt: str,
        stream: bool = False,
        incident_state: Optional[Any] = None,
        response_format: Optional[Dict[str, Any]] = None,
    ) -> Union[str, Iterator[str]]:
        return deterministic_cot_generate(
            prompt=prompt,
            system_prompt=system_prompt,
            stream=stream,
            incident_state=incident_state,
            response_format=response_format,
        )

    def _build_deterministic_text(self, prompt: str, state: Optional[Any]) -> str:
        return build_deterministic_text(prompt, state)
