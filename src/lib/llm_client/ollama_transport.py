# -*- coding: utf-8 -*-
"""Transport HTTP cho Local Ollama API kèm NDJSON streaming và tool calling."""

import json
import logging
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

import requests

from .openai_transport import build_chat_messages, iter_clean_lines, normalize_tool_calls

logger = logging.getLogger("HybridLLMProvider")


def extract_ollama_usage(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Trích xuất thống kê token từ prompt_eval_count/eval_count hoặc usage của Ollama."""
    usage_obj = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    prompt_cnt = int(data.get("prompt_eval_count") or usage_obj.get("prompt_tokens") or 0)
    comp_cnt = int(data.get("eval_count") or usage_obj.get("completion_tokens") or 0)
    total_cnt = int(usage_obj.get("total_tokens") or (prompt_cnt + comp_cnt))
    if prompt_cnt == 0 and comp_cnt == 0 and total_cnt == 0:
        return None
    return {
        "prompt_tokens": prompt_cnt,
        "completion_tokens": comp_cnt,
        "total_tokens": total_cnt if total_cnt > 0 else (prompt_cnt + comp_cnt),
        "usage_estimated": False,
    }


def stream_ollama_ndjson(response: requests.Response) -> Iterator[str]:
    """Trích xuất message content từ luồng newline-delimited JSON của Ollama."""
    for line in iter_clean_lines(response):
        try:
            item = json.loads(line)
            content = item.get("message", {}).get("content", "")
            if content:
                yield content
            if item.get("done", False):
                break
        except json.JSONDecodeError:
            continue


def _default_post(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_payload: Dict[str, Any],
    timeout: float,
    stream: bool,
    provider_label: str,
    allow_status_codes: Tuple[int, ...] = (200,),
) -> requests.Response:
    """Thực thi HTTP POST trực tiếp tới Ollama khi không truyền bộ retry."""
    resp = requests.post(url, json=json_payload, timeout=timeout, stream=stream)
    if resp.status_code not in allow_status_codes:
        raise requests.RequestException(
            f"{provider_label} API returned error code {resp.status_code}: {resp.text}"
        )
    return resp


def call_ollama(
    *,
    ollama_url: str,
    model: str,
    prompt: str,
    system_prompt: str,
    stream: bool = False,
    response_format: Optional[Dict[str, Any]] = None,
    messages: Optional[List[Dict[str, Any]]] = None,
    temperature: float = 0.2,
    max_tokens: int = 1500,
    timeout: float = 15.0,
    post_fn: Optional[Callable[..., requests.Response]] = None,
    usage_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Union[str, Iterator[str]]:
    """Gửi yêu cầu Chat Completion tới Local Ollama Instance."""
    payload: Dict[str, Any] = {
        "model": model,
        "messages": build_chat_messages(prompt, system_prompt, messages),
        "stream": stream,
        "options": {
            "temperature": float(temperature),
            "num_predict": int(max_tokens),
        },
    }

    if response_format is not None:
        if isinstance(response_format, dict):
            fmt_type = response_format.get("type", "")
            if fmt_type in ("json_object", "json") or "json" in str(fmt_type).lower():
                payload["format"] = "json"
            elif "json_schema" in response_format:
                schema_data = response_format.get("json_schema", {}).get("schema")
                payload["format"] = schema_data if schema_data else "json"
            else:
                payload["format"] = "json"
        elif isinstance(response_format, str) and "json" in response_format.lower():
            payload["format"] = "json"

    poster = post_fn or _default_post
    response = poster(
        ollama_url,
        headers=None,
        json_payload=payload,
        timeout=float(timeout),
        stream=stream,
        provider_label="Ollama",
    )

    if not stream:
        data = response.json()
        parsed_usage = extract_ollama_usage(data)
        if parsed_usage is not None and usage_callback is not None:
            usage_callback(parsed_usage)
        return data.get("message", {}).get("content", "") or ""

    return stream_ollama_ndjson(response)


def call_ollama_chat_completion(
    *,
    ollama_url: str,
    model: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    response_format: Optional[Dict[str, Any]] = None,
    temperature: float = 0.2,
    max_tokens: int = 1500,
    timeout: float = 15.0,
    post_fn: Optional[Callable[..., requests.Response]] = None,
) -> Tuple[str, List[Dict[str, Any]], Optional[str], Optional[Dict[str, Any]], Optional[str]]:
    """Gửi Chat Completion có tools tới Local Ollama; tự retry bỏ tools khi HTTP 400."""
    payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {
            "temperature": float(temperature),
            "num_predict": int(max_tokens),
        },
    }
    if tools:
        payload["tools"] = tools
    if response_format is not None:
        payload["format"] = "json"

    poster = post_fn or _default_post
    tools_fb_reason: Optional[str] = None
    allow_codes = (200, 400) if tools else (200,)
    response = poster(
        ollama_url,
        headers=None,
        json_payload=payload,
        timeout=float(timeout),
        stream=False,
        provider_label="Ollama",
        allow_status_codes=allow_codes,
    )

    if response.status_code == 400 and tools:
        logger.warning(
            "Ollama returned HTTP 400 with tools payload; retrying once without tools..."
        )
        retry_payload = dict(payload)
        retry_payload.pop("tools", None)
        tools_fb_reason = "tools_unsupported"
        response = poster(
            ollama_url,
            headers=None,
            json_payload=retry_payload,
            timeout=float(timeout),
            stream=False,
            provider_label="Ollama",
            allow_status_codes=(200,),
        )

    data = response.json()
    parsed_usage = extract_ollama_usage(data)
    msg = data.get("message", {}) if isinstance(data.get("message"), dict) else {}
    content = msg.get("content") or ""
    norm_tools = normalize_tool_calls(msg.get("tool_calls"))
    finish_reason = data.get("done_reason") or ("tool_calls" if norm_tools else "stop")
    return str(content), norm_tools, finish_reason, parsed_usage, tools_fb_reason
