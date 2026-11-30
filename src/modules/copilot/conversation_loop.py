# -*- coding: utf-8 -*-
"""
src/modules/copilot/conversation_loop.py
Multi-turn OpenAI message assembly (history dedup <= 6 turns), tool calling loop
(capped at MAX_TOOL_ROUNDS=3), deterministic tool fallback, and SecurityGuard alerting.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import Any, Callable, Dict, List, Optional

from design.modules.copilot.conversation_loop import (
    COPILOT_BASE_SYSTEM_PROMPT,
    append_local_findings_to_reply,
    format_deterministic_fallback_prompt,
    format_deterministic_tool_finding,
    render_security_guard_alert,
)
from src.lib.pipeline_utils import call_with_supported_kwargs
from src.lib.security_guard import sanitize_prompt_text, wrap_untrusted_log
from src.lib.state import IncidentState
from src.modules.copilot.intent_and_context import (
    CopilotIntent,
    CopilotResponse,
    _MITRE_ID_RE,
    _RAG_TRIGGER_KEYWORDS_RE,
    _WAZUH_RULE_RE,
    retrieve_copilot_rag_context,
    serialize_incident_context,
)
from src.modules.copilot.tool_handlers import (
    COPILOT_TOOLS_SCHEMA,
    execute_tool_call,
    parse_tool_arguments,
    tool_deobfuscate_command,
    tool_lookup_ioc,
    tool_query_rag_mitre,
)

logger = logging.getLogger("SOCCopilotLoop")

MAX_TOOL_ROUNDS = 3


def build_base_system_prompt() -> str:
    """Return the Copilot base system prompt from `design.modules.copilot.conversation_loop`."""
    return COPILOT_BASE_SYSTEM_PROMPT


def build_security_alert_response(
    state: IncidentState,
    injection_reason: str,
) -> CopilotResponse:
    """Build a blocked CopilotResponse using the SecurityGuard alert card from `design/`."""
    return CopilotResponse(
        intent=CopilotIntent.SECURITY_ALERT.value,
        response=render_security_guard_alert(injection_reason),
        state=state,
        action_taken={"security_violation": injection_reason, "blocked": True},
    )


def build_messages(
    user_message: str,
    state: IncidentState,
    chat_history: Optional[List[Dict[str, str]]] = None,
    intent: Optional[CopilotIntent] = None,
    *,
    rag_kb: Optional[Any] = None,
    rag_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
) -> List[Dict[str, Any]]:
    """Xây dựng mảng OpenAI-format messages[] với system context + RAG + tối đa 6 lượt lịch sử."""
    context_str = serialize_incident_context(state)
    rag_str = retrieve_copilot_rag_context(
        user_message,
        state,
        intent=intent,
        rag_kb=rag_kb,
        rag_getter=rag_getter,
        enable_rag=enable_rag,
        enable_security_guard=enable_security_guard,
    )

    system_parts = [build_base_system_prompt(), context_str]
    if rag_str:
        system_parts.append(rag_str)
    system_content = "\n\n".join(part for part in system_parts if part)

    messages: List[Dict[str, Any]] = [{"role": "system", "content": system_content}]

    raw_user = str(user_message or "")
    sanitized_user = sanitize_prompt_text(raw_user) if enable_security_guard else raw_user

    if chat_history:
        valid_turns: List[Dict[str, str]] = []
        for turn in chat_history:
            if not isinstance(turn, dict):
                continue
            role = str(turn.get("role", "")).strip().lower()
            if role not in {"user", "assistant"}:
                continue
            valid_turns.append({"role": role, "content": str(turn.get("content", ""))})

        # Deduplicate trailing user turn when UI appended user_message before invoking Copilot.
        if valid_turns and valid_turns[-1]["role"] == "user":
            last_content_stripped = valid_turns[-1]["content"].strip()
            if last_content_stripped in {raw_user.strip(), sanitized_user.strip()}:
                valid_turns = valid_turns[:-1]

        for turn in valid_turns[-6:]:
            content = (
                sanitize_prompt_text(turn["content"])
                if (turn["role"] == "user" and enable_security_guard)
                else turn["content"]
            )
            messages.append({"role": turn["role"], "content": content})

    messages.append({"role": "user", "content": sanitized_user})
    return messages


def call_provider_generate(
    llm_provider: Any,
    *,
    prompt: str,
    system_prompt: str,
    messages: List[Dict[str, Any]],
    state: IncidentState,
    stream: bool,
) -> Any:
    """Invoke `generate_response` or `stream_response` compatibly with mock or Hybrid providers."""
    fn = llm_provider.stream_response if stream else llm_provider.generate_response
    candidate_kwargs: Dict[str, Any] = {
        "prompt": prompt,
        "system_prompt": system_prompt,
        "incident_state": state,
        "messages": messages,
        "agent_name": "SOCCopilot",
    }
    if not stream:
        candidate_kwargs["stream"] = False
    return call_with_supported_kwargs(fn, **candidate_kwargs)


def deterministic_tool_fallback(
    llm_provider: Any,
    user_message: str,
    state: IncidentState,
    intent: CopilotIntent,
    messages: List[Dict[str, Any]],
    *,
    stream: bool = False,
    existing_tool_calls: Optional[List[Dict[str, Any]]] = None,
    rag_kb: Optional[Any] = None,
    rag_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
    threat_intel_cls: Optional[Any] = None,
) -> CopilotResponse:
    """Fallback tất định: chạy local IoC/RAG/Deobfuscation khi phù hợp rồi tổng hợp câu trả lời."""
    executed: List[Dict[str, Any]] = list(existing_tool_calls or [])
    msg = str(user_message or "")
    local_findings: List[str] = []

    if re.search(
        r"(?:-|\/)(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}|FromBase64String\(|H4sI[A-Za-z0-9+/=]{16,}",
        msg,
        re.IGNORECASE,
    ):
        res = tool_deobfuscate_command(msg, enable_security_guard=enable_security_guard)
        executed.append(
            {
                "round": 0,
                "id": "det_deob_1",
                "name": "deobfuscate_command",
                "arguments": {"command_line": msg[:120]},
                "result": res,
            }
        )
        local_findings.append(
            format_deterministic_tool_finding(
                "Giải mã PowerShell",
                str(res.get("deobfuscated_command", "")),
            )
        )

    ips_found = list(dict.fromkeys(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", msg)))
    for idx, ip_val in enumerate(ips_found[:3]):
        try:
            ipaddress.ip_address(ip_val)
        except ValueError:
            continue
        res = tool_lookup_ioc(ip_val, "IP", threat_intel_cls=threat_intel_cls)
        executed.append(
            {
                "round": 0,
                "id": f"det_ip_{idx + 1}",
                "name": "lookup_ioc",
                "arguments": {"ioc_value": ip_val, "ioc_type": "IP"},
                "result": res,
            }
        )
        if res.get("blocked"):
            local_findings.append(
                format_deterministic_tool_finding(
                    f"IoC IP `{ip_val}`",
                    "Đã chặn tra cứu ngoài (IP nội bộ RFC 1918).",
                )
            )
        else:
            local_findings.append(
                format_deterministic_tool_finding(
                    f"IoC IP `{ip_val}`",
                    f"Score {res.get('reputation_score', 0)}/100 (Malicious={res.get('is_malicious')})",
                )
            )

    hashes_found = list(
        dict.fromkeys(re.findall(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b", msg))
    )
    for idx, h_val in enumerate(hashes_found[:2]):
        res = tool_lookup_ioc(h_val, "HASH", threat_intel_cls=threat_intel_cls)
        executed.append(
            {
                "round": 0,
                "id": f"det_hash_{idx + 1}",
                "name": "lookup_ioc",
                "arguments": {"ioc_value": h_val, "ioc_type": "HASH"},
                "result": res,
            }
        )
        local_findings.append(
            format_deterministic_tool_finding(
                f"IoC Hash `{h_val[:16]}...`",
                f"Score {res.get('reputation_score', 0)}/100 (Malicious={res.get('is_malicious')})",
            )
        )

    if enable_rag and (
        _MITRE_ID_RE.search(msg)
        or _WAZUH_RULE_RE.search(msg)
        or _RAG_TRIGGER_KEYWORDS_RE.search(msg)
    ):
        res = tool_query_rag_mitre(
            msg,
            collection="all",
            n_results=3,
            rag_kb=rag_kb,
            rag_getter=rag_getter,
            enable_rag=enable_rag,
        )
        executed.append(
            {
                "round": 0,
                "id": "det_rag_1",
                "name": "query_rag_mitre",
                "arguments": {"query": msg[:120], "collection": "all", "n_results": 3},
                "result": res,
            }
        )
        top_hits = res.get("results") or []
        if top_hits:
            first_hit = top_hits[0]
            label = (
                first_hit.get("technique_id")
                or first_hit.get("rule_id")
                or first_hit.get("doc_id")
                or "RAG"
            )
            desc = str(
                first_hit.get("mitigations")
                or first_hit.get("remediation")
                or first_hit.get("description")
                or ""
            )[:180]
            local_findings.append(format_deterministic_tool_finding(f"RAG `{label}`", desc))

    sys_content = (
        messages[0]["content"]
        if messages and messages[0].get("role") == "system"
        else build_base_system_prompt()
    )
    sanitized_user = sanitize_prompt_text(msg) if enable_security_guard else msg
    context_str = serialize_incident_context(state)
    fallback_prompt = format_deterministic_fallback_prompt(
        sanitized_user,
        intent_label=intent.value,
        context_str=context_str,
    )

    if stream:
        base_gen = call_provider_generate(
            llm_provider,
            prompt=fallback_prompt,
            system_prompt=sys_content,
            messages=messages,
            state=state,
            stream=True,
        )
        if local_findings:
            extra_block = append_local_findings_to_reply("", local_findings)

            def _chained_stream():
                yield from base_gen
                yield "\n\n" + extra_block

            stream_gen = _chained_stream()
        else:
            stream_gen = base_gen

        return CopilotResponse(
            intent=intent.value,
            response="[Streaming...]",
            state=state,
            raw_stream=stream_gen,
            tool_calls_executed=executed,
        )

    base_text = call_provider_generate(
        llm_provider,
        prompt=fallback_prompt,
        system_prompt=sys_content,
        messages=messages,
        state=state,
        stream=False,
    )
    if not isinstance(base_text, str):
        base_text = "".join(list(base_text))
    final_reply = append_local_findings_to_reply(base_text, local_findings)

    return CopilotResponse(
        intent=intent.value,
        response=final_reply,
        state=state,
        tool_calls_executed=executed,
    )


def _stream_text_words(text: str):
    words = text.split(" ")
    for i, word in enumerate(words):
        yield word + (" " if i < len(words) - 1 else "")


def run_tool_calling_loop(
    llm_provider: Any,
    user_message: str,
    state: IncidentState,
    intent: CopilotIntent,
    messages: List[Dict[str, Any]],
    *,
    stream: bool = False,
    hitl_manager: Optional[Any] = None,
    rag_kb: Optional[Any] = None,
    rag_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
    enable_tool_calling: bool = True,
    max_tool_rounds: int = MAX_TOOL_ROUNDS,
    threat_intel_cls: Optional[Any] = None,
) -> CopilotResponse:
    """Vòng lặp OpenAI Tool Calling tối đa MAX_TOOL_ROUNDS=3, fallback mượt khi không hỗ trợ/deterministic."""
    provider_mode = str(getattr(llm_provider, "provider_mode", "") or "").strip().lower()
    has_chat_completion = hasattr(llm_provider, "chat_completion") and callable(
        llm_provider.chat_completion
    )

    if not enable_tool_calling or provider_mode == "deterministic" or not has_chat_completion:
        return deterministic_tool_fallback(
            llm_provider=llm_provider,
            user_message=user_message,
            state=state,
            intent=intent,
            messages=messages,
            stream=stream,
            rag_kb=rag_kb,
            rag_getter=rag_getter,
            enable_rag=enable_rag,
            enable_security_guard=enable_security_guard,
            threat_intel_cls=threat_intel_cls,
        )

    loop_messages: List[Dict[str, Any]] = [dict(m) for m in messages]
    tool_calls_executed: List[Dict[str, Any]] = []

    for round_idx in range(max_tool_rounds):
        try:
            completion = llm_provider.chat_completion(
                messages=list(loop_messages),
                tools=COPILOT_TOOLS_SCHEMA,
                tool_choice="auto",
                model_tier="reasoning",
                incident_state=state,
                agent_name="SOCCopilot",
            )
        except Exception as exc:
            logger.warning("chat_completion error tại round %d: %s", round_idx + 1, exc)
            return deterministic_tool_fallback(
                llm_provider=llm_provider,
                user_message=user_message,
                state=state,
                intent=intent,
                messages=messages,
                stream=stream,
                existing_tool_calls=tool_calls_executed,
                rag_kb=rag_kb,
                rag_getter=rag_getter,
                enable_rag=enable_rag,
                enable_security_guard=enable_security_guard,
                threat_intel_cls=threat_intel_cls,
            )

        comp_tool_calls = getattr(completion, "tool_calls", None) or []
        comp_provider = getattr(completion, "provider_used", None)
        comp_content = str(getattr(completion, "content", "") or "")

        if comp_provider == "deterministic" and not comp_tool_calls and not tool_calls_executed:
            return deterministic_tool_fallback(
                llm_provider=llm_provider,
                user_message=user_message,
                state=state,
                intent=intent,
                messages=messages,
                stream=stream,
                rag_kb=rag_kb,
                rag_getter=rag_getter,
                enable_rag=enable_rag,
                enable_security_guard=enable_security_guard,
                threat_intel_cls=threat_intel_cls,
            )

        if not comp_tool_calls:
            if stream:
                return CopilotResponse(
                    intent=intent.value,
                    response="[Streaming...]",
                    state=state,
                    raw_stream=_stream_text_words(comp_content),
                    tool_calls_executed=tool_calls_executed,
                )
            return CopilotResponse(
                intent=intent.value,
                response=comp_content,
                state=state,
                tool_calls_executed=tool_calls_executed,
            )

        loop_messages.append(
            {
                "role": "assistant",
                "content": comp_content,
                "tool_calls": comp_tool_calls,
            }
        )

        for tc_idx, tc in enumerate(comp_tool_calls):
            call_id = str(tc.get("id") or f"call_{round_idx + 1}_{tc_idx + 1}")
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            tool_name = str(fn.get("name") or tc.get("name") or "")
            raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", "{}")
            parsed_args, parse_err = parse_tool_arguments(raw_args)

            if parse_err:
                tool_result: Dict[str, Any] = {"error": parse_err, "blocked": False}
            else:
                tool_result = execute_tool_call(
                    tool_name,
                    parsed_args,
                    state,
                    hitl_manager=hitl_manager,
                    rag_kb=rag_kb,
                    rag_getter=rag_getter,
                    enable_rag=enable_rag,
                    enable_security_guard=enable_security_guard,
                    threat_intel_cls=threat_intel_cls,
                )

            tool_calls_executed.append(
                {
                    "round": round_idx + 1,
                    "id": call_id,
                    "name": tool_name,
                    "arguments": parsed_args,
                    "result": tool_result,
                }
            )

            tool_json = json.dumps(tool_result, ensure_ascii=False, default=str)
            tool_msg_content = (
                wrap_untrusted_log(tool_json, max_len=2500)
                if enable_security_guard
                else tool_json
            )
            loop_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": tool_name,
                    "content": tool_msg_content,
                }
            )

    try:
        final_comp = llm_provider.chat_completion(
            messages=list(loop_messages),
            tools=None,
            model_tier="reasoning",
            incident_state=state,
            agent_name="SOCCopilot",
        )
        final_text = str(getattr(final_comp, "content", "") or "")
        if final_text:
            if stream:
                return CopilotResponse(
                    intent=intent.value,
                    response="[Streaming...]",
                    state=state,
                    raw_stream=_stream_text_words(final_text),
                    tool_calls_executed=tool_calls_executed,
                )
            return CopilotResponse(
                intent=intent.value,
                response=final_text,
                state=state,
                tool_calls_executed=tool_calls_executed,
            )
    except Exception as exc:
        logger.warning("Final synthesis chat_completion failed: %s", exc)

    return deterministic_tool_fallback(
        llm_provider=llm_provider,
        user_message=user_message,
        state=state,
        intent=intent,
        messages=messages,
        stream=stream,
        existing_tool_calls=tool_calls_executed,
        rag_kb=rag_kb,
        rag_getter=rag_getter,
        enable_rag=enable_rag,
        enable_security_guard=enable_security_guard,
        threat_intel_cls=threat_intel_cls,
    )


__all__ = [
    "MAX_TOOL_ROUNDS",
    "build_base_system_prompt",
    "build_security_alert_response",
    "build_messages",
    "call_provider_generate",
    "deterministic_tool_fallback",
    "run_tool_calling_loop",
]
