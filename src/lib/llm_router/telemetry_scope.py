# -*- coding: utf-8 -*-
"""ContextVar telemetry scope và tổng hợp chỉ số LLM Call Telemetry."""

import contextlib
import contextvars
import logging
from typing import Any, Dict, Iterator, List, Optional, Tuple

from src.lib.schemas import LLMCallTelemetry

logger = logging.getLogger("HybridLLMProvider")

_TELEMETRY_SCOPE: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "hybrid_llm_telemetry_scope", default=None
)


def attach_telemetry_to_state(target_state: Any, entry: LLMCallTelemetry) -> None:
    """Gắn bản ghi LLMCallTelemetry vào IncidentState (chống ghi trùng theo call_id)."""
    if target_state is None:
        return
    try:
        if hasattr(target_state, "record_llm_telemetry"):
            target_state.record_llm_telemetry(entry)
        elif hasattr(target_state, "llm_telemetry") and isinstance(
            target_state.llm_telemetry, list
        ):
            if not any(
                getattr(x, "call_id", None) == entry.call_id
                for x in target_state.llm_telemetry
            ):
                target_state.llm_telemetry.append(entry)
    except Exception as exc:
        logger.debug(f"Could not attach telemetry to incident_state: {exc}")


def estimate_tokens(text: Optional[str]) -> int:
    """Ước lượng số token theo tỷ lệ ~4 ký tự/token khi API không trả về usage."""
    if not text:
        return 0
    return max(1, len(str(text)) // 4)


def begin_telemetry_scope(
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
    """Mở ContextVar telemetry scope để gom bản ghi các lượt gọi LLM trong cùng node."""
    if isinstance(state_or_agent, str):
        resolved_state = state if state is not None else incident_state
        resolved_agent = agent_name or state_or_agent or "Unknown"
        resolved_node = node if node is not None else agent_name_or_node
        resolved_tier = model_tier or node_or_tier or "default"
    else:
        resolved_state = (
            state_or_agent
            if state_or_agent is not None
            else (state if state is not None else incident_state)
        )
        resolved_agent = agent_name or agent_name_or_node or "Unknown"
        resolved_node = node if node is not None else node_or_tier
        resolved_tier = model_tier or "default"

    return _TELEMETRY_SCOPE.set(
        {
            "state": resolved_state,
            "agent_name": resolved_agent,
            "node": resolved_node,
            "model_tier": resolved_tier,
            "records": [],
        }
    )


def end_telemetry_scope(
    token: Optional[contextvars.Token] = None,
) -> List[LLMCallTelemetry]:
    """Đóng scope hiện tại, đồng bộ an toàn vào state và trả về danh sách bản ghi."""
    scope = _TELEMETRY_SCOPE.get()
    records = list(scope.get("records", [])) if scope else []
    scoped_state = scope.get("state") if scope else None
    if scoped_state is not None and records:
        for entry in records:
            attach_telemetry_to_state(scoped_state, entry)
    if token is not None:
        try:
            _TELEMETRY_SCOPE.reset(token)
        except ValueError:
            _TELEMETRY_SCOPE.set(None)
    else:
        _TELEMETRY_SCOPE.set(None)
    return records


@contextlib.contextmanager
def telemetry_scope(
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
    """Context manager tự động mở và đóng ContextVar telemetry scope."""
    token = begin_telemetry_scope(
        state_or_agent,
        agent_name_or_node,
        node_or_tier,
        state=state,
        incident_state=incident_state,
        agent_name=agent_name,
        node=node,
        model_tier=model_tier,
    )
    scope = _TELEMETRY_SCOPE.get()
    records_ref: List[LLMCallTelemetry] = scope["records"] if scope is not None else []
    try:
        yield records_ref
    finally:
        end_telemetry_scope(token)


def build_telemetry_entry(
    *,
    provider_used: str,
    model: str,
    latency_ms: float,
    prompt_text: str = "",
    completion_text: str = "",
    usage: Optional[Dict[str, Any]] = None,
    model_tier: str = "default",
    agent_name: Optional[str] = None,
    node: Optional[str] = None,
    structured_attempts: int = 1,
    schema_valid: bool = True,
    schema_name: Optional[str] = None,
    tool_calls_count: int = 0,
    success: bool = True,
    fallback_reason: Optional[str] = None,
    incident_state: Optional[Any] = None,
) -> Tuple[LLMCallTelemetry, Optional[Dict[str, Any]], Optional[Any]]:
    """Dựng LLMCallTelemetry từ scope/tham số và trả về (entry, scope, target_state)."""
    scope = _TELEMETRY_SCOPE.get()
    eff_agent = agent_name or (scope.get("agent_name") if scope else None) or "Unknown"
    eff_node = node or (scope.get("node") if scope else None)
    eff_tier = (
        model_tier
        if (model_tier and model_tier != "default")
        else ((scope.get("model_tier") if scope else None) or model_tier or "default")
    )

    usage_dict = usage or {}
    prompt_tokens = int(usage_dict.get("prompt_tokens") or 0)
    completion_tokens = int(usage_dict.get("completion_tokens") or 0)
    total_tokens = int(usage_dict.get("total_tokens") or 0)
    estimated = bool(usage_dict.get("usage_estimated", False))
    if prompt_tokens == 0 and completion_tokens == 0 and (prompt_text or completion_text):
        prompt_tokens = estimate_tokens(prompt_text) if prompt_text else 1
        completion_tokens = estimate_tokens(completion_text) if completion_text else 0
        total_tokens = prompt_tokens + completion_tokens
        estimated = True
    elif total_tokens == 0:
        total_tokens = prompt_tokens + completion_tokens

    entry = LLMCallTelemetry(
        agent_name=eff_agent,
        node=eff_node,
        model_tier=eff_tier,
        provider_used=provider_used,
        model=model,
        latency_ms=round(max(0.0, float(latency_ms)), 2),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        usage_estimated=estimated,
        structured_attempts=max(0, int(structured_attempts)),
        self_corrected=structured_attempts > 1,
        schema_valid=schema_valid,
        schema_name=schema_name,
        tool_calls_count=max(0, int(tool_calls_count)),
        success=success,
        fallback_reason=fallback_reason,
    )
    target_state = (
        incident_state
        if incident_state is not None
        else (scope.get("state") if scope is not None else None)
    )
    return entry, scope, target_state


def summarize_telemetry_history(
    records: List[LLMCallTelemetry],
    active_provider: str,
) -> Dict[str, Any]:
    """Tổng hợp số lượt gọi, token và độ trễ P95 từ danh sách LLMCallTelemetry."""
    total = len(records)
    if total == 0:
        return {
            "total_calls": 0,
            "live_calls": 0,
            "fallback_calls": 0,
            "self_correction_calls": 0,
            "tool_calls_total": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "avg_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "providers": {},
            "last_provider": active_provider,
        }

    providers: Dict[str, int] = {}
    for rec in records:
        providers[rec.provider_used] = providers.get(rec.provider_used, 0) + 1
    sorted_lat = sorted(rec.latency_ms for rec in records)
    p95_idx = min(len(sorted_lat) - 1, max(0, int(round(0.95 * (len(sorted_lat) - 1)))))
    return {
        "total_calls": total,
        "live_calls": sum(
            1
            for r in records
            if r.provider_used not in {"deterministic", "skipped_tiered"} and r.success
        ),
        "fallback_calls": sum(
            1
            for r in records
            if r.fallback_reason is not None or r.provider_used == "deterministic"
        ),
        "self_correction_calls": sum(1 for r in records if r.self_corrected),
        "tool_calls_total": sum(r.tool_calls_count for r in records),
        "prompt_tokens": sum(r.prompt_tokens for r in records),
        "completion_tokens": sum(r.completion_tokens for r in records),
        "total_tokens": sum(r.total_tokens for r in records),
        "avg_latency_ms": round(sum(r.latency_ms for r in records) / total, 2),
        "p95_latency_ms": round(sorted_lat[p95_idx], 2),
        "providers": providers,
        "last_provider": records[-1].provider_used,
    }
