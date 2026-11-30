# -*- coding: utf-8 -*-
"""
src/lib/pipeline_utils.py
Shared orchestrator & ingestion helpers: signature-filtered kwargs calls, idempotent
raw-log/event signatures, node telemetry scoping, timing sync, and factory builders.
"""

import hashlib
import importlib
import inspect
import json
import logging
import re
import time
import zlib
from contextlib import nullcontext
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from src.lib.schemas import IncidentStatus, LLMCallTelemetry, ParsedEvent
from src.lib.state import IncidentState
from src.lib.time_utils import ensure_utc

logger = logging.getLogger("PipelineUtils")

NODE_TO_AGENT_NAME: Dict[str, str] = {
    "ingestion": "IngestionAgent",
    "triage": "TriageAgent",
    "enrichment": "ThreatIntelAgent",
    "rca": "RCAAgent",
    "rca_correlation": "RCAAgent",
    "parallel_investigation": "ParallelInvestigation",
    "response": "ResponseAgent",
    "hitl_approval": "HITLApproval",
    "reporting": "ReportingAgent",
    "closed_fp": "ClosedFalsePositive",
}

_DYNAMIC_EVENT_ID_RE = re.compile(r"^((?:Suricata|LinuxSyslog|UNKNOWN))-.*-[0-9a-fA-F]{6}$")


def filter_supported_kwargs(func: Any, candidate_kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Filter `candidate_kwargs` to parameters accepted by `func` unless it takes **kwargs."""
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return dict(candidate_kwargs)

    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return dict(candidate_kwargs)

    supported_names = {
        name
        for name, param in sig.parameters.items()
        if param.kind
        in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return {k: v for k, v in candidate_kwargs.items() if k in supported_names}


def call_with_supported_kwargs(func: Any, *args: Any, **candidate_kwargs: Any) -> Any:
    """Invoke `func(*args, ...)` passing only supported keyword arguments."""
    kwargs = filter_supported_kwargs(func, candidate_kwargs)
    return func(*args, **kwargs)


def coerce_incident_state(state_input: Any) -> IncidentState:
    """Coerce an IncidentState or raw state dictionary into a validated `IncidentState`."""
    if isinstance(state_input, IncidentState):
        return state_input
    if isinstance(state_input, dict):
        return IncidentState.model_validate(state_input)
    raise TypeError(f"Unsupported IncidentState input type: {type(state_input).__name__}")


def compute_raw_log_key(log_source: Optional[str], raw_payload: Any) -> str:
    """Compute a deterministic content key `source:crc32:len:sha256_16` for idempotent ingestion."""
    src = str(log_source or "unknown").strip().lower()
    payload_str = (
        raw_payload
        if isinstance(raw_payload, str)
        else json.dumps(raw_payload, sort_keys=True, ensure_ascii=False, default=str)
    )
    payload_bytes = payload_str.encode("utf-8", errors="ignore")
    return (
        f"{src}:{zlib.crc32(payload_bytes):08x}:"
        f"{len(payload_bytes)}:{hashlib.sha256(payload_bytes).hexdigest()[:16]}"
    )


def compute_event_signature(event: ParsedEvent) -> Tuple[Any, ...]:
    """Compute a 17-field structural signature for idempotent event deduplication."""
    eid = str(event.event_id or "")
    dyn_match = _DYNAMIC_EVENT_ID_RE.match(eid)
    if dyn_match:
        eid = dyn_match.group(1)
    elif eid.startswith("EVT-UNKNOWN-"):
        eid = "EVT-UNKNOWN"

    raw_attrs = event.raw_attributes if isinstance(event.raw_attributes, dict) else {}
    ts_utc = ensure_utc(event.timestamp)
    ts_val = ts_utc.isoformat() if ts_utc is not None else str(event.timestamp)

    return (
        eid,
        ts_val,
        event.source_type,
        event.host_name,
        event.user_name,
        event.process_name,
        event.process_path,
        event.command_line,
        event.parent_process,
        event.parent_command_line,
        event.source_ip,
        event.source_port,
        event.dest_ip,
        event.dest_port,
        event.file_hash,
        raw_attrs.get("wazuh_rule_id"),
        raw_attrs.get("wazuh_rule_level"),
    )


def resolve_node_provider(orchestrator: Any, node_name: str) -> Optional[Any]:
    """Resolve the active LLM provider associated with an orchestrator or node agent."""
    if orchestrator is None:
        return None
    direct_map = {
        "ingestion": getattr(orchestrator, "ingestion_agent", None),
        "triage": getattr(orchestrator, "triage_agent", None),
        "enrichment": getattr(orchestrator, "threat_intel_agent", None),
        "rca": getattr(orchestrator, "rca_agent", None),
        "rca_correlation": getattr(orchestrator, "rca_agent", None),
        "response": getattr(orchestrator, "response_agent", None),
        "reporting": getattr(orchestrator, "reporting_agent", None),
    }
    agent = direct_map.get(node_name)
    if agent is not None:
        agent_provider = getattr(agent, "llm_provider", None)
        if agent_provider is not None:
            return agent_provider
    return getattr(orchestrator, "llm_provider", None)


def sync_timing_telemetry(state: IncidentState) -> IncidentState:
    """Synchronize grounded timing summary into `execution_metrics['timing']` and `workflow_telemetry`."""
    summary = state.get_timing_summary()
    serialized: Dict[str, Any] = {}
    for k, v in summary.items():
        if isinstance(v, datetime):
            utc_dt = ensure_utc(v)
            serialized[k] = utc_dt.isoformat() if utc_dt is not None else None
        else:
            serialized[k] = v

    state.execution_metrics["timing"] = dict(serialized)
    state.workflow_telemetry["timing"] = dict(serialized)
    return state


def run_node_with_metrics(
    orchestrator: Any,
    node_name: str,
    fn: Callable[[IncidentState], Any],
    state: Any,
    *,
    engine_mode: Optional[str] = None,
) -> IncidentState:
    """Execute a pipeline node inside telemetry scope, recording node latency and timing."""
    cur_state = coerce_incident_state(state)
    provider = resolve_node_provider(orchestrator, node_name)
    agent_name = NODE_TO_AGENT_NAME.get(node_name, node_name)

    if engine_mode is None and orchestrator is not None:
        use_lg = getattr(orchestrator, "use_langgraph_engine", False)
        engine_mode = "langgraph" if use_lg else "fallback"

    scope_fn = getattr(provider, "telemetry_scope", None) if provider is not None else None
    scope_ctx = (
        call_with_supported_kwargs(
            scope_fn,
            incident_state=cur_state,
            node=node_name,
            agent_name=agent_name,
        )
        if callable(scope_fn)
        else nullcontext()
    )

    t0 = time.perf_counter()
    with scope_ctx:
        out = fn(cur_state)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    result_state = coerce_incident_state(out) if out is not None else cur_state
    status_str = (
        result_state.status.value
        if hasattr(result_state.status, "value")
        else str(result_state.status)
    )
    result_state.record_workflow_telemetry(
        node=node_name,
        latency_ms=elapsed_ms,
        engine_mode=engine_mode,
        status=status_str,
    )

    # Record skipped_tiered placeholder telemetry if triage bypassed LLM cleanly.
    if node_name == "triage" and result_state.history:
        last_hist = result_state.history[-1]
        meta = getattr(last_hist, "metadata", None) or {}
        if (
            isinstance(meta, dict)
            and meta.get("tiered_routing") is True
            and not any(t.node == "triage" for t in result_state.llm_telemetry)
        ):
            result_state.record_llm_telemetry(
                LLMCallTelemetry(
                    agent_name="TriageAgent",
                    node="triage",
                    model_tier="fast",
                    provider_used="skipped_tiered",
                    model="",
                    latency_ms=round(elapsed_ms, 2),
                    structured_attempts=0,
                    schema_valid=True,
                    success=True,
                    fallback_reason=meta.get("routing_reason") or "tiered_fast_routing",
                )
            )

    sync_timing_telemetry(result_state)
    return result_state


def stamp_preapproved_low_risk_actions(
    state: IncidentState,
    execution_mode: str = "ADVISORY_ONLY",
) -> int:
    """Stamp advisory-only metadata onto pre-classified actions unless explicit HITL execution."""
    stamped_count = 0
    mode_norm = str(execution_mode or "ADVISORY_ONLY").strip().upper()
    is_advisory = mode_norm in {"ADVISORY_ONLY", "AUTO_SOAR", "ADVISORY"}
    now_iso = datetime.now(timezone.utc).isoformat()
    for action in state.recommended_actions or []:
        if getattr(action, "is_approved", None) is not True:
            continue
        params = action.parameters if isinstance(action.parameters, dict) else {}
        if params.get("rollback_executed"):
            continue
        if is_advisory:
            if str(params.get("execution_status", "")).strip().upper() != "ADVISORY_ONLY":
                params["execution_status"] = "ADVISORY_ONLY"
                params["advisory_only"] = True
                params["executed"] = False
                params.setdefault("execution_mode", execution_mode)
                action.parameters = params
                stamped_count += 1
        elif str(params.get("execution_status", "")).strip().upper() != "EXECUTED":
            params["execution_status"] = "EXECUTED"
            params["executed"] = True
            params.setdefault("executed_at", now_iso)
            params.setdefault("execution_mode", execution_mode)
            action.parameters = params
            stamped_count += 1
    return stamped_count


def build_default_llm_provider() -> Optional[Any]:
    """Lazily build the shared default HybridLLMProvider using `src.lib.config` getters."""
    try:
        from src.lib import config as soc_config
        from src.lib.llm_router import HybridLLMProvider

        mode = soc_config.get_llm_provider_mode()
        return instantiate_agent_safe(
            HybridLLMProvider,
            provider_mode=mode,
            model=soc_config.get_llm_model(),
            fast_model=soc_config.get_llm_model_fast(),
            reasoning_model=soc_config.get_llm_model_reasoning(),
            api_key=soc_config.get_llm_api_key(),
            endpoint=soc_config.get_llm_endpoint(mode),
            ollama_url=soc_config.get_ollama_url(),
            ollama_model=soc_config.get_ollama_model(),
            timeout=soc_config.get_llm_timeout(),
            max_retries=soc_config.get_llm_max_retries(),
        )
    except Exception as exc:
        logger.debug("Default HybridLLMProvider unavailable: %s", exc)
        return None


def build_agent_llm_provider(
    agent_id: str,
    fallback_provider: Optional[Any] = None,
    *,
    force_env: bool = False,
) -> Optional[Any]:
    """Build an isolated HybridLLMProvider for `agent_id` when per-agent env config exists."""
    from src.lib import config as soc_config
    from src.lib.llm_router import HybridLLMProvider

    if fallback_provider is not None and not force_env:
        if not isinstance(fallback_provider, HybridLLMProvider):
            return fallback_provider
        if str(getattr(fallback_provider, "provider_mode", "") or "").lower() == "deterministic":
            return fallback_provider

    cfg = soc_config.get_agent_llm_config(agent_id)
    if not cfg.get("has_dedicated_config"):
        if fallback_provider is not None:
            return fallback_provider
        return build_default_llm_provider()

    tier = str(cfg.get("tier") or "default")
    agent_model = str(cfg.get("model") or soc_config.get_llm_model())
    fast_model = agent_model if tier == "fast" else str(cfg.get("fast_model") or agent_model)
    reasoning_model = agent_model if tier == "reasoning" else str(cfg.get("reasoning_model") or agent_model)

    timeout_val = getattr(fallback_provider, "timeout", None)
    max_retries_val = getattr(fallback_provider, "max_retries", None)
    enable_fb_val = getattr(fallback_provider, "enable_fallback", True)
    ollama_url_val = getattr(fallback_provider, "ollama_url", None) or soc_config.get_ollama_url()
    ollama_model_val = getattr(fallback_provider, "ollama_model", None) or soc_config.get_ollama_model()

    try:
        sec_cfg = soc_config.get_llm_secondary_config()
        provider = instantiate_agent_safe(
            HybridLLMProvider,
            provider_mode=str(cfg["provider_mode"]),
            api_key=str(cfg["api_key"]),
            endpoint=str(cfg["endpoint"]),
            model=agent_model,
            fast_model=fast_model,
            reasoning_model=reasoning_model,
            ollama_url=str(ollama_url_val),
            ollama_model=str(ollama_model_val),
            timeout=float(timeout_val) if timeout_val is not None else soc_config.get_llm_timeout(),
            max_retries=int(max_retries_val) if max_retries_val is not None else soc_config.get_llm_max_retries(),
            enable_fallback=bool(enable_fb_val),
            fallback_models=list(cfg.get("fallback_models") or []),
            api_key_pool=list(cfg.get("api_key_pool") or []),
            secondary_provider_mode=sec_cfg.get("provider_mode", ""),
            secondary_endpoint=sec_cfg.get("endpoint", ""),
            secondary_api_key=sec_cfg.get("api_key", ""),
            secondary_model=sec_cfg.get("model", ""),
        )
        if provider is not None:
            try:
                setattr(provider, "agent_id", str(cfg["agent_id"]))
                setattr(provider, "agent_key_source", str(cfg["key_source"]))
                setattr(provider, "agent_tier", tier)
            except Exception:
                pass
        return provider if provider is not None else fallback_provider
    except Exception as exc:
        logger.debug("Agent HybridLLMProvider build failed for %s: %s", agent_id, exc)
        return fallback_provider


def build_default_rag_kb(rag_cls: Optional[Any] = None) -> Optional[Any]:
    """Instantiate a RAG knowledge base via explicit class injection or dynamic module lookup."""
    try:
        if rag_cls is not None:
            return rag_cls()
        mod = importlib.import_module("src.tools.rag_knowledge_base")
        cls = getattr(mod, "RAGKnowledgeBaseTool", None)
        return cls() if cls is not None else None
    except Exception as exc:
        logger.debug("Default RAGKnowledgeBaseTool unavailable: %s", exc)
        return None


def instantiate_agent_safe(agent_cls: Any, **kwargs: Any) -> Any:
    """Instantiate an agent or provider filtering kwargs against its constructor signature."""
    return call_with_supported_kwargs(agent_cls, **kwargs)


def infer_current_node(state: Optional[IncidentState]) -> Optional[str]:
    """Infer the active or next workflow node for UI stepping/progress indicators."""
    if state is None:
        return None
    if getattr(state, "next_node", None):
        return state.next_node

    cur_status = state.status
    if cur_status == IncidentStatus.NEW:
        return "triage" if state.parsed_events else "ingestion"
    if cur_status == IncidentStatus.TRIAGED:
        return "enrichment"
    if cur_status == IncidentStatus.INVESTIGATING:
        return "hitl_approval" if state.recommended_actions else "response"
    if cur_status == IncidentStatus.AWAITING_APPROVAL:
        return "hitl_approval"
    if cur_status in (IncidentStatus.CONTAINED, IncidentStatus.RESOLVED, IncidentStatus.CLOSED_FALSE_POSITIVE):
        return "reporting" if state.final_report is None else None
    return None


__all__ = [
    "NODE_TO_AGENT_NAME",
    "filter_supported_kwargs",
    "call_with_supported_kwargs",
    "coerce_incident_state",
    "compute_raw_log_key",
    "compute_event_signature",
    "resolve_node_provider",
    "sync_timing_telemetry",
    "run_node_with_metrics",
    "stamp_preapproved_low_risk_actions",
    "build_default_llm_provider",
    "build_default_rag_kb",
    "instantiate_agent_safe",
    "infer_current_node",
]
