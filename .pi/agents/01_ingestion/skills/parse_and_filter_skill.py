# -*- coding: utf-8 -*-
"""
.pi/agents/01_ingestion/skills/parse_and_filter_skill.py
Executable PI skill for 01_ingestion: multi-source parsing, noise filtering,
deobfuscation, deduplication, RAG grounding, and FilteredLogStore persistence.
"""

from __future__ import annotations

import inspect
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.lib.pipeline_utils import coerce_incident_state, compute_event_signature
from src.lib.schemas import IncidentStatus, ParsedEvent, RawLogInput
from src.lib.state import IncidentState

SKILL_META: Dict[str, Any] = {
    "name": "parse_and_filter_skill",
    "agent_id": "01_ingestion",
    "description": (
        "Parse and normalize multi-source security logs into ParsedEvent records, "
        "filter empty/blank/heartbeat/unstructured noise, deobfuscate commands, "
        "deduplicate events, and persist clean logs."
    ),
    "version": "1.0.0",
    "triggers": ["passive_log", "ingestion", "normalize"],
}

_PLACEHOLDER_PROCESSES = frozenset({"", "generic_process", "unknown", "n/a", "none", "null"})
_PLACEHOLDER_USERS = frozenset({"", "unknown-user", "unknown", "n/a", "none", "null"})
_PLACEHOLDER_TEXTS = frozenset({"", "{}", "[]", "null", "none", "n/a", "nan", "undefined"})
_HEARTBEAT_RE = re.compile(
    r"^(?:heartbeat|keep[-_ ]?alive|health[-_ ]?check|ping(?:\s+ok)?|pong|status\s*[:=]\s*ok)$",
    re.IGNORECASE,
)
_HEARTBEAT_TYPE_VALUES = frozenset({"heartbeat", "keepalive", "keep-alive", "healthcheck", "ping", "pong"})


def _is_blank_or_heartbeat_text(text: str) -> Optional[str]:
    stripped = text.strip()
    if not stripped or stripped.lower() in _PLACEHOLDER_TEXTS:
        return "empty_or_placeholder"
    if _HEARTBEAT_RE.match(stripped):
        return "heartbeat_noise"
    return None


def _has_substantive_dict_data(obj: Dict[str, Any]) -> Optional[str]:
    if not obj:
        return "empty_dict"

    # Explicit heartbeat/keepalive envelope without real alert/telemetry fields
    telemetry_keys = {
        "rule", "command_line", "command", "commandline", "process_name", "process",
        "image", "srcip", "src_ip", "source_ip", "dstip", "dest_ip", "srcuser",
        "user", "user_name", "file_hash", "hashes", "data", "agent",
    }
    lowered_keys = {str(k).lower(): v for k, v in obj.items()}
    has_telemetry_key = any(
        k in telemetry_keys and v not in (None, "", {}, []) for k, v in lowered_keys.items()
    )

    msg_type = str(lowered_keys.get("type") or lowered_keys.get("event_type") or lowered_keys.get("kind") or "").strip().lower()
    if msg_type in _HEARTBEAT_TYPE_VALUES and not has_telemetry_key:
        return "heartbeat_noise"

    # Check if all values are empty or noise placeholders
    non_empty_values: List[Any] = []
    for k, v in lowered_keys.items():
        if k in {"log_source", "source", "timestamp", "collected_at", "ts"}:
            continue
        if v is None:
            continue
        if isinstance(v, str):
            if _is_blank_or_heartbeat_text(v) is None:
                non_empty_values.append(v)
        elif isinstance(v, dict):
            if _has_substantive_dict_data(v) is None:
                non_empty_values.append(v)
        elif isinstance(v, list):
            if any(item not in (None, "", {}, []) for item in v):
                non_empty_values.append(v)
        else:
            non_empty_values.append(v)

    if not non_empty_values:
        return "empty_or_heartbeat_dict"
    return None


def _check_raw_payload_noise(payload: Any) -> Optional[str]:
    """Return drop reason string if raw payload is empty/heartbeat/noise, else None."""
    if payload is None:
        return "null_payload"

    if isinstance(payload, dict):
        return _has_substantive_dict_data(payload)

    text = str(payload).strip()
    reason = _is_blank_or_heartbeat_text(text)
    if reason:
        return reason

    if text.startswith("{") or text.startswith("["):
        try:
            parsed = json.loads(text)
            if parsed is None or parsed == [] or parsed == "":
                return "empty_json_payload"
            if isinstance(parsed, dict):
                return _has_substantive_dict_data(parsed)
        except Exception:
            pass

    return None


def _is_meaningful_text(value: Optional[str]) -> bool:
    if not value:
        return False
    stripped = str(value).strip()
    if _is_blank_or_heartbeat_text(stripped) is not None:
        return False
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and _has_substantive_dict_data(obj) is not None:
                return False
        except Exception:
            pass
    return True


def _is_meaningful_event(evt: ParsedEvent) -> Tuple[bool, Optional[str]]:
    """Verify ParsedEvent contains at least one real structured or substantive telemetry field."""
    raw_attrs = evt.raw_attributes if isinstance(evt.raw_attributes, dict) else {}

    proc = str(evt.process_name or "").strip().lower()
    user = str(evt.user_name or "").strip().lower()
    has_proc = proc not in _PLACEHOLDER_PROCESSES
    has_user = user not in _PLACEHOLDER_USERS
    has_cmd = _is_meaningful_text(evt.command_line)
    has_src_ip = bool(evt.source_ip and str(evt.source_ip).strip())
    has_dst_ip = bool(evt.dest_ip and str(evt.dest_ip).strip())
    has_hash = bool(evt.file_hash and str(evt.file_hash).strip())

    rule_id = str(raw_attrs.get("wazuh_rule_id") or "").strip()
    rule_desc = str(raw_attrs.get("wazuh_rule_description") or "").strip()
    has_wazuh_rule = (
        (bool(rule_id) and rule_id.lower() not in _PLACEHOLDER_TEXTS and rule_id != "0")
        or (bool(rule_desc) and _is_meaningful_text(rule_desc))
    )

    has_substantive_raw = False
    for key in ("raw_payload", "full_log", "raw_log", "decoded_command"):
        val = raw_attrs.get(key)
        if isinstance(val, str) and _is_meaningful_text(val) and len(val.strip()) >= 6:
            has_substantive_raw = True
            break
    if not has_substantive_raw and isinstance(raw_attrs.get("original_data"), dict):
        if _has_substantive_dict_data(raw_attrs["original_data"]) is None:
            has_substantive_raw = True

    if any((has_cmd, has_proc, has_src_ip, has_dst_ip, has_user, has_hash, has_wazuh_rule, has_substantive_raw)):
        return True, None

    return False, "no_structured_telemetry"


def _coerce_raw_input_item(item: Any, default_source: str) -> Tuple[Optional[RawLogInput], Optional[str]]:
    if isinstance(item, RawLogInput):
        noise_reason = _check_raw_payload_noise(item.raw_payload)
        if noise_reason:
            return None, noise_reason
        return item, None

    if isinstance(item, dict):
        if "raw_payload" in item and ("log_source" in item or len(item) <= 3):
            noise_reason = _check_raw_payload_noise(item.get("raw_payload"))
            if noise_reason:
                return None, noise_reason
            src = str(item.get("log_source") or default_source or "GenericLog")
            payload = item.get("raw_payload")
            payload_str = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
            return RawLogInput(log_source=src, raw_payload=payload_str), None

        noise_reason = _check_raw_payload_noise(item)
        if noise_reason:
            return None, noise_reason
        src = default_source
        if "rule" in item or "agent" in item:
            src = "WazuhSIEM"
        elif "id.orig_h" in item or "id.resp_h" in item:
            src = "Zeek"
        return RawLogInput(log_source=src, raw_payload=json.dumps(item, ensure_ascii=False)), None

    noise_reason = _check_raw_payload_noise(item)
    if noise_reason:
        return None, noise_reason
    return RawLogInput(log_source=default_source or "GenericLog", raw_payload=str(item)), None


def _coerce_event_item(item: Any) -> Optional[ParsedEvent]:
    if isinstance(item, ParsedEvent):
        return item
    if isinstance(item, dict):
        try:
            return ParsedEvent.model_validate(item)
        except Exception:
            return None
    return None


def _query_rag_citations(rag_service: Any, events: List[ParsedEvent], user_request: Optional[str]) -> List[Dict[str, Any]]:
    if rag_service is None or not hasattr(rag_service, "query_agent_knowledge"):
        return []
    parts: List[str] = []
    if user_request:
        parts.append(str(user_request))
    for evt in events[:5]:
        if evt.source_type:
            parts.append(str(evt.source_type))
        if evt.process_name and evt.process_name.lower() not in _PLACEHOLDER_PROCESSES:
            parts.append(str(evt.process_name))
        if evt.command_line:
            parts.append(str(evt.command_line)[:160])
        desc = (evt.raw_attributes or {}).get("wazuh_rule_description")
        if desc:
            parts.append(str(desc))
    query_text = " ".join(p for p in parts if p).strip() or "log schema normalization obfuscation"
    try:
        hits = rag_service.query_agent_knowledge(query_text, n_results=4)
    except Exception:
        return []

    citations: List[Dict[str, Any]] = []
    for hit in hits or []:
        if not isinstance(hit, dict):
            continue
        citations.append(
            {
                "id": str(hit.get("id") or hit.get("doc_id") or ""),
                "title": str(hit.get("title") or hit.get("name") or hit.get("description") or "")[:120],
                "collection": str(hit.get("source_collection") or hit.get("collection") or ""),
                "rag_scope": str(hit.get("rag_scope") or "agent_local"),
                "score": round(float(hit.get("score") or 0.0), 4),
            }
        )
    return citations


def _save_to_filtered_store(store: Any, state: IncidentState, kept_events: List[ParsedEvent]) -> bool:
    if store is None or not kept_events:
        return False
    save_fn = getattr(store, "save_filtered_logs", None)
    if not callable(save_fn):
        return False
    try:
        sig = inspect.signature(save_fn)
        params = list(sig.parameters.keys())
        kwargs: Dict[str, Any] = {}
        if "incident_id" in params:
            kwargs["incident_id"] = state.incident_id
        if "events" in params:
            kwargs["events"] = kept_events
        elif "parsed_events" in params:
            kwargs["parsed_events"] = kept_events
        if "state" in params:
            kwargs["state"] = state
        if kwargs:
            save_fn(**kwargs)
        else:
            save_fn(state.incident_id, kept_events)
        return True
    except Exception:
        try:
            save_fn(state.incident_id, kept_events)
            return True
        except Exception:
            return False


def run_skill(context: Dict[str, Any]) -> Dict[str, Any]:
    """Execute ingestion parsing, noise filtering, deduplication, and clean log persistence."""
    ctx = context or {}
    incident_id = str(ctx.get("incident_id") or f"INC-{uuid.uuid4().hex[:8].upper()}")

    raw_state = ctx.get("state")
    if raw_state is None:
        state = IncidentState(incident_id=incident_id, status=IncidentStatus.NEW)
    else:
        state = coerce_incident_state(raw_state)

    default_source = str(ctx.get("log_source") or "WazuhSIEM")
    dropped_reasons: Dict[str, int] = {}
    dropped_count = 0

    def _record_drop(reason: str) -> None:
        nonlocal dropped_count
        dropped_count += 1
        dropped_reasons[reason] = dropped_reasons.get(reason, 0) + 1

    # 1. Filter pre-existing state.raw_logs if any contain raw noise
    clean_existing_raw: List[RawLogInput] = []
    for existing_raw in state.raw_logs:
        noise_reason = _check_raw_payload_noise(existing_raw.raw_payload)
        if noise_reason:
            _record_drop(noise_reason)
        else:
            clean_existing_raw.append(existing_raw)
    state.raw_logs = clean_existing_raw

    # 2. Ingest raw_logs / raw_input passed via context
    incoming_raw = ctx.get("raw_logs")
    if incoming_raw is None and ctx.get("raw_input") is not None:
        incoming_raw = ctx.get("raw_input")

    if incoming_raw is not None:
        raw_items = incoming_raw if isinstance(incoming_raw, (list, tuple)) else [incoming_raw]
        for item in raw_items:
            coerced, drop_reason = _coerce_raw_input_item(item, default_source=default_source)
            if drop_reason or coerced is None:
                _record_drop(drop_reason or "invalid_raw_log")
            else:
                state.raw_logs.append(coerced)

    # 3. Coerce pre-parsed events passed via context
    incoming_events = ctx.get("events")
    if incoming_events is not None:
        ev_items = incoming_events if isinstance(incoming_events, (list, tuple)) else [incoming_events]
        for item in ev_items:
            ev = _coerce_event_item(item)
            if ev is None:
                _record_drop("invalid_event_object")
                continue
            ok, reason = _is_meaningful_event(ev)
            if not ok:
                _record_drop(reason or "no_structured_telemetry")
            else:
                state.parsed_events.append(ev)

    # 4. Run IngestionAgent lazily when raw_logs exist
    agent = ctx.get("agent")
    if state.raw_logs:
        if agent is None:
            from src.logic.ingestion_flow import IngestionAgent

            llm_provider = ctx.get("llm_provider")
            agent = IngestionAgent(
                llm_provider=llm_provider,
                enable_llm_fallback=bool(llm_provider is not None),
            )
        state = agent.process_state(state)

    # 5. Post-parse structured meaningfulness filter & deduplication
    kept_events: List[ParsedEvent] = []
    seen_sigs = set()
    for evt in state.parsed_events:
        ok, reason = _is_meaningful_event(evt)
        if not ok:
            _record_drop(reason or "no_structured_telemetry")
            continue
        sig = compute_event_signature(evt)
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        kept_events.append(evt)

    state.parsed_events = kept_events
    state.updated_at = datetime.now(timezone.utc)

    # 6. RAG grounding & FilteredLogStore persistence
    rag_service = ctx.get("rag_service")
    rag_citations = _query_rag_citations(rag_service, kept_events, ctx.get("user_request"))
    persisted_filtered = _save_to_filtered_store(ctx.get("filtered_log_store"), state, kept_events)

    deobfuscated_count = sum(1 for e in kept_events if (e.raw_attributes or {}).get("decoded_command"))
    prelim_ioc_count = sum(len((e.raw_attributes or {}).get("preliminary_iocs") or []) for e in kept_events)

    findings: List[str] = []
    if kept_events:
        findings.append(
            f"Normalized and kept {len(kept_events)} meaningful event(s); dropped {dropped_count} noise log(s)."
        )
        if deobfuscated_count:
            findings.append(f"Deobfuscated obfuscated/encoded commands on {deobfuscated_count} event(s).")
        if prelim_ioc_count:
            findings.append(f"Extracted {prelim_ioc_count} preliminary IoC candidate(s) for Triage/CTI.")
        if persisted_filtered:
            findings.append(f"Persisted {len(kept_events)} clean event(s) to FilteredLogStore.")
    else:
        findings.append(
            f"Dropped all {dropped_count} incoming log(s) as empty/heartbeat/unstructured noise."
        )

    state.record_transition(
        node="ingestion",
        to_status=IncidentStatus.NEW,
        message=findings[0],
        metadata={
            "kept_count": len(kept_events),
            "dropped_count": dropped_count,
            "dropped_reasons": dropped_reasons,
            "persisted_filtered": persisted_filtered,
        },
    )

    status = "ok" if kept_events else "dropped_empty"
    return {
        "status": status,
        "agent_id": "01_ingestion",
        "skill": "parse_and_filter_skill",
        "state": state,
        "data": {
            "kept_count": len(kept_events),
            "dropped_count": dropped_count,
            "dropped_reasons": dropped_reasons,
            "kept_events": [e.model_dump(mode="json") for e in kept_events],
            "deobfuscated_count": deobfuscated_count,
            "preliminary_ioc_count": prelim_ioc_count,
            "persisted_filtered": persisted_filtered,
        },
        "findings": findings,
        "rag_citations": rag_citations,
    }


__all__ = ["SKILL_META", "run_skill"]
