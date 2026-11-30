# -*- coding: utf-8 -*-
"""
.pi/agents/02_triage/skills/error_anomaly_detector_skill.py
Executable PI skill for 02_triage: runs TriageAgent ensemble/fast-path triage,
detects operational & security error signals, queries AgentScopedRAGService,
and determines whether to correlate downstream and push a Web alert.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.lib.event_mitre_utils import safe_int
from src.lib.pipeline_utils import coerce_incident_state, filter_supported_kwargs
from src.lib.schemas import IncidentStatus, ParsedEvent
from src.lib.security_guard import detect_prompt_injection
from src.lib.state import IncidentState
from src.modules.triage.fast_routing_and_guard import (
    build_event_search_blob,
    is_suspicious_external_ip,
)

SKILL_META: Dict[str, Any] = {
    "name": "error_anomaly_detector_skill",
    "agent_id": "02_triage",
    "description": (
        "Run multi-model TriageAgent classification and detect operational/security "
        "error anomalies (critical/error logs, HTTP 5xx, auth failures, Wazuh >= 7, "
        "LOLBins, prompt injection, C2 indicators)."
    ),
    "version": "1.0.0",
    "triggers": ["triage", "error_anomaly", "passive_log", "active_pass_2"],
}

_ERROR_LOG_RE = re.compile(
    r"(?:\[(?:error|err|crit|critical|fatal|alert|emerg)\]|"
    r"\b(?:level|severity)\s*[:=]\s*(?:error|critical|fatal)\b|"
    r"\b(?:fatal|panic|traceback|unhandled exception|workerenv in error state)\b)",
    re.IGNORECASE,
)
_BENIGN_ERROR_EXCLUSION_RE = re.compile(r"\b(?:0\s+errors?|no\s+errors?)\b|\[notice\]", re.IGNORECASE)
_HTTP_5XX_RE = re.compile(
    r"(?:HTTP/\d(?:\.\d)?\"\s+50\d\b|\bstatus\s*[:=]\s*50\d\b|\bhttp[_\s-]?50\d\b|\b50[0234]\s+(?:internal server error|bad gateway|service unavailable|gateway timeout))",
    re.IGNORECASE,
)
_AUTH_FAILURE_TERMS = (
    "failed password",
    "invalid user",
    "authentication failure",
    "authentication error",
    "too many authentication failures",
    "failed logins",
    "login failed",
    "bad username",
    "possible break-in attempt",
)
_LOLBIN_TERMS = (
    "certutil",
    "mshta",
    "regsvr32",
    "rundll32",
    "bitsadmin",
    "schtasks",
    "vssadmin",
    "ntdsutil",
    "mimikatz",
    "sekurlsa",
    "wscript",
    "cscript",
)
_C2_TERMS = ("reverse shell", "meterpreter", "cobalt strike", "beacon")


def _coerce_events(raw_events: Any) -> List[ParsedEvent]:
    if raw_events is None:
        return []
    items = raw_events if isinstance(raw_events, (list, tuple)) else [raw_events]
    out: List[ParsedEvent] = []
    for item in items:
        if isinstance(item, ParsedEvent):
            out.append(item)
        elif isinstance(item, dict):
            try:
                out.append(ParsedEvent.model_validate(item))
            except Exception:
                continue
    return out


def _detect_error_signals(events: List[ParsedEvent]) -> List[Dict[str, Any]]:
    signals: List[Dict[str, Any]] = []
    for evt in events:
        raw_attrs = evt.raw_attributes if isinstance(evt.raw_attributes, dict) else {}
        blob = build_event_search_blob(evt)
        cmd_combined = f"{evt.command_line or ''} {raw_attrs.get('decoded_command') or ''}".lower()
        evt_tags: List[str] = []

        # 1. Wazuh rule level >= 7
        wazuh_lvl = safe_int(raw_attrs.get("wazuh_rule_level"), 0) or 0
        if wazuh_lvl >= 7:
            evt_tags.append(f"wazuh_level_{wazuh_lvl}")

        # 2. Operational critical / error log patterns
        if _ERROR_LOG_RE.search(blob) and not _BENIGN_ERROR_EXCLUSION_RE.search(blob):
            evt_tags.append("critical_or_error_log")

        # 3. HTTP 5xx and authentication failure signals
        if _HTTP_5XX_RE.search(blob):
            evt_tags.append("http_5xx_error")
        if "4625" in str(evt.event_id or "") or any(term in blob for term in _AUTH_FAILURE_TERMS):
            evt_tags.append("auth_failure")

        # 4. LOLBins and encoded PowerShell execution
        if any(term in blob for term in _LOLBIN_TERMS) or (
            "powershell" in blob
            and any(k in cmd_combined for k in ("-enc", "-encodedcommand", "downloadstring", "frombase64string", "iex"))
        ):
            evt_tags.append("lolbin_or_encoded_ps")

        # 5. Prompt injection detection
        inj_hit = bool(raw_attrs.get("prompt_injection_detected"))
        if not inj_hit:
            for val in (
                evt.command_line,
                raw_attrs.get("decoded_command"),
                raw_attrs.get("wazuh_rule_description"),
                raw_attrs.get("full_log"),
                evt.user_name,
                evt.process_name,
                evt.parent_command_line,
            ):
                if val:
                    is_inj, _ = detect_prompt_injection(str(val))
                    if is_inj:
                        inj_hit = True
                        break
        if inj_hit:
            evt_tags.append("prompt_injection")

        # 6. C2 indicators (malicious/external suspicious IPs or C2 keywords)
        c2_hit = (
            is_suspicious_external_ip(evt.dest_ip)
            or is_suspicious_external_ip(evt.source_ip)
            or any(
                isinstance(ioc, dict) and ioc.get("is_malicious") is True
                for ioc in (raw_attrs.get("preliminary_iocs") or [])
            )
            or any(term in blob for term in _C2_TERMS)
            or bool(re.search(r"(?<![a-z0-9])c2(?![a-z0-9])", cmd_combined))
        )
        if c2_hit:
            evt_tags.append("c2_indicator")

        if evt_tags:
            signals.append(
                {
                    "event_id": evt.event_id,
                    "source_type": evt.source_type,
                    "signals": evt_tags,
                    "wazuh_rule_level": wazuh_lvl,
                }
            )
    return signals


def _query_rag_citations(
    rag_service: Any,
    events: List[ParsedEvent],
    error_signals: List[Dict[str, Any]],
    user_request: Optional[str],
) -> List[Dict[str, Any]]:
    if rag_service is None or not hasattr(rag_service, "query_agent_knowledge"):
        return []
    parts: List[str] = []
    if user_request:
        parts.append(str(user_request))
    for sig in error_signals[:3]:
        parts.extend(sig.get("signals") or [])
    for evt in events[:4]:
        if evt.process_name:
            parts.append(str(evt.process_name))
        if evt.command_line:
            parts.append(str(evt.command_line)[:150])
        desc = (evt.raw_attributes or {}).get("wazuh_rule_description")
        if desc:
            parts.append(str(desc))
    query_text = " ".join(p for p in parts if p).strip() or "triage scoring baseline false positive lolbin"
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


def run_skill(context: Dict[str, Any]) -> Dict[str, Any]:
    """Execute TriageAgent + operational/security error anomaly detection."""
    ctx = context or {}
    incident_id = str(ctx.get("incident_id") or f"INC-{uuid.uuid4().hex[:8].upper()}")

    raw_state = ctx.get("state")
    if raw_state is None:
        state = IncidentState(incident_id=incident_id, status=IncidentStatus.NEW)
    else:
        state = coerce_incident_state(raw_state)

    if not state.parsed_events and ctx.get("events") is not None:
        state.parsed_events = _coerce_events(ctx.get("events"))

    rag_service = ctx.get("rag_service")
    agent = ctx.get("agent")
    if agent is None:
        from src.logic.triage_flow import TriageAgent

        llm_provider = ctx.get("llm_provider")
        init_kwargs = filter_supported_kwargs(
            TriageAgent.__init__,
            {
                "llm_provider": llm_provider,
                "enable_llm": bool(llm_provider is not None),
                "rag_kb": rag_service,
            },
        )
        agent = TriageAgent(**init_kwargs)
    elif rag_service is not None and hasattr(agent, "rag_kb") and getattr(agent, "rag_kb", None) is None:
        try:
            setattr(agent, "rag_kb", rag_service)
        except Exception:
            pass

    state = agent.triage(state)
    triage_res = state.triage_result

    error_signals = _detect_error_signals(state.parsed_events or [])
    is_incident = bool(triage_res.is_incident) if triage_res is not None else False
    is_error_alert = bool(error_signals) or is_incident
    should_correlate = bool(is_incident or is_error_alert)

    sev_raw = (
        triage_res.severity.value
        if (triage_res is not None and hasattr(triage_res.severity, "value"))
        else str(getattr(triage_res, "severity", "LOW") or "LOW")
    )
    if is_error_alert and sev_raw == "LOW" and error_signals:
        sev_raw = "MEDIUM"

    confidence_score = float(triage_res.confidence_score) if triage_res is not None else 0.0
    attack_category = (
        triage_res.attack_category.value
        if (triage_res and triage_res.attack_category and hasattr(triage_res.attack_category, "value"))
        else str(getattr(triage_res, "attack_category", "UNKNOWN") or "UNKNOWN")
    )
    attack_type = str(getattr(triage_res, "attack_type", "") or "")
    summary = str(getattr(triage_res, "summary", "") or "")

    state.workflow_telemetry["triage_error_signals"] = error_signals
    state.workflow_telemetry["is_error_alert"] = is_error_alert
    state.updated_at = datetime.now(timezone.utc)

    rag_citations = _query_rag_citations(
        rag_service,
        state.parsed_events or [],
        error_signals,
        ctx.get("user_request"),
    )

    signal_names = sorted({s for entry in error_signals for s in (entry.get("signals") or [])})
    findings: List[str] = []
    if is_incident:
        findings.append(
            f"Triage confirmed True Positive incident (severity={sev_raw}, confidence={confidence_score:.2f}, type={attack_type or attack_category})."
        )
    elif is_error_alert:
        findings.append(
            f"Detected operational/security error anomaly signals ({', '.join(signal_names)}); escalating for correlation and Web alert."
        )
    else:
        findings.append(
            f"Events classified as routine/benign (severity={sev_raw}, confidence={confidence_score:.2f}); no error anomaly detected."
        )
    if signal_names and is_incident:
        findings.append(f"Observed anomaly signals: {', '.join(signal_names)}.")

    return {
        "status": "ok",
        "agent_id": "02_triage",
        "skill": "error_anomaly_detector_skill",
        "state": state,
        "data": {
            "is_incident": is_incident,
            "is_error_alert": is_error_alert,
            "severity": sev_raw,
            "confidence_score": confidence_score,
            "should_correlate_and_push_web": should_correlate,
            "attack_category": attack_category,
            "attack_type": attack_type,
            "error_signals": error_signals,
            "signal_names": signal_names,
            "summary": summary,
        },
        "findings": findings,
        "rag_citations": rag_citations,
    }


__all__ = ["SKILL_META", "run_skill"]
