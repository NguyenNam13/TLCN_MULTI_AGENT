# -*- coding: utf-8 -*-
"""
.pi/agents/03_threat_intel/skills/ioc_mitre_enricher_skill.py
Executable PI skill for 03_threat_intel: extracts & enriches IoCs via ThreatIntelAgent,
maps MITRE ATT&CK techniques, queries AgentScopedRAGService, and executes the
Self-Correction escalation loop (threat_score >= 80 -> upgrade LOW/MEDIUM to CRITICAL).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.lib.pipeline_utils import coerce_incident_state, filter_supported_kwargs
from src.lib.schemas import IncidentStatus, ParsedEvent, SeverityLevel
from src.lib.state import IncidentState

SKILL_META: Dict[str, Any] = {
    "name": "ioc_mitre_enricher_skill",
    "agent_id": "03_threat_intel",
    "description": (
        "Extract and enrich IoCs via ThreatIntelAgent, map behavioral and RAG "
        "MITRE ATT&CK techniques, query agent-scoped CTI knowledge, and perform "
        "Self-Correction severity escalation on high-threat IoCs."
    ),
    "version": "1.0.0",
    "triggers": ["threat_intel", "enrichment", "ioc", "mitre", "active_pass_2"],
}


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


def _query_rag_citations(
    rag_service: Any,
    events: List[ParsedEvent],
    ioc_values: List[str],
    mitre_ids: List[str],
    user_request: Optional[str],
) -> List[Dict[str, Any]]:
    if rag_service is None or not hasattr(rag_service, "query_agent_knowledge"):
        return []
    parts: List[str] = []
    if user_request:
        parts.append(str(user_request))
    parts.extend(mitre_ids[:5])
    parts.extend(ioc_values[:5])
    for evt in events[:4]:
        if evt.process_name:
            parts.append(str(evt.process_name))
        if evt.command_line:
            parts.append(str(evt.command_line)[:150])
        desc = (evt.raw_attributes or {}).get("wazuh_rule_description")
        if desc:
            parts.append(str(desc))
    query_text = " ".join(p for p in parts if p).strip() or "CTI IoC reputation MITRE ATT&CK mapping"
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
    """Execute ThreatIntelAgent enrichment, MITRE mapping, RAG lookup, and Self-Correction escalation."""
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
        from src.logic.threat_intel_flow import ThreatIntelAgent

        llm_provider = ctx.get("llm_provider")
        init_kwargs = filter_supported_kwargs(
            ThreatIntelAgent.__init__,
            {
                "llm_provider": llm_provider,
                "enable_llm": bool(llm_provider is not None),
                "enable_rag": bool(ctx.get("enable_rag", True)),
                "rag_kb": rag_service,
            },
        )
        agent = ThreatIntelAgent(**init_kwargs)
    elif rag_service is not None and getattr(agent, "rag_kb", None) is None:
        try:
            agent.rag_kb = rag_service
        except Exception:
            pass

    state = agent.enrich_state(state)
    enrichment = state.threat_intel

    ioc_items = list(enrichment.extracted_iocs) if enrichment is not None else []
    malicious_items = [item for item in ioc_items if item.is_malicious]
    mitre_techniques = list(enrichment.mitre_techniques) if enrichment is not None else []
    threat_actors = list(enrichment.related_threat_actors) if enrichment is not None else []

    if hasattr(agent, "compute_threat_score"):
        threat_score, _ = agent.compute_threat_score(ioc_items)
    else:
        threat_score = max([int(i.reputation_score or 0) for i in ioc_items], default=0)
    highest_ioc_score = max([int(i.reputation_score or 0) for i in ioc_items], default=0)
    effective_score = max(int(threat_score or 0), int(highest_ioc_score or 0))

    # Self-Correction Escalation Loop: upgrade LOW/MEDIUM to CRITICAL when CTI score >= 80
    self_correction_escalated = False
    if effective_score >= 80 and state.triage_result is not None:
        if state.triage_result.severity in (SeverityLevel.LOW, SeverityLevel.MEDIUM):
            old_sev = state.triage_result.severity
            state.triage_result.severity = SeverityLevel.CRITICAL
            if "Self-Correction:" not in (state.triage_result.summary or ""):
                state.triage_result.summary = (
                    f"{state.triage_result.summary} "
                    f"[Self-Correction: Upgraded severity from {old_sev.value} to CRITICAL "
                    f"due to high CTI threat score: {effective_score}/100]"
                ).strip()
            state.record_transition(
                node="enrichment",
                to_status=IncidentStatus.INVESTIGATING,
                message=(
                    f"Self-Correction escalation: upgraded severity from {old_sev.value} "
                    f"to CRITICAL based on CTI score {effective_score}/100"
                ),
                metadata={"escalated": True, "highest_threat_score": effective_score},
            )
            self_correction_escalated = True

    state.updated_at = datetime.now(timezone.utc)

    rag_citations = _query_rag_citations(
        rag_service,
        state.parsed_events or [],
        [i.value for i in ioc_items],
        mitre_techniques,
        ctx.get("user_request"),
    )

    findings: List[str] = [
        (
            f"Extracted {len(ioc_items)} IoC(s) ({len(malicious_items)} malicious), "
            f"threat_score={threat_score}/100, mapped {len(mitre_techniques)} MITRE ATT&CK technique(s)."
        )
    ]
    if threat_actors:
        findings.append(f"Associated threat actor(s): {', '.join(threat_actors)}.")
    if self_correction_escalated:
        findings.append(
            f"Self-Correction Escalation triggered: upgraded triage severity to CRITICAL (score={effective_score}/100)."
        )

    return {
        "status": "ok",
        "agent_id": "03_threat_intel",
        "skill": "ioc_mitre_enricher_skill",
        "state": state,
        "data": {
            "total_iocs": len(ioc_items),
            "malicious_count": len(malicious_items),
            "extracted_iocs": [item.model_dump(mode="json") for item in ioc_items],
            "mitre_techniques": mitre_techniques,
            "threat_actors": threat_actors,
            "threat_score": int(threat_score),
            "highest_ioc_score": int(highest_ioc_score),
            "self_correction_escalated": self_correction_escalated,
            "enrichment_summary": enrichment.enrichment_summary if enrichment is not None else "",
        },
        "findings": findings,
        "rag_citations": rag_citations,
    }


__all__ = ["SKILL_META", "run_skill"]
