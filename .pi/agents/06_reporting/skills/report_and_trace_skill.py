# -*- coding: utf-8 -*-
"""Executable PI skill for Incident Reporting & 4-Stage Correlation Trace (06_reporting)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.lib.schemas import IncidentReport, ParsedEvent
from src.lib.state import IncidentState
from src.logic.reporting_flow import ReportingAgent

SKILL_META: Dict[str, Any] = {
    "name": "report_and_trace_skill",
    "agent_id": "06_reporting",
    "description": (
        "Generates grounded IncidentReport via ReportingAgent, queries reporting/CAPA RAG "
        "guidance, and builds the 4-stage correlation trace (cause -> reasoning -> detection -> presentation)."
    ),
    "version": "1.0.0",
    "triggers": ["reporting", "correlation_trace", "active_pass_2"],
}


def _coerce_state(context: Dict[str, Any]) -> IncidentState:
    raw_state = context.get("state")
    if isinstance(raw_state, IncidentState):
        return raw_state
    if isinstance(raw_state, dict):
        return IncidentState.model_validate(raw_state)

    incident_id = str(context.get("incident_id") or "INC-PI-REPORT")
    raw_events = context.get("events") or context.get("parsed_events") or []
    parsed_events: List[ParsedEvent] = []
    for ev in raw_events:
        if isinstance(ev, ParsedEvent):
            parsed_events.append(ev)
        elif isinstance(ev, dict):
            parsed_events.append(ParsedEvent.model_validate(ev))
    return IncidentState(incident_id=incident_id, parsed_events=parsed_events)


def _merge_user_feedback(state: IncidentState, user_request: str) -> None:
    req = user_request.strip()
    if not req:
        return
    existing = (state.analyst_feedback or "").strip()
    if not existing:
        state.analyst_feedback = req
    elif req not in existing:
        state.analyst_feedback = f"{existing}\n[Active Pass-2 Focus] {req}"


def _query_rag(rag_service: Any, query_text: str, top_k: int = 4) -> List[Dict[str, Any]]:
    if rag_service is None or not query_text.strip():
        return []
    raw_hits: Any = None
    try:
        if hasattr(rag_service, "query_agent_knowledge"):
            raw_hits = rag_service.query_agent_knowledge(query_text, n_results=top_k, include_shared=True)
        elif hasattr(rag_service, "query_knowledge_docs"):
            raw_hits = rag_service.query_knowledge_docs(query_text, n_results=top_k)
    except Exception:
        return []

    items = raw_hits.get("results") or raw_hits.get("hits") or [] if isinstance(raw_hits, dict) else (raw_hits or [])
    citations: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        title = item.get("title") or item.get("name") or item.get("technique_id") or item.get("id") or "Reporting Doc"
        scope = item.get("rag_scope") or item.get("scope") or "shared"
        collection = item.get("collection") or item.get("source_collection") or ""
        score = item.get("score")
        citations.append(
            {
                "id": str(item.get("id") or item.get("technique_id") or title),
                "title": str(title),
                "rag_scope": str(scope),
                "collection": str(collection),
                "score": float(score) if isinstance(score, (int, float)) else None,
                "snippet": str(item.get("content") or item.get("description") or "")[:220],
            }
        )
    return citations[:top_k]


def _build_fallback_correlation_trace(
    state: IncidentState,
    report: Optional[IncidentReport],
    *,
    mode: str,
    pass_number: int,
    user_request: Optional[str],
    delegated_agents: Optional[List[str]],
) -> Dict[str, Any]:
    rca = state.rca_result
    triage = state.triage_result
    cti = state.threat_intel
    patient_zero = None
    if rca and rca.process_tree:
        pz = next((n for n in rca.process_tree if n.is_malicious_origin), rca.process_tree[0])
        patient_zero = {
            "process_id": pz.process_id,
            "process_name": pz.process_name,
            "command_line": pz.command_line,
            "parent_id": pz.parent_id,
            "host_name": pz.host_name,
        }

    iocs = (cti.extracted_iocs or cti.indicators or []) if cti else []
    malicious_iocs = [i for i in iocs if getattr(i, "is_malicious", False)]

    return {
        "incident_id": state.incident_id,
        "mode": mode,
        "pass_number": pass_number,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "user_request": user_request or None,
        "delegated_agents": list(delegated_agents or ["04_rca", "05_response", "06_reporting"]),
        "stages": {
            "cause": {
                "initial_access_vector": rca.initial_access_vector if rca else "Unknown",
                "patient_zero": patient_zero,
                "process_lineage_count": len(rca.process_tree) if rca and rca.process_tree else 0,
                "confirmed_attack_type": (
                    (rca.confirmed_attack_type if rca and rca.confirmed_attack_type else None)
                    or state.attack_type
                    or (report.attack_type if report else None)
                ),
            },
            "reasoning": {
                "mitre_tactics": list(rca.mitre_tactics or []) if rca else [],
                "mitre_techniques": list(cti.mitre_techniques or []) if cti else [],
                "attack_timeline": list(rca.attack_timeline or []) if rca else [],
                "root_cause_summary": rca.root_cause_summary if rca else "",
                "response_strategy_summary": state.response_strategy_summary,
                "analyst_feedback": state.analyst_feedback,
            },
            "detection": {
                "is_incident": report.is_incident if report else (triage.is_incident if triage else None),
                "severity": (
                    report.severity
                    if report and report.severity
                    else (triage.severity.value if triage else None)
                ),
                "confidence_score": (
                    report.confidence_level
                    if report and report.confidence_level is not None
                    else (triage.confidence_score if triage else None)
                ),
                "ioc_count": len(iocs),
                "malicious_ioc_count": len(malicious_iocs),
                "parsed_event_count": len(state.parsed_events or []),
            },
            "presentation": {
                "report_id": report.report_id if report else None,
                "incident_title": report.incident_title if report else None,
                "incident_status": report.incident_status if report else state.status.value,
                "executive_summary": report.executive_summary if report else "",
                "action_count": len(report.action_plan) if report else len(state.recommended_actions or []),
                "capa_count": len(report.capa_plan) if report and isinstance(report.capa_plan, list) else 0,
                "llm_grounded": bool(report.llm_grounded) if report else False,
            },
        },
    }


def _build_trace(
    state: IncidentState,
    report: Optional[IncidentReport],
    *,
    mode: str,
    pass_number: int,
    user_request: Optional[str],
    delegated_agents: Optional[List[str]],
) -> Dict[str, Any]:
    try:
        from src.modules.pi.correlation_trace import build_correlation_trace  # type: ignore

        trace = build_correlation_trace(
            state,
            mode=mode,
            pass_number=pass_number,
            user_request=user_request or None,
            delegated_agents=delegated_agents,
        )
        if hasattr(trace, "model_dump"):
            return trace.model_dump()
        if isinstance(trace, dict):
            return trace
    except Exception:
        pass
    return _build_fallback_correlation_trace(
        state,
        report,
        mode=mode,
        pass_number=pass_number,
        user_request=user_request,
        delegated_agents=delegated_agents,
    )


def run_skill(context: Dict[str, Any]) -> Dict[str, Any]:
    """Execute Reporting & 4-Stage Correlation Trace skill against IncidentState."""
    ctx = context or {}
    state = _coerce_state(ctx)
    rag_service = ctx.get("rag_service") or ctx.get("rag_kb")
    mode = str(ctx.get("mode") or "passive").strip().lower()
    pass_number = int(ctx.get("pass_number") or (2 if mode == "active" else 1))
    user_request = str(ctx.get("user_request") or "").strip()
    delegated_agents = ctx.get("delegated_agents")
    run_llm = bool(ctx.get("run_llm", True))
    send_email = bool(ctx.get("send_email", False))

    agent = ctx.get("agent")
    if agent is None:
        agent = ReportingAgent(
            organization_name=ctx.get("organization_name"),
            include_raw_logs=bool(ctx.get("include_raw_logs", True)),
            llm_provider=ctx.get("llm_provider"),
            enable_llm=bool(ctx.get("enable_llm", run_llm)),
            enable_rag=bool(ctx.get("enable_rag", True)),
            rag_kb=rag_service,
            auto_email_report=send_email,
            email_recipient=ctx.get("email_recipient"),
            email_notifier=ctx.get("email_notifier"),
        )
    elif rag_service is not None:
        agent.rag_kb = rag_service

    is_active_pass_2 = (mode == "active" or pass_number >= 2) and bool(user_request)
    if is_active_pass_2:
        _merge_user_feedback(state, user_request)

    state = agent.process_state(state, run_llm=run_llm, send_email=send_email)
    report = state.final_report

    query_parts = [
        report.attack_type if report and report.attack_type else (state.attack_type or ""),
        report.severity if report and report.severity else "",
        "CAPA CIA triad verification gate",
        user_request if is_active_pass_2 else "",
    ]
    rag_query = " ".join(p.strip() for p in query_parts if p and p.strip())
    rag_citations = _query_rag(rag_service, rag_query, top_k=int(ctx.get("top_k") or 4))

    correlation_trace = _build_trace(
        state,
        report,
        mode=mode,
        pass_number=pass_number,
        user_request=user_request or None,
        delegated_agents=list(delegated_agents) if isinstance(delegated_agents, (list, tuple)) else None,
    )
    state.workflow_telemetry["correlation_trace"] = correlation_trace

    capa_count = len(report.capa_plan) if report and isinstance(report.capa_plan, list) else 0
    gate_count = len(report.verification_gate) if report and report.verification_gate else 0
    op_metrics = report.operational_metrics if report else None
    if hasattr(op_metrics, "model_dump"):
        op_metrics_dict = op_metrics.model_dump()
    elif isinstance(op_metrics, dict):
        op_metrics_dict = op_metrics
    else:
        op_metrics_dict = {}

    report_metadata = {
        "report_id": report.report_id if report else None,
        "incident_title": report.incident_title if report else None,
        "severity": report.severity if report else None,
        "incident_status": report.incident_status if report else state.status.value,
        "is_incident": report.is_incident if report else None,
        "llm_grounded": bool(report.llm_grounded) if report else False,
        "ioc_count": len(report.ioc_table) if report else 0,
        "action_count": len(report.action_plan) if report else 0,
        "mitre_count": len(report.mitre_attack_matrix_mapping) if report else 0,
        "capa_count": capa_count,
        "verification_gate_count": gate_count,
        "mtta_display": op_metrics_dict.get("mtta_display"),
        "mttc_display": op_metrics_dict.get("mttc_display"),
        "mttr_display": op_metrics_dict.get("mttr_display"),
        "grounding_warnings": list(getattr(agent, "_last_grounding_violations", []) or []),
        "security_guard_flags": list(getattr(agent, "_last_security_flags", []) or []),
    }

    findings: List[str] = []
    if report is not None:
        findings.append(f"Report {report.report_id} compiled (status={report.incident_status}, severity={report.severity})")
        findings.append(
            f"Grounding={report.llm_grounded}, IoCs={len(report.ioc_table)}, Actions={len(report.action_plan)}, CAPAs={capa_count}"
        )
        findings.append(
            f"4-Stage Correlation Trace built (mode={mode}, pass={pass_number})"
        )

    return {
        "status": "ok",
        "agent_id": "06_reporting",
        "skill": SKILL_META["name"],
        "state": state,
        "data": {
            "report_metadata": report_metadata,
            "correlation_trace": correlation_trace,
            "mode": mode,
            "pass_number": pass_number,
        },
        "findings": findings,
        "rag_citations": rag_citations,
    }


__all__ = ["SKILL_META", "run_skill"]
