# -*- coding: utf-8 -*-
"""Executable PI skill for Root Cause Analysis & Alert Correlation (04_rca)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from src.lib.schemas import ParsedEvent, ProcessNode
from src.lib.state import IncidentState
from src.logic.rca_flow import RCAAgent

SKILL_META: Dict[str, Any] = {
    "name": "alert_correlation_skill",
    "agent_id": "04_rca",
    "description": (
        "Reconstructs process lineage, correlates CTI & MITRE tactics, infers initial access "
        "vector, and incorporates Pass-2 user focus via RCAAgent and scoped RAG."
    ),
    "version": "1.0.0",
    "triggers": ["rca", "correlation", "active_pass_2"],
}


def _coerce_state(context: Dict[str, Any]) -> IncidentState:
    raw_state = context.get("state")
    if isinstance(raw_state, IncidentState):
        return raw_state
    if isinstance(raw_state, dict):
        return IncidentState.model_validate(raw_state)

    incident_id = str(context.get("incident_id") or "INC-PI-RCA")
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
        title = item.get("title") or item.get("name") or item.get("technique_id") or item.get("id") or "Knowledge Entry"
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


def _serialize_process_node(node: ProcessNode) -> Dict[str, Any]:
    return {
        "process_id": node.process_id,
        "process_name": node.process_name,
        "command_line": node.command_line,
        "parent_id": node.parent_id,
        "is_malicious_origin": bool(node.is_malicious_origin),
        "host_name": node.host_name,
    }


def run_skill(context: Dict[str, Any]) -> Dict[str, Any]:
    """Execute RCA & Alert Correlation skill against IncidentState."""
    ctx = context or {}
    state = _coerce_state(ctx)
    rag_service = ctx.get("rag_service") or ctx.get("rag_kb")
    mode = str(ctx.get("mode") or "passive").strip().lower()
    pass_number = int(ctx.get("pass_number") or (2 if mode == "active" else 1))
    user_request = str(ctx.get("user_request") or "").strip()
    run_llm = bool(ctx.get("run_llm", True))

    agent = ctx.get("agent")
    if agent is None:
        agent = RCAAgent(
            llm_provider=ctx.get("llm_provider"),
            enable_llm=bool(ctx.get("enable_llm", run_llm)),
            enable_rag=bool(ctx.get("enable_rag", True)),
            rag_kb=rag_service,
        )
    elif rag_service is not None:
        agent.rag_kb = rag_service

    is_active_pass_2 = (mode == "active" or pass_number >= 2) and bool(user_request)
    if is_active_pass_2:
        _merge_user_feedback(state, user_request)

    if state.rca_result is not None or state.threat_intel is not None:
        state = agent.correlate_with_threat_intel(state, run_llm=run_llm)
    else:
        state = agent.analyze_state(state, run_llm=run_llm)

    rca = state.rca_result
    patient_zero_node: Optional[ProcessNode] = None
    process_lineage: List[Dict[str, Any]] = []
    if rca is not None:
        process_lineage = [_serialize_process_node(node) for node in (rca.process_tree or [])]
        patient_zero_node = next((n for n in (rca.process_tree or []) if n.is_malicious_origin), None)
        if patient_zero_node is None and rca.process_tree:
            patient_zero_node = rca.process_tree[0]

    query_parts = [
        rca.initial_access_vector if rca else "",
        rca.confirmed_attack_type if rca and rca.confirmed_attack_type else (state.attack_type or ""),
        patient_zero_node.process_name if patient_zero_node else "",
        user_request if is_active_pass_2 else "",
    ]
    rag_query = " ".join(p.strip() for p in query_parts if p and p.strip())
    rag_citations = _query_rag(rag_service, rag_query, top_k=int(ctx.get("top_k") or 4))

    cause = {
        "initial_access_vector": rca.initial_access_vector if rca else "Unknown",
        "patient_zero": _serialize_process_node(patient_zero_node) if patient_zero_node else None,
        "process_lineage": process_lineage,
    }
    reasoning = {
        "correlation_evidence": {
            "confirmed_attack_type": rca.confirmed_attack_type if rca else state.attack_type,
            "attack_scope": rca.attack_scope if rca else None,
            "attack_timeline": list(rca.attack_timeline or []) if rca else [],
            "root_cause_summary": rca.root_cause_summary if rca else "",
            "analyst_feedback": state.analyst_feedback,
            "cti_correlated": state.threat_intel is not None,
        },
        "mitre_tactics": list(rca.mitre_tactics or []) if rca else [],
    }

    findings: List[str] = []
    if rca is not None:
        findings.append(f"Initial Access Vector: {rca.initial_access_vector}")
        if rca.confirmed_attack_type:
            findings.append(f"Confirmed Attack Type: {rca.confirmed_attack_type}")
        if patient_zero_node is not None:
            findings.append(
                f"Patient Zero: {patient_zero_node.process_name} (PID={patient_zero_node.process_id})"
            )
        if rca.mitre_tactics:
            findings.append(f"MITRE Tactics ({len(rca.mitre_tactics)}): {', '.join(rca.mitre_tactics)}")
        if is_active_pass_2:
            findings.append(f"Pass-2 user focus incorporated: {user_request}")

    return {
        "status": "ok",
        "agent_id": "04_rca",
        "skill": SKILL_META["name"],
        "state": state,
        "data": {
            "cause": cause,
            "reasoning": reasoning,
            "confirmed_attack_type": rca.confirmed_attack_type if rca else state.attack_type,
            "attack_scope": rca.attack_scope if rca else None,
            "attack_timeline": list(rca.attack_timeline or []) if rca else [],
            "root_cause_summary": rca.root_cause_summary if rca else "",
            "mode": mode,
            "pass_number": pass_number,
        },
        "findings": findings,
        "rag_citations": rag_citations,
    }


__all__ = ["SKILL_META", "run_skill"]
