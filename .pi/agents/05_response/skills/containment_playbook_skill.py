# -*- coding: utf-8 -*-
"""Executable PI skill for Containment & Response Playbooks (05_response)."""

from __future__ import annotations

from typing import Any, Dict, List

from src.lib.rbac import is_protected_process
from src.lib.schemas import ActionType, ParsedEvent, RecommendedAction
from src.lib.state import IncidentState
from src.logic.response_flow import HIGH_RISK_ACTIONS, ResponseAgent

SKILL_META: Dict[str, Any] = {
    "name": "containment_playbook_skill",
    "agent_id": "05_response",
    "description": (
        "Generates NIST SP 800-61 containment/eradication actions via ResponseAgent, applies "
        "Pass-2 analyst_feedback adjustments, and enforces HITL & protected-process guardrails."
    ),
    "version": "1.0.0",
    "triggers": ["response", "containment", "hitl", "active_pass_2"],
}


def _coerce_state(context: Dict[str, Any]) -> IncidentState:
    raw_state = context.get("state")
    if isinstance(raw_state, IncidentState):
        return raw_state
    if isinstance(raw_state, dict):
        return IncidentState.model_validate(raw_state)

    incident_id = str(context.get("incident_id") or "INC-PI-RESP")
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
        elif hasattr(rag_service, "query_wazuh_rule"):
            raw_hits = rag_service.query_wazuh_rule(query_text, n_results=top_k)
    except Exception:
        return []

    items = raw_hits.get("results") or raw_hits.get("hits") or [] if isinstance(raw_hits, dict) else (raw_hits or [])
    citations: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        title = item.get("title") or item.get("rule_id") or item.get("technique_id") or item.get("id") or "Response Doc"
        scope = item.get("rag_scope") or item.get("scope") or "shared"
        collection = item.get("collection") or item.get("source_collection") or ""
        score = item.get("score")
        citations.append(
            {
                "id": str(item.get("id") or item.get("rule_id") or item.get("technique_id") or title),
                "title": str(title),
                "rag_scope": str(scope),
                "collection": str(collection),
                "score": float(score) if isinstance(score, (int, float)) else None,
                "snippet": str(item.get("content") or item.get("remediation") or item.get("description") or "")[:220],
            }
        )
    return citations[:top_k]


def _enforce_guardrails_and_feedback(
    actions: List[RecommendedAction],
    user_request: str,
    is_active_pass_2: bool,
) -> List[RecommendedAction]:
    """Ensure protected processes are never targeted for kill and HITL remains intact on high-risk actions."""
    safe_actions: List[RecommendedAction] = []
    req_l = user_request.lower() if is_active_pass_2 else ""

    for act in actions:
        if act.action_type == ActionType.KILL_PROCESS and is_protected_process(act.target):
            continue
        if act.action_type in HIGH_RISK_ACTIONS:
            act.require_human_approval = True
            act.is_approved = None
        if req_l:
            if any(k in req_l for k in ("ưu tiên block ip", "prioritize block ip", "prioritize block_ip", "block ip first")):
                if act.action_type == ActionType.BLOCK_IP:
                    act.priority = 1
            if any(k in req_l for k in ("ưu tiên kill", "prioritize kill", "kill process first")):
                if act.action_type == ActionType.KILL_PROCESS:
                    act.priority = 1
        safe_actions.append(act)

    safe_actions.sort(key=lambda a: (a.priority, a.action_type.value, a.target))
    return safe_actions


def _summarize_action(act: RecommendedAction) -> Dict[str, Any]:
    return {
        "action_id": act.action_id,
        "action_type": act.action_type.value,
        "target": act.target,
        "priority": act.priority,
        "phase": act.phase.value if act.phase else None,
        "require_human_approval": bool(act.require_human_approval),
        "is_approved": act.is_approved,
        "description": act.description,
    }


def run_skill(context: Dict[str, Any]) -> Dict[str, Any]:
    """Execute Containment & Response Playbook skill against IncidentState."""
    ctx = context or {}
    state = _coerce_state(ctx)
    rag_service = ctx.get("rag_service") or ctx.get("rag_kb")
    mode = str(ctx.get("mode") or "passive").strip().lower()
    pass_number = int(ctx.get("pass_number") or (2 if mode == "active" else 1))
    user_request = str(ctx.get("user_request") or "").strip()
    run_llm = bool(ctx.get("run_llm", True))

    agent = ctx.get("agent")
    if agent is None:
        agent = ResponseAgent(
            llm_provider=ctx.get("llm_provider"),
            enable_llm=bool(ctx.get("enable_llm", run_llm)),
            enable_rag=bool(ctx.get("enable_rag", True)),
            rag_kb=rag_service,
            wazuh_client=ctx.get("wazuh_client"),
            playbooks=ctx.get("playbooks"),
        )
    elif rag_service is not None:
        agent.rag_kb = rag_service

    is_active_pass_2 = (mode == "active" or pass_number >= 2) and bool(user_request)
    if is_active_pass_2:
        _merge_user_feedback(state, user_request)

    state = agent.process_state(state, run_llm=run_llm)
    state.recommended_actions = _enforce_guardrails_and_feedback(
        list(state.recommended_actions or []),
        user_request=user_request,
        is_active_pass_2=is_active_pass_2,
    )

    actions = list(state.recommended_actions or [])
    hitl_pending_count = sum(1 for a in actions if a.require_human_approval and a.is_approved is None)
    high_priority_count = sum(1 for a in actions if a.priority <= 2)
    actions_summary = [_summarize_action(a) for a in actions]

    query_parts = [
        state.attack_type or "",
        state.rca_result.initial_access_vector if state.rca_result else "",
        " ".join(a.action_type.value for a in actions[:4]),
        user_request if is_active_pass_2 else "",
    ]
    rag_query = " ".join(p.strip() for p in query_parts if p and p.strip()) or "NIST SP 800-61 containment HITL"
    rag_citations = _query_rag(rag_service, rag_query, top_k=int(ctx.get("top_k") or 4))

    findings: List[str] = [
        f"Recommended actions: {len(actions)} (HITL pending: {hitl_pending_count}, high priority: {high_priority_count})"
    ]
    for item in actions_summary[:5]:
        findings.append(
            f"[P{item['priority']}] {item['action_type']} -> {item['target']} (HITL={item['require_human_approval']})"
        )
    if is_active_pass_2:
        findings.append(f"Pass-2 analyst feedback applied: {user_request}")

    return {
        "status": "ok",
        "agent_id": "05_response",
        "skill": SKILL_META["name"],
        "state": state,
        "data": {
            "recommended_actions_summary": actions_summary,
            "action_count": len(actions),
            "hitl_pending_count": hitl_pending_count,
            "high_priority_count": high_priority_count,
            "strategy_summary": state.response_strategy_summary,
            "security_guard_flags": list(getattr(agent, "_last_security_flags", []) or []),
            "mode": mode,
            "pass_number": pass_number,
        },
        "findings": findings,
        "rag_citations": rag_citations,
    }


__all__ = ["SKILL_META", "run_skill"]
