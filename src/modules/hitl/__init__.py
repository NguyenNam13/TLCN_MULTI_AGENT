# -*- coding: utf-8 -*-
"""
src/modules/hitl/__init__.py
Public Layer 2 exports for HITL management, rollback, session persistence, and interrupt/resume.
"""

from src.modules.hitl.hitl_manager import (
    DecisionType,
    HITLDecision,
    HITLManager,
    HITLSessionStore,
    RollbackReason,
    ensure_action_ids,
    execute_until_interrupt,
    find_action,
    is_action_reversible,
    mark_action_rolled_back,
    record_transition,
    refresh_report_if_needed,
    rollback_action,
    submit_decision,
)
from src.modules.hitl.hitl_orchestration import (
    MANUAL_CLOSE_FEEDBACK_KEYWORDS,
    RCA_FEEDBACK_KEYWORDS,
    RESUME_FEEDBACK_OVERRIDE,
    hitl_approval_node,
    pause_before_hitl_state,
    resume_after_hitl,
    resume_fallback_from_hitl,
    resume_from_interrupt,
    resume_langgraph_from_hitl,
    route_hitl_decision,
)

__all__ = [
    "RollbackReason",
    "DecisionType",
    "HITLDecision",
    "HITLManager",
    "HITLSessionStore",
    "ensure_action_ids",
    "find_action",
    "is_action_reversible",
    "mark_action_rolled_back",
    "refresh_report_if_needed",
    "record_transition",
    "submit_decision",
    "rollback_action",
    "execute_until_interrupt",
    "RESUME_FEEDBACK_OVERRIDE",
    "MANUAL_CLOSE_FEEDBACK_KEYWORDS",
    "RCA_FEEDBACK_KEYWORDS",
    "hitl_approval_node",
    "route_hitl_decision",
    "pause_before_hitl_state",
    "resume_fallback_from_hitl",
    "resume_langgraph_from_hitl",
    "resume_after_hitl",
    "resume_from_interrupt",
]
