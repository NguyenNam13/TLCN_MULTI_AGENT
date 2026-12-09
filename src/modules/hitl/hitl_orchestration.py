# -*- coding: utf-8 -*-
"""
src/modules/hitl/hitl_orchestration.py
HITL approval node, pure feedback routing edge, pause/resume orchestration,
cold-thread LangGraph hydration, and adaptive backtracking control.
"""

import contextvars
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from design.modules.hitl.hitl_manager import format_hitl_transition_message
from src.lib.pipeline_utils import (
    coerce_incident_state,
    run_node_with_metrics as lib_run_node_with_metrics,
    sync_timing_telemetry,
)
from src.lib.schemas import HITLDecision, IncidentStatus
from src.lib.state import IncidentState
from src.modules.hitl.hitl_manager import HITLManager

try:
    import langgraph.graph  # noqa: F401

    _HAS_LANGGRAPH = True
except ImportError:
    _HAS_LANGGRAPH = False

logger = logging.getLogger("HITLOrchestration")

END = "__end__"

RESUME_FEEDBACK_OVERRIDE: contextvars.ContextVar[Optional[bool]] = contextvars.ContextVar(
    "orchestrator_resume_feedback_override", default=None
)

MANUAL_CLOSE_FEEDBACK_KEYWORDS: Tuple[str, ...] = (
    "thủ công",
    "đã xử lý",
    "đóng sự cố",
    "false alert",
    "báo động giả",
    "manual",
    "close",
)

RCA_FEEDBACK_KEYWORDS: Tuple[str, ...] = (
    "nguyên nhân",
    "root cause",
    "tiến trình cha",
    "vector",
    "tái điều tra",
    "sai rca",
)

_HIGH_RISK_NAMES = {"ISOLATE_HOST", "KILL_PROCESS"}


def _count_high_risk(actions: List[Any]) -> int:
    count = 0
    for act in actions:
        act_type = getattr(act, "action_type", None)
        type_str = act_type.value if hasattr(act_type, "value") else str(act_type or "")
        if type_str.upper() in _HIGH_RISK_NAMES:
            count += 1
    return count


def _emit_checkpoint(orchestrator: Any, state: IncidentState, node_name: str) -> None:
    ckpt_fn = getattr(orchestrator, "_checkpoint", None) if orchestrator is not None else None
    if callable(ckpt_fn):
        ckpt_fn(state, node_name)


def _apply_guard_block(action: Any, warning: Optional[str]) -> None:
    if action.parameters is None:
        action.parameters = {}
    action.is_approved = False
    action.parameters["blocked_by_safety_guard"] = True
    action.parameters["safety_warning"] = warning
    action.parameters["execution_status"] = "BLOCKED_BY_GUARD"


def hitl_approval_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Execute HITL approval gate, safety guard, and bounded feedback backtracking."""
    logger.info(f"[{state.incident_id}] Thực thi HITL Approval Node...")

    configured_mgr = getattr(orchestrator, "hitl_manager", None) if orchestrator is not None else None
    hitl_mgr = configured_mgr or HITLManager()
    hitl_hook = getattr(orchestrator, "hitl_hook", None) if orchestrator is not None else None
    auto_approve = bool(getattr(orchestrator, "auto_approve", False)) if orchestrator is not None else False
    enable_feedback_loop = (
        bool(getattr(orchestrator, "enable_feedback_loop", True))
        if orchestrator is not None
        else True
    )
    orch_max_reanalysis = getattr(orchestrator, "max_reanalysis", None) if orchestrator is not None else None

    if hitl_hook is not None:
        state = hitl_hook(state)
    else:
        pending = hitl_mgr.get_pending_actions(state)
        if state.analyst_approved is None:
            if pending and not auto_approve:
                high_risk_count = _count_high_risk(pending)
                state.record_transition(
                    node="hitl_approval",
                    to_status=IncidentStatus.AWAITING_APPROVAL,
                    message=format_hitl_transition_message(len(pending), high_risk_count),
                    metadata={"pending_count": len(pending), "awaiting_approval": True},
                )
                state.next_node = "awaiting_approval"
                _emit_checkpoint(orchestrator, state, "hitl_approval")
                return state
            if auto_approve:
                blocked_count = 0
                for act in pending:
                    safety = hitl_mgr.validate_action_safety(act)
                    if not safety["is_safe"]:
                        _apply_guard_block(act, safety["warning"])
                        blocked_count += 1

                for act in state.recommended_actions:
                    if act.is_approved is None and not act.require_human_approval:
                        safety = hitl_mgr.validate_action_safety(act)
                        if not safety["is_safe"]:
                            _apply_guard_block(act, safety["warning"])
                            blocked_count += 1

                default_auto_feedback = (
                    "Hoàn tất kiểm tra Safety Guard — đóng gói khuyến nghị bàn giao đội SOC (Advisory-Only)"
                )
                auto_notes = state.analyst_feedback or default_auto_feedback
                if configured_mgr is not None:
                    state = configured_mgr.approve_all(
                        state,
                        analyst_id="safety_guard_auto",
                        notes=auto_notes,
                    )
                else:
                    for act in state.recommended_actions:
                        if act.is_approved is None:
                            act.is_approved = True

                state.analyst_approved = True
                state.analyst_feedback = state.analyst_feedback or default_auto_feedback
                if blocked_count:
                    logger.warning(
                        f"[{state.incident_id}] Safety Guard đã chặn {blocked_count} hành động nguy hiểm trong gói Advisory."
                    )
            else:
                state.analyst_approved = True
                state.analyst_feedback = "Không có hành động yêu cầu phê duyệt thủ công"

    for action in state.recommended_actions:
        if state.analyst_approved is False:
            action.is_approved = False
        elif action.is_approved is None:
            if not action.require_human_approval:
                safety = hitl_mgr.validate_action_safety(action)
                if not safety["is_safe"]:
                    _apply_guard_block(action, safety["warning"])
                    continue
            action.is_approved = state.analyst_approved if action.require_human_approval else True

    if state.analyst_approved:
        exec_mode = "ADVISORY_AUTO_HANDOFF" if auto_approve else "HITL_APPROVED_ADVISORY"
        for action in state.recommended_actions:
            if action.parameters is None:
                action.parameters = {}
            is_rolled_back = bool(action.parameters.get("rollback_executed"))
            if action.is_approved is True and not is_rolled_back:
                action.parameters["execution_status"] = "ADVISORY_ONLY"
                action.parameters["advisory_only"] = True
                action.parameters["executed"] = False
                action.parameters["handoff_status"] = "READY_FOR_SOC"
                action.parameters["human_reviewed"] = bool(not auto_approve)
                action.parameters["execution_mode"] = exec_mode

    if state.analyst_approved:
        new_status = IncidentStatus.CONTAINED
        if auto_approve:
            msg = f"Safety Guard đóng gói khuyến nghị bàn giao SOC (Advisory-Only): {state.analyst_feedback or 'Sẵn sàng bàn giao đội SOC'}"
        else:
            msg = f"Chuyên viên thẩm định phương án khuyến nghị: {state.analyst_feedback or 'Đồng ý phương án khuyến nghị (Chờ đội SOC triển khai)'}"
    else:
        new_status = IncidentStatus.INVESTIGATING
        msg = f"Chuyên viên từ chối hoặc bảo lưu kế hoạch: {state.analyst_feedback or 'Yêu cầu rà soát bổ sung'}"

    transition_meta: Dict[str, Any] = {
        "approved": state.analyst_approved,
        "feedback": state.analyst_feedback,
    }
    if state.analyst_approved:
        transition_meta["execution_mode"] = "ADVISORY_AUTO_HANDOFF" if auto_approve else "HITL_APPROVED_ADVISORY"
        transition_meta["human_reviewed"] = bool(not auto_approve)
        if auto_approve:
            transition_meta["auto_approve"] = True

    state.record_transition(
        node="hitl_approval",
        to_status=new_status,
        message=msg,
        metadata=transition_meta,
    )

    # Evaluate backtracking inside the node so conditional edge routing stays pure.
    if state.analyst_approved is False:
        effective_max = orch_max_reanalysis if orch_max_reanalysis is not None else state.max_reanalysis
        feedback_override = RESUME_FEEDBACK_OVERRIDE.get()
        feedback = state.analyst_feedback or ""
        feedback_lower = feedback.lower()

        if feedback_override is False:
            should_loop = False
        elif feedback_override is True:
            should_loop = enable_feedback_loop and state.reanalysis_count < effective_max
        else:
            if hitl_hook is None and any(kw in feedback_lower for kw in MANUAL_CLOSE_FEEDBACK_KEYWORDS):
                should_loop = False
            else:
                should_loop = enable_feedback_loop and state.reanalysis_count < effective_max

        if should_loop:
            state.reanalysis_count += 1
            if any(k in feedback_lower for k in RCA_FEEDBACK_KEYWORDS):
                target_route = "retry_rca"
                fb_msg = (
                    f"Kích hoạt Feedback Loop (Lần {state.reanalysis_count}/{effective_max}): "
                    "Quay lại RCA Agent do chuyên viên yêu cầu rà soát nguyên nhân gốc rễ."
                )
            else:
                target_route = "retry_response"
                fb_msg = (
                    f"Kích hoạt Feedback Loop (Lần {state.reanalysis_count}/{effective_max}): "
                    "Quay lại Response Agent do chuyên viên từ chối/yêu cầu điều chỉnh kế hoạch."
                )

            # Clear analyst_approved before backtracking so the next pass pauses cleanly at HITL.
            state.analyst_approved = None
            state.reanalysis_reason = feedback or "Chuyên viên từ chối phương án"
            state.next_node = target_route

            state.record_transition(
                node="hitl_approval",
                to_status=IncidentStatus.INVESTIGATING,
                message=fb_msg,
                metadata={
                    "reanalysis_count": state.reanalysis_count,
                    "target_route": target_route,
                    "feedback": feedback,
                },
            )
            _emit_checkpoint(orchestrator, state, "hitl_approval")
            return state

    state.next_node = "proceed_reporting"
    _emit_checkpoint(orchestrator, state, "hitl_approval")
    return state


def route_hitl_decision(orchestrator: Any, state: IncidentState) -> str:
    """Pure conditional edge from hitl_approval without mutating IncidentState."""
    if state.status == IncidentStatus.AWAITING_APPROVAL:
        return "awaiting_approval"

    if state.next_node in ("retry_response", "retry_rca", "proceed_reporting", "awaiting_approval"):
        return state.next_node

    if state.analyst_approved is not False:
        return "proceed_reporting"

    orch_max = getattr(orchestrator, "max_reanalysis", None) if orchestrator is not None else None
    effective_max = orch_max if orch_max is not None else state.max_reanalysis
    enable_loop = (
        bool(getattr(orchestrator, "enable_feedback_loop", True))
        if orchestrator is not None
        else True
    )
    hitl_hook = getattr(orchestrator, "hitl_hook", None) if orchestrator is not None else None

    if enable_loop and state.reanalysis_count < effective_max:
        feedback_lower = (state.analyst_feedback or "").lower()
        if hitl_hook is None and any(kw in feedback_lower for kw in MANUAL_CLOSE_FEEDBACK_KEYWORDS):
            return "proceed_reporting"
        if any(k in feedback_lower for k in RCA_FEEDBACK_KEYWORDS):
            return "retry_rca"
        return "retry_response"

    return "proceed_reporting"


def pause_before_hitl_state(orchestrator: Any, current_state: IncidentState) -> IncidentState:
    """Record AWAITING_APPROVAL transition and checkpoint when pausing before hitl_approval."""
    configured_mgr = getattr(orchestrator, "hitl_manager", None) if orchestrator is not None else None
    hitl_mgr = configured_mgr or HITLManager()
    pending = hitl_mgr.get_pending_actions(current_state)
    if current_state.status != IncidentStatus.AWAITING_APPROVAL:
        high_risk_count = _count_high_risk(pending)
        current_state.record_transition(
            node="hitl_approval",
            to_status=IncidentStatus.AWAITING_APPROVAL,
            message=format_hitl_transition_message(len(pending), high_risk_count),
            metadata={"awaiting_approval": True, "pending_count": len(pending)},
        )
    current_state.next_node = "awaiting_approval"
    sync_timing_telemetry(current_state)
    _emit_checkpoint(orchestrator, current_state, "hitl_approval")
    return current_state


def _resolve_run_node_fn(
    orchestrator: Any,
    run_node_fn: Optional[Callable[..., IncidentState]],
) -> Callable[..., IncidentState]:
    if callable(run_node_fn):
        return run_node_fn
    orch_method = getattr(orchestrator, "_run_node_with_metrics", None) if orchestrator is not None else None
    if callable(orch_method):
        return orch_method
    return lambda node_name, fn, st, engine_mode=None: lib_run_node_with_metrics(
        orchestrator, node_name, fn, st, engine_mode=engine_mode
    )


def _resolve_next_node(
    orchestrator: Any,
    current_node: str,
    state: IncidentState,
    get_next_node_fn: Optional[Callable[[str, IncidentState], str]],
) -> str:
    if callable(get_next_node_fn):
        return get_next_node_fn(current_node, state)
    orch_next = getattr(orchestrator, "_get_next_node", None) if orchestrator is not None else None
    if callable(orch_next):
        return orch_next(current_node, state)
    if current_node == "hitl_approval":
        branch = route_hitl_decision(orchestrator, state)
        return {
            "proceed_reporting": "reporting",
            "retry_response": "response",
            "retry_rca": "rca",
            "awaiting_approval": END,
        }.get(branch, END)
    return END


def resume_fallback_from_hitl(
    orchestrator: Any,
    current_state: IncidentState,
    max_steps: int = 25,
    allow_feedback_loop: Optional[bool] = None,
    *,
    run_node_fn: Optional[Callable[..., IncidentState]] = None,
    get_next_node_fn: Optional[Callable[[str, IncidentState], str]] = None,
    reporting_callback: Optional[Callable[[IncidentState], IncidentState]] = None,
) -> IncidentState:
    """Resume execution from HITL using the sequential fallback DAG loop."""
    exec_node = _resolve_run_node_fn(orchestrator, run_node_fn)
    nodes = getattr(orchestrator, "nodes", {}) if orchestrator is not None else {}
    hitl_fn = nodes.get("hitl_approval") or (lambda s: hitl_approval_node(orchestrator, s))

    tok = RESUME_FEEDBACK_OVERRIDE.set(allow_feedback_loop)
    try:
        current_state = exec_node(
            "hitl_approval",
            hitl_fn,
            current_state,
            engine_mode="fallback_loop",
        )
    finally:
        RESUME_FEEDBACK_OVERRIDE.reset(tok)

    if current_state.status == IncidentStatus.AWAITING_APPROVAL:
        return current_state

    current_node = _resolve_next_node(orchestrator, "hitl_approval", current_state, get_next_node_fn)
    step_count = 0
    while current_node != END and step_count < max_steps:
        step_count += 1
        if current_node == "hitl_approval":
            current_state = pause_before_hitl_state(orchestrator, current_state)
            break
        if current_node == "reporting" and current_node not in nodes and callable(reporting_callback):
            current_state = exec_node(
                "reporting",
                reporting_callback,
                current_state,
                engine_mode="fallback_loop",
            )
            current_node = END
            continue
        if current_node not in nodes:
            break
        current_state = exec_node(
            current_node,
            nodes[current_node],
            current_state,
            engine_mode="fallback_loop",
        )
        current_node = _resolve_next_node(orchestrator, current_node, current_state, get_next_node_fn)

    current_state.workflow_telemetry["engine_mode"] = "fallback_loop"
    current_state.execution_metrics["engine_mode"] = "fallback_loop"
    return current_state


def resume_langgraph_from_hitl(
    orchestrator: Any,
    current_state: IncidentState,
    max_steps: int = 25,
    allow_feedback_loop: Optional[bool] = None,
    *,
    run_node_fn: Optional[Callable[..., IncidentState]] = None,
    get_next_node_fn: Optional[Callable[[str, IncidentState], str]] = None,
    reporting_callback: Optional[Callable[[IncidentState], IncidentState]] = None,
) -> IncidentState:
    """Resume execution from HITL via CompiledStateGraph with cold-thread JSON hydration."""
    nodes = getattr(orchestrator, "nodes", {}) if orchestrator is not None else {}
    use_lg = bool(getattr(orchestrator, "use_langgraph_engine", True)) if orchestrator is not None else False
    if not (_HAS_LANGGRAPH and use_lg) or "hitl_approval" not in nodes:
        return resume_fallback_from_hitl(
            orchestrator,
            current_state,
            max_steps=max_steps,
            allow_feedback_loop=allow_feedback_loop,
            run_node_fn=run_node_fn,
            get_next_node_fn=get_next_node_fn,
            reporting_callback=reporting_callback,
        )

    get_int_app = getattr(orchestrator, "get_langgraph_interrupt_app", None)
    hitl_pred_fn = getattr(orchestrator, "_hitl_predecessor", None)
    alloc_tid_fn = getattr(orchestrator, "_allocate_thread_id", None)
    if not (callable(get_int_app) and callable(hitl_pred_fn) and callable(alloc_tid_fn)):
        return resume_fallback_from_hitl(
            orchestrator,
            current_state,
            max_steps=max_steps,
            allow_feedback_loop=allow_feedback_loop,
            run_node_fn=run_node_fn,
            get_next_node_fn=get_next_node_fn,
            reporting_callback=reporting_callback,
        )

    app_int = get_int_app()
    predecessor = hitl_pred_fn()
    if not predecessor:
        return resume_fallback_from_hitl(
            orchestrator,
            current_state,
            max_steps=max_steps,
            allow_feedback_loop=allow_feedback_loop,
            run_node_fn=run_node_fn,
            get_next_node_fn=get_next_node_fn,
            reporting_callback=reporting_callback,
        )

    thread_lock = getattr(orchestrator, "_thread_lock", None)
    active_threads = getattr(orchestrator, "_active_threads", {})
    if thread_lock is not None:
        with thread_lock:
            tid = active_threads.get(current_state.incident_id)
    else:
        tid = active_threads.get(current_state.incident_id)

    need_cold_hydration = True
    if tid:
        cfg_existing = {"configurable": {"thread_id": tid}}
        try:
            snap_existing = app_int.get_state(cfg_existing)
            if snap_existing and "hitl_approval" in (snap_existing.next or ()):
                need_cold_hydration = False
        except Exception:
            need_cold_hydration = True

    if need_cold_hydration:
        tid = alloc_tid_fn(current_state.incident_id)

    cfg = {
        "configurable": {"thread_id": tid},
        "recursion_limit": max(max_steps + 5, 25),
    }
    # Hydrate latest serialized state/decisions into checkpoint right before hitl_approval.
    app_int.update_state(cfg, current_state.model_dump(), as_node=predecessor)

    tok = RESUME_FEEDBACK_OVERRIDE.set(allow_feedback_loop)
    try:
        raw_out = app_int.invoke(None, config=cfg)
    finally:
        RESUME_FEEDBACK_OVERRIDE.reset(tok)

    coerced = coerce_incident_state(raw_out)
    coerced.workflow_telemetry["engine_mode"] = "langgraph"
    coerced.execution_metrics["engine_mode"] = "langgraph"

    snap_after = app_int.get_state(cfg)
    if snap_after and "hitl_approval" in (snap_after.next or ()):
        coerced = pause_before_hitl_state(orchestrator, coerced)
        app_int.update_state(cfg, coerced.model_dump(), as_node=predecessor)

    return coerced


def resume_after_hitl(
    orchestrator: Any,
    state: Union[IncidentState, Dict[str, Any]],
    analyst_approved: bool,
    analyst_feedback: Optional[str] = None,
    allow_feedback_loop: Optional[bool] = None,
    *,
    reporting_callback: Optional[Callable[[IncidentState], IncidentState]] = None,
) -> IncidentState:
    """Resume pipeline execution after explicit analyst approval/rejection flag."""
    current_state = coerce_incident_state(state)
    current_state.analyst_approved = analyst_approved
    current_state.analyst_feedback = analyst_feedback
    return resume_langgraph_from_hitl(
        orchestrator,
        current_state=current_state,
        max_steps=25,
        allow_feedback_loop=allow_feedback_loop,
        reporting_callback=reporting_callback,
    )


def resume_from_interrupt(
    orchestrator: Any,
    state: Union[IncidentState, Dict[str, Any]],
    decisions: Optional[List[HITLDecision]] = None,
    max_steps: int = 25,
    allow_feedback_loop: Optional[bool] = None,
    *,
    reporting_callback: Optional[Callable[[IncidentState], IncidentState]] = None,
) -> IncidentState:
    """Apply optional per-action HITLDecision items and resume paused StateGraph execution."""
    current_state = coerce_incident_state(state)

    if decisions:
        configured_mgr = getattr(orchestrator, "hitl_manager", None) if orchestrator is not None else None
        manager = configured_mgr or HITLManager()
        for decision in decisions:
            current_state = manager.submit_decision(current_state, decision)

    return resume_langgraph_from_hitl(
        orchestrator,
        current_state=current_state,
        max_steps=max_steps,
        allow_feedback_loop=allow_feedback_loop,
        reporting_callback=reporting_callback,
    )


__all__ = [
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
