# -*- coding: utf-8 -*-
"""
src/modules/hitl/hitl_manager.py
Human-In-The-Loop (HITL) manager, safety guardrail validation, action rollback,
and session persistence store built on `src.lib.rbac` and `design.modules.hitl.hitl_manager`.
"""

import importlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from design.modules.hitl.hitl_manager import (
    format_rbac_denied_payload,
    format_rollback_summary,
    format_safety_guard_warning,
)
from src.lib.rbac import (
    CRITICAL_SYSTEM_PROCESSES,
    enforce_hitl_rbac,
    is_protected_process,
)
from src.lib.schemas import (
    ActionType,
    DecisionType,
    HITLDecision,
    IncidentStatus,
    RecommendedAction,
    RollbackReason,
)
from src.lib.state import IncidentState, StateTransition

_HIGH_RISK_AUTO_BLOCK_TYPES = {
    ActionType.ISOLATE_HOST,
    ActionType.BLOCK_IP,
    ActionType.RESET_PASSWORD,
    ActionType.WAZUH_ACTIVE_RESPONSE,
}


def ensure_action_ids(state: IncidentState) -> None:
    """Assign deterministic fallback action_id values to actions missing an ID."""
    for idx, action in enumerate(state.recommended_actions):
        if action.action_id is None:
            action.action_id = f"ACT-{idx + 1:03d}"


def find_action(state: IncidentState, action_id: str) -> RecommendedAction:
    """Locate a RecommendedAction by action_id or raise ValueError."""
    for action in state.recommended_actions:
        if action.action_id == action_id:
            return action
    raise ValueError(
        f"Không tìm thấy hành động với action_id='{action_id}' trong IncidentState ({state.incident_id})"
    )


def is_action_reversible(action: RecommendedAction) -> bool:
    """Return True when action is not KILL_PROCESS and defines a rollback_script."""
    return (
        action.action_type != ActionType.KILL_PROCESS
        and action.script_bundle is not None
        and action.script_bundle.rollback_script is not None
    )


def mark_action_rolled_back(action: RecommendedAction, reason: str, analyst_id: str) -> None:
    """Mark an action as rolled back with audit metadata."""
    action.is_approved = False
    if action.parameters is None:
        action.parameters = {}
    action.parameters["rollback_executed"] = True
    action.parameters["rollback_reason"] = reason
    action.parameters["rollback_by"] = analyst_id
    action.parameters["rollback_at"] = datetime.now(timezone.utc).isoformat()


def refresh_report_if_needed(
    state: IncidentState,
    report_regenerator: Optional[Callable[[IncidentState], Any]] = None,
) -> None:
    """Synchronize and regenerate final_report after rollback via callback or lazy loader."""
    if state.final_report is None:
        return

    if callable(report_regenerator):
        try:
            state.final_report = report_regenerator(state)
        except Exception:
            pass
        return

    # Lazy resolution avoids top-level circular imports with src.logic.* / reporting.
    for mod_name in ("src.logic.reporting_flow", "src.agents.reporting_agent"):
        try:
            mod = importlib.import_module(mod_name)
            agent_cls = getattr(mod, "ReportingAgent", None)
            if agent_cls is not None:
                state.final_report = agent_cls().generate_report(state)
                return
        except Exception:
            continue


def record_transition(
    state: IncidentState,
    node: str,
    to_status: IncidentStatus,
    message: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> StateTransition:
    """Record a state transition on IncidentState using standardized signature."""
    return state.record_transition(
        node=node,
        to_status=to_status,
        message=message,
        metadata=metadata,
    )


# Backward-compatible private helper aliases matching legacy module internals.
_ensure_action_ids = ensure_action_ids
_find_action = find_action
_is_reversible = is_action_reversible
_mark_action_rolled_back = mark_action_rolled_back
_refresh_report_if_needed = refresh_report_if_needed


class HITLManager:
    """Manager for SOC analyst approval, safety validation, and action rollback."""

    def __init__(
        self,
        default_analyst_id: str = "soc_analyst_01",
        report_regenerator: Optional[Callable[[IncidentState], Any]] = None,
    ):
        self.default_analyst_id = default_analyst_id
        self.report_regenerator = report_regenerator

    def get_pending_actions(self, state: IncidentState) -> List[RecommendedAction]:
        """Return all actions requiring human approval that are still undecided."""
        ensure_action_ids(state)
        return [
            action
            for action in state.recommended_actions
            if action.require_human_approval and action.is_approved is None
        ]

    def validate_action_safety(
        self,
        action: Union[RecommendedAction, ActionType, str],
        target: Optional[str] = None,
        raise_on_critical: bool = False,
    ) -> Dict[str, Any]:
        """Evaluate action safety against protected OS processes and auto-approve policy."""
        if isinstance(action, RecommendedAction):
            act_type = action.action_type
            act_target = action.target
            req_approval = action.require_human_approval
            act_id = action.action_id
        else:
            act_type = ActionType(action) if isinstance(action, str) else action
            act_target = target or ""
            req_approval = True
            act_id = None

        is_critical_proc = False
        warning: Optional[str] = None

        if act_type == ActionType.KILL_PROCESS and is_protected_process(act_target):
            is_critical_proc = True
            warning = format_safety_guard_warning(act_target)
            if raise_on_critical:
                raise ValueError(warning)

        is_safe = not is_critical_proc
        can_auto = (
            is_safe
            and (not req_approval)
            and (act_type not in _HIGH_RISK_AUTO_BLOCK_TYPES)
        )

        return {
            "is_safe": is_safe,
            "is_critical_system_process": is_critical_proc,
            "warning": warning,
            "can_auto_approve": can_auto,
            "recommendation": "ISOLATE_HOST" if is_critical_proc else None,
            "action_id": act_id,
            "action_type": act_type.value if hasattr(act_type, "value") else str(act_type),
            "target": act_target,
            "critical_system_processes": list(CRITICAL_SYSTEM_PROCESSES),
        }

    def can_auto_approve(
        self,
        action: Union[RecommendedAction, ActionType, str],
        target: Optional[str] = None,
    ) -> bool:
        """Return True only when fail-closed safety rules permit auto-approval."""
        safety = self.validate_action_safety(action, target=target, raise_on_critical=False)
        return bool(safety["can_auto_approve"])

    def submit_decision(
        self,
        state: IncidentState,
        decision: HITLDecision,
        *,
        user_role: Optional[str] = None,
    ) -> IncidentState:
        """Apply an analyst HITLDecision onto the matching action in IncidentState."""
        ensure_action_ids(state)
        target_action = find_action(state, decision.action_id)

        if user_role is not None and decision.decision_type in (
            DecisionType.APPROVE,
            DecisionType.MODIFY,
        ):
            rbac_res = enforce_hitl_rbac(user_role, target_action, allow_unset_role=False)
            if not rbac_res["allowed"]:
                denied_msg = format_rbac_denied_payload(
                    user_role=rbac_res.get("user_role"),
                    action_type=rbac_res.get("action_type", "APPROVE_ACTION"),
                    required_role=rbac_res.get("required_role", "SOC Manager (Incident Commander)"),
                    blocked_action_ids=rbac_res.get("blocked_action_ids"),
                )
                raise PermissionError(denied_msg)

        safety = self.validate_action_safety(target_action)
        if not safety["is_safe"]:
            if target_action.parameters is None:
                target_action.parameters = {}
            target_action.parameters["safety_warning"] = safety["warning"]
            target_action.parameters["is_critical_process"] = True

        if decision.decision_type == DecisionType.APPROVE:
            target_action.is_approved = True
        elif decision.decision_type == DecisionType.REJECT:
            target_action.is_approved = False
        elif decision.decision_type == DecisionType.MODIFY:
            if target_action.parameters is None:
                target_action.parameters = {}
            if decision.modified_parameters:
                target_action.parameters.update(decision.modified_parameters)
                if "target" in decision.modified_parameters:
                    target_action.target = str(decision.modified_parameters["target"])
                if "description" in decision.modified_parameters:
                    target_action.description = str(decision.modified_parameters["description"])
                if "priority" in decision.modified_parameters:
                    target_action.priority = int(decision.modified_parameters["priority"])
            target_action.is_approved = True

        if decision.feedback_notes:
            state.analyst_feedback = decision.feedback_notes

        msg = (
            f"Chuyên viên {decision.analyst_id} ra quyết định "
            f"{decision.decision_type.value} cho action '{decision.action_id}'"
        )
        if not safety["is_safe"]:
            msg += " [CẢNH BÁO TIẾN TRÌNH HỆ THỐNG]"
        if decision.feedback_notes:
            msg += f": {decision.feedback_notes}"

        metadata: Dict[str, Any] = {
            "decision_id": decision.decision_id,
            "action_id": decision.action_id,
            "decision_type": decision.decision_type.value,
            "analyst_id": decision.analyst_id,
            "modified_parameters": decision.modified_parameters,
            "feedback_notes": decision.feedback_notes,
        }
        if not safety["is_safe"]:
            metadata["safety_warning"] = safety["warning"]
            metadata["is_critical_process"] = True

        record_transition(
            state,
            node="hitl_manager",
            to_status=state.status,
            message=msg,
            metadata=metadata,
        )

        if not self.get_pending_actions(state):
            state.analyst_approved = any(a.is_approved is True for a in state.recommended_actions)

        return state

    def approve_all(
        self,
        state: IncidentState,
        analyst_id: str = "soc_analyst_01",
        notes: Optional[str] = None,
        *,
        user_role: Optional[str] = None,
    ) -> IncidentState:
        """Approve all pending actions in IncidentState (atomic RBAC check if user_role given)."""
        pending = self.get_pending_actions(state)
        if user_role is not None and pending:
            rbac_res = enforce_hitl_rbac(user_role, actions=pending, allow_unset_role=False)
            if not rbac_res["allowed"]:
                denied_msg = format_rbac_denied_payload(
                    user_role=rbac_res.get("user_role"),
                    action_type=rbac_res.get("action_type", "APPROVE_ALL"),
                    required_role=rbac_res.get("required_role", "SOC Manager (Incident Commander)"),
                    blocked_action_ids=rbac_res.get("blocked_action_ids"),
                )
                raise PermissionError(denied_msg)

        for action in pending:
            decision = HITLDecision(
                decision_type=DecisionType.APPROVE,
                action_id=action.action_id,
                analyst_id=analyst_id,
                feedback_notes=notes or "Phê duyệt hành động",
            )
            self.submit_decision(state, decision)

        has_critical = any(
            act.action_type == ActionType.KILL_PROCESS and not self.validate_action_safety(act)["is_safe"]
            for act in pending
        )

        state.analyst_approved = True
        state.analyst_feedback = notes or "Phê duyệt toàn bộ hành động ứng phó"
        msg = f"Chuyên viên {analyst_id} phê duyệt toàn bộ {len(pending)} hành động"
        if has_critical:
            msg += " [CẢNH BÁO TIẾN TRÌNH HỆ THỐNG]"

        transition_metadata: Dict[str, Any] = {
            "approved_all": True,
            "count": len(pending),
            "analyst_id": analyst_id,
        }
        if has_critical:
            transition_metadata["has_critical_system_process"] = True
            transition_metadata["critical_warning"] = (
                "Cảnh báo: Bao gồm phê duyệt hành động trên tiến trình hệ thống trọng yếu"
            )

        record_transition(
            state,
            node="hitl_manager",
            to_status=IncidentStatus.CONTAINED,
            message=msg,
            metadata=transition_metadata,
        )
        return state

    def reject_all(
        self,
        state: IncidentState,
        analyst_id: str = "soc_analyst_01",
        notes: Optional[str] = None,
    ) -> IncidentState:
        """Reject all pending actions in IncidentState."""
        pending = self.get_pending_actions(state)
        for action in pending:
            decision = HITLDecision(
                decision_type=DecisionType.REJECT,
                action_id=action.action_id,
                analyst_id=analyst_id,
                feedback_notes=notes or "Từ chối hành động",
            )
            self.submit_decision(state, decision)

        state.analyst_approved = False
        state.analyst_feedback = notes or "Từ chối toàn bộ hành động ứng phó"
        record_transition(
            state,
            node="hitl_manager",
            to_status=IncidentStatus.INVESTIGATING,
            message=f"Chuyên viên {analyst_id} từ chối toàn bộ {len(pending)} hành động",
            metadata={"rejected_all": True, "count": len(pending), "analyst_id": analyst_id},
        )
        return state

    def is_approval_complete(self, state: IncidentState) -> bool:
        """Return True when no actions remain waiting for human approval."""
        return len(self.get_pending_actions(state)) == 0

    def rollback_action(
        self,
        state: IncidentState,
        action_id: str,
        reason: RollbackReason,
        analyst_id: str = "soc_analyst_01",
        notes: Optional[str] = None,
        *,
        report_regenerator: Optional[Callable[[IncidentState], Any]] = None,
    ) -> IncidentState:
        """Rollback a previously approved reversible action and transition status safely."""
        target_action = find_action(state, action_id)

        if target_action.is_approved is not True:
            raise ValueError(
                f"Hành động '{action_id}' chưa được phê duyệt (is_approved={target_action.is_approved}). "
                "Chỉ có thể hoàn tác các hành động đã được phê duyệt và thực thi."
            )

        if not is_action_reversible(target_action):
            raise ValueError(
                f"Hành động '{action_id}' ({target_action.action_type.value}) không thể hoàn tác "
                "(hành động không khả nghịch hoặc thiếu kịch bản rollback_script)."
            )

        checkpoint_key = f"pre_rollback_{action_id}_{int(datetime.now(timezone.utc).timestamp())}"
        state.checkpoints[checkpoint_key] = state.model_dump(mode="json")

        mark_action_rolled_back(target_action, reason.value, analyst_id)

        has_remaining_active = any(
            a.is_approved is True and not (a.parameters and a.parameters.get("rollback_executed"))
            for a in state.recommended_actions
        )
        if reason == RollbackReason.FALSE_POSITIVE and not has_remaining_active:
            state.status = IncidentStatus.CLOSED_FALSE_POSITIVE
        elif reason == RollbackReason.SERVICE_DISRUPTION:
            state.status = IncidentStatus.INVESTIGATING
        elif reason == RollbackReason.RECOVERY_COMPLETE and not has_remaining_active:
            state.status = IncidentStatus.RESOLVED

        rollback_cmd = target_action.script_bundle.rollback_script if target_action.script_bundle else None
        act_type_val = target_action.action_type.value
        msg = (
            f"Chuyên viên {analyst_id} đã hoàn tác (Rollback) hành động '{action_id}' "
            f"({act_type_val}). Lý do: {reason.value}."
        )
        if notes:
            msg += f" Ghi chú: {notes}"

        record_transition(
            state,
            node="hitl_rollback",
            to_status=state.status,
            message=msg,
            metadata={
                "action_id": action_id,
                "action_type": act_type_val,
                "rollback_reason": reason.value,
                "rollback_command": rollback_cmd,
                "rollback_summary": format_rollback_summary(action_id, act_type_val, target_action.target),
                "analyst_id": analyst_id,
                "notes": notes,
                "target": target_action.target,
            },
        )

        refresh_report_if_needed(
            state,
            report_regenerator=report_regenerator or self.report_regenerator,
        )
        return state

    def rollback_all(
        self,
        state: IncidentState,
        reason: RollbackReason,
        analyst_id: str = "soc_analyst_01",
        notes: Optional[str] = None,
        *,
        report_regenerator: Optional[Callable[[IncidentState], Any]] = None,
    ) -> IncidentState:
        """Rollback all approved reversible actions and update incident state."""
        approved_actions = [
            act
            for act in state.recommended_actions
            if act.is_approved is True and is_action_reversible(act)
        ]

        if not approved_actions:
            raise ValueError(
                "Không có hành động nào đã phê duyệt thỏa mãn điều kiện hoàn tác (hoặc tất cả là bất khả nghịch)."
            )

        checkpoint_key = f"pre_rollback_all_{int(datetime.now(timezone.utc).timestamp())}"
        state.checkpoints[checkpoint_key] = state.model_dump(mode="json")

        rolled_back_ids: List[str] = []
        for act in approved_actions:
            mark_action_rolled_back(act, reason.value, analyst_id)
            if act.action_id:
                rolled_back_ids.append(act.action_id)

        if reason == RollbackReason.FALSE_POSITIVE:
            state.status = IncidentStatus.CLOSED_FALSE_POSITIVE
        elif reason == RollbackReason.SERVICE_DISRUPTION:
            state.status = IncidentStatus.INVESTIGATING
        elif reason == RollbackReason.RECOVERY_COMPLETE:
            state.status = IncidentStatus.RESOLVED

        state.analyst_approved = False
        state.analyst_feedback = f"Rollback toàn bộ ({reason.value}): {notes or 'Không có ghi chú'}"

        record_transition(
            state,
            node="hitl_rollback_all",
            to_status=state.status,
            message=f"Chuyên viên {analyst_id} hoàn tác hàng loạt {len(rolled_back_ids)} hành động ({reason.value}).",
            metadata={
                "rolled_back_action_ids": rolled_back_ids,
                "rollback_reason": reason.value,
                "analyst_id": analyst_id,
                "notes": notes,
            },
        )

        refresh_report_if_needed(
            state,
            report_regenerator=report_regenerator or self.report_regenerator,
        )
        return state


class HITLSessionStore:
    """In-memory and JSON file persistence store for HITL analyst sessions."""

    def __init__(self, hitl_manager: Optional[HITLManager] = None):
        self._sessions: Dict[str, IncidentState] = {}
        self.hitl_manager = hitl_manager or HITLManager()

    def save_session(
        self,
        state: IncidentState,
        file_path: Optional[Union[str, Path]] = None,
    ) -> str:
        """Save IncidentState in memory and optionally serialize to JSON on disk."""
        self._sessions[state.incident_id] = state

        if file_path is not None:
            path = Path(file_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(state.model_dump_json(indent=2), encoding="utf-8")
            return str(path)

        return state.incident_id

    def load_session(
        self,
        incident_id: Optional[str] = None,
        file_path: Optional[Union[str, Path]] = None,
    ) -> Optional[IncidentState]:
        """Load an IncidentState from disk JSON or in-memory session cache."""
        if file_path is not None:
            path = Path(file_path)
            if not path.exists():
                raise FileNotFoundError(f"Tệp phiên làm việc không tồn tại: {file_path}")
            state = IncidentState.model_validate_json(path.read_text(encoding="utf-8"))
            self._sessions[state.incident_id] = state
            return state

        return self._sessions.get(incident_id) if incident_id is not None else None

    def list_pending_sessions(self) -> List[str]:
        """List incident IDs that still have pending actions awaiting analyst review."""
        return [
            inc_id
            for inc_id, state in self._sessions.items()
            if not self.hitl_manager.is_approval_complete(state)
        ]


def submit_decision(
    state: IncidentState,
    decision: HITLDecision,
    *,
    manager: Optional[HITLManager] = None,
    user_role: Optional[str] = None,
) -> IncidentState:
    """Functional wrapper delegating to `HITLManager.submit_decision`."""
    mgr = manager or HITLManager()
    return mgr.submit_decision(state, decision, user_role=user_role)


def rollback_action(
    state: IncidentState,
    action_id: str,
    reason: RollbackReason,
    analyst_id: str = "soc_analyst_01",
    notes: Optional[str] = None,
    *,
    manager: Optional[HITLManager] = None,
    report_regenerator: Optional[Callable[[IncidentState], Any]] = None,
) -> IncidentState:
    """Functional wrapper delegating to `HITLManager.rollback_action`."""
    mgr = manager or HITLManager(report_regenerator=report_regenerator)
    return mgr.rollback_action(
        state=state,
        action_id=action_id,
        reason=reason,
        analyst_id=analyst_id,
        notes=notes,
        report_regenerator=report_regenerator,
    )


def execute_until_interrupt(
    orchestrator: Any,
    state: Union[IncidentState, Dict[str, Any]],
    max_steps: int = 25,
    start_node: Optional[str] = None,
) -> Tuple[bool, IncidentState]:
    """Run an orchestrator up to HITL interrupt via instance method or lazy pipeline runner."""
    if orchestrator is not None and hasattr(orchestrator, "execute_until_interrupt"):
        return orchestrator.execute_until_interrupt(state, max_steps=max_steps, start_node=start_node)
    runner = importlib.import_module("src.modules.pipeline.langgraph_runner")
    return runner.execute_until_interrupt(
        orchestrator, state, max_steps=max_steps, start_node=start_node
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
]
