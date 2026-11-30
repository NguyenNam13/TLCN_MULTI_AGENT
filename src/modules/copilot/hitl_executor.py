# -*- coding: utf-8 -*-
"""
src/modules/copilot/hitl_executor.py
Copilot HITL intent executor (APPROVE / REJECT / ROLLBACK) with fail-closed RBAC,
Protected OS Process Whitelist Guard, and presentation templates from `design/modules/copilot/`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from design.modules.copilot.hitl_executor import (
    format_approve_all_result,
    format_approve_single_result,
    format_copilot_rbac_denied,
    format_missing_action_id_warning,
    format_multiple_pending_prompt,
    format_no_pending_actions_message,
    format_reject_all_result,
    format_reject_single_result,
    format_rollback_all_result,
    format_rollback_single_result,
    format_whitelist_guard_denied,
)
from src.lib.rbac import (
    ROLE_SOC_MANAGER,
    build_rbac_denied_payload,
    enforce_hitl_rbac,
    extract_action_type_str,
    is_protected_process,
    normalize_role,
)
from src.lib.schemas import DecisionType, HITLDecision, RollbackReason
from src.lib.state import IncidentState
from src.modules.copilot.intent_and_context import (
    CopilotIntent,
    CopilotResponse,
    extract_action_id,
    is_inquiry_question,
)


def is_action_protected_process(act: Any) -> bool:
    """Return True if an action's target or process parameters reference a critical OS process."""
    if is_protected_process(getattr(act, "target", None)):
        return True
    params = getattr(act, "parameters", None)
    if isinstance(params, dict):
        for key in ("process_name", "process", "image", "executable"):
            val = params.get(key)
            if val and is_protected_process(str(val)):
                return True
    return False


def build_protected_process_denial(
    target_actions: List[Any],
    all_pending: List[Any],
    user_role: Optional[str],
) -> Dict[str, Any]:
    """Build standardized BSOD Whitelist Guard denial payload when targeting a protected OS process."""
    first_act = target_actions[0]
    blocked_ids = [a.action_id for a in target_actions if getattr(a, "action_id", None)]
    allowed_ids = [
        a.action_id
        for a in all_pending
        if getattr(a, "action_id", None) and a.action_id not in blocked_ids
    ]
    act_type_str = extract_action_type_str(first_act) or "KILL_PROCESS"
    target_name = getattr(first_act, "target", None)
    if not is_protected_process(target_name):
        params = getattr(first_act, "parameters", None) or {}
        if isinstance(params, dict):
            for key in ("process_name", "process", "image", "executable"):
                if is_protected_process(params.get(key)):
                    target_name = str(params.get(key))
                    break
    eff_role = normalize_role(user_role) if user_role is not None else None
    return build_rbac_denied_payload(
        action_type=act_type_str,
        target=target_name,
        blocked_action_ids=blocked_ids,
        allowed_action_ids=allowed_ids,
        user_role=eff_role,
        required_role=ROLE_SOC_MANAGER,
        is_protected=True,
    )


def _to_card_items(actions: List[Any]) -> List[Dict[str, str]]:
    return [
        {
            "action_id": str(getattr(a, "action_id", None) or "ACT-?"),
            "action_type": extract_action_type_str(a),
            "target": str(getattr(a, "target", "") or ""),
        }
        for a in actions
    ]


def _make_rbac_denied_response(
    intent: CopilotIntent,
    state: IncidentState,
    denial: Dict[str, Any],
    effective_role: Optional[str],
) -> CopilotResponse:
    reply_text = format_copilot_rbac_denied(
        user_role=effective_role or "",
        action_type=str(denial.get("action_type") or "APPROVE_ACTION"),
        blocked_ids=denial.get("blocked_action_ids") or (),
    )
    return CopilotResponse(
        intent=intent.value,
        response=reply_text,
        state=state,
        action_taken=denial,
    )


def _make_whitelist_denied_response(
    intent: CopilotIntent,
    state: IncidentState,
    denial: Dict[str, Any],
) -> CopilotResponse:
    blocked_ids = denial.get("blocked_action_ids") or []
    action_label = ", ".join(blocked_ids) if blocked_ids else "ACT-?"
    reply_text = format_whitelist_guard_denied(
        action_id=action_label,
        target=str(denial.get("target") or "Protected OS Process"),
    )
    return CopilotResponse(
        intent=intent.value,
        response=reply_text,
        state=state,
        action_taken=denial,
    )


def handle_approve_intent(
    user_message: str,
    state: IncidentState,
    hitl_manager: Any,
    analyst_id: str,
    effective_user_role: Optional[str],
) -> CopilotResponse:
    """Process APPROVE_ACTION intent with Protected Process Guard & RBAC enforcement."""
    intent = CopilotIntent.APPROVE_ACTION
    effective_role = None if effective_user_role is None else normalize_role(effective_user_role)
    is_tier1_restricted = (effective_user_role is not None) and (effective_role != ROLE_SOC_MANAGER)

    target_id = extract_action_id(user_message)
    is_all = any(k in user_message.lower() for k in ("tất cả", "all", "toàn bộ"))
    pending_actions = hitl_manager.get_pending_actions(state)
    can_auto_select = not is_inquiry_question(user_message)
    effective_id = target_id or (
        pending_actions[0].action_id if (len(pending_actions) == 1 and can_auto_select) else None
    )

    if is_all:
        protected_acts = [a for a in pending_actions if is_action_protected_process(a)]
        if protected_acts:
            denial = build_protected_process_denial(protected_acts, pending_actions, effective_user_role)
            return _make_whitelist_denied_response(intent, state, denial)

        if is_tier1_restricted:
            rbac_res = enforce_hitl_rbac(
                effective_user_role,
                action_type="APPROVE_ALL",
                actions=pending_actions,
                allow_unset_role=False,
            )
            if not rbac_res["allowed"]:
                denial = rbac_res
            else:
                denial = build_rbac_denied_payload(
                    action_type="APPROVE_ALL",
                    target=pending_actions[0].target if pending_actions else None,
                    blocked_action_ids=[a.action_id for a in pending_actions if a.action_id],
                    allowed_action_ids=[],
                    user_role=effective_role,
                    required_role=ROLE_SOC_MANAGER,
                )
            return _make_rbac_denied_response(intent, state, denial, effective_role)

        updated_state = hitl_manager.approve_all(
            state,
            analyst_id=analyst_id,
            notes=f"Trợ lý SOC: {user_message}",
        )
        approved_ids = [a.action_id for a in pending_actions]
        reply_text = format_approve_all_result(_to_card_items(pending_actions))
        reply_text += f"\n\nSự cố hiện đã chuyển sang trạng thái: **`{updated_state.status.value}`**."
        action_info = {
            "type": "APPROVE_ALL",
            "action_type": "APPROVE_ALL",
            "target": ", ".join(a.target for a in pending_actions) if pending_actions else "System",
            "action_ids": approved_ids,
            "status": "APPROVED",
            "blocked": False,
            "rbac_denied": False,
            "message": f"Đã phê duyệt toàn bộ {len(approved_ids)} hành động.",
        }
        return CopilotResponse(
            intent=intent.value,
            response=reply_text,
            state=updated_state,
            action_taken=action_info,
        )

    if effective_id:
        target_action = next(
            (a for a in state.recommended_actions if a.action_id == effective_id),
            None,
        )
        if target_action is not None and is_action_protected_process(target_action):
            denial = build_protected_process_denial([target_action], pending_actions, effective_user_role)
            return _make_whitelist_denied_response(intent, state, denial)

        if is_tier1_restricted:
            if target_action is not None:
                rbac_res = enforce_hitl_rbac(
                    effective_user_role,
                    action_type=target_action,
                    target=target_action.target,
                    action_ids=[effective_id],
                    allow_unset_role=False,
                )
                if not rbac_res["allowed"]:
                    denial = rbac_res
                else:
                    act_type_str = extract_action_type_str(target_action) or "APPROVE_ACTION"
                    denial = build_rbac_denied_payload(
                        action_type=act_type_str,
                        target=target_action.target,
                        blocked_action_ids=[effective_id],
                        allowed_action_ids=[],
                        user_role=effective_role,
                        required_role=ROLE_SOC_MANAGER,
                    )
            else:
                denial = build_rbac_denied_payload(
                    action_type="APPROVE_ACTION",
                    target=None,
                    blocked_action_ids=[effective_id],
                    allowed_action_ids=[],
                    user_role=effective_role,
                    required_role=ROLE_SOC_MANAGER,
                )
            return _make_rbac_denied_response(intent, state, denial, effective_role)

        decision = HITLDecision(
            decision_type=DecisionType.APPROVE,
            action_id=effective_id,
            analyst_id=analyst_id,
            feedback_notes=f"Trợ lý SOC phê duyệt: {user_message}",
        )
        try:
            updated_state = hitl_manager.submit_decision(state, decision)
            act_type_str = extract_action_type_str(target_action) if target_action else "APPROVE"
            act_target = target_action.target if target_action else "System"
            remaining = len(hitl_manager.get_pending_actions(updated_state))
            reply_text = format_approve_single_result(
                action_id=effective_id,
                action_type=act_type_str,
                target=act_target,
                execution_note=f"Đã lưu State Transition History. Hành động còn chờ: {remaining}.",
            )
            action_info = {
                "type": "APPROVE",
                "action_id": effective_id,
                "action_type": act_type_str,
                "target": act_target,
                "status": "APPROVED",
                "blocked": False,
                "rbac_denied": False,
                "message": f"Đã phê duyệt hành động {effective_id}.",
            }
            return CopilotResponse(
                intent=intent.value,
                response=reply_text,
                state=updated_state,
                action_taken=action_info,
            )
        except ValueError as err:
            return CopilotResponse(
                intent=intent.value,
                response=f"{format_missing_action_id_warning(effective_id)} ({err})",
                state=state,
                action_taken={"error": str(err), "blocked": True},
            )

    if is_tier1_restricted:
        denial = build_rbac_denied_payload(
            action_type="APPROVE_ACTION",
            target=pending_actions[0].target if pending_actions else None,
            blocked_action_ids=[a.action_id for a in pending_actions if a.action_id],
            allowed_action_ids=[],
            user_role=effective_role,
            required_role=ROLE_SOC_MANAGER,
        )
        return _make_rbac_denied_response(intent, state, denial, effective_role)

    if len(pending_actions) > 1:
        return CopilotResponse(
            intent=intent.value,
            response=format_multiple_pending_prompt(_to_card_items(pending_actions)),
            state=state,
            action_taken={"warning": "Multiple actions pending, explicit target required"},
        )

    return CopilotResponse(
        intent=intent.value,
        response=format_no_pending_actions_message("approve"),
        state=state,
    )


def handle_reject_intent(
    user_message: str,
    state: IncidentState,
    hitl_manager: Any,
    analyst_id: str,
    effective_user_role: Optional[str],
) -> CopilotResponse:
    """Process REJECT_ACTION intent with RBAC enforcement."""
    intent = CopilotIntent.REJECT_ACTION
    effective_role = None if effective_user_role is None else normalize_role(effective_user_role)
    is_tier1_restricted = (effective_user_role is not None) and (effective_role != ROLE_SOC_MANAGER)

    target_id = extract_action_id(user_message)
    is_all = any(k in user_message.lower() for k in ("tất cả", "all", "toàn bộ"))
    pending_actions = hitl_manager.get_pending_actions(state)

    if is_tier1_restricted:
        target_action = (
            next((a for a in state.recommended_actions if a.action_id == target_id), None)
            if target_id
            else None
        )
        blocked_ids = (
            [a.action_id for a in pending_actions if a.action_id]
            if is_all
            else ([target_id] if target_id else [])
        )
        act_target = target_action.target if target_action else (
            pending_actions[0].target if (is_all and pending_actions) else None
        )
        _ = enforce_hitl_rbac(
            effective_user_role,
            action_type="REJECT_ACTION",
            target=act_target,
            action_ids=blocked_ids,
            allow_unset_role=False,
        )
        denial = build_rbac_denied_payload(
            action_type="REJECT_ACTION",
            target=act_target,
            blocked_action_ids=blocked_ids,
            allowed_action_ids=[],
            user_role=effective_role,
            required_role=ROLE_SOC_MANAGER,
        )
        return _make_rbac_denied_response(intent, state, denial, effective_role)

    if is_all:
        updated_state = hitl_manager.reject_all(
            state,
            analyst_id=analyst_id,
            notes=f"Trợ lý SOC từ chối: {user_message}",
        )
        rejected_ids = [a.action_id for a in pending_actions]
        reply_text = format_reject_all_result(_to_card_items(pending_actions), reason=user_message)
        reply_text += f"\n\nSự cố duy trì trạng thái: **`{updated_state.status.value}`** để tiếp tục điều tra."
        action_info = {
            "type": "REJECT_ALL",
            "action_type": "REJECT_ALL",
            "target": ", ".join(a.target for a in pending_actions) if pending_actions else "System",
            "action_ids": rejected_ids,
            "status": "REJECTED",
            "blocked": False,
            "rbac_denied": False,
            "message": f"Đã từ chối toàn bộ {len(rejected_ids)} hành động.",
        }
        return CopilotResponse(
            intent=intent.value,
            response=reply_text,
            state=updated_state,
            action_taken=action_info,
        )

    if target_id:
        target_action = next(
            (a for a in state.recommended_actions if a.action_id == target_id),
            None,
        )
        decision = HITLDecision(
            decision_type=DecisionType.REJECT,
            action_id=target_id,
            analyst_id=analyst_id,
            feedback_notes=f"Trợ lý SOC từ chối: {user_message}",
        )
        try:
            updated_state = hitl_manager.submit_decision(state, decision)
            act_type_str = extract_action_type_str(target_action) if target_action else "REJECT"
            act_target = target_action.target if target_action else "System"
            reply_text = format_reject_single_result(
                action_id=target_id,
                action_type=act_type_str,
                target=act_target,
                reason=user_message,
            )
            action_info = {
                "type": "REJECT",
                "action_id": target_id,
                "action_type": act_type_str,
                "target": act_target,
                "status": "REJECTED",
                "blocked": False,
                "rbac_denied": False,
                "message": f"Đã từ chối hành động {target_id}.",
            }
            return CopilotResponse(
                intent=intent.value,
                response=reply_text,
                state=updated_state,
                action_taken=action_info,
            )
        except ValueError as err:
            return CopilotResponse(
                intent=intent.value,
                response=f"{format_missing_action_id_warning(target_id)} ({err})",
                state=state,
                action_taken={"error": str(err), "blocked": True},
            )

    if pending_actions:
        return CopilotResponse(
            intent=intent.value,
            response=format_multiple_pending_prompt(_to_card_items(pending_actions)),
            state=state,
        )
    return CopilotResponse(
        intent=intent.value,
        response=format_no_pending_actions_message("reject"),
        state=state,
    )


def handle_rollback_intent(
    user_message: str,
    state: IncidentState,
    hitl_manager: Any,
    analyst_id: str,
    effective_user_role: Optional[str],
) -> CopilotResponse:
    """Process ROLLBACK_ACTION intent with RBAC enforcement and RollbackReason inference."""
    intent = CopilotIntent.ROLLBACK_ACTION
    effective_role = None if effective_user_role is None else normalize_role(effective_user_role)
    is_tier1_restricted = (effective_user_role is not None) and (effective_role != ROLE_SOC_MANAGER)

    target_id = extract_action_id(user_message)
    is_all = any(k in user_message.lower() for k in ("tất cả", "all", "toàn bộ"))

    if is_tier1_restricted:
        target_action = (
            next((a for a in state.recommended_actions if a.action_id == target_id), None)
            if target_id
            else None
        )
        approved_ids = [
            a.action_id for a in state.recommended_actions if a.is_approved is True and a.action_id
        ]
        blocked_ids = approved_ids if is_all else ([target_id] if target_id else approved_ids)
        act_target = target_action.target if target_action else None
        _ = enforce_hitl_rbac(
            effective_user_role,
            action_type="ROLLBACK_ACTION",
            target=act_target,
            action_ids=blocked_ids,
            allow_unset_role=False,
        )
        denial = build_rbac_denied_payload(
            action_type="ROLLBACK_ACTION",
            target=act_target,
            blocked_action_ids=blocked_ids,
            allowed_action_ids=[],
            user_role=effective_role,
            required_role=ROLE_SOC_MANAGER,
        )
        return _make_rbac_denied_response(intent, state, denial, effective_role)

    msg_lower = user_message.lower()
    if any(k in msg_lower for k in ("false positive", "dương tính giả", "báo động giả")):
        rb_reason = RollbackReason.FALSE_POSITIVE
    elif any(k in msg_lower for k in ("recovery", "khôi phục hoàn tất", "resolved")):
        rb_reason = RollbackReason.RECOVERY_COMPLETE
    else:
        rb_reason = RollbackReason.SERVICE_DISRUPTION

    if is_all:
        approved_before = [a for a in state.recommended_actions if a.is_approved is True]
        try:
            updated_state = hitl_manager.rollback_all(
                state,
                reason=rb_reason,
                analyst_id=analyst_id,
                notes=f"Trợ lý SOC hoàn tác: {user_message}",
            )
            rolled_items = _to_card_items(
                [
                    a for a in updated_state.recommended_actions
                    if (a.parameters or {}).get("rollback_executed")
                ]
                or approved_before
            )
            reply_text = format_rollback_all_result(rolled_items)
            reply_text += f"\n- Lý do: `{rb_reason.value}` | Trạng thái: **`{updated_state.status.value}`**"
            return CopilotResponse(
                intent=intent.value,
                response=reply_text,
                state=updated_state,
                action_taken={
                    "type": "ROLLBACK_ALL",
                    "action_type": "ROLLBACK_ALL",
                    "reason": rb_reason.value,
                    "status": "ROLLED_BACK",
                    "blocked": False,
                    "rbac_denied": False,
                    "message": f"Đã hoàn tác toàn bộ hành động ({rb_reason.value}).",
                },
            )
        except ValueError as err:
            return CopilotResponse(
                intent=intent.value,
                response=f"⚠️ Không thể hoàn tác toàn bộ: {err}",
                state=state,
                action_taken={"error": str(err), "blocked": True},
            )

    approved_acts = [a for a in state.recommended_actions if a.is_approved is True]
    effective_rb_id = target_id or (approved_acts[0].action_id if len(approved_acts) == 1 else None)
    if effective_rb_id:
        target_act = next(
            (a for a in state.recommended_actions if a.action_id == effective_rb_id),
            None,
        )
        try:
            updated_state = hitl_manager.rollback_action(
                state,
                action_id=effective_rb_id,
                reason=rb_reason,
                analyst_id=analyst_id,
                notes=f"Trợ lý SOC hoàn tác: {user_message}",
            )
            act_type_str = extract_action_type_str(target_act) if target_act else "ROLLBACK_ACTION"
            act_target = target_act.target if target_act else "System"
            reply_text = format_rollback_single_result(effective_rb_id, act_type_str, act_target)
            reply_text += f"\n- Lý do: `{rb_reason.value}` | Trạng thái: **`{updated_state.status.value}`**"
            return CopilotResponse(
                intent=intent.value,
                response=reply_text,
                state=updated_state,
                action_taken={
                    "type": "ROLLBACK",
                    "action_id": effective_rb_id,
                    "action_type": "ROLLBACK_ACTION",
                    "reason": rb_reason.value,
                    "status": "ROLLED_BACK",
                    "blocked": False,
                    "rbac_denied": False,
                    "message": f"Đã hoàn tác hành động {effective_rb_id}.",
                },
            )
        except ValueError as err:
            return CopilotResponse(
                intent=intent.value,
                response=f"⚠️ Lỗi hoàn tác hành động `{effective_rb_id}`: {err}",
                state=state,
                action_taken={"error": str(err), "blocked": True},
            )

    return CopilotResponse(
        intent=intent.value,
        response=format_no_pending_actions_message("rollback"),
        state=state,
    )


def execute_hitl_intent(
    intent: CopilotIntent,
    user_message: str,
    state: IncidentState,
    hitl_manager: Any,
    analyst_id: str,
    effective_user_role: Optional[str],
) -> Optional[CopilotResponse]:
    """Dispatch APPROVE_ACTION, REJECT_ACTION, or ROLLBACK_ACTION intents if applicable."""
    if intent == CopilotIntent.APPROVE_ACTION:
        return handle_approve_intent(
            user_message, state, hitl_manager, analyst_id, effective_user_role
        )
    if intent == CopilotIntent.REJECT_ACTION:
        return handle_reject_intent(
            user_message, state, hitl_manager, analyst_id, effective_user_role
        )
    if intent == CopilotIntent.ROLLBACK_ACTION:
        return handle_rollback_intent(
            user_message, state, hitl_manager, analyst_id, effective_user_role
        )
    return None


__all__ = [
    "is_action_protected_process",
    "build_protected_process_denial",
    "handle_approve_intent",
    "handle_reject_intent",
    "handle_rollback_intent",
    "execute_hitl_intent",
]
