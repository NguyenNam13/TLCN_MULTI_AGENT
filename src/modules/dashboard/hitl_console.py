# -*- coding: utf-8 -*-
"""Interactive HITL approval console, RBAC/Whitelist Guard enforcement, and Feedback Loop."""

import importlib
import inspect
from typing import Any, Callable, Dict, Optional

import streamlit as st

from design.logic.dashboard_flow import LAYOUT_RATIOS
from design.modules.dashboard.hitl_console import (
    HITL_RBAC_GUIDE_MD,
    ROLLBACK_ALL_REASON_OPTIONS,
    ROLLBACK_SINGLE_REASON_OPTIONS,
    get_action_icon_map,
    get_hitl_status_badge,
    render_hitl_role_banner_html,
    render_response_strategy_callout_html,
)
from design.tokens.status_labels import (
    RBAC_BATCH_LOCK_WARNING,
    RBAC_HIGH_RISK_WARNING,
    WHITELIST_GUARD_BATCH_WARNING,
)
from src.lib.rbac import (
    ROLE_SOC_ANALYST,
    ROLE_SOC_MANAGER,
    can_user_approve_action,
    enforce_hitl_rbac,
    extract_action_type_str,
    is_critical_system_process,
    is_protected_process,
    normalize_role,
)
from src.lib.scenario_loader import persist_incident_state
from src.lib.schemas import ActionType, IncidentStatus, RollbackReason
from src.lib.state import IncidentState


def _resolve_hitl_manager(manager: Any = None) -> Any:
    """Resolve an injected `HITLManager` or lazily instantiate the default HITLManager."""
    if manager is not None:
        return manager
    for mod_name in ("src.modules.hitl.hitl_manager", "src.core.hitl_manager"):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "HITLManager", None)
            if cls is not None:
                return cls()
        except ImportError:
            continue
    raise ImportError("HITLManager không khả dụng trong src.modules.hitl hoặc src.core.hitl_manager")


def _invoke_resume_from_interrupt(
    orch: Any,
    state: IncidentState,
    allow_feedback_loop: bool = True,
) -> IncidentState:
    """Invoke `orch.resume_from_interrupt` safely with or without `allow_feedback_loop`."""
    kwargs: Dict[str, Any] = {"state": state}
    try:
        sig = inspect.signature(orch.resume_from_interrupt)
        if "allow_feedback_loop" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            kwargs["allow_feedback_loop"] = allow_feedback_loop
    except (TypeError, ValueError):
        pass
    return orch.resume_from_interrupt(**kwargs)


def apply_hitl_action_decision(
    state: IncidentState,
    action_idx: int,
    decision: str,
    edited_target: Optional[str] = None,
    edited_priority: Optional[int] = None,
    edited_description: Optional[str] = None,
    user_role: Optional[str] = None,
) -> IncidentState:
    """Apply APPROVE / REJECT / EDIT / RESET to one action respecting RBAC and Protected Process Guard."""
    if not state.recommended_actions or action_idx < 0 or action_idx >= len(state.recommended_actions):
        return state

    action = state.recommended_actions[action_idx]

    if edited_target:
        action.target = edited_target.strip()
    if edited_priority is not None and 1 <= edited_priority <= 5:
        action.priority = edited_priority
    if edited_description:
        action.description = edited_description.strip()

    decision_norm = decision.upper()
    if decision_norm == "APPROVE":
        is_protected_kill = (
            extract_action_type_str(action) == "KILL_PROCESS"
            and is_protected_process(action.target)
        )
        if is_protected_kill:
            action.is_approved = None
        elif user_role is not None and not can_user_approve_action(user_role, action):
            action.is_approved = None
        else:
            action.is_approved = True
    elif decision_norm == "REJECT":
        action.is_approved = False
    elif decision_norm == "RESET":
        action.is_approved = None

    return state


def render_response_strategy_callout(state: Optional[IncidentState]) -> Optional[str]:
    """Render the XSS-escaped Response Strategy callout (`data-testid='response_strategy_callout'`)."""
    summary = getattr(state, "response_strategy_summary", None) if state is not None else None
    callout_html = render_response_strategy_callout_html(summary)
    if not callout_html:
        return None
    try:
        st.markdown(callout_html, unsafe_allow_html=True)
    except Exception:
        pass
    return callout_html


def render_hitl_action_cards(
    state: Optional[IncidentState],
    manager: Any = None,
    user_role: Optional[str] = None,
) -> None:
    """Render batch and per-action HITL approval cards with RBAC, Whitelist Guard, and Rollback."""
    st.subheader("Trung tâm Phê duyệt Chuyên viên (Interactive HITL Console)")

    render_response_strategy_callout(state)

    if not state or not state.recommended_actions:
        st.info("Chưa có hành động phản ứng nào được đề xuất (Response Agent chưa chạy).")
        return

    if user_role is None:
        try:
            user_role = st.session_state.get("user_role", ROLE_SOC_ANALYST)
        except Exception:
            user_role = ROLE_SOC_ANALYST

    is_manager = normalize_role(user_role) == ROLE_SOC_MANAGER
    st.markdown(render_hitl_role_banner_html(user_role=user_role, is_manager=is_manager), unsafe_allow_html=True)
    st.markdown(HITL_RBAC_GUIDE_MD)

    for idx, act in enumerate(state.recommended_actions):
        if act.action_id is None:
            act.action_id = f"ACT-{idx + 1:03d}"

    hitl_mgr = _resolve_hitl_manager(manager)

    rbac_batch = enforce_hitl_rbac(
        user_role,
        action_type="APPROVE_ALL",
        actions=state.recommended_actions,
    )
    has_protected_kill = any(
        extract_action_type_str(a) == "KILL_PROCESS" and is_protected_process(a.target)
        for a in state.recommended_actions
    )
    can_approve_all = bool(rbac_batch.get("allowed", False)) and not has_protected_kill

    col_btn1, col_btn2, col_btn3 = st.columns(LAYOUT_RATIOS.get("hitl_batch", [1, 1, 1.5]))
    with col_btn1:
        if has_protected_kill:
            tooltip_all = WHITELIST_GUARD_BATCH_WARNING
        elif can_approve_all:
            tooltip_all = "Phê duyệt tất cả các hành động phản ứng"
        else:
            tooltip_all = RBAC_BATCH_LOCK_WARNING
        if st.button("Phê duyệt Tất cả", use_container_width=True, disabled=not can_approve_all, help=tooltip_all):
            for act in state.recommended_actions:
                act.is_approved = True
            state.analyst_approved = True
            state.analyst_feedback = f"Phê duyệt đồng loạt tất cả các hành động bởi {user_role}"
            st.success("Đã phê duyệt tất cả các hành động phản ứng!")
            st.rerun()

    with col_btn2:
        if st.button("Từ chối Tất cả", use_container_width=True):
            for act in state.recommended_actions:
                act.is_approved = False
            state.analyst_approved = False
            state.analyst_feedback = f"Từ chối toàn bộ kế hoạch hành động bởi {user_role}"
            st.warning("Đã từ chối tất cả các hành động phản ứng!")
            st.rerun()

    with col_btn3:
        has_approved_reversible = any(
            a.is_approved is True
            and a.action_type != ActionType.KILL_PROCESS
            and a.script_bundle is not None
            and a.script_bundle.rollback_script is not None
            for a in state.recommended_actions
        )
        if has_approved_reversible:
            with st.popover("Thu hồi / Hủy Đề xuất (Revoke All Advisory)", use_container_width=True):
                st.markdown("**Chọn lý do thu hồi toàn bộ đề xuất:**")
                reason_all_str = st.selectbox(
                    "Lý do",
                    options=ROLLBACK_ALL_REASON_OPTIONS,
                    key="rb_reason_all_select",
                )
                rb_all_notes = st.text_input("Ghi chú thu hồi toàn bộ", key="rb_all_notes")
                if st.button("Xác nhận Thu hồi Toàn bộ Đề xuất", key="btn_confirm_rb_all", type="primary", use_container_width=True):
                    parsed_reason = RollbackReason.FALSE_POSITIVE
                    if "SERVICE_DISRUPTION" in reason_all_str:
                        parsed_reason = RollbackReason.SERVICE_DISRUPTION
                    elif "RECOVERY_COMPLETE" in reason_all_str:
                        parsed_reason = RollbackReason.RECOVERY_COMPLETE
                    try:
                        hitl_mgr.rollback_all(state, reason=parsed_reason, notes=rb_all_notes)
                        st.success("Đã thu hồi toàn bộ các đề xuất khuyến nghị!")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Lỗi thu hồi đề xuất: {exc}")

    if not can_approve_all:
        st.caption("*Nút 'Phê duyệt Tất cả' bị khóa do danh sách có hành động rủi ro cao cần quyền SOC Manager.*")

    st.divider()

    action_icons = get_action_icon_map()
    for idx, act in enumerate(state.recommended_actions):
        act_name = extract_action_type_str(act)
        icon = action_icons.get(act_name, "[ACTION]")
        is_rolled_back = bool(act.parameters and act.parameters.get("rollback_executed"))
        status_badge = get_hitl_status_badge(is_rolled_back, act.is_approved)

        with st.expander(
            f"{icon} Hành động #{idx + 1}: {act_name} | Target: {act.target} - [{status_badge}]",
            expanded=(act.is_approved is None),
        ):
            st.markdown(f"**Mã hành động (ID):** `{act.action_id}` | **Mô tả:** {act.description}")

            if is_critical_system_process(act.target):
                st.warning(
                    f"**Process Whitelist Guard:** Cảnh báo: Mục tiêu `{act.target}` là tiến trình hệ thống quan trọng "
                    "(như svchost.exe, lsass.exe, explorer.exe). "
                    "Can thiệp hoặc diệt tiến trình này có thể gây mất ổn định hoặc sập hệ điều hành (BSOD / System Crash)!"
                )

            can_approve = can_user_approve_action(user_role, act)
            if not can_approve:
                st.warning(RBAC_HIGH_RISK_WARNING)

            if is_rolled_back:
                rb_reason = act.parameters.get("rollback_reason", "Chưa rõ")
                rb_by = act.parameters.get("rollback_by", "SOC Analyst")
                rb_at = act.parameters.get("rollback_at", "")
                st.info(f"ℹ️ **Trạng thái Hoàn tác:** Đã hoàn tác bởi `{rb_by}`. Lý do: `{rb_reason}` ({rb_at})")

            col_edit1, col_edit2 = st.columns(LAYOUT_RATIOS.get("hitl_edit", [2, 1]))
            with col_edit1:
                new_target = st.text_input(
                    "Mục tiêu (Target IP / Host / PID)",
                    value=act.target,
                    key=f"hitl_target_{idx}",
                )
            with col_edit2:
                new_prio = st.number_input(
                    "Mức ưu tiên (Priority 1-5)",
                    min_value=1,
                    max_value=5,
                    value=int(act.priority),
                    key=f"hitl_prio_{idx}",
                )

            new_desc = st.text_input(
                "Ghi chú / Mô tả cập nhật",
                value=act.description,
                key=f"hitl_desc_{idx}",
            )

            if new_target != act.target and is_critical_system_process(new_target):
                st.warning(
                    f"🛡️ **Process Whitelist Guard:** Cảnh báo: Mục tiêu mới `{new_target}` là tiến trình hệ thống quan trọng!"
                )

            col_a, col_b, col_c = st.columns(LAYOUT_RATIOS.get("hitl_actions", [1, 1, 1]))
            with col_a:
                is_protected_kill = act_name == "KILL_PROCESS" and is_protected_process(new_target)
                btn_disabled = (not can_approve) or is_protected_kill
                if is_protected_kill:
                    btn_tooltip = "🛡️ Process Whitelist Guard: Chặn duyệt KILL_PROCESS trên tiến trình hệ thống trọng yếu!"
                elif not can_approve:
                    btn_tooltip = RBAC_HIGH_RISK_WARNING
                else:
                    btn_tooltip = f"Phê duyệt hành động #{idx + 1}"
                if st.button(
                    f"Duyệt #{idx + 1}",
                    key=f"btn_approve_{idx}",
                    use_container_width=True,
                    disabled=btn_disabled,
                    help=btn_tooltip,
                ):
                    apply_hitl_action_decision(
                        state=state,
                        action_idx=idx,
                        decision="APPROVE",
                        edited_target=new_target,
                        edited_priority=int(new_prio),
                        edited_description=new_desc,
                        user_role=user_role,
                    )
                    st.success(f"Đã duyệt hành động #{idx + 1}")
                    st.rerun()

            with col_b:
                if st.button(f"Từ chối #{idx + 1}", key=f"btn_reject_{idx}", use_container_width=True):
                    apply_hitl_action_decision(
                        state=state,
                        action_idx=idx,
                        decision="REJECT",
                        edited_target=new_target,
                        edited_priority=int(new_prio),
                        edited_description=new_desc,
                        user_role=user_role,
                    )
                    st.warning(f"Đã từ chối hành động #{idx + 1}")
                    st.rerun()

            with col_c:
                if st.button(f"Cập nhật #{idx + 1}", key=f"btn_save_{idx}", use_container_width=True):
                    apply_hitl_action_decision(
                        state=state,
                        action_idx=idx,
                        decision="EDIT",
                        edited_target=new_target,
                        edited_priority=int(new_prio),
                        edited_description=new_desc,
                        user_role=user_role,
                    )
                    st.info(f"Đã lưu tham số điều chỉnh cho hành động #{idx + 1}")
                    st.rerun()

            if act.is_approved is True and not is_rolled_back:
                st.markdown("---")
                if (
                    act.action_type == ActionType.KILL_PROCESS
                    or not act.script_bundle
                    or not act.script_bundle.rollback_script
                ):
                    st.warning(
                        "⚠️ **Không thể hoàn tác:** Hành động này mang tính phá hủy/không khả nghịch "
                        "(KILL_PROCESS) hoặc không có kịch bản đảo ngược."
                    )
                else:
                    with st.expander(f"🔄 Thu hồi / Hủy Đề xuất #{idx + 1} (Kèm lệnh Rollback tham khảo)"):
                        rollback_cmd = (
                            act.script_bundle.rollback_script
                            if act.script_bundle and act.script_bundle.rollback_script
                            else "N/A"
                        )
                        st.caption(f"**Lệnh hoàn tác tham khảo cho SOC (nếu đã triển khai thủ công):** `{rollback_cmd}`")
                        col_rb1, col_rb2 = st.columns(LAYOUT_RATIOS.get("hitl_rollback", [1, 2]))
                        with col_rb1:
                            reason_choice = st.selectbox(
                                "Lý do thu hồi",
                                options=ROLLBACK_SINGLE_REASON_OPTIONS,
                                key=f"rb_reason_choice_{idx}",
                            )
                        with col_rb2:
                            rb_note = st.text_input(
                                "Ghi chú thu hồi",
                                placeholder="Nhập lý do chi tiết hoặc mã phiếu yêu cầu...",
                                key=f"rb_note_{idx}",
                            )

                        if st.button(f"🚨 Xác nhận Thu hồi Đề xuất #{idx + 1}", key=f"btn_do_rb_{idx}", type="primary"):
                            try:
                                hitl_mgr.rollback_action(
                                    state=state,
                                    action_id=act.action_id,
                                    reason=RollbackReason(reason_choice),
                                    notes=rb_note,
                                )
                                st.success(f"Đã thu hồi đề xuất #{idx + 1}!")
                                st.rerun()
                            except Exception as exc:
                                st.error(f"Lỗi khi thu hồi đề xuất: {exc}")


def render_ir_hitl_tab(
    state: IncidentState,
    orchestrator: Any = None,
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
    resume_after_hitl_fn: Optional[Callable[..., IncidentState]] = None,
    resume_from_interrupt_fn: Optional[Callable[..., IncidentState]] = None,
) -> None:
    """Render the IR HITL tab: action cards, execute approved plan, and AI feedback loop."""
    current_user_role = st.session_state.get("user_role", ROLE_SOC_ANALYST)
    render_hitl_action_cards(state, user_role=current_user_role)
    st.divider()

    persist_cb = persist_fn or persist_incident_state
    col_act1, col_act2 = st.columns(LAYOUT_RATIOS.get("hitl_execute", [1, 1.4]))

    with col_act1:
        if st.button(
            "Xác nhận Gói Khuyến nghị (SOC Handoff) & Xuất Báo cáo",
            type="primary",
            use_container_width=True,
            help="Xác nhận gói khuyến nghị Advisory-Only (SOC Handoff) và chuyển tiếp sang Reporting Agent",
        ):
            with st.spinner("Đang đóng gói khuyến nghị SOC Handoff và sinh báo cáo sự cố..."):
                orch = orchestrator if orchestrator is not None else st.session_state.get("orchestrator")
                state.analyst_approved = any(a.is_approved is True for a in state.recommended_actions)
                state.analyst_feedback = (
                    f"Gói khuyến nghị được thẩm định trên giao diện Web HITL bởi {current_user_role} (Chờ đội SOC triển khai thủ công)"
                )
                if callable(resume_after_hitl_fn):
                    final_state = resume_after_hitl_fn(
                        state=state,
                        analyst_approved=state.analyst_approved,
                        analyst_feedback=state.analyst_feedback,
                    )
                else:
                    final_state = orch.resume_after_hitl(
                        state=state,
                        analyst_approved=state.analyst_approved,
                        analyst_feedback=state.analyst_feedback,
                    )
                st.session_state.incident_state = final_state
                st.session_state.current_node = None
                persist_cb(final_state)
                st.success("Đã xác nhận Gói Khuyến nghị (SOC Handoff) và xuất bản Báo cáo Điều tra Toàn diện!")
                st.rerun()

    with col_act2:
        feedback_loop_note = st.text_input(
            "Ghi chú yêu cầu AI điều chỉnh / tái điều tra:",
            placeholder="Ví dụ: Không cô lập Domain Controller, phân tích lại nguyên nhân gốc...",
            key="hitl_feedback_loop_note",
        )
        if st.button(
            "Yêu cầu AI Lập lại Kế hoạch / Tái điều tra",
            use_container_width=True,
            key="btn_hitl_feedback_loop",
            help="Từ chối phương án hiện tại và kích hoạt Feedback Loop quay lui trong StateGraph",
        ):
            with st.spinner("Đang gửi phản hồi chuyên viên để AI lập lại kế hoạch / tái điều tra..."):
                orch = orchestrator if orchestrator is not None else st.session_state.get("orchestrator")
                state.analyst_approved = False
                state.analyst_feedback = (
                    (feedback_loop_note or "").strip()
                    or f"Chuyên viên ({current_user_role}) yêu cầu AI lập lại kế hoạch / tái điều tra"
                )
                if callable(resume_from_interrupt_fn):
                    final_state = resume_from_interrupt_fn(orch, state, allow_feedback_loop=True)
                else:
                    final_state = _invoke_resume_from_interrupt(orch, state, allow_feedback_loop=True)
                st.session_state.incident_state = final_state
                persist_cb(final_state)
                if final_state.status == IncidentStatus.AWAITING_APPROVAL:
                    st.session_state.current_node = "hitl_approval"
                    st.info(
                        f"🔁 AI đã lập lại kế hoạch phản ứng mới (Lần quay lui #{getattr(final_state, 'reanalysis_count', 0)}). "
                        "Vui lòng thẩm định các hành động mới bên trên."
                    )
                else:
                    st.session_state.current_node = None
                    st.success("Đã hoàn tất chu trình điều tra sau phản hồi chuyên viên!")
                st.rerun()


def render_hitl_console_view(
    state: IncidentState,
    orchestrator: Any = None,
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
    resume_after_hitl_fn: Optional[Callable[..., IncidentState]] = None,
    resume_from_interrupt_fn: Optional[Callable[..., IncidentState]] = None,
) -> None:
    """View wrapper rendering the interactive HITL approval & execution console."""
    render_ir_hitl_tab(
        state=state,
        orchestrator=orchestrator,
        persist_fn=persist_fn,
        resume_after_hitl_fn=resume_after_hitl_fn,
        resume_from_interrupt_fn=resume_from_interrupt_fn,
    )


__all__ = [
    "apply_hitl_action_decision",
    "render_response_strategy_callout",
    "render_hitl_action_cards",
    "render_ir_hitl_tab",
    "render_hitl_console_view",
]
