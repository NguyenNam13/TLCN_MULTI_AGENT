"""Copilot HITL RBAC, Whitelist Guard, and approval/rejection/rollback response cards."""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def format_copilot_rbac_denied(
    user_role: str,
    action_type: str,
    blocked_ids: Sequence[str] = (),
) -> str:
    """Format the RBAC_DENIED card returned by Copilot when a lower role tries high-risk actions."""
    ids_line = f"\n- **Hành động bị khóa:** {', '.join(blocked_ids)}" if blocked_ids else ""
    return (
        f"⛔ **RBAC_DENIED (Từ chối phân quyền)**\n"
        f"- **Vai trò hiện tại:** `{user_role}`\n"
        f"- **Thao tác yêu cầu:** `{action_type}`\n"
        f"- **Quy định:** Chỉ **SOC Manager (Incident Commander)** mới được phép phê duyệt/thực thi "
        f"các hành động rủi ro cao (`ISOLATE_HOST`, `KILL_PROCESS`).{ids_line}"
    )


def format_whitelist_guard_denied(action_id: str, target: str) -> str:
    """Format the WHITELIST GUARD DENIED card blocking Copilot from killing protected processes."""
    return (
        f"🛡️ **WHITELIST GUARD DENIED**\n"
        f"- **Mã hành động:** `{action_id}`\n"
        f"- **Tiến trình mục tiêu:** `{target}`\n"
        f"- **Lý do:** Tiến trình này thuộc danh sách bảo vệ hệ thống trọng yếu (Protected Process Whitelist). "
        f"Không cho phép thực thi lệnh dừng tiến trình qua Copilot."
    )


def format_approve_single_result(
    action_id: str,
    action_type: str,
    target: str,
    execution_note: str = "",
) -> str:
    """Format the Copilot confirmation after approving a single HITL action."""
    msg = (
        f"✅ Đã phê duyệt thành công hành động `{action_id}` "
        f"(**{action_type}** trên `{target}`)."
    )
    if execution_note:
        return f"{msg}\n- **Kết quả thực thi:** {execution_note}"
    return msg


def format_reject_single_result(
    action_id: str,
    action_type: str,
    target: str,
    reason: str = "",
) -> str:
    """Format the Copilot confirmation after rejecting a single HITL action."""
    msg = (
        f"🚫 Đã từ chối hành động `{action_id}` "
        f"(**{action_type}** trên `{target}`)."
    )
    if reason:
        return f"{msg}\n- **Lý do:** {reason}"
    return msg


def format_approve_all_result(
    approved_items: Sequence[Mapping[str, Any]],
    skipped_protected: Sequence[str] = (),
    rbac_blocked: Sequence[str] = (),
) -> str:
    """Format the Copilot batch summary after approving eligible pending actions."""
    count = len(approved_items)
    lines = [f"✅ Đã phê duyệt toàn bộ ({count}) hành động hợp lệ:"]
    for item in approved_items:
        lines.append(
            f"- `{item.get('action_id', '?')}`: {item.get('action_type', '')} → `{item.get('target', '')}`"
        )
    if skipped_protected:
        lines.append(
            f"🛡️ **WHITELIST GUARD DENIED** (bỏ qua): {', '.join(skipped_protected)}"
        )
    if rbac_blocked:
        lines.append(
            f"⛔ **RBAC_DENIED** (cần SOC Manager): {', '.join(rbac_blocked)}"
        )
    return "\n".join(lines)


def format_reject_all_result(
    rejected_items: Sequence[Mapping[str, Any]],
    reason: str = "",
) -> str:
    """Format the Copilot batch summary after rejecting all pending actions."""
    count = len(rejected_items)
    lines = [f"🚫 Đã từ chối toàn bộ ({count}) hành động đang chờ:"]
    for item in rejected_items:
        lines.append(
            f"- `{item.get('action_id', '?')}`: {item.get('action_type', '')} → `{item.get('target', '')}`"
        )
    if reason:
        lines.append(f"- **Lý do chung:** {reason}")
    return "\n".join(lines)


def format_rollback_single_result(action_id: str, action_type: str, target: str) -> str:
    """Format the Copilot confirmation after rolling back a single action."""
    return (
        f"🔄 Đã hoàn tác (rollback) thành công hành động `{action_id}` "
        f"(**{action_type}** trên `{target}`)."
    )


def format_rollback_all_result(rolled_back_items: Sequence[Mapping[str, Any]]) -> str:
    """Format the Copilot confirmation after rolling back multiple approved actions."""
    lines = [f"🔄 Đã hoàn tác toàn bộ ({len(rolled_back_items)}) hành động đã phê duyệt:"]
    for item in rolled_back_items:
        lines.append(
            f"- `{item.get('action_id', '?')}`: {item.get('action_type', '')} → `{item.get('target', '')}`"
        )
    return "\n".join(lines)


def format_multiple_pending_prompt(pending_items: Sequence[Mapping[str, Any]]) -> str:
    """Ask the operator to specify an explicit action ID when multiple HITL actions are pending."""
    lines = [
        "⚠️ Hiện có nhiều hành động đang chờ phê duyệt. Vui lòng chỉ rõ mã hành động (ví dụ: `duyệt ACT-001`) hoặc gõ `duyệt tất cả`:"
    ]
    for item in pending_items:
        lines.append(
            f"- `{item.get('action_id', '?')}`: **{item.get('action_type', '')}** → `{item.get('target', '')}`"
        )
    return "\n".join(lines)


def format_missing_action_id_warning(action_id: str) -> str:
    """Format a helpful warning when the requested action ID does not exist in incident state."""
    return f"⚠️ Không tìm thấy mã hành động `{action_id}` trong danh sách đề xuất của sự cố hiện tại."


def format_no_pending_actions_message(intent: str = "approve") -> str:
    """Format a status reply when there are no pending HITL actions matching the request."""
    if intent == "rollback":
        return "ℹ️ Hiện chưa có hành động nào đã thực thi/phê duyệt để hoàn tác (rollback)."
    return "ℹ️ Hiện không có hành động nào đang ở trạng thái chờ phê duyệt (PENDING)."
