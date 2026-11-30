"""Presentation templates for RBAC warnings, whitelist guardrails, and HITL banners."""

from __future__ import annotations

from typing import Optional, Sequence

from design.tokens.status_labels import RBAC_HIGH_RISK_WARNING


def get_action_rbac_warning(requires_manager: bool = True) -> Optional[str]:
    """Return the RBAC high-risk approval warning when SOC Manager role is required."""
    if requires_manager:
        return RBAC_HIGH_RISK_WARNING
    return None


def get_whitelist_guard_warning(
    target: Optional[str],
    is_protected: bool = True,
) -> Optional[str]:
    """Return the Process Whitelist Guard warning text for protected system targets."""
    if not is_protected or not target:
        return None
    return (
        f"🛡️ Process Whitelist Guard: Tiến trình '{target}' thuộc danh sách tiến trình hệ thống trọng yếu. "
        "Chỉ được phép dừng tiến trình nếu xác minh chắc chắn là giả mạo hoặc bị lợi dụng."
    )


def format_rbac_denied_payload(
    user_role: Optional[str] = None,
    action_type: str = "APPROVE_ACTION",
    required_role: str = "SOC Manager (Incident Commander)",
    blocked_action_ids: Optional[Sequence[str]] = None,
) -> str:
    """Format a standardized RBAC denial message for HITL and Copilot actions."""
    role_display = user_role or "Chưa xác định"
    lines = [
        f"⛔ RBAC_DENIED: Vai trò '{role_display}' không đủ thẩm quyền thực hiện '{action_type}'.",
        f"• Quyền yêu cầu: {required_role}.",
    ]
    if blocked_action_ids:
        joined_ids = ", ".join(str(item) for item in blocked_action_ids)
        lines.append(f"• Hành động bị chặn: {joined_ids}")
    return "\n".join(lines)


def format_safety_guard_warning(target: str) -> str:
    """Format the critical safety guard warning when targeting a protected process."""
    return (
        f"⚠️ CẢNH BÁO NGHIÊM TRỌNG: Tiến trình '{target}' nằm trong danh sách bảo vệ hệ thống "
        "(Protected Process Whitelist). Việc dừng tiến trình này có thể làm gián đoạn dịch vụ "
        "hoặc mất quyền kiểm soát máy trạm!"
    )


def format_hitl_transition_message(
    pending_count: int,
    high_risk_count: int = 0,
) -> str:
    """Format the pipeline transition notice when pausing at the HITL approval gate."""
    base = f"[HITL] Đang tạm dừng chờ phê duyệt {pending_count} hành động ứng phó."
    if high_risk_count > 0:
        return f"{base} ({high_risk_count} hành động rủi ro cao cần SOC Manager xác nhận)."
    return base


def format_rollback_summary(action_id: str, action_type: str, target: str) -> str:
    """Format a concise confirmation string after rolling back an executed response action."""
    return f"🔄 Đã hoàn tác hành động {action_id} ({action_type} trên mục tiêu '{target}')."
