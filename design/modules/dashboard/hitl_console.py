# -*- coding: utf-8 -*-
"""HTML callouts, RBAC role banners, action icons, and status badges for the HITL Console."""

import html
from typing import Dict, List, Optional, Union

from design.tokens import colors, spacing, status_labels, typography

HITL_RBAC_GUIDE_MD = """
> **Quy trình HITL & Phân quyền RBAC (NIST SP 800-61 Rev.2 — Advisory-Only):**
> Chuyên viên phân tích SOC có quyền kiểm soát toàn diện: Thẩm định các khuyến nghị khẩn cấp,
> từ chối đề xuất gây gián đoạn dịch vụ, hoặc tùy biến địa chỉ IP/PID trước khi bàn giao gói kịch bản tham khảo cho đội SOC/SOAR triển khai thủ công.
> Các đề xuất tác động cao (Cô lập máy / Diệt tiến trình) bắt buộc vai trò **SOC Manager (Incident Commander)** thẩm định.
""".strip()

ROLLBACK_ALL_REASON_OPTIONS: List[str] = [
    "FALSE_POSITIVE - Dương tính giả (Đóng sự cố)",
    "SERVICE_DISRUPTION - Gián đoạn dịch vụ (Điều tra lại)",
    "RECOVERY_COMPLETE - Hoàn tất rà soát khuyến nghị",
]

ROLLBACK_SINGLE_REASON_OPTIONS: List[str] = [
    "FALSE_POSITIVE",
    "SERVICE_DISRUPTION",
    "RECOVERY_COMPLETE",
]


def render_response_strategy_callout_html(summary: Optional[str]) -> str:
    """Render XSS-escaped Response Strategy callout HTML (data-testid='response_strategy_callout')."""
    if not summary or not str(summary).strip():
        return ""

    safe_summary = html.escape(str(summary).strip()).replace("\n", "<br/>")
    return (
        f'<div data-testid="response_strategy_callout" '
        f'style="background: {colors.BANNER_GRADIENTS["strategy_callout"]}; '
        f'border: 1px solid rgba(56, 189, 248, 0.45); border-left: 5px solid {colors.SKY_LIGHT}; '
        f'border-radius: {spacing.RADII["card"]}; padding: {spacing.PADDINGS["callout"]}; margin-bottom: 16px;">'
        f'<div style="color: {colors.SKY_LIGHT}; font-weight: {typography.FONT_WEIGHTS["extrabold"]}; '
        f'font-size: 0.88rem; margin-bottom: 6px;">'
        f"🧠 Chiến lược Phản ứng Tổng hợp (RAG + LLM Incident Commander Rationale)"
        f"</div>"
        f'<div style="color: {colors.TEXT_LIGHT}; font-size: 0.86rem; '
        f'line-height: {typography.LINE_HEIGHTS["body"]};">{safe_summary}</div>'
        f"</div>"
    )


def render_hitl_role_banner_html(
    user_role: str,
    is_manager: Union[bool, str],
) -> str:
    """Render HITL session role banner indicating Analyst vs Incident Commander permissions."""
    if isinstance(is_manager, str):
        manager_flag = any(tok in is_manager.lower() for tok in ("manager", "commander", "admin"))
    else:
        manager_flag = bool(is_manager)

    role_key = "SOC Manager (Incident Commander)" if manager_flag else "SOC Analyst (Tier 1/2)"
    role_desc = status_labels.RBAC_ROLE_LABELS[role_key]["hitl_desc"]
    role_border = colors.SKY_LIGHT if manager_flag else colors.AMBER
    role_color = colors.SKY_LIGHT if manager_flag else colors.AMBER_LIGHT

    return f"""
<div style="display: flex; justify-content: space-between; align-items: center; background: {colors.BG_SURFACE}; border: 1px solid {role_border}; border-left: 5px solid {role_border}; border-radius: {spacing.RADII['card_sm']}; padding: 12px 16px; margin-bottom: 14px;">
    <div>
        <span style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']}; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['label']};">Phiên Làm Việc Hiện Tại:</span>
        <div style="color: {role_color}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; font-size: {typography.FONT_SIZES['heading']};">{html.escape(str(user_role or role_key))}</div>
    </div>
    <div style="text-align: right; color: {colors.TEXT_BODY}; font-size: {typography.FONT_SIZES['small']};">
        {html.escape(role_desc)}
    </div>
</div>
""".strip()


def get_action_icon_map() -> Dict[str, str]:
    """Return icon-free text tag mapping for SOC containment action types."""
    return {
        "ISOLATE_HOST": "[ISOLATE]",
        "BLOCK_IP": "[BLOCK IP]",
        "KILL_PROCESS": "[KILL]",
        "REVOKE_USER": "[REVOKE]",
        "RESET_PASSWORD": "[RESET PWD]",
        "PATCH_SYSTEM": "[PATCH]",
        "WAZUH_ACTIVE_RESPONSE": "[ACTIVE RESPONSE]",
    }


def get_hitl_status_badge(
    is_rolled_back: bool,
    is_approved: Optional[bool],
) -> str:
    """Return standardized Vietnamese HITL approval badge text."""
    if is_rolled_back:
        return status_labels.HITL_APPROVAL_BADGES["ROLLED_BACK"]
    if is_approved is True:
        return status_labels.HITL_APPROVAL_BADGES["APPROVED"]
    if is_approved is False:
        return status_labels.HITL_APPROVAL_BADGES["REJECTED"]
    return status_labels.HITL_APPROVAL_BADGES["PENDING"]
