# -*- coding: utf-8 -*-
"""HTML templates, welcome prompt, and quick prompt chips for SOC Copilot & LLM Telemetry."""

import html
from typing import Any, Dict, List

from design.tokens import colors, spacing, typography


def render_llm_health_badge_html(
    key_prefix: str,
    state_key: str,
    badge_text: str,
) -> str:
    """Render an inline LLM Gateway status pill with `data-testid='{key_prefix}_health_badge'`."""
    pal = colors.LLM_HEALTH_PALETTE.get(state_key, colors.LLM_HEALTH_PALETTE["offline"])
    safe_prefix = html.escape(str(key_prefix or "llm"))
    safe_badge = html.escape(str(badge_text or ""))

    return (
        f'<div data-testid="{safe_prefix}_health_badge" '
        f'style="display: inline-flex; align-items: center; gap: {spacing.GAPS["md"]}; flex-wrap: wrap;">'
        f'<span style="background: {pal["bg"]}; color: {pal["color"]}; border: 1px solid {pal["border"]}; '
        f'font-size: {typography.FONT_SIZES["caption"]}; font-weight: {typography.FONT_WEIGHTS["bold"]}; '
        f'padding: {spacing.PADDINGS["badge_md"]}; border-radius: {spacing.RADII["pill_sm"]};">'
        f"{safe_badge}</span>"
        f"</div>"
    )


def render_llm_health_panel_html(
    badge_html: str,
    active_provider: str,
    model: str,
    detail_text: str = "",
) -> str:
    """Render full LLM Gateway status panel containing an already-escaped badge HTML block."""
    safe_provider = html.escape(str(active_provider or "UNKNOWN").upper())
    safe_model = html.escape(str(model or "N/A"))
    safe_detail = html.escape(str(detail_text or ""))
    detail_block = (
        f'<br/><span style="color: {colors.TEXT_MUTED};">{safe_detail}</span>' if safe_detail else ""
    )

    return (
        f'<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; '
        f'border-radius: {spacing.RADII["card"]}; padding: 10px 14px; margin-bottom: 10px;">'
        f'<div style="display: flex; align-items: center; justify-content: space-between; '
        f'gap: {spacing.GAPS["md"]}; flex-wrap: wrap;">'
        f'<span style="font-weight: {typography.FONT_WEIGHTS["bold"]}; color: {colors.SKY_LIGHT}; '
        f'font-size: 0.82rem; text-transform: uppercase;">Trạng thái LLM Gateway</span>'
        f"{badge_html}"
        f"</div>"
        f'<div style="margin-top: 6px; font-size: {typography.FONT_SIZES["small"]}; '
        f'color: {colors.TEXT_BODY}; line-height: {typography.LINE_HEIGHTS["relaxed"]};">'
        f'• <strong>Provider:</strong> <code style="color: {colors.SKY_LIGHT};">{safe_provider}</code> '
        f'• <strong>Model:</strong> <code style="color: {colors.SKY_LIGHT};">{safe_model}</code>'
        f"{detail_block}"
        f"</div></div>"
    )


def render_copilot_context_card_html(
    badge_display: str,
    active_gateway_display: str,
    active_model_display: str,
    incident_id: str,
    severity_label: str,
) -> str:
    """Render the right-column SOC Copilot context summary card."""
    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_lg']}; padding: {spacing.PADDINGS['card_wide']}; margin-bottom: {spacing.MARGINS['card_bottom']};">
    <div style="display: flex; align-items: center; justify-content: space-between;">
        <span style="font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.SKY_LIGHT}; font-size: {typography.FONT_SIZES['body']}; text-transform: uppercase;">Bối cảnh Trợ lý SOC</span>
        <span style="font-size: {typography.FONT_SIZES['caption']}; font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.TEXT_BODY};">{html.escape(str(badge_display or 'Offline'))}</span>
    </div>
    <div style="margin-top: 8px; font-size: 0.82rem; color: {colors.TEXT_BODY}; line-height: {typography.LINE_HEIGHTS['loose']};">
        • <strong>Gateway:</strong> <code style="color: {colors.SKY_LIGHT};">{html.escape(str(active_gateway_display or 'HYBRID'))}</code><br/>
        • <strong>Model:</strong> <code style="color: {colors.SKY_LIGHT};">{html.escape(str(active_model_display or 'default'))}</code><br/>
        • <strong>Sự cố:</strong> <code style="color: {colors.TEXT_BODY};">{html.escape(str(incident_id or 'N/A'))}</code><br/>
        • <strong>Mức độ:</strong> <code style="color: {colors.AMBER_LIGHT};">{html.escape(str(severity_label or 'Chưa phân loại'))}</code>
    </div>
</div>
""".strip()


def get_copilot_welcome_message() -> str:
    """Return initial assistant greeting message for SOC Copilot chat session."""
    return (
        "Xin chào. Tôi là **Trợ lý AI SOC (PI Active Mode)**, hỗ trợ điều tra và phản ứng sự cố an ninh mạng "
        "(kết nối OmniRouter AI Gateway & Fallback Deterministic CoT Engine).\n\n"
        "Các yêu cầu hỗ trợ chính:\n"
        "- **Giải thích nguyên nhân gốc rễ (RCA)** và phả hệ cây tiến trình Sysmon.\n"
        "- **Tra cứu danh tiếng IoC (CTI)** (IP, Domain, File Hash).\n"
        "- **Tóm tắt sự cố & truy vết 4 giai đoạn**.\n"
        "- **Phê duyệt hoặc từ chối hành động can thiệp (HITL)** bằng ngôn ngữ tự nhiên "
        "(*'Duyệt chặn IP 194.26.29.112'* hoặc *'Duyệt tất cả'*).\n\n"
        "Chọn một gợi ý nhanh hoặc nhập yêu cầu của bạn."
    )


def get_copilot_reset_message() -> str:
    """Return assistant message shown after clearing Copilot conversation history."""
    return "Lịch sử hội thoại đã được đặt lại. Sẵn sàng hỗ trợ điều tra sự cố mới."


def get_copilot_quick_chips() -> List[Dict[str, Any]]:
    """Return 4 one-click prompt chip specifications for the SOC Copilot view."""
    return [
        {
            "id": "rca",
            "label": "Giải thích Nguyên nhân Gốc rễ",
            "prompt": "Giải thích nguyên nhân gốc rễ và phả hệ cây tiến trình của sự cố này",
            "requires_approve_all": False,
        },
        {
            "id": "cti",
            "label": "Đánh giá Nguy cơ IP & CTI",
            "prompt": "Đánh giá các chỉ số IoC, IP nguồn và điểm danh tiếng CTI của sự cố này",
            "requires_approve_all": False,
        },
        {
            "id": "summary",
            "label": "Tóm tắt Sự cố",
            "prompt": "Tóm tắt sự cố này",
            "requires_approve_all": False,
        },
        {
            "id": "approve_all",
            "label": "Duyệt Toàn bộ Kế hoạch Phản ứng",
            "prompt": "Duyệt tất cả các hành động phản ứng",
            "requires_approve_all": True,
        },
    ]
