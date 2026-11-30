# -*- coding: utf-8 -*-
"""HTML status cards and column specifications for SOC Email Dispatch and Incident Archive."""

import html
from typing import Any, Dict

from design.tokens import colors, spacing, typography

_DISPATCH_LABELS: Dict[str, str] = {
    "SENT": "SENT",
    "QUEUED_OUTBOX": "QUEUED_OUTBOX",
    "FAILED": "FAILED",
    "SKIPPED_UNCONFIGURED": "SKIPPED_UNCONFIGURED",
    "UNVERIFIED": "CHƯA GỬI",
}


def render_email_dispatch_status_html(
    delivery_status: str,
    description: str,
) -> str:
    """Render SOC Gmail dispatch status card HTML with XSS-safe escaping."""
    status_key = str(delivery_status or "").strip().upper()
    if status_key not in colors.STATUS_COLORS:
        status_key = "UNVERIFIED"

    palette = colors.STATUS_COLORS[status_key]
    label = _DISPATCH_LABELS.get(status_key, _DISPATCH_LABELS["UNVERIFIED"])
    st_color = palette["color"]
    st_bg = palette["bg"]

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-left: 4px solid {st_color}; border-radius: {spacing.RADII['card_sm']}; padding: 10px 14px; margin-bottom: 10px;">
    <div style="display: flex; align-items: center; justify-content: space-between; gap: {spacing.GAPS['md']}; flex-wrap: wrap;">
        <span style="color: {colors.TEXT_BODY}; font-size: 0.82rem; font-weight: {typography.FONT_WEIGHTS['bold']};">Trạng thái Gửi Báo cáo SOC:</span>
        <span style="background: {st_bg}; color: {st_color}; border: 1px solid {st_color}; font-size: {typography.FONT_SIZES['timing_sub']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; padding: 2px 10px; border-radius: {spacing.RADII['pill_sm']};">{html.escape(label)}</span>
    </div>
    <div style="color: {colors.TEXT_MUTED}; font-size: 0.8rem; margin-top: 4px;">{html.escape(str(description or ''))}</div>
</div>
""".strip()


def render_empty_archive_html() -> str:
    """Render empty state dashed card when no incidents exist in `data/incidents/`."""
    return f"""
<div style="background: {colors.BG_SURFACE}; border: 2px dashed {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_lg']}; padding: {spacing.PADDINGS['empty_archive']}; text-align: center; margin: 16px 0;">
    <h4 style="color: {colors.TEXT_HEADING}; margin: 8px 0 8px 0; font-size: {typography.FONT_SIZES['heading']};">Kho Lưu trữ Sự cố Hiện Đang Trống</h4>
    <p style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['body']}; max-width: 560px; margin: 0 auto 12px auto; line-height: {typography.LINE_HEIGHTS['relaxed']};">
        Chưa có sự cố nào được lưu vào thư mục <code>data/incidents/</code>.<br/>
        Dữ liệu sẽ tự động được lưu tại đây khi bạn chạy quy trình điều tra hoặc xuất bản báo cáo sự cố.
    </p>
</div>
""".strip()


def get_archive_table_column_config() -> Dict[str, Dict[str, Any]]:
    """Return pure column config specs for the Historical Incident Archive dataframe."""
    return {
        "Mã Sự Cố": {
            "type": "text",
            "label": "Mã Sự Cố",
            "width": "medium",
        },
        "Mức Độ": {
            "type": "text",
            "label": "Mức Độ",
            "width": "small",
        },
        "Báo Cáo": {
            "type": "text",
            "label": "Báo Cáo NIST",
            "width": "small",
        },
    }
