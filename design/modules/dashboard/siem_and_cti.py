# -*- coding: utf-8 -*-
"""Column specs and HTML templates for Wazuh SIEM Evidence and Live CTI views."""

import html
from typing import Any, Dict, List, Optional, Tuple

from design.tokens import colors, spacing, typography

CTI_FEED_BADGE_SPECS: Tuple[Tuple[str, str, str], ...] = (
    ("vt", "VirusTotal v3 API [Live]", "VirusTotal v3 API -> Local CTI Feed / Heuristic [Offline]"),
    ("abuse", "AbuseIPDB v2 API [Live]", "AbuseIPDB -> Local CTI Feed / Heuristic [Offline]"),
    ("otx", "AlienVault OTX API [Live]", "Local CTI Feed / Heuristic [Offline]"),
)


def get_alert_table_column_config() -> Dict[str, Dict[str, Any]]:
    """Return pure column config specs for the Wazuh SIEM alerts dataframe."""
    return {
        "Level": {
            "type": "number",
            "label": "Mức độ (0-15)",
            "help": "Wazuh Alert Severity Level (0 - 15)",
        }
    }


def get_ioc_table_column_config() -> Dict[str, Dict[str, Any]]:
    """Return pure column config specs for the IoC enrichment dataframe."""
    return {
        "Loại IoC": {
            "type": "text",
            "label": "Loại IoC",
            "width": "small",
            "help": "Phân loại: IP, Domain, SHA-256, MD5, URL",
        },
        "Giá trị Chỉ số": {
            "type": "text",
            "label": "Giá trị Chỉ số Xâm phạm (IoC Value)",
            "help": "Địa chỉ IP, Tên miền hoặc Mã băm tệp tin bóc tách từ log",
        },
        "Điểm Nguy cơ": {
            "type": "progress",
            "label": "Điểm Nguy cơ (0-100)",
            "help": "Điểm rủi ro tổng hợp từ VirusTotal, AbuseIPDB và AlienVault OTX",
            "format": "%d",
            "min_value": 0,
            "max_value": 100,
        },
        "Đánh giá CTI": {
            "type": "text",
            "label": "Đánh giá Tình báo",
            "width": "medium",
        },
        "Nhóm Tấn công": {
            "type": "text",
            "label": "Threat Actor liên kết",
            "width": "medium",
        },
        "Nguồn Thẩm định": {
            "type": "text",
            "label": "Nguồn CTI Feeds",
            "width": "small",
        },
    }


def render_cti_feed_badge_html(
    label_live: str,
    label_offline: str,
    is_live: bool,
) -> str:
    """Render a live/offline CTI feed status pill badge."""
    if is_live:
        return (
            f'<span style="background: rgba(16, 185, 129, 0.12); color: {colors.EMERALD_LIGHT}; '
            f'border: 1px solid rgba(52, 211, 153, 0.35); font-size: {typography.FONT_SIZES["caption"]}; '
            f'font-weight: {typography.FONT_WEIGHTS["semibold"]}; padding: {spacing.PADDINGS["badge_md"]}; '
            f'border-radius: {spacing.RADII["badge"]};">{html.escape(str(label_live))}</span>'
        )
    return (
        f'<span style="background: rgba(245, 158, 11, 0.12); color: {colors.AMBER_LIGHT}; '
        f'border: 1px solid rgba(245, 158, 11, 0.35); font-size: {typography.FONT_SIZES["caption"]}; '
        f'font-weight: {typography.FONT_WEIGHTS["semibold"]}; padding: {spacing.PADDINGS["badge_md"]}; '
        f'border-radius: {spacing.RADII["badge"]};">{html.escape(str(label_offline))}</span>'
    )


def render_ioc_summary_box_html(
    actors: List[str],
    summary_text: str,
    feed_badges_html: Optional[List[str]] = None,
    vt_live: bool = False,
    abuse_live: bool = False,
    otx_live: bool = False,
) -> str:
    """Render Threat Actors + CTI Summary + CTI Feeds Dark SOC box."""
    if actors:
        actors_badges_html = "".join(
            f'<span style="background: rgba(239, 68, 68, 0.2); color: {colors.RED_PALE}; '
            f'border: 1px solid rgba(239, 68, 68, 0.4); font-weight: {typography.FONT_WEIGHTS["bold"]}; '
            f'font-size: {typography.FONT_SIZES["small"]}; padding: 5px 12px; border-radius: {spacing.RADII["badge_md"]}; '
            f'margin-right: 6px; display: inline-block;">{html.escape(str(a))}</span>'
            for a in actors
        )
    else:
        actors_badges_html = (
            f'<span style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES["small"]};">'
            "Chưa phát hiện dấu vết liên kết với nhóm APT cụ thể</span>"
        )

    if feed_badges_html is None:
        live_map = {"vt": vt_live, "abuse": abuse_live, "otx": otx_live}
        badges = [
            render_cti_feed_badge_html(lbl_live, lbl_off, live_map[key])
            for key, lbl_live, lbl_off in CTI_FEED_BADGE_SPECS
        ]
    else:
        badges = list(feed_badges_html)

    safe_summary = html.escape(
        str(
            summary_text
            or "Đã hoàn tất phân tích bóc tách và đối soát với các cơ sở dữ liệu tình báo an ninh mạng."
        )
    )
    badges_joined = "\n        ".join(badges)

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['card_lg']}; margin-top: 14px;">
    <div style="margin-bottom: 10px;">
        <span style="color: {colors.TEXT_MUTED}; font-size: 0.82rem; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['label']};">Nhóm Tin tặc / Threat Actors Liên Quan:</span>
        <div style="margin-top: 6px;">{actors_badges_html}</div>
    </div>
    <div style="margin-top: 10px; padding-top: 10px; border-top: 1px solid {colors.BORDER_SUBTLE};">
        <span style="color: {colors.TEXT_MUTED}; font-size: 0.82rem; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['label']};">Tóm Tắt Đánh Giá CTI:</span>
        <div style="color: {colors.TEXT_BODY}; font-size: 0.88rem; margin-top: 4px; line-height: {typography.LINE_HEIGHTS['relaxed']};">{safe_summary}</div>
    </div>
    <div style="display: flex; gap: {spacing.GAPS['base']}; margin-top: 12px; flex-wrap: wrap;">
        {badges_joined}
    </div>
</div>
""".strip()


def render_cti_lookup_result_html(
    value: str,
    actual_type: str,
    reputation_score: int,
    is_malicious: bool,
    threat_actor: Optional[str],
    source: str,
) -> str:
    """Render Live CTI Hunter lookup result card HTML."""
    score = int(reputation_score or 0)
    is_mal = bool(is_malicious) or score >= 70
    if is_mal:
        badge_color = colors.RED
        verdict_text = "ĐỘC HẠI (MALICIOUS)"
    elif score > 30:
        badge_color = colors.AMBER
        verdict_text = "ĐÁNG NGỜ (SUSPICIOUS)"
    else:
        badge_color = colors.EMERALD
        verdict_text = "AN TOÀN (BENIGN)"

    safe_val = html.escape(str(value or ""))
    safe_type = html.escape(str(actual_type or "UNKNOWN"))
    safe_actor = html.escape(str(threat_actor or "Chưa định danh"))
    safe_source = html.escape(str(source or "CTI Verified"))

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-left: 5px solid {badge_color}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['hunter_card']}; margin-top: 14px;">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: {spacing.GAPS['md']};">
        <div>
            <span style="font-family: {typography.FONT_MONO}; font-size: 1.05rem; color: {colors.TEXT_PRIMARY}; font-weight: {typography.FONT_WEIGHTS['bold']};">{safe_val}</span>
            <span style="background: rgba(56, 189, 248, 0.15); color: {colors.SKY_LIGHT}; font-size: {typography.FONT_SIZES['caption']}; padding: {spacing.PADDINGS['badge_md']}; border-radius: {spacing.RADII['badge']}; margin-left: 8px;">{safe_type}</span>
        </div>
        <span style="background: {badge_color}; color: {colors.TEXT_WHITE}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; font-size: {typography.FONT_SIZES['small']}; padding: {spacing.PADDINGS['badge_pill']}; border-radius: {spacing.RADII['pill_sm']};">{html.escape(verdict_text)}</span>
    </div>
    <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-top: 12px; padding-top: 12px; border-top: 1px solid {colors.BORDER_SUBTLE};">
        <div>
            <span style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']};">Điểm Nguy cơ Tổng hợp</span>
            <div style="font-size: 1.25rem; font-weight: {typography.FONT_WEIGHTS['extrabold']}; color: {badge_color};">{score}/100</div>
        </div>
        <div>
            <span style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']};">Threat Actor Liên quan</span>
            <div style="font-size: {typography.FONT_SIZES['subheading']}; font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.TEXT_HEADING};">{safe_actor}</div>
        </div>
        <div>
            <span style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']};">Nguồn Dữ liệu (Source)</span>
            <div style="font-size: {typography.FONT_SIZES['subheading']}; font-weight: {typography.FONT_WEIGHTS['semibold']}; color: {colors.SKY_LIGHT};">{safe_source}</div>
        </div>
    </div>
</div>
""".strip()
