# -*- coding: utf-8 -*-
"""HTML presentation cards for MITRE ATT&CK, Sysmon Process Tree, 5-Whys, Ishikawa, CIA & Compliance."""

import html
from typing import Dict, Optional, Tuple

from design.tokens import colors, spacing, typography

_CIA_TITLES: Dict[str, Tuple[str, str]] = {
    "confidentiality": ("confidentiality", "Tính Bảo mật (Confidentiality)"),
    "c": ("confidentiality", "Tính Bảo mật (Confidentiality)"),
    "integrity": ("integrity", "Tính Toàn vẹn (Integrity)"),
    "i": ("integrity", "Tính Toàn vẹn (Integrity)"),
    "availability": ("availability", "Tính Sẵn sàng (Availability)"),
    "a": ("availability", "Tính Sẵn sàng (Availability)"),
}


def render_mitre_tactic_card_html(tactic: str) -> str:
    """Render a MITRE ATT&CK Tactic card with crimson left accent."""
    safe_tactic = html.escape(str(tactic or ""))
    return f"""
<div style="background: rgba(220, 38, 38, 0.12); border: 1px solid rgba(239, 68, 68, 0.35); border-left: 4px solid {colors.RED}; padding: {spacing.PADDINGS['mitre_card']}; margin-bottom: {spacing.MARGINS['item_bottom']}; border-radius: {spacing.RADII['badge_md']};">
    <strong style="color: {colors.RED_PALE}; font-size: {typography.FONT_SIZES['subheading']};">{safe_tactic}</strong>
</div>
""".strip()


def render_mitre_technique_card_html(
    tech_id: str,
    tech_name: str,
    tech_desc: str = "",
) -> str:
    """Render a MITRE ATT&CK Technique card with sky-blue left accent."""
    safe_id = html.escape(str(tech_id or ""))
    safe_name = html.escape(str(tech_name or safe_id))
    safe_desc = html.escape(str(tech_desc or ""))

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-left: 4px solid {colors.SKY_LIGHT}; padding: {spacing.PADDINGS['mitre_card']}; margin-bottom: {spacing.MARGINS['item_bottom']}; border-radius: {spacing.RADII['badge_md']};">
    <div style="display: flex; align-items: center; justify-content: space-between; gap: {spacing.GAPS['md']}; flex-wrap: wrap;">
        <span style="background: rgba(56, 189, 248, 0.15); color: {colors.SKY_LIGHT}; border: 1px solid rgba(56, 189, 248, 0.4); font-weight: {typography.FONT_WEIGHTS['extrabold']}; font-size: {typography.FONT_SIZES['small']}; padding: {spacing.PADDINGS['badge_md']}; border-radius: {spacing.RADII['badge']}; font-family: {typography.FONT_MONO};">{safe_id}</span>
        <span style="color: {colors.TEXT_HEADING}; font-weight: {typography.FONT_WEIGHTS['bold']}; font-size: {typography.FONT_SIZES['subheading']};">{safe_name}</span>
    </div>
    <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['normal']};">{safe_desc}</div>
</div>
""".strip()


def render_process_node_card_html(
    name: str,
    pid: str,
    parent_id: Optional[str],
    cmd: str,
    is_origin: bool,
) -> str:
    """Render a Sysmon process lineage node card highlighting Patient Zero."""
    origin_badge = (
        "<strong>[ĐIỂM GỐC ĐỘC HẠI - PATIENT ZERO]</strong>"
        if is_origin
        else "[Tiến trình con]"
    )
    border_color = colors.RED_CRIMSON if is_origin else colors.BLUE_BOOTSTRAP
    safe_name = html.escape(str(name or ""))
    safe_pid = html.escape(str(pid or ""))
    safe_parent = html.escape(str(parent_id or "None"))
    safe_cmd = html.escape(str(cmd or ""))

    return f"""
<div style="border-left: 4px solid {border_color}; padding: {spacing.PADDINGS['process_node']}; margin-bottom: 10px; background-color: {colors.BG_WHITE_OVERLAY_02}; border-radius: {spacing.RADII['badge']}; font-size: {typography.FONT_SIZES['body']};">
    <div>{origin_badge} <strong>{safe_name}</strong> (PID: <code>{safe_pid}</code>)</div>
    <div style="font-size: {typography.FONT_SIZES['body']}; color: {colors.TEXT_SILVER}; margin-top: 4px;">Tiến trình cha (Parent): <code>{safe_parent}</code></div>
    <div style="font-size: {typography.FONT_SIZES['small']}; margin-top: 6px; background: {colors.BG_BLACK_OVERLAY_20}; padding: 6px 10px; border-radius: {spacing.RADII['badge']};">
        <code>{safe_cmd}</code>
    </div>
</div>
""".strip()


def render_five_whys_header_html(attack_type: str, incident_id: str) -> str:
    """Render the focal incident problem banner above the 5-Whys chain."""
    safe_attack = html.escape(str(attack_type or "Security Incident"))
    safe_id = html.escape(str(incident_id or "INC-UNKNOWN"))

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_lg']}; padding: {spacing.PADDINGS['card_lg']}; margin-bottom: {spacing.MARGINS['card_bottom']};">
    <div style="font-weight: {typography.FONT_WEIGHTS['extrabold']}; color: {colors.RED_LIGHT}; font-size: {typography.FONT_SIZES['heading']}; margin-bottom: 4px;">
        VẤN ĐỀ TRỌNG TÂM: {safe_attack} — {safe_id}
    </div>
</div>
""".strip()


def render_ishikawa_card_html(
    branch: str,
    finding: str,
    countermeasure: str = "",
) -> str:
    """Render an Ishikawa (Fishbone) cause card with optional countermeasure row."""
    safe_branch = html.escape(str(branch or ""))
    safe_finding = html.escape(str(finding or "Không ghi nhận."))
    cm_clean = str(countermeasure or "").strip()

    cm_html = (
        f'<div style="color: {colors.EMERALD_LIGHT}; font-size: {typography.FONT_SIZES["small"]}; margin-top: 8px; padding-top: 6px; '
        f'border-top: 1px solid {colors.BORDER_SUBTLE}; line-height: 1.45;">'
        f"<strong>Đối sách:</strong> {html.escape(cm_clean)}</div>"
        if cm_clean
        else ""
    )

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_sm']}; padding: {spacing.PADDINGS['card']}; margin-bottom: {spacing.MARGINS['card_bottom']};">
    <div style="color: {colors.SKY_LIGHT}; font-weight: {typography.FONT_WEIGHTS['bold']}; font-size: {typography.FONT_SIZES['heading']};">{safe_branch}</div>
    <div style="color: {colors.TEXT_BODY}; font-size: {typography.FONT_SIZES['body']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['relaxed']};">{safe_finding}</div>
    {cm_html}
</div>
""".strip()


def render_cia_triad_card_html(
    dimension: str,
    level: str,
    assessment_text: str,
) -> str:
    """Render one of the 3 CIA Triad impact cards (Confidentiality, Integrity, Availability)."""
    key_norm = str(dimension or "confidentiality").strip().lower()
    palette_key, title_txt = _CIA_TITLES.get(
        key_norm, ("confidentiality", "Tính Bảo mật (Confidentiality)")
    )
    pal = colors.CIA_PALETTE[palette_key]

    safe_level = html.escape(str(level or "Chưa đánh giá"))
    safe_text = html.escape(str(assessment_text or ""))

    return f"""
<div style="background: {pal['bg']}; border: 1px solid {pal['border']}; border-radius: {spacing.RADII['card_sm']}; padding: {spacing.PADDINGS['card']}; height: 100%;">
    <div style="color: {pal['title']}; font-weight: {typography.FONT_WEIGHTS['bold']}; font-size: {typography.FONT_SIZES['heading']};">{html.escape(title_txt)}</div>
    <div style="color: {pal['body']}; font-size: {typography.FONT_SIZES['body']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['relaxed']};">
        <strong style="color: {pal['level']};">Mức độ ảnh hưởng: {safe_level}</strong><br>
        {safe_text}
    </div>
</div>
""".strip()


def render_compliance_summary_html(
    compliance_note: str,
    financial_note: str,
    sla_note: str,
) -> str:
    """Render Decree 13/2023/ND-CP compliance, financial impact, and operational SLA card."""
    safe_comp = html.escape(str(compliance_note or ""))
    safe_fin = html.escape(str(financial_note or ""))
    safe_sla = html.escape(str(sla_note or ""))

    return f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_sm']}; padding: 16px;">
    <strong style="color: {colors.TEXT_HEADING}; font-size: {typography.FONT_SIZES['heading']};">Tuân thủ Pháp lý &amp; Tác động Vận hành (Nghị định 13/2023/NĐ-CP):</strong>
    <div style="color: {colors.TEXT_BODY}; font-size: {typography.FONT_SIZES['body']}; margin-top: 8px; line-height: {typography.LINE_HEIGHTS['loose']};">
        • <strong>Đánh giá Nghị định 13/2023/NĐ-CP:</strong> {safe_comp}<br>
        • <strong>Tài chính / Thiệt hại trực tiếp:</strong> {safe_fin}<br>
        • <strong>SLA Vận hành:</strong> {safe_sla}
    </div>
</div>
""".strip()
