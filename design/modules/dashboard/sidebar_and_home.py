# -*- coding: utf-8 -*-
"""HTML/CSS presentation templates for Dashboard Sidebar and Overview Home view."""

import html
from typing import Dict, List, Optional, Tuple, Union

from design.tokens import colors, spacing, status_labels, typography

_HERO_STEPS_DATA: Tuple[Tuple[str, str, str], ...] = (
    (
        "01",
        "Thu thập & Bóc tách Wazuh SIEM",
        "Nhận cảnh báo Webhook JSON, chuẩn hóa Sysmon Event ID 1, 3, 11 và Network telemetry",
    ),
    (
        "02",
        "Phân loại & Tái dựng Đa tác tử (Multi-Agent)",
        "Triage đánh giá mức độ rủi ro, CTI làm giàu IoC, RCA truy vết cây tiến trình nguyên nhân gốc",
    ),
    (
        "03",
        "Phản ứng NIST & Phê duyệt Chuyên viên (HITL)",
        "Đề xuất Active Response ngăn chặn, cổng phê duyệt chuyên viên SOC và xuất bản báo cáo DOCX",
    ),
)

_WORKFLOW_STAGES_STATIC: Tuple[Tuple[str, str, str], ...] = (
    (
        "TRIAGE ENSEMBLE",
        "Phân loại Rủi ro",
        "Đánh giá mức độ nghiêm trọng, phân loại tấn công và lọc bỏ False Positive.",
    ),
    (
        "CTI & RCA",
        "Làm giàu & Cây tiến trình",
        "Tra cứu IoC Reputation, phân tích nguyên nhân gốc rễ và ánh xạ MITRE ATT&CK.",
    ),
    (
        "ACTIVE RESPONSE",
        "Ngăn chặn & HITL",
        "Đề xuất cô lập Host, chặn IP độc hại và phê duyệt chuyên viên SOC qua HITL.",
    ),
    (
        "NIST SP 800-61",
        "Xuất bản Hồ sơ",
        "Tự động xuất bản báo cáo sự cố toàn diện đa định dạng (Markdown, JSON, Word .docx).",
    ),
)

HOME_BOTTOM_CARD_SPECS: Tuple[Dict[str, str], ...] = (
    {
        "kicker": "Luồng chính của đề tài",
        "title": "Điều tra Sự cố Tự động từ Wazuh SIEM",
        "body": "Tiếp nhận cảnh báo live từ Wazuh OVA qua Webhook hoặc tệp đối soát, tự động điều tra qua 6 AI Agents chuyên trách.",
    },
    {
        "kicker": "Kịch bản Kiểm nghiệm 01",
        "title": "Malware & C2 Shell",
        "body": "PowerShell tải payload mã độc từ IP lạ, thiết lập kết nối C2 và tạo tiến trình bất thường.",
    },
    {
        "kicker": "Kịch bản Kiểm nghiệm 02",
        "title": "Credential Spraying",
        "body": "Tấn công brute force đăng nhập hàng loạt tài khoản Domain Controller liên tục.",
    },
)


def render_sidebar_brand_html() -> str:
    """Render minimalist icon-free sidebar brand header HTML."""
    return f"""
<div style="padding: 6px 0 14px 0; border-bottom: 1px solid {colors.BORDER_DEFAULT}; margin-bottom: 14px;">
    <h2 style="margin: 0; color: {colors.SKY_LIGHT}; font-size: {typography.FONT_SIZES['sidebar_brand']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; letter-spacing: {typography.LETTER_SPACINGS['tight']};">
        Wazuh SOC PI Console
    </h2>
    <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']}; font-weight: {typography.FONT_WEIGHTS['semibold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['label']}; margin-top: 4px;">
        Process Intelligence &amp; 6 Agents
    </div>
</div>
""".strip()


def render_role_badge_html(is_manager: Union[bool, str], role_label: Optional[str] = None) -> str:
    """Render sidebar RBAC role badge card for SOC Manager or SOC Analyst."""
    if isinstance(is_manager, str):
        lowered = is_manager.lower()
        manager_flag = any(tok in lowered for tok in ("manager", "commander", "admin"))
    else:
        manager_flag = bool(is_manager)

    role_key = "SOC Manager (Incident Commander)" if manager_flag else "SOC Analyst (Tier 1/2)"
    meta = status_labels.RBAC_ROLE_LABELS[role_key]
    title_text = html.escape(str(role_label).strip()) if role_label else html.escape(meta["title"])
    desc_text = html.escape(meta["desc"])

    if manager_flag:
        bg = "rgba(56, 189, 248, 0.1)"
        border = "rgba(56, 189, 248, 0.35)"
        title_color = colors.SKY_LIGHT
    else:
        bg = "rgba(245, 158, 11, 0.1)"
        border = "rgba(245, 158, 11, 0.35)"
        title_color = colors.AMBER_LIGHT

    return f"""
<div style="background: {bg}; border: 1px solid {border}; border-radius: {spacing.RADII['badge_md']}; padding: {spacing.PADDINGS['role_card']}; margin-bottom: {spacing.MARGINS['card_bottom']};">
    <div style="color: {title_color}; font-weight: {typography.FONT_WEIGHTS['bold']}; font-size: {typography.FONT_SIZES['body']};">{title_text}</div>
    <div style="color: {colors.TEXT_BODY}; font-size: {typography.FONT_SIZES['small']}; margin-top: 4px;">{desc_text}</div>
</div>
""".strip()


def render_webhook_status_html(
    webhook_listening: bool,
    host_ip: str,
    webhook_port: Union[int, str],
    ova_ip: str,
) -> str:
    """Render live Wazuh Webhook Receiver status card with escaped host/port/OVA values."""
    safe_host = html.escape(str(host_ip or "0.0.0.0"))
    safe_port = html.escape(str(webhook_port))
    safe_ova = html.escape(str(ova_ip or ""))

    if webhook_listening:
        wh_bg = "rgba(16, 185, 129, 0.1)"
        wh_border = "rgba(52, 211, 153, 0.35)"
        wh_color = colors.EMERALD_LIGHT
        wh_status_txt = "ONLINE - Đang lắng nghe"
    else:
        wh_bg = "rgba(245, 158, 11, 0.1)"
        wh_border = "rgba(245, 158, 11, 0.35)"
        wh_color = colors.AMBER_LIGHT
        wh_status_txt = "STANDBY - Chưa bật Webhook"

    return f"""
<div style="background: {wh_bg}; border: 1px solid {wh_border}; border-radius: {spacing.RADII['card_sm']}; padding: 12px 14px; margin: 8px 0;">
    <div style="color: {wh_color}; font-weight: {typography.FONT_WEIGHTS['bold']}; font-size: {typography.FONT_SIZES['body']};">
        Webhook: {html.escape(wh_status_txt)}
    </div>
    <div style="color: {colors.TEXT_BODY}; font-size: {typography.FONT_SIZES['small']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['loose']};">
        <strong>Endpoint:</strong> <code style="background: {colors.BG_SURFACE}; color: {colors.SKY_LIGHT}; border: 1px solid {colors.BORDER_DEFAULT}; padding: {spacing.PADDINGS['badge']}; border-radius: {spacing.RADII['badge']}; font-size: {typography.FONT_SIZES['small']};">{safe_host}:{safe_port}/api/v1/wazuh-alert</code><br/>
        <strong>Wazuh OVA:</strong> <code style="background: {colors.BG_SURFACE}; color: {colors.EMERALD_LIGHT}; border: 1px solid {colors.BORDER_DEFAULT}; padding: {spacing.PADDINGS['badge']}; border-radius: {spacing.RADII['badge']}; font-size: {typography.FONT_SIZES['small']};">{safe_ova}</code>
    </div>
</div>
""".strip()


def render_collapsed_alert_card_html(
    incident_id: str,
    alert_type: str,
    alert_count: int,
    severity: str,
    detected_devices: str,
    is_expanded: bool = False,
) -> str:
    """Render collapsed icon-free summary alert card showing strictly 4 core fields."""
    sev_upper = str(severity or "PENDING").strip().upper()
    sev_palette = {
        "CRITICAL": (colors.RED_LIGHT, "rgba(239, 68, 68, 0.16)", colors.RED),
        "HIGH": (colors.ORANGE_ACCENT, "rgba(249, 115, 22, 0.16)", colors.ORANGE_ACCENT),
        "MEDIUM": (colors.AMBER_LIGHT, "rgba(245, 158, 11, 0.16)", colors.AMBER),
        "LOW": (colors.SKY_LIGHT, "rgba(56, 189, 248, 0.14)", colors.SKY_LIGHT),
        "BENIGN": (colors.EMERALD_LIGHT, "rgba(16, 185, 129, 0.14)", colors.EMERALD),
    }
    sev_fg, sev_bg, border_left = sev_palette.get(
        sev_upper, (colors.TEXT_BODY, "rgba(148, 163, 184, 0.14)", colors.BORDER_DEFAULT)
    )
    active_border = colors.SKY_LIGHT if is_expanded else colors.BORDER_DEFAULT

    safe_id = html.escape(str(incident_id or "N/A"))
    safe_type = html.escape(str(alert_type or "Chưa phân loại"))
    safe_cnt = html.escape(str(int(alert_count or 0)))
    safe_sev = html.escape(sev_upper)
    safe_dev = html.escape(str(detected_devices or "Chưa xác định"))

    return f"""
<div class="pi-alert-card" style="border: 1px solid {active_border}; border-left: 6px solid {border_left};">
    <div style="display: grid; grid-template-columns: 2.1fr 1fr 1fr 1.4fr; gap: 18px; align-items: center;">
        <div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 0.92rem; font-weight: 700; text-transform: uppercase;">Loại cảnh báo ({safe_id})</div>
            <div style="color: {colors.TEXT_PRIMARY}; font-size: 1.25rem; font-weight: 800; margin-top: 4px; line-height: 1.3;">{safe_type}</div>
        </div>
        <div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 0.92rem; font-weight: 700; text-transform: uppercase;">Số lượng cảnh báo chung</div>
            <div style="color: {colors.SKY_LIGHT}; font-size: 1.32rem; font-weight: 800; margin-top: 4px;">{safe_cnt} cảnh báo</div>
        </div>
        <div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 0.92rem; font-weight: 700; text-transform: uppercase;">Độ nguy hiểm</div>
            <div style="margin-top: 6px;">
                <span style="background: {sev_bg}; color: {sev_fg}; border: 1px solid {sev_fg}; padding: 4px 12px; border-radius: 6px; font-size: 1.05rem; font-weight: 800;">{safe_sev}</span>
            </div>
        </div>
        <div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 0.92rem; font-weight: 700; text-transform: uppercase;">Thiết bị phát hiện</div>
            <div style="color: {colors.TEXT_HEADING}; font-size: 1.15rem; font-weight: 700; margin-top: 4px;">{safe_dev}</div>
        </div>
    </div>
</div>
""".strip()


def render_agent_sync_header_html(
    agent_code: str,
    agent_name: str,
    role_desc: str,
    incident_id: str,
    alert_type: str,
    severity: str,
    detected_devices: str,
) -> str:
    """Render synchronized correlation context bar shared across all 6 sub-agent workspaces."""
    safe_code = html.escape(str(agent_code or ""))
    safe_name = html.escape(str(agent_name or ""))
    safe_role = html.escape(str(role_desc or ""))
    safe_id = html.escape(str(incident_id or "N/A"))
    safe_type = html.escape(str(alert_type or "Chưa phân loại"))
    safe_sev = html.escape(str(severity or "PENDING").upper())
    safe_dev = html.escape(str(detected_devices or "Chưa xác định"))

    return f"""
<div class="pi-sync-bar">
    <div style="display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px;">
        <div>
            <span style="color: {colors.SKY_LIGHT}; font-size: 1rem; font-weight: 800; text-transform: uppercase;">{safe_code} — Tương quan đồng bộ từ Cảnh báo tổng (PI)</span>
            <h2 style="margin: 4px 0 2px 0; color: {colors.TEXT_PRIMARY}; font-size: 1.7rem; font-weight: 800;">{safe_name}</h2>
            <div style="color: {colors.TEXT_BODY}; font-size: 1.04rem;">{safe_role}</div>
        </div>
        <div style="text-align: right;">
            <div style="color: {colors.TEXT_MUTED}; font-size: 0.94rem;">Sự cố đang đồng bộ: <strong style="color: {colors.SKY_LIGHT};">{safe_id}</strong></div>
            <div style="color: {colors.TEXT_HEADING}; font-size: 1.05rem; font-weight: 700; margin-top: 4px;">
                {safe_type} | Mức độ: <span style="color: {colors.AMBER_LIGHT};">{safe_sev}</span> | Thiết bị: {safe_dev}
            </div>
        </div>
    </div>
</div>
""".strip()


def render_hero_overview_html() -> str:
    """Render left Hero overview block on the Home page."""
    return f"""
<div style="padding: 6px 0 14px 0;">
    <div style="display: flex; align-items: center; gap: {spacing.GAPS['md']}; margin-bottom: 10px;">
        <span style="
            background: rgba(56, 189, 248, 0.12);
            color: {colors.SKY_LIGHT};
            border: 1px solid rgba(56, 189, 248, 0.3);
            font-weight: {typography.FONT_WEIGHTS['bold']};
            font-size: {typography.FONT_SIZES['timing_sub']};
            letter-spacing: {typography.LETTER_SPACINGS['uppercase']};
            text-transform: uppercase;
            padding: 3px 8px;
            border-radius: {spacing.RADII['badge']};
        ">HCMUTE • TIỂU LUẬN CHUYÊN NGÀNH AN TOÀN THÔNG TIN</span>
        <span style="
            background: rgba(16, 185, 129, 0.12);
            color: {colors.EMERALD_LIGHT};
            border: 1px solid rgba(52, 211, 153, 0.3);
            font-weight: {typography.FONT_WEIGHTS['semibold']};
            font-size: {typography.FONT_SIZES['caption']};
            padding: 3px 8px;
            border-radius: {spacing.RADII['badge']};
        ">NIST SP 800-61 • MITRE ATT&amp;CK • WAZUH SIEM</span>
    </div>
    <h1 style="
        font-size: {typography.FONT_SIZES['hero_h1']};
        font-weight: {typography.FONT_WEIGHTS['extrabold']};
        color: {colors.TEXT_PRIMARY};
        margin: 0 0 14px 0;
        line-height: {typography.LINE_HEIGHTS['snug']};
    ">Trung Tâm Tác Tử Tự Động Hóa Điều Tra &amp; Phản Ứng Sự Cố (SOC Console)</h1>
    <p style="
        font-size: {typography.FONT_SIZES['hero_desc']};
        color: {colors.TEXT_MUTED};
        line-height: {typography.LINE_HEIGHTS['loose']};
        margin-bottom: 22px;
    ">Tiếp nhận cảnh báo thời gian thực từ Wazuh SIEM qua Webhook, ứng dụng đồ thị trạng thái StateGraph điều phối 6 AI Agents chuyên trách (Ingestion, Triage, CTI, RCA, Response, Reporting) hỗ trợ tự động hóa chu trình phản ứng sự cố an ninh mạng.</p>
</div>
""".strip()


def render_hero_steps_html() -> str:
    """Render right-column 3-step summary cards on the Home page."""
    cards_html: List[str] = []
    for num, title, desc in _HERO_STEPS_DATA:
        cards_html.append(
            f"""
    <div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['timing_card']};">
        <div style="display: flex; gap: {spacing.GAPS['grid']}; align-items: flex-start;">
            <span style="color: {colors.SKY_LIGHT}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; font-size: {typography.FONT_SIZES['hero_step_num']};">{html.escape(num)}</span>
            <div>
                <strong style="color: {colors.TEXT_HEADING}; font-size: {typography.FONT_SIZES['subheading']};">{html.escape(title)}</strong>
                <div style="color: {colors.TEXT_MUTED}; font-size: 0.8rem; margin-top: 2px;">{html.escape(desc)}</div>
            </div>
        </div>
    </div>""".strip()
        )
    joined = "\n    ".join(cards_html)
    return f'<div style="display: flex; flex-direction: column; gap: {spacing.GAPS["base"]}; margin-top: 14px;">\n    {joined}\n</div>'


def render_workflow_stages_grid_html(webhook_port: Union[int, str] = 8000) -> str:
    """Render 5-stage horizontal NIST SP 800-61 & Wazuh SIEM workflow grid."""
    safe_port = html.escape(str(webhook_port))
    stages = [
        (
            "WAZUH SIEM",
            "Thu thập Cảnh báo",
            f"Nhận cảnh báo trực tiếp từ Wazuh OVA (:{safe_port} Webhook) hoặc kịch bản kiểm nghiệm.",
        ),
        *_WORKFLOW_STAGES_STATIC,
    ]
    stage_cards: List[str] = []
    for kicker, title, desc in stages:
        stage_cards.append(
            f"""
    <div style="background: {colors.BG_SURFACE}; border-top: 3px solid {colors.SKY_LIGHT}; border-left: 1px solid {colors.BORDER_DEFAULT}; border-right: 1px solid {colors.BORDER_DEFAULT}; border-bottom: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_sm']}; padding: {spacing.PADDINGS['timing_card']};">
        <div style="color: {colors.SKY_LIGHT}; font-size: {typography.FONT_SIZES['caption']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; text-transform: uppercase;">{html.escape(kicker)}</div>
        <div style="font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.TEXT_HEADING}; font-size: 0.88rem; margin: 4px 0;">{html.escape(title)}</div>
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['small']}; line-height: {typography.LINE_HEIGHTS['normal']};">{html.escape(desc)}</div>
    </div>""".strip()
        )
    joined = "\n    ".join(stage_cards)
    return f'<div style="display: grid; grid-template-columns: repeat(5, 1fr); gap: {spacing.GAPS["grid"]}; margin-bottom: {spacing.MARGINS["grid_bottom"]};">\n    {joined}\n</div>'


def render_home_bottom_cards_html() -> List[str]:
    """Return 3 HTML cards for the bottom row of the Overview Home view."""
    cards: List[str] = []
    for spec in HOME_BOTTOM_CARD_SPECS:
        cards.append(
            f"""
<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; border-radius: {spacing.RADII['card_lg']}; padding: {spacing.PADDINGS['bottom_card']}; height: 100%;">
    <div style="color: {colors.SKY_LIGHT}; font-size: {typography.FONT_SIZES['timing_sub']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; text-transform: uppercase;">{html.escape(spec['kicker'])}</div>
    <h3 style="margin: 6px 0 10px 0; color: {colors.TEXT_HEADING}; font-size: 1.12rem;">{html.escape(spec['title'])}</h3>
    <p style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['body']}; line-height: {typography.LINE_HEIGHTS['relaxed']};">{html.escape(spec['body'])}</p>
</div>
""".strip()
        )
    return cards
