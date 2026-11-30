# -*- coding: utf-8 -*-
"""HTML banner templates and KPI metric card specifications for SOC Dashboard."""

import html
from typing import Any, Dict, List, Optional, Union

from design.tokens import animations, colors, spacing, status_labels, typography

_TIMING_ACCENT_MAP: Dict[str, str] = {
    "amber": colors.AMBER,
    "sky": colors.SKY_LIGHT,
    "emerald": colors.EMERALD,
    "muted": colors.TEXT_MUTED,
    colors.AMBER: colors.AMBER,
    colors.SKY_LIGHT: colors.SKY_LIGHT,
    colors.EMERALD: colors.EMERALD,
    colors.TEXT_MUTED: colors.TEXT_MUTED,
}


def render_standby_banner_html(
    incident_id: str,
    wazuh_ova_ip: str,
    webhook_port: Union[int, str],
) -> str:
    """Render Wazuh SIEM Live Standby hero banner HTML with XSS-safe escaping."""
    safe_id = html.escape(str(incident_id or "INC-STANDBY"))
    safe_ova = html.escape(str(wazuh_ova_ip or ""))
    safe_port = html.escape(str(webhook_port))

    return f"""
<div style="
    background: {colors.BANNER_GRADIENTS['standby']};
    border: 1px solid {colors.SKY_LIGHT};
    border-radius: {spacing.RADII['card_lg']};
    padding: {spacing.PADDINGS['banner']};
    margin-bottom: {spacing.MARGINS['section_bottom']};
    color: {colors.TEXT_PRIMARY};
    box-shadow: {animations.SHADOWS['banner']};
">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
        <span style="
            background: {colors.SKY_DARK};
            color: {colors.TEXT_WHITE};
            font-weight: {typography.FONT_WEIGHTS['extrabold']};
            font-size: 14px;
            letter-spacing: {typography.LETTER_SPACINGS['uppercase']};
            text-transform: uppercase;
            padding: {spacing.PADDINGS['badge_pill']};
            border-radius: {spacing.RADII['pill']};
        ">WAZUH SIEM LIVE MODE: ĐANG LẮNG NGHE (STANDBY)</span>
        <span style="color: {colors.TEXT_BODY}; font-size: 15px;">Phiên làm việc: <strong style="color: {colors.SKY_LIGHT};">{safe_id}</strong></span>
    </div>
    <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: {spacing.GAPS['lg']};">
        <div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 15px; margin-bottom: 4px;">Trạng thái Cổng Webhook:</div>
            <div style="font-size: {typography.FONT_SIZES['standby_title']}; font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.EMERALD_LIGHT}; line-height: {typography.LINE_HEIGHTS['tight']};">
                Sẵn sàng nhận cảnh báo từ Wazuh OVA (:{safe_port}/api/v1/wazuh-alert)
            </div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 15px; margin-top: 6px;">
                Chưa ghi nhận cảnh báo mới. Vui lòng bật máy chủ Wazuh OVA ({safe_ova}) hoặc chọn kịch bản mẫu từ menu bên trái để điều tra.
            </div>
        </div>
        <div style="text-align: right;">
            <div style="color: {colors.TEXT_MUTED}; font-size: 14px;">Mức Rủi ro</div>
            <div style="font-size: 16px; font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.SKY_LIGHT};">CHỜ CẢNH BÁO</div>
        </div>
    </div>
</div>
""".strip()


def render_attack_detection_banner_html(
    incident_id: str,
    attack_type: str,
    initial_vector: str,
    severity: str,
    confidence_pct: Union[int, float],
    is_benign: bool,
) -> str:
    """Render Attack Detection or Benign Hero Banner HTML."""
    badge_bg = colors.EMERALD if is_benign else colors.RED
    badge_text = "HOẠT ĐỘNG THƯỜNG NHẬT / BENIGN" if is_benign else "PHÁT HIỆN TẤN CÔNG (ATTACK DETECTED)"
    border_color = colors.EMERALD if is_benign else colors.RED_DARK
    banner_bg = colors.BANNER_GRADIENTS["benign"] if is_benign else colors.BANNER_GRADIENTS["attack"]
    sev_color = colors.EMERALD_LIGHT if is_benign else colors.RED_LIGHT

    safe_id = html.escape(str(incident_id or "N/A"))
    safe_attack = html.escape(str(attack_type or "Chưa xác định"))
    safe_vector = html.escape(str(initial_vector or "Chưa xác định"))
    safe_severity = html.escape(str(severity or "UNKNOWN"))
    safe_conf = html.escape(str(int(confidence_pct)))

    return f"""
<div style="
    background: {banner_bg};
    border: 1px solid {border_color};
    border-radius: {spacing.RADII['card_lg']};
    padding: {spacing.PADDINGS['banner']};
    margin-bottom: {spacing.MARGINS['section_bottom']};
    color: {colors.TEXT_PRIMARY};
    box-shadow: {animations.SHADOWS['banner']};
">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
        <span style="
            background: {badge_bg};
            color: {colors.TEXT_WHITE};
            font-weight: {typography.FONT_WEIGHTS['bold']};
            font-size: 12px;
            letter-spacing: {typography.LETTER_SPACINGS['uppercase']};
            text-transform: uppercase;
            padding: {spacing.PADDINGS['badge_pill']};
            border-radius: {spacing.RADII['pill']};
        ">{html.escape(badge_text)}</span>
        <span style="color: {colors.TEXT_BODY}; font-size: 13px;">Mã sự cố: <strong style="color: {colors.SKY_LIGHT};">{safe_id}</strong></span>
    </div>
    <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: {spacing.GAPS['lg']};">
        <div>
            <div style="color: {colors.TEXT_MUTED}; font-size: 13px; margin-bottom: 4px;">Định danh Loại Tấn công:</div>
            <div style="font-size: {typography.FONT_SIZES['banner_title']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; color: {colors.TEXT_WHITE}; line-height: {typography.LINE_HEIGHTS['tight']};">
                {safe_attack}
            </div>
        </div>
        <div style="display: flex; gap: {spacing.GAPS['xl']}; align-items: center;">
            <div style="text-align: right;">
                <div style="color: {colors.TEXT_MUTED}; font-size: 12px;">Vector Xâm nhập</div>
                <div style="font-size: 14px; font-weight: {typography.FONT_WEIGHTS['semibold']}; color: {colors.TEXT_HEADING};">{safe_vector}</div>
            </div>
            <div style="background: rgba(255,255,255,0.15); width: 1px; height: 32px;"></div>
            <div style="text-align: right;">
                <div style="color: {colors.TEXT_MUTED}; font-size: 12px;">Mức Rủi ro</div>
                <div style="font-size: 14px; font-weight: {typography.FONT_WEIGHTS['bold']}; color: {sev_color};">{safe_severity}</div>
            </div>
            <div style="background: rgba(255,255,255,0.15); width: 1px; height: 32px;"></div>
            <div style="text-align: right;">
                <div style="color: {colors.TEXT_MUTED}; font-size: 12px;">Độ tin cậy AI</div>
                <div style="font-size: 14px; font-weight: {typography.FONT_WEIGHTS['bold']}; color: {colors.SKY_LIGHT};">{safe_conf}%</div>
            </div>
        </div>
    </div>
</div>
""".strip()


def _resolve_timing_cards_payload(payload: Dict[str, Any]) -> Dict[str, str]:
    """Normalize either pre-formatted card fields or raw timing summary fields into 4 card specs."""
    if "card1_val" in payload:
        raw_accent = str(payload.get("card3_accent") or payload.get("card3_tone") or "muted")
        accent = _TIMING_ACCENT_MAP.get(raw_accent, colors.TEXT_MUTED)
        return {
            "card1_val": str(payload.get("card1_val") or "Đang chờ cảnh báo..."),
            "card1_sub": str(payload.get("card1_sub") or "Wazuh SIEM Standby"),
            "card2_val": str(payload.get("card2_val") or status_labels.UNMEASURED_SHORT_LABEL),
            "card2_sub": str(payload.get("card2_sub") or "Chưa hoàn tất Triage"),
            "card3_val": str(payload.get("card3_val") or status_labels.UNMEASURED_SHORT_LABEL),
            "card3_sub": str(payload.get("card3_sub") or "Chưa đo (Chỉ đề xuất khuyến nghị)"),
            "card3_accent": accent,
            "card4_val": str(payload.get("card4_val") or status_labels.UNMEASURED_SHORT_LABEL),
            "card4_sub": str(payload.get("card4_sub") or "Đang phân tích"),
        }

    is_standby = bool(payload.get("is_standby"))
    received_disp = payload.get("received_time_display")
    if is_standby or not received_disp:
        card1_val = "Đang chờ cảnh báo..."
        card1_sub = "Wazuh SIEM Standby"
    else:
        raw_cnt = int(payload.get("raw_logs_count") or 0)
        inc_id = payload.get("incident_id") or "N/A"
        card1_val = str(received_disp)
        card1_sub = f"Mã: {inc_id} • {raw_cnt} log thô"

    triaged_disp = payload.get("triaged_time_display")
    card2_val = str(payload.get("mtta_display") or status_labels.UNMEASURED_SHORT_LABEL)
    card2_sub = f"Phân loại lúc {triaged_disp}" if triaged_disp else "Chưa hoàn tất Triage"

    cur_status = str(payload.get("status") or "").upper()
    executed_cnt = int(payload.get("executed_actions_count") or 0)
    pending_cnt = int(payload.get("pending_actions_count") or 0)
    auto_flag = bool(payload.get("auto_responded"))
    responded_disp = payload.get("responded_time_display")

    if cur_status == "AWAITING_APPROVAL":
        card3_val = str(payload.get("response_proposal_display") or status_labels.UNMEASURED_SHORT_LABEL)
        card3_sub = f"Đang chờ duyệt HITL ({pending_cnt} hành động)"
        card3_accent = colors.AMBER
    elif cur_status == "CLOSED_FALSE_POSITIVE":
        card3_val = str(payload.get("mttc_display") or "Không cần cô lập (FP)")
        card3_sub = "Đóng sớm False Positive (0 hành động)"
        card3_accent = colors.SKY_LIGHT
    elif responded_disp or payload.get("mttc_seconds") is not None:
        card3_val = str(payload.get("mttc_display") or status_labels.UNMEASURED_SHORT_LABEL)
        if executed_cnt == 0:
            card3_sub = "Chỉ đề xuất cho SOC (Chưa thực thi)"
        else:
            mode_tag = " • Auto-SOAR" if auto_flag else ""
            card3_sub = f"Kích hoạt {responded_disp or 'N/A'} • {executed_cnt} EXECUTED{mode_tag}"
        card3_accent = colors.EMERALD
    else:
        prop_disp = payload.get("response_proposal_display")
        if payload.get("response_proposal_seconds") is not None and prop_disp:
            card3_val = str(prop_disp)
        else:
            card3_val = str(payload.get("mttc_display") or status_labels.UNMEASURED_SHORT_LABEL)
        card3_sub = (
            "Chỉ đề xuất cho SOC (Chưa thực thi)"
            if executed_cnt == 0
            else f"Chờ kích hoạt ngăn chặn ({executed_cnt} EXECUTED)"
        )
        card3_accent = colors.TEXT_MUTED

    email_status = str(payload.get("email_status") or "").upper()
    email_recipient = str(payload.get("email_recipient") or "king18022005@gmail.com")
    email_badge = status_labels.EMAIL_STATUS_LABELS.get(
        email_status, status_labels.EMAIL_STATUS_LABELS["DEFAULT"]
    )
    resolved_disp = payload.get("resolved_time_display")
    resolved_note = str(resolved_disp) if resolved_disp else str(payload.get("sla_status") or "Đang phân tích")
    card4_val = str(payload.get("mttr_display") or status_labels.UNMEASURED_SHORT_LABEL)
    card4_sub = f"{resolved_note} • {email_badge} ({email_recipient})"

    return {
        "card1_val": card1_val,
        "card1_sub": card1_sub,
        "card2_val": card2_val,
        "card2_sub": card2_sub,
        "card3_val": card3_val,
        "card3_sub": card3_sub,
        "card3_accent": card3_accent,
        "card4_val": card4_val,
        "card4_sub": card4_sub,
    }


def render_incident_timing_banner_html(
    summary: Optional[Dict[str, Any]] = None,
    **kwargs: Any,
) -> str:
    """Render 4-column Dark SOC Timing Banner HTML (data-testid='incident_timing_banner')."""
    merged: Dict[str, Any] = dict(summary or {})
    if kwargs:
        merged.update(kwargs)
    cards = _resolve_timing_cards_payload(merged)
    c3_accent = cards["card3_accent"]

    return f"""
<div data-testid="incident_timing_banner" style="
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: {spacing.GAPS['grid']};
    margin: {spacing.MARGINS['timing_banner']};
">
    <div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_SUBTLE}; border-top: 3px solid {colors.SKY_LIGHT}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['timing_card']};">
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['timing_label']}; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['badge']};">Thời điểm Tiếp nhận Sự cố</div>
        <div style="color: {colors.TEXT_PRIMARY}; font-size: {typography.FONT_SIZES['timing_value']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['timing']};">{html.escape(cards['card1_val'])}</div>
        <div style="color: {colors.TEXT_DIM}; font-size: {typography.FONT_SIZES['timing_sub']}; margin-top: 4px;">{html.escape(cards['card1_sub'])}</div>
    </div>
    <div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_SUBTLE}; border-top: 3px solid {colors.PURPLE}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['timing_card']};">
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['timing_label']}; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['badge']};">Tiếp nhận &amp; Phân loại (MTTA)</div>
        <div style="color: {colors.PURPLE_PALE}; font-size: {typography.FONT_SIZES['timing_value']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['timing']};">{html.escape(cards['card2_val'])}</div>
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['timing_sub']}; margin-top: 4px;">{html.escape(cards['card2_sub'])}</div>
    </div>
    <div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_SUBTLE}; border-top: 3px solid {c3_accent}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['timing_card']};">
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['timing_label']}; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['badge']};">Độ trễ Khuyến nghị / MTTC</div>
        <div style="color: {c3_accent}; font-size: {typography.FONT_SIZES['timing_value']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['timing']};">{html.escape(cards['card3_val'])}</div>
        <div style="color: {colors.TEXT_BODY}; font-size: {typography.FONT_SIZES['timing_sub']}; margin-top: 4px;">{html.escape(cards['card3_sub'])}</div>
    </div>
    <div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_SUBTLE}; border-top: 3px solid {colors.EMERALD}; border-radius: {spacing.RADII['card']}; padding: {spacing.PADDINGS['timing_card']};">
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['timing_label']}; font-weight: {typography.FONT_WEIGHTS['bold']}; text-transform: uppercase; letter-spacing: {typography.LETTER_SPACINGS['badge']};">Hoàn tất Phân tích &amp; Báo cáo</div>
        <div style="color: {colors.EMERALD_LIGHT}; font-size: {typography.FONT_SIZES['timing_value']}; font-weight: {typography.FONT_WEIGHTS['extrabold']}; margin-top: 6px; line-height: {typography.LINE_HEIGHTS['timing']};">{html.escape(cards['card4_val'])}</div>
        <div style="color: {colors.TEXT_MUTED}; font-size: {typography.FONT_SIZES['timing_sub']}; margin-top: 4px;">{html.escape(cards['card4_sub'])}</div>
    </div>
</div>
""".strip()


def build_kpi_card_specs(metrics: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build 6 Streamlit st.metric specifications from pure KPI dictionary."""
    attack_type = str(metrics.get("attack_type") or "Chưa xác định")
    attack_cat = str(metrics.get("attack_category") or "UNKNOWN")
    severity = str(metrics.get("severity") or "UNKNOWN")
    sev_display = status_labels.SEVERITY_DISPLAY_MAP.get(severity, severity)
    confidence = float(metrics.get("confidence_score") or 0.0)
    conf_pct = f"{int(confidence * 100)}%"
    parsed_cnt = int(metrics.get("parsed_events_count") or 0)
    raw_cnt = int(metrics.get("raw_logs_count") or 0)
    ioc_cnt = int(metrics.get("ioc_count") or 0)
    mal_ioc_cnt = int(metrics.get("malicious_ioc_count") or 0)
    pending = int(metrics.get("pending_actions") or 0)
    approved = int(metrics.get("approved_actions") or 0)
    total_actions = int(metrics.get("total_actions") or 0)

    return [
        {
            "label": "Loại Tấn Công",
            "value": attack_type[:20] + ("..." if len(attack_type) > 20 else ""),
            "delta": None,
            "delta_color": "normal",
            "help": f"Định danh: {attack_type} ({attack_cat})",
        },
        {
            "label": "Trạng thái phân tích",
            "value": status_labels.STATUS_DISPLAY_MAP.get(str(metrics.get("status") or "").upper(), str(metrics.get("status") or "N/A")),
            "delta": None,
            "delta_color": "normal",
            "help": "Trạng thái hiện tại trong vòng đời phân tích & khuyến nghị",
        },
        {
            "label": "Mức độ nghiêm trọng",
            "value": sev_display,
            "delta": f"Tin cậy: {conf_pct}" if confidence > 0 else None,
            "delta_color": "normal",
            "help": "Đánh giá từ Triage Agent dựa trên Rule và Mô hình AI",
        },
        {
            "label": "Nhật ký & Sự kiện",
            "value": f"{parsed_cnt} sự kiện",
            "delta": f"Từ {raw_cnt} logs thô",
            "delta_color": "off",
            "help": "Số lượng log đã được Ingestion Agent phân tích bóc tách",
        },
        {
            "label": "Chỉ số xâm phạm (IoC)",
            "value": f"{ioc_cnt} IoCs",
            "delta": f"{mal_ioc_cnt} độc hại" if mal_ioc_cnt > 0 else "0 độc hại",
            "delta_color": "inverse" if mal_ioc_cnt > 0 else "normal",
            "help": "Chỉ số IoC được Threat Intel Agent trích xuất và làm giàu",
        },
        {
            "label": "Hành động HITL",
            "value": f"{pending} Chờ duyệt",
            "delta": f"Đã duyệt: {approved}/{total_actions}",
            "delta_color": "inverse" if pending > 0 else "normal",
            "help": "Các hành động ngăn chặn theo NIST SP 800-61 đang đợi chuyên viên SOC xử lý",
        },
    ]
