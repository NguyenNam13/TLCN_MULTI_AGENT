"""Gmail-compatible inline HTML and plain-text incident summary templates."""

from __future__ import annotations

import html
import re
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from design.tokens.colors import EMAIL_PALETTE, EMAIL_SEVERITY_PALETTE
from design.tokens.status_labels import DEFAULT_ORGANIZATION_NAME
from design.tokens.typography import FONT_EMAIL


def _esc(value: Any) -> str:
    """Escape dynamic values for safe insertion into HTML markup and attributes."""
    return html.escape(str(value if value is not None else ""), quote=True)


def get_severity_palette(severity: str) -> Tuple[str, str]:
    """Return (foreground_hex, background_hex) badge colors for an incident severity."""
    key = str(severity or "DEFAULT").upper()
    return EMAIL_SEVERITY_PALETTE.get(key, EMAIL_SEVERITY_PALETTE["DEFAULT"])


def describe_action_status_label(
    approved: Optional[bool],
    execution_status: Optional[str] = None,
    is_rolled_back: bool = False,
) -> str:
    """Format a truthful Vietnamese status label for an incident response action."""
    exec_norm = str(execution_status or "").upper()
    if is_rolled_back or exec_norm == "ROLLED_BACK":
        return "ĐÃ HOÀN TÁC (ROLLED_BACK)"
    if exec_norm in {"ADVISORY_ONLY", "PROPOSED"}:
        return "Đề xuất cho SOC (Chưa thực thi)"
    if approved is True and exec_norm == "EXECUTED":
        return "Đã thực thi (Xác minh)"
    if approved is False:
        return "ĐÃ TỪ CHỐI"
    return "Đề xuất cho SOC (Chưa thực thi)"


def _format_inline_escaped_md(escaped_text: str) -> str:
    """Convert inline **bold** and `code` on ALREADY HTML-escaped text cleanly."""
    with_code = re.sub(
        r"`([^`]+)`",
        r'<code style="background:#eef2f7;padding:1px 4px;border-radius:3px;font-family:monospace;font-size:12px;">\1</code>',
        escaped_text,
    )
    return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", with_code)


def _format_exec_summary_html(exec_summary: str, pal: Mapping[str, str]) -> str:
    """Render markdown-formatted executive summary into structured Gmail-safe HTML lines."""
    raw = str(exec_summary or "").strip()
    if not raw:
        return f'<div style="margin-top:8px;color:{pal["text_dark"]};">Không có tóm tắt điều hành.</div>'

    parts: list[str] = []
    for raw_line in raw.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            parts.append('<div style="height:6px;"></div>')
            continue
        if stripped.startswith("#"):
            heading_txt = _format_inline_escaped_md(_esc(stripped.lstrip("#").strip()))
            parts.append(
                f'<div style="margin:8px 0 4px 0;font-size:13px;font-weight:700;color:{pal["text_dark"]};">{heading_txt}</div>'
            )
        elif stripped.startswith(("- ", "+ ")):
            item_txt = _format_inline_escaped_md(_esc(stripped[2:].strip()))
            parts.append(
                f'<div style="margin:2px 0 2px 10px;color:{pal["text_dark"]};">&#8226; {item_txt}</div>'
            )
        else:
            line_txt = _format_inline_escaped_md(_esc(stripped))
            parts.append(f'<div style="margin:3px 0;color:{pal["text_dark"]};">{line_txt}</div>')
    return "\n".join(parts)


def _build_trigger_card_html(
    trigger_evidence: Optional[Mapping[str, Any]],
    pal: Mapping[str, str],
    sev_fg: str,
    sev_bg: str,
) -> str:
    """Render a highlighted Trigger Evidence card at the top of the email body."""
    if not isinstance(trigger_evidence, Mapping) or not trigger_evidence:
        return ""
    rows: list[str] = []
    rule_id = str(trigger_evidence.get("rule_id") or "").strip()
    rule_desc = str(trigger_evidence.get("rule_description") or "").strip()
    if rule_id or rule_desc:
        r_val = f"Rule {_esc(rule_id)}" if rule_id else "Wazuh Rule"
        if rule_desc:
            r_val = f"{r_val} — {_esc(rule_desc)}"
        rows.append(f'<div><strong>Cảnh báo kích hoạt:</strong> {r_val}</div>')

    proc = str(trigger_evidence.get("process") or "").strip()
    parent = str(trigger_evidence.get("parent_process") or "").strip()
    cmd = str(trigger_evidence.get("command_line") or "").strip()
    if proc or cmd:
        proc_disp = f'<code style="font-family:monospace;">{_esc(proc)}</code>' if proc else "N/A"
        if parent:
            proc_disp = f'<code style="font-family:monospace;">{_esc(parent)}</code> &rarr; {proc_disp}'
        cmd_disp = f' &nbsp;|&nbsp; <code style="font-family:monospace;word-break:break-all;">{_esc(cmd)}</code>' if cmd else ""
        rows.append(f'<div style="margin-top:4px;"><strong>Tiến trình &amp; Lệnh:</strong> {proc_disp}{cmd_disp}</div>')

    decoded = str(trigger_evidence.get("decoded_command") or "").strip()
    if decoded:
        rows.append(
            f'<div style="margin-top:4px;"><strong>Giải mã Base64:</strong> '
            f'<code style="font-family:monospace;word-break:break-all;background:#fff;">{_esc(decoded)}</code></div>'
        )

    target_file = str(trigger_evidence.get("target_file") or "").strip()
    if target_file:
        rows.append(
            f'<div style="margin-top:4px;"><strong>Tệp mục tiêu:</strong> '
            f'<code style="font-family:monospace;word-break:break-all;">{_esc(target_file)}</code></div>'
        )

    ext_ips = [str(ip).strip() for ip in (trigger_evidence.get("external_ips") or []) if str(ip).strip()]
    if ext_ips:
        ip_html = ", ".join(f'<code style="font-family:monospace;">{_esc(ip)}</code>' for ip in ext_ips[:4])
        rows.append(f'<div style="margin-top:4px;"><strong>IP ngoại lai:</strong> {ip_html}</div>')

    if not rows:
        return ""
    return (
        f'<div style="margin:0 0 16px 0;padding:12px 14px;background:{sev_bg};'
        f'border:1px solid {pal["row_border"]};border-left:4px solid {sev_fg};border-radius:8px;font-size:13px;line-height:1.45;color:{pal["text_dark"]};">'
        f'<div style="font-weight:700;margin-bottom:6px;color:{sev_fg};">Bằng chứng Kích hoạt Chính (Trigger Evidence)</div>'
        + "".join(rows)
        + "</div>"
    )


def build_html_summary(
    *,
    incident_id: str,
    title: str,
    severity: str = "MEDIUM",
    status_display: str = "NEW",
    organization: str = DEFAULT_ORGANIZATION_NAME,
    created_ict: str = "N/A",
    exec_summary: str = "",
    sla_summary: str = "",
    confidence_pct: str = "N/A",
    mitre_techniques: Sequence[Mapping[str, Any]] = (),
    iocs: Sequence[Mapping[str, Any]] = (),
    actions: Sequence[Mapping[str, Any]] = (),
    compliance_note: str = "",
    action_required_count: int = 0,
    trigger_evidence: Optional[Mapping[str, Any]] = None,
) -> str:
    """Render the responsive Gmail-compatible inline-CSS HTML SOC incident summary."""
    sev_fg, sev_bg = get_severity_palette(severity)
    pal = EMAIL_PALETTE

    mitre_badges = "".join(
        f'<span style="display:inline-block;margin:2px 4px 2px 0;padding:3px 8px;'
        f'background:{pal["mitre_bg"]};color:{pal["mitre_fg"]};border:1px solid {pal["mitre_border"]};'
        f'border-radius:4px;font-size:12px;font-weight:600;">'
        f'{_esc(item.get("technique_id", item.get("id", "T?") ))} — {_esc(item.get("name", ""))}</span>'
        for item in mitre_techniques[:8]
    )
    if not mitre_badges:
        mitre_badges = f'<span style="color:{pal["text_dim"]};font-size:12px;">Không ghi nhận kỹ thuật MITRE.</span>'

    ioc_rows_html = "".join(
        f'<tr>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;color:{pal["text_dark"]};">{_esc(ioc.get("ioc_type", ioc.get("type", "N/A")))}</td>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;font-family:monospace;color:{pal["text_body"]};">{_esc(ioc.get("value", ""))}</td>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;color:{pal["text_muted"]};">{_esc(ioc.get("risk_score", ioc.get("threat_score", 0)))}</td>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;color:{sev_fg if ioc.get("is_malicious") else pal["text_dim"]};">{"Độc hại" if ioc.get("is_malicious") else "Theo dõi"}</td>'
        f'</tr>'
        for ioc in iocs[:10]
    )
    if not ioc_rows_html:
        ioc_rows_html = f'<tr><td colspan="4" style="padding:8px;font-size:12px;color:{pal["text_dim"]};">Không có IoC nổi bật.</td></tr>'

    action_rows_html = "".join(
        f'<tr>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;font-weight:600;color:{pal["text_dark"]};">{_esc(act.get("action_type", "N/A"))}</td>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;font-family:monospace;color:{pal["text_body"]};">{_esc(act.get("target", "N/A"))}</td>'
        f'<td style="padding:7px 8px;border-bottom:1px solid {pal["row_border"]};font-size:12px;color:{pal["text_muted"]};">{_esc(act.get("status_label") or describe_action_status_label(act.get("approved"), act.get("execution_status"), bool(act.get("is_rolled_back"))))}</td>'
        f'</tr>'
        for act in actions[:12]
    )
    if not action_rows_html:
        action_rows_html = f'<tr><td colspan="3" style="padding:8px;font-size:12px;color:{pal["text_dim"]};">Chưa có hành động ứng phó.</td></tr>'

    hitl_banner = ""
    if action_required_count > 0:
        hitl_banner = (
            f'<div style="margin:0 0 16px 0;padding:10px 14px;background:{sev_bg};'
            f'border-left:4px solid {sev_fg};border-radius:6px;font-size:13px;color:{pal["text_dark"]};">'
            f'<strong>Cần SOC rà soát (Advisory Handoff):</strong> Hiện có <strong>{_esc(action_required_count)}</strong> '
            f'hành động khuyến nghị đang chờ chuyên viên SOC xác nhận/thực thi thủ công trên Dashboard.</div>'
        )

    trigger_card_html = _build_trigger_card_html(trigger_evidence, pal, sev_fg, sev_bg)
    exec_summary_html = _format_exec_summary_html(exec_summary, pal)

    return f"""<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><title>SOC Alert {_esc(incident_id)}</title></head>
<body style="margin:0;padding:20px;background-color:{pal["outer_bg"]};font-family:{FONT_EMAIL};color:{pal["text_body"]};">
  <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:680px;margin:0 auto;background-color:{pal["card_bg"]};border:1px solid {pal["border"]};border-radius:10px;overflow:hidden;">
    <tr>
      <td style="padding:18px 24px;background-color:{pal["header_bg"]};color:#ffffff;">
        <div style="font-size:11px;letter-spacing:0.8px;text-transform:uppercase;color:#94a3b8;margin-bottom:4px;">{_esc(organization)}</div>
        <div style="font-size:20px;font-weight:700;line-height:1.3;">{_esc(title)}</div>
        <div style="margin-top:10px;">
          <span style="display:inline-block;padding:4px 10px;border-radius:999px;background:{sev_bg};color:{sev_fg};border:1px solid {sev_fg};font-size:12px;font-weight:700;">Mức độ: {_esc(severity)}</span>
          <span style="display:inline-block;margin-left:8px;font-size:12px;color:#e2e8f0;">Mã: <strong>{_esc(incident_id)}</strong> • {_esc(created_ict)}</span>
        </div>
      </td>
    </tr>
    <tr>
      <td style="padding:20px 24px;">
        {hitl_banner}
        {trigger_card_html}
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:16px;background:{pal["section_bg"]};border:1px solid {pal["row_border"]};border-radius:8px;">
          <tr>
            <td style="padding:12px 14px;font-size:13px;line-height:1.45;">
              <div><strong>Trạng thái phân tích:</strong> {_esc(status_display)} &nbsp;|&nbsp; <strong>Độ tin cậy:</strong> {_esc(confidence_pct)}</div>
              <div style="margin-top:6px;"><strong>Thời gian phân tích &amp; Khuyến nghị:</strong> <span style="color:{pal["accent_sla"]};font-weight:600;">{_esc(sla_summary or "Đang theo dõi")}</span></div>
              <div style="margin-top:8px;">{exec_summary_html}</div>
            </td>
          </tr>
        </table>

        <div style="margin-bottom:16px;">
          <div style="font-size:14px;font-weight:700;color:{pal["accent_mitre"]};margin-bottom:8px;">Kỹ thuật MITRE ATT&amp;CK</div>
          {mitre_badges}
        </div>

        <div style="margin-bottom:16px;">
          <div style="font-size:14px;font-weight:700;color:{pal["accent_ioc"]};margin-bottom:8px;">Chỉ dấu Xâm nhập (IoC)</div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid {pal["row_border"]};border-collapse:collapse;">
            <tr style="background:{pal["section_bg"]};">
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Loại</th>
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Giá trị</th>
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Điểm</th>
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Đánh giá</th>
            </tr>
            {ioc_rows_html}
          </table>
        </div>

        <div style="margin-bottom:16px;">
          <div style="font-size:14px;font-weight:700;color:{pal["accent_action"]};margin-bottom:8px;">Khuyến nghị Hành động Ứng phó (Chờ SOC triển khai)</div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid {pal["row_border"]};border-collapse:collapse;">
            <tr style="background:{pal["section_bg"]};">
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Hành động</th>
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Mục tiêu</th>
              <th align="left" style="padding:7px 8px;font-size:12px;border-bottom:1px solid {pal["border"]};">Trạng thái</th>
            </tr>
            {action_rows_html}
          </table>
        </div>

        <div style="padding:10px 12px;background:{pal["section_bg"]};border-left:3px solid {pal["accent_compliance"]};font-size:12px;color:{pal["text_muted"]};">
          <strong>Lưu ý Tuân thủ:</strong> {_esc(compliance_note or "Lưu trữ nhật ký điều tra theo Nghị định 13/2023/NĐ-CP.")}
        </div>
      </td>
    </tr>
  </table>
</body>
</html>"""


def build_plain_text_summary(
    *,
    incident_id: str,
    title: str,
    severity: str = "MEDIUM",
    status_display: str = "NEW",
    organization: str = DEFAULT_ORGANIZATION_NAME,
    created_ict: str = "N/A",
    exec_summary: str = "",
    sla_summary: str = "",
    confidence_pct: str = "N/A",
    mitre_techniques: Sequence[Mapping[str, Any]] = (),
    iocs: Sequence[Mapping[str, Any]] = (),
    actions: Sequence[Mapping[str, Any]] = (),
    compliance_note: str = "",
    action_required_count: int = 0,
    trigger_evidence: Optional[Mapping[str, Any]] = None,
) -> str:
    """Build the multipart plain-text fallback version of the SOC alert email."""
    lines = [
        f"[{organization}] CẢNH BÁO SỰ CỐ AN NINH MẠNG",
        "=" * 60,
        f"Mã sự cố     : {incident_id}",
        f"Tiêu đề      : {title}",
        f"Mức độ       : {severity} | Độ tin cậy: {confidence_pct}",
        f"Phân tích    : {status_display}",
        f"Thời điểm    : {created_ict}",
        f"Phân tích SLA: {sla_summary or 'Đang theo dõi'}",
        (
            f"Khuyến nghị  : {len(actions)} hành động (Chờ SOC thực thi thủ công; {action_required_count} mục cần rà soát HITL)"
            if actions
            else "Khuyến nghị  : 0 hành động"
        ),
    ]
    if isinstance(trigger_evidence, Mapping):
        trig_lines: list[str] = []
        if trigger_evidence.get("rule_id") or trigger_evidence.get("rule_description"):
            trig_lines.append(
                f"  - Rule: {trigger_evidence.get('rule_id') or 'N/A'} — {trigger_evidence.get('rule_description') or ''}".rstrip(" —")
            )
        if trigger_evidence.get("process") or trigger_evidence.get("command_line"):
            trig_lines.append(
                f"  - Process/Cmd: {trigger_evidence.get('process') or 'N/A'} | {trigger_evidence.get('command_line') or ''}".rstrip(" |")
            )
        if trigger_evidence.get("decoded_command"):
            trig_lines.append(f"  - Decoded Base64: {trigger_evidence.get('decoded_command')}")
        if trigger_evidence.get("target_file"):
            trig_lines.append(f"  - Target File: {trigger_evidence.get('target_file')}")
        if trigger_evidence.get("external_ips"):
            trig_lines.append(f"  - External IPs: {', '.join(trigger_evidence['external_ips'][:4])}")
        if trig_lines:
            lines.extend(["", "0. BẰNG CHỨNG KÍCH HOẠT (TRIGGER EVIDENCE):", *trig_lines])
    lines.extend(
        [
            "",
            "1. TÓM TẮT ĐIỀU HÀNH:",
            exec_summary or "Không có tóm tắt.",
            "",
            "2. KỸ THUẬT MITRE ATT&CK:",
        ]
    )
    if mitre_techniques:
        for tech in mitre_techniques[:8]:
            lines.append(
                f"  - {tech.get('technique_id', tech.get('id', 'T?'))}: {tech.get('name', '')}"
            )
    else:
        lines.append("  - Không ghi nhận.")

    lines.append("")
    lines.append("3. CHỈ DẤU XÂM NHẬP (IoC):")
    if iocs:
        for ioc in iocs[:10]:
            flag = "Độc hại" if ioc.get("is_malicious") else "Theo dõi"
            lines.append(
                f"  - [{ioc.get('ioc_type', ioc.get('type', 'N/A'))}] {ioc.get('value', '')} "
                f"(Score={ioc.get('risk_score', ioc.get('threat_score', 0))}, {flag})"
            )
    else:
        lines.append("  - Không có IoC nổi bật.")

    lines.append("")
    lines.append("4. KHUYẾN NGHỊ HÀNH ĐỘNG ỨNG PHÓ (CHỜ SOC TRIỂN KHAI):")
    if actions:
        for act in actions[:12]:
            status_lbl = act.get("status_label") or describe_action_status_label(
                act.get("approved"), act.get("execution_status"), bool(act.get("is_rolled_back"))
            )
            lines.append(f"  - {act.get('action_type', 'N/A')} -> {act.get('target', 'N/A')} [{status_lbl}]")
    else:
        lines.append("  - Chưa có hành động ứng phó.")

    lines.extend(
        [
            "",
            "5. LƯU Ý TUÂN THỦ:",
            compliance_note or "Lưu trữ nhật ký theo Nghị định 13/2023/NĐ-CP.",
        ]
    )
    return "\n".join(lines)
