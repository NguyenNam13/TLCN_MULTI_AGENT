"""Executive summary phrasing, detailed findings 2.1-2.7, rollback audit, and citations."""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple, Union


def format_trigger_snapshot_md(snapshot: Optional[Dict[str, Any]]) -> str:
    """Format high-signal trigger evidence bullets (rule, process/command, file, external IP)."""
    if not isinstance(snapshot, dict) or not snapshot:
        return ""
    lines: list[str] = []
    rule_id = str(snapshot.get("rule_id") or "").strip()
    rule_desc = str(snapshot.get("rule_description") or "").strip()
    if rule_id or rule_desc:
        rule_txt = f"Rule `{rule_id}`" if rule_id else "Wazuh Alert"
        if rule_desc:
            rule_txt = f"{rule_txt} — {rule_desc}"
        lines.append(f"- **Cảnh báo kích hoạt:** {rule_txt}")

    proc = str(snapshot.get("process") or "").strip()
    parent = str(snapshot.get("parent_process") or "").strip()
    cmd = str(snapshot.get("command_line") or "").strip()
    if proc or cmd:
        proc_part = f"`{proc}`" if proc else "`N/A`"
        if parent:
            proc_part = f"`{parent}` -> {proc_part}"
        cmd_part = f" | Lệnh: `{cmd}`" if cmd else ""
        lines.append(f"- **Tiến trình & Dòng lệnh:** {proc_part}{cmd_part}")

    decoded = str(snapshot.get("decoded_command") or "").strip()
    if decoded:
        lines.append(f"- **Lệnh giải mã (Deobfuscated):** `{decoded}`")

    target_file = str(snapshot.get("target_file") or "").strip()
    if target_file:
        lines.append(f"- **Tệp tin mục tiêu:** `{target_file}`")

    ext_ips = [str(ip).strip() for ip in (snapshot.get("external_ips") or []) if str(ip).strip()]
    if ext_ips:
        lines.append(f"- **IP ngoại lai liên quan:** {', '.join(f'`{ip}`' for ip in ext_ips[:4])}")

    if not lines:
        return ""
    return "**Dấu hiệu kích hoạt chính (Trigger Evidence):**\n" + "\n".join(lines)


def render_executive_summary_text(
    incident_id: str,
    is_fp: bool,
    severity_str: str,
    confidence_pct: str,
    attack_summary: str,
    containment_status: str,
    sla_summary: str,
) -> str:
    """Format the executive CISO/CIO summary paragraph without business computation."""
    if is_fp:
        return (
            f"Sự cố `{incident_id}` đã được hệ thống đa tác tử phân tích đồng thuận và kết luận là "
            f"**Dương tính giả (False Positive)** (độ tin cậy {confidence_pct}). "
            f"Không phát hiện xâm nhập thực sự; trạng thái phân tích: **{containment_status}**. "
            f"SLA đánh giá: {sla_summary}."
        )
    return (
        f"Sự cố `{incident_id}` được phân loại ở mức độ **{severity_str}** (độ tin cậy {confidence_pct}) "
        f"với bản chất: {attack_summary}. Trạng thái phân tích & báo cáo: **{containment_status}**. "
        f"Đánh giá SLA: {sla_summary}."
    )


def render_executive_summary_bullets(
    *,
    organization_name: str,
    incident_id: str,
    severity: str,
    attack_type: Optional[str],
    attack_nature: str,
    hosts_str: str,
    users_str: str,
    status_display: str,
    action_status_text: str,
    trigger_snapshot_md: str = "",
) -> str:
    """Render the structured C-level bullet executive summary block, leading with trigger evidence."""
    bullets = (
        f"Báo cáo phát hiện & phân tích sự cố do {organization_name} tổng hợp (hệ thống hỗ trợ phát hiện và khuyến nghị, không tự động xử lý).\n"
        f"- Mã định danh sự cố: {incident_id}\n"
        f"- Mức độ nghiêm trọng: {severity}\n"
        f"- Định danh loại tấn công: {attack_type or 'Chưa xác định'}\n"
        f"- Bản chất cuộc tấn công: {attack_nature}\n"
        f"- Phạm vi ảnh hưởng:\n"
        f"  + Máy chủ / Máy trạm bị nhắm tới: {hosts_str}\n"
        f"  + Tài khoản người dùng liên quan: {users_str}\n"
        f"- Trạng thái phân tích & báo cáo: {status_display}\n"
        f"- Tình trạng khuyến nghị ứng phó: {action_status_text}"
    )
    cleaned_trigger = (trigger_snapshot_md or "").strip()
    if cleaned_trigger:
        return f"{cleaned_trigger}\n\n{bullets}"
    return bullets


def render_detailed_findings_sections(sections_data: Dict[str, str]) -> str:
    """Render subsections 2.1 through 2.6 for detailed investigation findings."""
    ordered_titles = [
        ("2.1", "Tóm tắt Khởi phát & Phạm vi Ảnh hưởng", sections_data.get("2.1", "Chưa ghi nhận dữ liệu.")),
        ("2.2", "Phân tích Tiến trình & Cây thực thi (RCA)", sections_data.get("2.2", "Chưa có dữ liệu tiến trình.")),
        ("2.3", "Làm giàu Tình báo Mối đe dọa (CTI & IoCs)", sections_data.get("2.3", "Chưa có IoC nổi bật.")),
        ("2.4", "Chiến thuật & Kỹ thuật MITRE ATT&CK", sections_data.get("2.4", "Chưa ánh xạ kỹ thuật MITRE.")),
        ("2.5", "Đánh giá Biện pháp Ứng phó & Phê duyệt HITL", sections_data.get("2.5", "Chưa có hành động ứng phó.")),
        ("2.6", "Tuân thủ Pháp lý & Khuyến nghị Tác chiến", sections_data.get("2.6", "Lưu trữ nhật ký theo quy định.")),
    ]
    blocks = [f"### {num} {title}\n{body}" for num, title, body in ordered_titles]
    return "\n\n".join(blocks)


def render_detailed_findings_report(sections: Sequence[Tuple[str, str]]) -> str:
    """Render ordered detailed findings blocks (2.1..2.6) from precomputed (heading, body) pairs."""
    return "\n\n".join(f"{heading}\n{body}" if body else heading for heading, body in sections)


def render_rollback_audit_table_md(rollback_rows: Sequence[Dict[str, str]]) -> str:
    """Render a Markdown audit table for approved, rejected, or rolled-back actions."""
    if not rollback_rows:
        return (
            "*Không ghi nhận hành động hoàn tác nào "
            "(Các biện pháp can thiệp đang duy trì hiệu lực hoặc sự cố kết thúc bình thường).*"
        )

    has_extended_cols = any("rollback_by" in row or "rollback_cmd" in row for row in rollback_rows)
    if has_extended_cols:
        lines = [
            "| Mã hành động | Loại hành động | Mục tiêu | Lý do hoàn tác | Người thực hiện | Lệnh hoàn tác khôi phục |",
            "| :---: | :--- | :--- | :---: | :---: | :--- |",
        ]
        for row in rollback_rows:
            lines.append(
                f"| `{row.get('action_id', 'N/A')}` | {row.get('action_type', 'N/A')} | "
                f"`{row.get('target', 'N/A')}` | **{row.get('reason', 'Chưa rõ')}** | "
                f"`{row.get('rollback_by', 'SOC Analyst')}` | "
                f"`{row.get('rollback_cmd', 'Khôi phục trạng thái ban đầu')}` |"
            )
        lines.append("")
        lines.append(
            "> ℹ️ **Đánh giá hiện trạng:** Tất cả các hành động trên đã được thu hồi và khôi phục cấu hình an toàn, "
            "loại bỏ gián đoạn vận hành hoặc gỡ bỏ chặn nhầm do dương tính giả."
        )
        return "\n".join(lines)

    lines = [
        "| Mã hành động | Loại hành động | Mục tiêu | Trạng thái | Ghi chú kiểm toán |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in rollback_rows:
        lines.append(
            f"| {row.get('action_id', 'N/A')} | {row.get('action_type', 'N/A')} | "
            f"`{row.get('target', 'N/A')}` | {row.get('status', 'N/A')} | "
            f"{row.get('reason', '-')} |"
        )
    return "\n".join(lines)


def render_evidence_citations_md(
    citations: Sequence[Union[str, Dict[str, str]]],
    heading: Optional[str] = "### 2.7. Trích dẫn Bằng chứng đối chiếu (Evidence Citations)",
) -> str:
    """Render Markdown bullets linking claims to raw Wazuh/CTI/RCA evidence."""
    if not citations:
        return "_Chưa có trích dẫn bằng chứng chi tiết._"
    lines: list[str] = []
    if heading:
        lines.append(heading)
    for idx, item in enumerate(citations, 1):
        if isinstance(item, dict):
            source = item.get("source", "Log")
            ts = item.get("timestamp", "")
            detail = item.get("detail", "")
            ts_part = f" [{ts}]" if ts else ""
            lines.append(f"{idx}. **[{source}]**{ts_part}: {detail}")
        else:
            lines.append(f"- `{item}`")
    return "\n".join(lines)
