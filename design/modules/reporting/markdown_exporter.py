"""Markdown report presentation templates (9 sections, exact tables, CISO callout)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple, Union

from design.modules.reporting.evidence_ioc_mitre import (
    render_detailed_findings_sections,
    render_evidence_citations_md,
    render_rollback_audit_table_md,
)
from design.tokens.status_labels import DEFAULT_ORGANIZATION_NAME


def _esc_cell(value: Any) -> str:
    """Escape pipe characters and newlines inside a Markdown table cell."""
    return str(value if value is not None else "N/A").replace("|", "\\|").replace("\n", " ").strip()


def render_markdown_header(
    title: str,
    incident_id: str,
    created_ict: str,
    org_name: str = DEFAULT_ORGANIZATION_NAME,
) -> str:
    """Render the top banner title block for the SOC Markdown report."""
    return "\n".join(
        [
            f"# {title}",
            "",
            f"> **Cơ quan điều tra:** {org_name}  ",
            f"> **Mã báo cáo:** `{incident_id}`  ",
            f"> **Thời gian xuất bản:** {created_ict}  ",
        ]
    )


def render_metadata_table_md(rows: Sequence[Tuple[str, ...]]) -> str:
    """Render incident metadata as a 3-column (or 2-column) Markdown table."""
    if rows and len(rows[0]) >= 3:
        lines = [
            "### 📋 Thông tin Định danh & Chỉ số Ứng cứu Sự cố",
            "",
            "| Thuộc tính | Chi tiết ghi nhận | Tiêu chuẩn quy chiếu |",
            "| :--- | :--- | :--- |",
        ]
        for row in rows:
            label, val, ref = row[0], row[1], row[2]
            lines.append(f"| **{_esc_cell(label)}** | {val} | {ref} |")
        return "\n".join(lines)

    lines = ["| Thuộc tính | Giá trị |", "| :--- | :--- |"]
    for row in rows:
        label, val = row[0], row[1]
        lines.append(f"| **{_esc_cell(label)}** | {_esc_cell(val)} |")
    return "\n".join(lines)


def render_exec_summary_callout_md(summary_text: str) -> str:
    """Render the CISO/CIO executive callout blockquote."""
    quoted = "\n".join(f"> {line}" if line.strip() else ">" for line in (summary_text or "").strip().splitlines())
    return f"> ### 🚨 TÓM TẮT DÀNH CHO BAN GIÁM ĐỐC (CISO/CIO)\n{quoted}"


def render_evidence_matrix_md(layer_rows: Sequence[Tuple[str, ...]]) -> str:
    """Render the 3-layer Evidence Matrix linking SIEM, Endpoint, and Network/CTI."""
    if not layer_rows:
        return "_Chưa có dữ liệu ma trận bằng chứng._"
    if len(layer_rows[0]) >= 4:
        lines = [
            "### 📊 Ma trận Bằng chứng Điều tra 3 Lớp (Evidence Matrix)",
            "",
            "| Lớp Bằng chứng | Nguồn / Đối tượng Xác thực | Bằng chứng Cốt lõi & Quan sát Thực nghiệm | Đánh giá & Ý nghĩa Điều tra |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for row in layer_rows:
            lines.append(f"| **{row[0]}** | {row[1]} | {row[2]} | {row[3]} |")
        return "\n".join(lines)

    lines = [
        "| Lớp bằng chứng | Nguồn thu thập | Tổng hợp kiểm chứng |",
        "| :--- | :--- | :--- |",
    ]
    for row in layer_rows:
        lines.append(f"| **{_esc_cell(row[0])}** | {_esc_cell(row[1])} | {_esc_cell(row[2])} |")
    return "\n".join(lines)


def render_mitre_table_md(techniques: Sequence[Any]) -> str:
    """Render the MITRE ATT&CK techniques Markdown table."""
    if not techniques:
        return "*Không ghi nhận mã kỹ thuật MITRE ATT&CK.*"
    if isinstance(techniques[0], str):
        lines = ["| STT | Mã kỹ thuật MITRE ATT&CK |", "| :---: | :--- |"]
        for idx, tech in enumerate(techniques, start=1):
            lines.append(f"| {idx} | `{_esc_cell(tech)}` |")
        return "\n".join(lines)

    lines = [
        "| Mã MITRE | Tên kỹ thuật | Chiến thuật (Tactic) | Nguồn suy luận |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for tech in techniques:
        lines.append(
            f"| `{_esc_cell(tech.get('technique_id', tech.get('id', 'N/A')))}` | "
            f"{_esc_cell(tech.get('name', 'Unknown'))} | "
            f"{_esc_cell(tech.get('tactic', 'N/A'))} | "
            f"{_esc_cell(tech.get('source', 'SOC Analysis'))} |"
        )
    return "\n".join(lines)


def render_ioc_table_md(iocs: Sequence[Dict[str, Any]]) -> str:
    """Render the IoC Markdown table with exact standardized Vietnamese column headers."""
    lines = [
        "| Loại | Giá trị | Điểm nguy cơ | Độc hại |",
        "| :--- | :--- | :---: | :---: |",
    ]
    if not iocs:
        lines.append("| N/A | Không phát hiện IoC bên ngoài | 0 | Không |")
        return "\n".join(lines)

    for item in iocs:
        ioc_type = item.get("ioc_type", item.get("type", "N/A"))
        val = item.get("value", "N/A")
        raw_score = item.get("reputation_score", item.get("risk_score", item.get("threat_score")))
        score_str = str(raw_score) if raw_score is not None else "N/A"
        mal_str = "Có" if item.get("is_malicious", False) else "Không"
        lines.append(f"| {_esc_cell(ioc_type)} | `{_esc_cell(val)}` | {_esc_cell(score_str)} | {mal_str} |")
    return "\n".join(lines)


def _map_nist_phase_display(phase_raw: Any) -> str:
    """Map raw IncidentPhase strings to standardized NIST SP 800-61 Vietnamese labels."""
    norm = str(phase_raw or "").strip().upper()
    if "CONTAIN" in norm:
        return "Khoanh vùng (Containment)"
    if "ERADICAT" in norm:
        return "Triệt tiêu (Eradication)"
    if "RECOVER" in norm:
        return "Khôi phục (Recovery)"
    if "DETECT" in norm or "TRIAGE" in norm:
        return "Phát hiện & Phân tích"
    return "Ứng phó (Response)"


def render_action_plan_md(
    actions: Sequence[Dict[str, Any]],
    is_fp_rollback: bool = False,
) -> str:
    """Render the response action plan table with truthful NIST phase & advisory columns."""
    lines = [
        "| Loại hành động | Mục tiêu | Độ ưu tiên | Giai đoạn (NIST) | Trạng thái khuyến nghị |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ]
    if not actions:
        lines.append("| N/A | Không có hành động nào được đề xuất | N/A | N/A | Không cần triển khai |")
        return "\n".join(lines)

    for act in actions:
        action_type = act.get("action_type", "N/A")
        target = act.get("target", "N/A")
        raw_prio = act.get("priority", "N/A")
        prio_str = f"Mức {raw_prio}" if isinstance(raw_prio, int) else str(raw_prio)
        phase_disp = act.get("phase_display") or _map_nist_phase_display(act.get("phase"))
        status_val = act.get("status_display") or act.get("status") or "Đề xuất cho SOC (Chưa thực thi)"
        if is_fp_rollback or str(status_val).upper() == "ROLLED_BACK":
            status_val = "Đã loại trừ (False Positive)" if is_fp_rollback else str(status_val)
        lines.append(
            f"| {_esc_cell(action_type)} | `{_esc_cell(target)}` | "
            f"{_esc_cell(prio_str)} | {_esc_cell(phase_disp)} | {_esc_cell(status_val)} |"
        )
    return "\n".join(lines)


def render_impact_section_md(
    cia_assessment: Dict[str, Dict[str, str]],
    compliance_note: str,
    sla_summary: str,
    *,
    financial_note: str = "",
) -> str:
    """Render the CIA Triad impact matrix, SLA summary, financial note, and legal compliance."""
    c_info = cia_assessment.get("confidentiality", {})
    i_info = cia_assessment.get("integrity", {})
    a_info = cia_assessment.get("availability", {})
    lines = [
        "### 6.1. Đánh giá theo bộ ba an toàn thông tin (CIA Triad)",
        "",
        "| Chiều tác động | Mức độ ảnh hưởng | Đánh giá hiện trạng vi phạm & Rủi ro |",
        "| :--- | :---: | :--- |",
        f"| **Tính Bảo mật (Confidentiality)** | **{_esc_cell(c_info.get('level', 'N/A'))}** | {_esc_cell(c_info.get('note', c_info.get('assessment', '')))} |",
        f"| **Tính Toàn vẹn (Integrity)** | **{_esc_cell(i_info.get('level', 'N/A'))}** | {_esc_cell(i_info.get('note', i_info.get('assessment', '')))} |",
        f"| **Tính Sẵn sàng (Availability)** | **{_esc_cell(a_info.get('level', 'N/A'))}** | {_esc_cell(a_info.get('note', a_info.get('assessment', '')))} |",
        "",
        "### 6.2. Đánh giá tác động vận hành, tài chính & Tuân thủ pháp lý (Nghị định 13/2023/NĐ-CP)",
        "",
        "| Hạng mục tác động | Chi tiết đánh giá dựa trên bằng chứng |",
        "| :--- | :--- |",
        f"| **Tác động Vận hành & SLA** | {_esc_cell(sla_summary)} |",
    ]
    if financial_note:
        lines.append(f"| **Tác động Tài chính** | {_esc_cell(financial_note)} |")
    lines.append(f"| **Nghị định 13/2023/NĐ-CP (Bảo vệ DLCN)** | {_esc_cell(compliance_note)} |")
    return "\n".join(lines)


def render_deep_rca_md(
    rca_summary: str = "",
    five_whys: Sequence[str] = (),
    ishikawa: Optional[Union[Dict[str, str], Sequence[Dict[str, str]]]] = None,
    timeline_lines: Sequence[str] = (),
    *,
    applicable: bool = True,
    proximate_cause: str = "",
    contributing_factors: str = "",
    root_cause: str = "",
) -> str:
    """Render Section 7 Deep Root Cause Analysis (3 tiers, 5-Whys, Ishikawa)."""
    if not applicable:
        return "\n".join(
            [
                f"*{proximate_cause}*",
                f"- **Nhận định:** {root_cause}",
                f"- **Khuyến nghị tinh chỉnh:** {contributing_factors}",
            ]
        )

    parts: list[str] = []
    if proximate_cause or contributing_factors or root_cause:
        parts.append(
            "\n".join(
                [
                    "### 7.1. Phân định các tầng nguyên nhân",
                    f"1. **Nguyên nhân trực tiếp (Proximate Cause):** {proximate_cause}",
                    f"2. **Yếu tố đóng góp (Contributing Factors):** {contributing_factors}",
                    f"3. **Nguyên nhân gốc rễ (Root Cause):** {root_cause}",
                ]
            )
        )
    elif rca_summary.strip():
        parts.append(rca_summary.strip())

    if five_whys:
        parts.append(
            "\n".join(
                [
                    "### 7.2. Chuỗi phân tích nguyên nhân (5 Whys)",
                    "```text",
                    *(str(step) for step in five_whys),
                    "```",
                ]
            )
        )

    if ishikawa:
        if isinstance(ishikawa, dict):
            rows = [
                f"| **{k}** | {v} | - |"
                for k, v in ishikawa.items()
            ]
        else:
            rows = [
                f"| **{row.get('branch', '')}** | {row.get('finding', row.get('weakness', ''))} | {row.get('countermeasure', '')} |"
                for row in ishikawa
            ]
        parts.append(
            "\n".join(
                [
                    "### 7.3. Biểu đồ xương cá Ishikawa (Fishbone Analysis)",
                    "| Nhánh xương cá | Điểm yếu cốt lõi phát hiện | Biện pháp ngăn chặn căn cơ |",
                    "| :--- | :--- | :--- |",
                    *rows,
                ]
            )
        )

    if timeline_lines:
        parts.append("### Dòng thời gian (UTC / ICT)\n" + "\n".join(timeline_lines))

    return "\n\n".join(parts) if parts else "_Chưa có báo cáo RCA chi tiết._"


def render_containment_gate_md(
    gate_labels: Dict[str, str],
    rollback_audit_md: str = "",
    *,
    strategy_summary: Optional[str] = None,
    action_lines: Sequence[str] = (),
    gate_items: Sequence[Dict[str, Any]] = (),
    is_benign: bool = False,
) -> str:
    """Render Section 8 multi-tiered containment summary and integrity verification gate checkboxes."""
    lines: list[str] = ["### 8.1. Tóm tắt biện pháp khuyến nghị theo dữ liệu thực tế"]
    if strategy_summary:
        lines.append(f"- **Chiến lược chỉ huy phản ứng:** {strategy_summary}")
    if is_benign and not action_lines:
        lines.append(
            "- Không kích hoạt biện pháp cô lập/triệt tiêu vì sự kiện được xác minh là Benign / False Positive."
        )
    elif action_lines:
        lines.extend(action_lines)
    else:
        lines.append("- Chưa có hành động khoanh vùng hoặc triệt tiêu nào được đề xuất trong báo cáo này.")

    lines.extend(["", "### 8.2. Cổng kiểm định an toàn trước khi Go-Live (Integrity Verification Gate)"])
    if gate_items:
        for item in gate_items:
            mark = "[x]" if item.get("checked") else "[ ]"
            lines.append(f"- {mark} **{item.get('label', '')}:** {item.get('detail', '')}")
    else:
        lines.append(f"- **Trạng thái cổng xác minh:** {gate_labels.get('badge', 'PENDING')}")
        if gate_labels.get("summary"):
            lines.append(f"- **Chi tiết kiểm tra:** {gate_labels['summary']}")

    if rollback_audit_md:
        lines.extend(["", "#### Nhật ký Kiểm toán Hành động / Hoàn tác", rollback_audit_md])
    return "\n".join(lines)


def render_capa_section_md(
    capa_rows: Sequence[Dict[str, str]],
    *,
    op_metrics_line: str = "",
    kpi_lines: Sequence[str] = (),
) -> str:
    """Render Section 9 CAPA RACI table and post-incident KPIs."""
    lines: list[str] = [
        "### 9.1. Bảng kế hoạch hành động khắc phục & phòng ngừa (CAPA) với Ma trận RACI",
        "*Quy ước RACI:* **R** = Thực hiện (Responsible), **A** = Chịu trách nhiệm chính (Accountable), **C** = Tham vấn (Consulted), **I** = Nhận thông tin (Informed).",
        "",
        "| Mã việc | Hạng mục hành động khắc phục | Phân loại | Độ ưu tiên | Ma trận RACI | Thời hạn | Tiêu chí nghiệm thu (KPI) |",
        "| :---: | :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    if not capa_rows:
        lines.append("| N/A | _Chưa phát sinh hạng mục CAPA._ | N/A | N/A | N/A | N/A | N/A |")
    else:
        for row in capa_rows:
            code = row.get("code") or row.get("id") or "CAPA"
            desc = row.get("item") or row.get("action") or ""
            category = row.get("category") or "Công nghệ"
            priority = row.get("priority") or "P2"
            raci = row.get("raci") or "N/A"
            timeline = row.get("timeline") or "N/A"
            kpi = row.get("kpi") or "N/A"
            lines.append(
                f"| **{code}** | {desc} | {category} | **{priority}** | {raci} | {timeline} | {kpi} |"
            )

    if op_metrics_line or kpi_lines:
        lines.extend(["", "### 9.2. Chỉ số đo lường & Theo dõi hậu sự cố (Post-Incident KPIs)"])
        if op_metrics_line:
            lines.append(op_metrics_line)
        lines.extend(kpi_lines)
    return "\n".join(lines)


def render_full_markdown_report(
    *,
    title: str,
    incident_id: str,
    created_ict: str,
    metadata_rows: Sequence[Tuple[str, ...]],
    exec_summary_text: str,
    detailed_sections: Optional[Dict[str, str]] = None,
    detailed_findings_text: Optional[str] = None,
    rca_md: str = "",
    evidence_matrix_rows: Sequence[Tuple[str, ...]] = (),
    mitre_techniques: Sequence[Any] = (),
    iocs: Sequence[Dict[str, Any]] = (),
    actions: Sequence[Dict[str, Any]] = (),
    gate_labels: Optional[Dict[str, str]] = None,
    gate_items: Sequence[Dict[str, Any]] = (),
    strategy_summary: Optional[str] = None,
    action_lines: Sequence[str] = (),
    is_benign: bool = False,
    impact_md: str = "",
    capa_rows: Sequence[Dict[str, str]] = (),
    op_metrics_line: str = "",
    kpi_lines: Sequence[str] = (),
    citations: Sequence[Union[str, Dict[str, str]]] = (),
    rollback_rows: Sequence[Dict[str, str]] = (),
    advisory_md: str = "",
    org_name: str = DEFAULT_ORGANIZATION_NAME,
    is_fp_rollback: bool = False,
) -> str:
    """Compose the full 9-section SOC incident investigation Markdown report."""
    findings_body = (
        detailed_findings_text.strip()
        if detailed_findings_text is not None
        else render_detailed_findings_sections(detailed_sections or {})
    )
    rollback_md = render_rollback_audit_table_md(rollback_rows) if rollback_rows else ""

    sections = [
        render_markdown_header(title, incident_id, created_ict, org_name=org_name),
        render_metadata_table_md(metadata_rows),
        "---",
        "## 📌 1. Tóm lược điều hành (Executive Summary)",
        render_exec_summary_callout_md(exec_summary_text),
        "---",
        "## 🔍 2. Chi tiết kỹ thuật & Phân tích nguyên nhân (Detailed Findings)",
        findings_body,
        render_evidence_matrix_md(evidence_matrix_rows),
        "---",
        "## 🎯 3. Ma trận kỹ thuật MITRE ATT&CK",
        render_mitre_table_md(mitre_techniques),
        "---",
        "## 🛡️ 4. Danh sách chỉ số xâm phạm (IoC Table)",
        render_ioc_table_md(iocs),
        "---",
        "## 📋 5. Kế hoạch phản ứng & Hành động ứng phó (Action Plan)",
        render_action_plan_md(actions, is_fp_rollback=is_fp_rollback),
        "---",
        "## ⚖️ 6. Đánh giá mức độ ảnh hưởng toàn diện (Comprehensive Impact Assessment)",
        impact_md,
        "---",
        "## 🔬 7. Phân tích nguyên nhân gốc rễ chuyên sâu (Root Cause Analysis - RCA)",
        rca_md,
        "---",
        "## 🛡️ 8. Chiến lược ứng cứu đa tầng & Cổng kiểm định an toàn (Containment & Integrity Gate)",
        render_containment_gate_md(
            gate_labels or {},
            rollback_md,
            strategy_summary=strategy_summary,
            action_lines=action_lines,
            gate_items=gate_items,
            is_benign=is_benign,
        ),
        "---",
        "## 📈 9. Kế hoạch hành động dài hạn (CAPA) & Bài học kinh nghiệm (Lessons Learned)",
        render_capa_section_md(
            capa_rows,
            op_metrics_line=op_metrics_line,
            kpi_lines=kpi_lines,
        ),
    ]
    if citations:
        sections.extend(["---", render_evidence_citations_md(citations)])
    if advisory_md and advisory_md.strip():
        sections.append(advisory_md.strip())
    sections.append("---")
    return "\n\n".join(s for s in sections if s)
