# -*- coding: utf-8 -*-
"""DOCX report exporter delegating all Word styling, margins, and tables to design/."""

from __future__ import annotations

import io
from typing import Any, Dict, List, Optional, Tuple, Union

from design.modules.reporting.docx_exporter import (
    apply_docx_page_layout,
    render_docx_action_table,
    render_docx_footer,
    render_docx_header,
    render_docx_heading,
    render_docx_ioc_table,
    render_docx_metadata,
    render_docx_title,
)
from design.tokens.status_labels import (
    DEFAULT_DOCX_ORGANIZATION_NAME,
    UNASSESSED_CONFIDENCE_LABEL,
)
from design.tokens.typography import VN_DATETIME_FULL_FORMAT
from src.lib.rbac import is_critical_system_process
from src.lib.schemas import IncidentReport
from src.lib.state import IncidentState
from src.lib.time_utils import format_vn_time
from src.modules.reporting.evidence_ioc_mitre import extract_trigger_snapshot
from src.modules.reporting.impact_assessment import coerce_impact_assessment
from src.modules.reporting.metrics_impact import (
    coerce_operational_metrics,
    is_action_executed,
    is_action_rolled_back,
    is_benign_context,
    resolve_report_severity,
    resolve_report_timestamps,
)
from src.modules.reporting.rca_verification_capa import (
    coerce_capa_plan,
    coerce_deep_rca,
    coerce_verification_gate,
)

__all__ = ["export_docx", "generate_docx_report"]


def _add_metadata_paragraphs(
    doc: Any,
    report: IncidentReport,
    *,
    created_str: str,
    received_at_dt: Any,
    responded_at_dt: Any,
    severity_label: str,
    confidence_str: str,
    op_metrics: Any,
) -> List[Tuple[str, str]]:
    """Ghi tóm tắt metadata vào paragraphs và trả về danh sách cặp cho bảng DOCX."""
    metadata_rows: List[Tuple[str, str]] = [
        ("Mã Báo cáo", str(report.report_id)),
        ("Thời gian xuất bản", created_str),
    ]
    if received_at_dt is not None:
        metadata_rows.append(
            ("Thời điểm Tiếp nhận Sự cố", format_vn_time(received_at_dt, VN_DATETIME_FULL_FORMAT))
        )
    if responded_at_dt is not None:
        metadata_rows.append(
            ("Thời điểm Chốt Khuyến nghị", format_vn_time(responded_at_dt, VN_DATETIME_FULL_FORMAT))
        )
    triage_disp = getattr(op_metrics, "triage_latency_display", op_metrics.mtta_display)
    advisory_disp = getattr(op_metrics, "advisory_latency_display", op_metrics.response_proposal_display)
    report_disp = getattr(op_metrics, "report_latency_display", "N/A (Chưa đo)")
    metadata_rows.extend(
        [
            (
                "Phân loại & Mức độ nghiêm trọng",
                f"{report.attack_type or 'Chưa phân loại'} ({report.attack_category or 'UNKNOWN'}) | Mức độ: {severity_label} | Độ tin cậy: {confidence_str}",
            ),
            (
                "Thời gian thực đo (Advisory Pipeline)",
                f"T_triage (Automated MTTA): {triage_disp} | T_advisory: {advisory_disp} | T_report: {report_disp}",
            ),
            (
                "Chế độ thực thi & Nguồn độ trễ",
                f"{getattr(op_metrics, 'execution_mode_label', 'Deterministic / Rule-Fallback')} | LLM API: {getattr(op_metrics, 'llm_latency_ms', 0.0):.2f} ms | Cục bộ & RAG: {getattr(op_metrics, 'local_compute_ms', 0.0):.2f} ms",
            ),
            (
                "Chỉ số Vận hành IR (NIST)",
                f"MTTA: {op_metrics.mtta_display} | MTTC: {op_metrics.mttc_display} | MTTR: {op_metrics.mttr_display} | SLA: {op_metrics.sla_status}",
            ),
            ("Tiêu chuẩn tham chiếu", "NIST SP 800-61 Rev.2 & MITRE ATT&CK Framework"),
        ]
    )

    p_meta = doc.add_paragraph()
    for label, val in metadata_rows:
        p_meta.add_run(f"• {label}: ").bold = True
        p_meta.add_run(f"{val}\n")

    return metadata_rows


def _add_structured_markdown_paragraphs(doc: Any, text: str) -> None:
    """Split markdown-like summary blocks into clean Word paragraphs instead of one raw blob."""
    lines = [ln.rstrip() for ln in str(text or "").splitlines()]
    if not any(ln.strip() for ln in lines):
        doc.add_paragraph("")
        return
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            heading_txt = stripped.lstrip("#").strip()
            p = doc.add_paragraph()
            p.add_run(heading_txt).bold = True
        elif stripped.startswith("**") and stripped.endswith("**") and len(stripped) > 4:
            p = doc.add_paragraph()
            p.add_run(stripped.strip("*").strip()).bold = True
        else:
            doc.add_paragraph(stripped)


def export_docx(
    report: IncidentReport,
    state: Optional[Union[IncidentState, str]] = None,
    organization_name: Optional[str] = None,
) -> bytes:
    """
    Sinh tài liệu Word (.docx) từ IncidentReport qua design.modules.reporting.docx_exporter.
    Hỗ trợ overload legacy export_docx(report, "Tên tổ chức") và chạy độc lập khi state=None.
    """
    try:
        import docx
    except ImportError as exc:
        raise ImportError(
            "Thư viện 'python-docx' chưa được cài đặt. Vui lòng cài đặt: pip install python-docx"
        ) from exc

    resolved_state: Optional[IncidentState]
    if isinstance(state, str) and organization_name is None:
        organization_name = state
        resolved_state = None
    elif isinstance(state, str):
        resolved_state = None
    else:
        resolved_state = state

    org_name = (
        organization_name
        or getattr(report, "organization_name", None)
        or DEFAULT_DOCX_ORGANIZATION_NAME
    )
    created_str = format_vn_time(report.created_at, VN_DATETIME_FULL_FORMAT)
    severity_label = resolve_report_severity(report, resolved_state)
    op_metrics = coerce_operational_metrics(report, resolved_state)
    received_at_dt, responded_at_dt = resolve_report_timestamps(
        report, resolved_state, op_metrics
    )
    impact = coerce_impact_assessment(report, resolved_state)
    deep_rca = coerce_deep_rca(report, resolved_state)
    gate_items = coerce_verification_gate(report, resolved_state)
    capa_items = coerce_capa_plan(report, resolved_state)

    if report.confidence_level is not None:
        confidence_str = f"{int(round(float(report.confidence_level) * 100))}%"
    else:
        confidence_str = UNASSESSED_CONFIDENCE_LABEL

    doc = docx.Document()
    apply_docx_page_layout(doc)
    render_docx_header(doc, org_name=org_name)
    render_docx_title(doc, f"🛡️ {report.incident_title}")

    metadata_rows = _add_metadata_paragraphs(
        doc,
        report,
        created_str=created_str,
        received_at_dt=received_at_dt,
        responded_at_dt=responded_at_dt,
        severity_label=severity_label,
        confidence_str=confidence_str,
        op_metrics=op_metrics,
    )
    render_docx_metadata(doc, metadata_rows)

    trigger_snap = extract_trigger_snapshot(resolved_state, report)
    if any(
        trigger_snap.get(k)
        for k in ("rule_id", "rule_description", "process", "command_line", "decoded_command", "target_file", "external_ips")
    ):
        render_docx_heading(doc, "Dấu hiệu kích hoạt chính (Trigger Evidence)", level=2)
        p_trig = doc.add_paragraph()
        if trigger_snap.get("rule_id") or trigger_snap.get("rule_description"):
            p_trig.add_run("• Cảnh báo kích hoạt: ").bold = True
            rule_txt = f"Rule {trigger_snap['rule_id']}" if trigger_snap.get("rule_id") else "Wazuh Alert"
            if trigger_snap.get("rule_description"):
                rule_txt = f"{rule_txt} — {trigger_snap['rule_description']}"
            p_trig.add_run(f"{rule_txt}\n")
        if trigger_snap.get("process") or trigger_snap.get("command_line"):
            p_trig.add_run("• Tiến trình & Dòng lệnh: ").bold = True
            proc_txt = trigger_snap.get("process") or "N/A"
            if trigger_snap.get("parent_process"):
                proc_txt = f"{trigger_snap['parent_process']} -> {proc_txt}"
            if trigger_snap.get("command_line"):
                proc_txt = f"{proc_txt} | Lệnh: {trigger_snap['command_line']}"
            p_trig.add_run(f"{proc_txt}\n")
        if trigger_snap.get("decoded_command"):
            p_trig.add_run("• Lệnh giải mã Base64: ").bold = True
            p_trig.add_run(f"{trigger_snap['decoded_command']}\n")
        if trigger_snap.get("target_file"):
            p_trig.add_run("• Tệp tin mục tiêu: ").bold = True
            p_trig.add_run(f"{trigger_snap['target_file']}\n")
        if trigger_snap.get("external_ips"):
            p_trig.add_run("• IP ngoại lai: ").bold = True
            p_trig.add_run(", ".join(trigger_snap["external_ips"][:4]))

    render_docx_heading(doc, "1. Tóm lược điều hành (Executive Summary)", level=1)
    _add_structured_markdown_paragraphs(doc, report.executive_summary or "")

    render_docx_heading(doc, "2. Chi tiết kỹ thuật & Phân tích nguyên nhân (Technical Findings)", level=1)
    doc.add_paragraph(report.detailed_findings or "")

    render_docx_heading(doc, "3. Ma trận Kỹ thuật MITRE ATT&CK", level=1)
    if report.mitre_attack_matrix_mapping:
        for idx, tech in enumerate(report.mitre_attack_matrix_mapping, start=1):
            doc.add_paragraph(f"{idx}. Mã Kỹ thuật: {tech}", style="List Bullet")
    else:
        doc.add_paragraph("Không ghi nhận mã kỹ thuật MITRE ATT&CK.")

    render_docx_heading(doc, "4. Danh sách Chỉ số Xâm phạm (IoC Table)", level=1)
    ioc_dicts: List[Dict[str, Any]] = [
        {
            "ioc_type": ioc.ioc_type,
            "value": ioc.value,
            "risk_score": str(ioc.reputation_score) if ioc.reputation_score is not None else "N/A",
            "is_malicious": bool(ioc.is_malicious),
        }
        for ioc in (report.ioc_table or [])
    ]
    render_docx_ioc_table(doc, ioc_dicts)

    render_docx_heading(doc, "5. Kế hoạch Phản ứng & Hành động Khắc phục (Action Plan)", level=1)
    is_benign = is_benign_context(report, resolved_state)
    action_dicts: List[Dict[str, Any]] = []
    for act in (report.action_plan or []):
        act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
        phase_str = act.phase.value if hasattr(act.phase, "value") else (str(act.phase) if act.phase else "RESPONSE")
        params = getattr(act, "parameters", None) or {}
        exec_norm = str(params.get("execution_status") or "").strip().upper()
        if is_action_rolled_back(act):
            rb_reason = params.get("rollback_reason", "HOÀN TÁC")
            st_txt = f"Đã hoàn tác ({rb_reason})"
        elif is_benign:
            st_txt = "Đã loại trừ (False Positive)"
        elif act.is_approved is False:
            st_txt = "Đã từ chối"
        elif (
            act.is_approved is True
            and not params.get("advisory_only")
            and exec_norm == "EXECUTED"
            and is_action_executed(act, resolved_state, report)
        ):
            st_txt = "Đã thực thi (Xác minh)"
        elif is_critical_system_process(str(act.target or "")):
            st_txt = "Cảnh báo an toàn — Cân nhắc trước khi triển khai"
        else:
            st_txt = "Đề xuất cho SOC (Chưa thực thi)"
        action_dicts.append(
            {
                "action_type": act_type,
                "target": act.target,
                "priority": f"Mức {act.priority}",
                "phase": phase_str,
                "status_display": st_txt,
            }
        )
    render_docx_action_table(doc, action_dicts)

    render_docx_heading(doc, "6. Đánh giá mức độ ảnh hưởng toàn diện (CIA & Tuân thủ)", level=1)
    doc.add_paragraph(
        f"• Bảo mật (Confidentiality) [{impact.confidentiality.level}]: {impact.confidentiality.assessment}"
    )
    doc.add_paragraph(
        f"• Toàn vẹn (Integrity) [{impact.integrity.level}]: {impact.integrity.assessment}"
    )
    doc.add_paragraph(
        f"• Sẵn sàng (Availability) [{impact.availability.level}]: {impact.availability.assessment}"
    )
    doc.add_paragraph(f"• Vận hành & SLA: {impact.operational_sla_note}")
    doc.add_paragraph(f"• Tài chính: {impact.financial_impact_note}")
    doc.add_paragraph(f"• Tuân thủ pháp lý: {impact.compliance_note}")

    render_docx_heading(doc, "7. Phân tích nguyên nhân gốc rễ (Deep RCA)", level=1)
    if not deep_rca.applicable:
        doc.add_paragraph(f"• {deep_rca.proximate_cause}")
        doc.add_paragraph(f"• Nhận định: {deep_rca.root_cause}")
    else:
        doc.add_paragraph(f"• Nguyên nhân trực tiếp: {deep_rca.proximate_cause}")
        doc.add_paragraph(f"• Yếu tố đóng góp: {deep_rca.contributing_factors}")
        doc.add_paragraph(f"• Nguyên nhân gốc rễ: {deep_rca.root_cause}")
        for step in deep_rca.five_whys:
            doc.add_paragraph(step)

    render_docx_heading(doc, "8. Cổng kiểm định an toàn (Integrity Verification Gate)", level=1)
    for gate in gate_items:
        mark = "[x]" if gate.checked else "[ ]"
        doc.add_paragraph(f"{mark} {gate.label}: {gate.detail}")

    render_docx_heading(doc, "9. Kế hoạch khắc phục & phòng ngừa dài hạn (CAPA)", level=1)
    for capa in capa_items:
        doc.add_paragraph(
            f"• [{capa.code}] ({capa.priority} - {capa.category}) {capa.item} | Thời hạn: {capa.timeline} | KPI: {capa.kpi}"
        )

    render_docx_footer(doc, created_str)

    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf.getvalue()


generate_docx_report = export_docx
