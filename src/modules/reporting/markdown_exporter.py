# -*- coding: utf-8 -*-
"""Markdown exporter preparing grounded datasets and delegating formatting to design/."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Union

from design.modules.reporting.markdown_exporter import (
    render_full_markdown_report,
    render_impact_section_md,
    render_deep_rca_md,
)
from design.tokens.status_labels import (
    DEFAULT_ORGANIZATION_NAME,
    UNASSESSED_CONFIDENCE_LABEL,
)
from design.tokens.typography import VN_DATETIME_FULL_FORMAT
from src.lib.rbac import is_critical_system_process
from src.lib.schemas import IncidentReport
from src.lib.state import IncidentState
from src.lib.time_utils import format_vn_time
from src.modules.reporting.impact_assessment import coerce_impact_assessment
from src.modules.reporting.metrics_impact import (
    collect_evidence_text,
    coerce_operational_metrics,
    get_rca,
    has_macro_evidence,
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

__all__ = ["export_markdown"]


def _build_metadata_rows(
    report: IncidentReport,
    *,
    severity_label: str,
    confidence_str: str,
    op_metrics: Any,
    received_at_dt: Any,
    responded_at_dt: Any,
) -> List[Tuple[str, str, str]]:
    """Chuẩn bị các dòng metadata 3 cột cho báo cáo Markdown."""
    rows: List[Tuple[str, str, str]] = [
        (
            "Mã Sự cố (Incident ID)",
            f"`{report.report_id.replace('REP-', '')}`",
            "ISO/IEC 27035 Incident ID",
        ),
        (
            "Phân loại Tấn công",
            f"**{report.attack_type or 'Chưa phân loại'}**",
            f"NIST SP 800-61 Category: `{report.attack_category or 'UNKNOWN'}`",
        ),
        (
            "Mức độ Nghiêm trọng",
            f"`{severity_label}`",
            "Đánh giá từ Triage / Ngữ cảnh sự cố",
        ),
        (
            "Độ tin cậy Phân tích",
            confidence_str,
            "Triage & Threat Intel Correlation",
        ),
    ]
    if received_at_dt is not None:
        rows.append(
            (
                "Thời điểm Tiếp nhận Sự cố",
                format_vn_time(received_at_dt, VN_DATETIME_FULL_FORMAT),
                "Tiếp nhận cảnh báo đầu vào (ICT)",
            )
        )
    if responded_at_dt is not None:
        rows.append(
            (
                "Thời điểm Chốt Khuyến nghị",
                format_vn_time(responded_at_dt, VN_DATETIME_FULL_FORMAT),
                "Mốc hoàn tất đề xuất hướng xử lý (Advisory ICT)",
            )
        )
    rows.extend(
        [
            (
                "Thời gian Phân loại (T_triage / Automated MTTA)",
                f"**{getattr(op_metrics, 'triage_latency_display', op_metrics.mtta_display)}**",
                "Đo bằng time.perf_counter() từ Ingestion đến Triage",
            ),
            (
                "Thời gian Sinh Hướng Phản ứng (T_advisory)",
                f"**{getattr(op_metrics, 'advisory_latency_display', op_metrics.response_proposal_display)}**",
                "Decision Support Latency (chưa gồm thao tác thủ công)",
            ),
            (
                "Tổng Thời gian Xuất Report (T_report)",
                f"**{getattr(op_metrics, 'report_latency_display', 'N/A (Chưa đo)')}**",
                "End-to-End từ Ingestion đến xuất Report tổng",
            ),
            (
                "Chế độ Thực thi & Nguồn độ trễ",
                f"`{getattr(op_metrics, 'execution_mode_label', 'Deterministic / Rule-Fallback')}`",
                f"LLM API: {getattr(op_metrics, 'llm_latency_ms', 0.0):.2f} ms \\| Cục bộ & RAG: {getattr(op_metrics, 'local_compute_ms', 0.0):.2f} ms",
            ),
        ]
    )
    siem_delay_disp = getattr(op_metrics, "siem_ingestion_delay_display", None)
    if siem_delay_disp:
        rows.append(
            (
                "Độ trễ Tiếp nhận SIEM (Wazuh -> Webhook)",
                str(siem_delay_disp),
                "Đo riêng truyền tin mạng SIEM (tách khỏi T_report)",
            )
        )
    rows.append(
        (
            "Chỉ số Vận hành IR (Chuẩn NIST)",
            f"**MTTA:** {op_metrics.mtta_display} \\| **MTTC:** {op_metrics.mttc_display} \\| **MTTR:** {op_metrics.mttr_display}",
            f"**Trạng thái phân tích:** {op_metrics.sla_status}",
        )
    )
    return rows


def _build_evidence_matrix_rows(
    report: IncidentReport,
    state: Optional[IncidentState],
    *,
    severity_label: str,
    confidence_str: str,
    is_benign: bool,
    evidence_text: str,
) -> List[Tuple[str, str, str, str]]:
    """Xây dựng Ma trận Bằng chứng Điều tra 3 lớp (SIEM, Endpoint, Network/CTI)."""
    # Lớp 1: SIEM
    if state is not None and (state.raw_logs or state.parsed_events):
        sources = sorted(
            {
                *(r.log_source for r in state.raw_logs if r.log_source),
                *(e.source_type for e in state.parsed_events if e.source_type),
            }
        )
        siem_source = ", ".join(sources) if sources else "SIEM / Nhật ký hệ thống"
    elif "zeek" in evidence_text:
        siem_source = "Zeek Network Telemetry / SIEM"
    elif "sysmon" in evidence_text:
        siem_source = "Wazuh SIEM / Sysmon Event Log"
    else:
        siem_source = "SIEM / Nhật ký sự kiện hệ thống"

    if report.attack_category:
        siem_eval = (
            f"Phân loại nhóm `{report.attack_category}` (Mức độ: `{severity_label}`, Độ tin cậy: {confidence_str})"
        )
    else:
        siem_eval = f"Ghi nhận dữ liệu cảnh báo an ninh (Mức độ: `{severity_label}`)"
    siem_evidence = (
        f"Định danh sự kiện: `{report.report_id.replace('REP-', '')}` | "
        f"Phân loại: **{report.attack_type or 'Chưa xác định'}**"
    )

    # Lớp 2: Endpoint / Host
    rca = get_rca(state)
    has_process_tree = bool(rca and getattr(rca, "process_tree", None)) or (
        "PATIENT ZERO" in report.detailed_findings or "PID `" in report.detailed_findings
    )
    if is_benign:
        endpoint_source = "Endpoint / Host Telemetry"
        endpoint_evidence = "Không ghi nhận chuỗi tiến trình độc hại"
        endpoint_eval = "Hoạt động bình thường trên hệ thống (Benign / False Positive)"
    elif has_process_tree:
        endpoint_source = "Sysmon / Process Lineage"
        endpoint_evidence = "Tái hiện cây tiến trình thực thi liên quan từ nhật ký sự kiện"
        endpoint_eval = "Xác định quan hệ tiến trình cha-con và dòng lệnh thực thi thực tế"
    elif has_macro_evidence(state, report):
        endpoint_source = "Endpoint / Office Application Telemetry"
        endpoint_evidence = "Ghi nhận dấu vết tài liệu hoặc kịch bản thực thi đáng ngờ"
        endpoint_eval = "Đánh giá nguy cơ xâm nhập ban đầu từ tệp tài liệu"
    elif any(k in evidence_text for k in ("ssh", "brute", "4625", "failed password")):
        endpoint_source = "Authentication / Security Event Log"
        endpoint_evidence = "Ghi nhận chuỗi sự kiện xác thực / đăng nhập bất thường"
        endpoint_eval = "Đánh giá nỗ lực truy cập trái phép vào tài khoản hệ thống"
    else:
        endpoint_source = "Endpoint / Host Telemetry"
        endpoint_evidence = "Chưa có dữ liệu cây tiến trình endpoint chi tiết"
        endpoint_eval = "Đánh giá dựa trên ngữ cảnh sự kiện mạng/SIEM hiện có"

    # Lớp 3: Mạng & CTI
    network_source = "Network Logs / Threat Intel Feeds"
    if report.ioc_table:
        mal_iocs = [i for i in report.ioc_table if i.is_malicious]
        sample_list = mal_iocs[:2] if mal_iocs else report.ioc_table[:2]
        ioc_summary = ", ".join(f"`{i.value}` ({i.ioc_type})" for i in sample_list)
        tech_str = (
            f"MITRE: {', '.join(report.mitre_attack_matrix_mapping[:3])}"
            if report.mitre_attack_matrix_mapping
            else ""
        )
        network_evidence = f"IoCs ghi nhận: {ioc_summary} {tech_str}".strip()
        if mal_iocs:
            network_eval = f"Xác nhận {len(mal_iocs)} IoC có dấu hiệu độc hại qua đối chiếu CTI"
        else:
            network_eval = "Các IoC đã kiểm tra chưa ghi nhận dấu hiệu độc hại (Clean / Benign)"
    else:
        tech_str = (
            f"MITRE: {', '.join(report.mitre_attack_matrix_mapping[:3])}"
            if report.mitre_attack_matrix_mapping
            else "Không ghi nhận mã kỹ thuật"
        )
        network_evidence = f"Không ghi nhận IoC ngoại lai | {tech_str}"
        network_eval = "Không phát hiện chỉ số xâm phạm mạng bên ngoài trong dữ liệu hiện có"

    return [
        ("1. Bằng chứng Log SIEM", siem_source, siem_evidence, siem_eval),
        ("2. Bằng chứng Trạm nạn nhân (Endpoint)", endpoint_source, endpoint_evidence, endpoint_eval),
        ("3. Bằng chứng Mạng & CTI", network_source, network_evidence, network_eval),
    ]


def export_markdown(
    report: IncidentReport,
    state: Optional[Union[IncidentState, str]] = None,
    organization_name: Optional[str] = None,
) -> str:
    """
    Định dạng báo cáo thành tài liệu Markdown 9 mục gắn với bằng chứng thực tế.
    Hỗ trợ overload legacy export_markdown(report, "Tên tổ chức") và chạy độc lập khi state=None.
    """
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
        or DEFAULT_ORGANIZATION_NAME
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
    is_benign = is_benign_context(report, resolved_state)
    evidence_text = collect_evidence_text(report, resolved_state)

    if report.confidence_level is not None:
        confidence_str = f"{int(round(float(report.confidence_level) * 100))}%"
    else:
        confidence_str = UNASSESSED_CONFIDENCE_LABEL

    metadata_rows = _build_metadata_rows(
        report,
        severity_label=severity_label,
        confidence_str=confidence_str,
        op_metrics=op_metrics,
        received_at_dt=received_at_dt,
        responded_at_dt=responded_at_dt,
    )
    evidence_matrix_rows = _build_evidence_matrix_rows(
        report,
        resolved_state,
        severity_label=severity_label,
        confidence_str=confidence_str,
        is_benign=is_benign,
        evidence_text=evidence_text,
    )

    ioc_dicts: List[Dict[str, Any]] = [
        {
            "ioc_type": ioc.ioc_type,
            "value": ioc.value,
            "reputation_score": ioc.reputation_score,
            "is_malicious": ioc.is_malicious,
        }
        for ioc in (report.ioc_table or [])
    ]

    action_dicts: List[Dict[str, Any]] = []
    action_lines: List[str] = []
    for act in (report.action_plan or []):
        act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
        phase_str = act.phase.value if hasattr(act.phase, "value") else (str(act.phase) if act.phase else "RESPONSE")
        params = getattr(act, "parameters", None) or {}
        exec_norm = str(params.get("execution_status") or "").strip().upper()
        is_rb = is_action_rolled_back(act)
        if is_rb:
            rb_reason = params.get("rollback_reason", "HOÀN TÁC")
            table_status = f"Đã hoàn tác ({rb_reason})"
            section8_status = "Đã hoàn tác"
        elif is_benign:
            table_status = "Đã loại trừ (False Positive)"
            section8_status = "Đã loại trừ (False Positive)"
        elif act.is_approved is False:
            table_status = "Đã từ chối"
            section8_status = "Đã từ chối"
        elif (
            act.is_approved is True
            and not params.get("advisory_only")
            and exec_norm == "EXECUTED"
            and is_action_executed(act, resolved_state, report)
        ):
            table_status = "Đã thực thi (Xác minh)"
            section8_status = "Đã thực thi"
        elif is_critical_system_process(str(act.target or "")):
            table_status = "Cảnh báo an toàn — Cân nhắc trước khi triển khai"
            section8_status = "Khuyến nghị triển khai thủ công (Lưu ý tiến trình hệ thống)"
        else:
            table_status = "Đề xuất cho SOC (Chưa thực thi)"
            section8_status = "Khuyến nghị triển khai thủ công"

        action_dicts.append(
            {
                "action_type": act_type,
                "target": act.target,
                "priority": act.priority,
                "phase": phase_str,
                "status_display": table_status,
            }
        )
        action_lines.append(
            f"- **[{phase_str}] {act_type}** trên `{act.target}` — {act.description} *({section8_status})*"
        )

    cia_dict = {
        "confidentiality": {
            "level": impact.confidentiality.level,
            "assessment": impact.confidentiality.assessment,
        },
        "integrity": {
            "level": impact.integrity.level,
            "assessment": impact.integrity.assessment,
        },
        "availability": {
            "level": impact.availability.level,
            "assessment": impact.availability.assessment,
        },
    }
    impact_md = render_impact_section_md(
        cia_dict,
        compliance_note=impact.compliance_note,
        sla_summary=impact.operational_sla_note,
        financial_note=impact.financial_impact_note,
    )
    rca_md = render_deep_rca_md(
        applicable=deep_rca.applicable,
        proximate_cause=deep_rca.proximate_cause,
        contributing_factors=deep_rca.contributing_factors,
        root_cause=deep_rca.root_cause,
        five_whys=deep_rca.five_whys,
        ishikawa=deep_rca.ishikawa_factors,
    )
    gate_dicts = [
        {"label": item.label, "checked": item.checked, "detail": item.detail}
        for item in gate_items
    ]
    capa_dicts = [
        {
            "code": capa.code,
            "item": capa.item,
            "category": capa.category,
            "priority": capa.priority,
            "raci": capa.raci or "N/A",
            "timeline": capa.timeline or "N/A",
            "kpi": capa.kpi or "N/A",
        }
        for capa in capa_items
    ]
    triage_disp = getattr(op_metrics, "triage_latency_display", op_metrics.mtta_display)
    advisory_disp = getattr(op_metrics, "advisory_latency_display", op_metrics.response_proposal_display)
    report_disp = getattr(op_metrics, "report_latency_display", "N/A (Chưa đo)")
    op_metrics_line = (
        f"1. **Chỉ số phản ứng thực đo (`{getattr(op_metrics, 'execution_mode_label', 'Deterministic')}`):** "
        f"T_triage (Automated MTTA) = `{triage_disp}`, "
        f"T_advisory = `{advisory_disp}`, "
        f"T_report = `{report_disp}` | "
        f"MTTC = `{op_metrics.mttc_display}`, MTTR = `{op_metrics.mttr_display}`."
    )
    stage_latencies = dict(getattr(op_metrics, "stage_latencies_ms", None) or {})
    if stage_latencies:
        stage_names = [
            ("ingestion", "01. Ingestion"),
            ("triage", "02. Triage"),
            ("enrichment", "03. Threat Intel (Song song)"),
            ("rca", "04. RCA (Song song)"),
            ("response", "05. Response (Advisory)"),
            ("reporting", "06. Reporting"),
            ("closed_fp", "Closed False Positive"),
        ]
        breakdown_rows = [
            "",
            "| Giai đoạn / Thành phần | Độ trễ đo (`time.perf_counter`) | Ghi chú kiểm chứng |",
            "| :--- | :---: | :--- |",
        ]
        for node_k, node_label in stage_names:
            if node_k in stage_latencies:
                note = "Chạy song song với RCA/CTI (tính đường găng max)" if node_k in {"enrichment", "rca"} else "Thực đo trên pipeline"
                breakdown_rows.append(f"| {node_label} | {stage_latencies[node_k]:.2f} ms | {note} |")
        breakdown_rows.append(
            f"| Tổng LLM API Latency | {getattr(op_metrics, 'llm_latency_ms', 0.0):.2f} ms | Cộng dồn từ nhật ký gọi LLM (`llm_telemetry`) |"
        )
        breakdown_rows.append(
            f"| Xử lý cục bộ & RAG | {getattr(op_metrics, 'local_compute_ms', 0.0):.2f} ms | `T_report - LLM API Latency` |"
        )
        op_metrics_line = op_metrics_line + "\n" + "\n".join(breakdown_rows)
    kpi_lines = [
        f"{kpi_idx}. **Nghiệm thu {capa.code}:** {capa.kpi}."
        for kpi_idx, capa in enumerate(capa_items[:2], start=2)
        if capa.kpi
    ]

    return render_full_markdown_report(
        title=report.incident_title,
        incident_id=report.report_id,
        created_ict=created_str,
        metadata_rows=metadata_rows,
        exec_summary_text=report.executive_summary,
        detailed_findings_text=report.detailed_findings,
        rca_md=rca_md,
        evidence_matrix_rows=evidence_matrix_rows,
        mitre_techniques=list(report.mitre_attack_matrix_mapping or []),
        iocs=ioc_dicts,
        actions=action_dicts,
        gate_items=gate_dicts,
        strategy_summary=report.response_strategy_summary,
        action_lines=action_lines,
        is_benign=is_benign,
        impact_md=impact_md,
        capa_rows=capa_dicts,
        op_metrics_line=op_metrics_line,
        kpi_lines=kpi_lines,
        org_name=org_name,
    )
