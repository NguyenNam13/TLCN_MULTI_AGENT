# -*- coding: utf-8 -*-
"""Correlated analytical evidence workspaces for the 6 PI sub-agents (01..06)."""

import html
import os
import re
from typing import Any, Callable, Dict, List, Optional

import streamlit as st

from design.logic.dashboard_flow import NAV_ITEMS
from design.modules.dashboard.sidebar_and_home import render_agent_sync_header_html
from design.tokens import colors
from src.lib.config import get_agent_llm_config
from src.lib.grounded_report_views import (
    extract_grounded_five_whys,
    extract_grounded_impact,
    extract_grounded_ishikawa,
)
from src.lib.rbac import extract_action_type_str, is_critical_system_process
from src.lib.state import IncidentState
from src.modules.dashboard.assessment_rca import (
    render_correlation_trace_panel,
    render_mitre_matrix,
    render_process_tree,
)
from src.modules.dashboard.reports_and_archive import (
    generate_markdown_report,
    render_report_export_buttons,
    render_reports_archive_view,
)
from src.modules.dashboard.siem_and_cti import render_evidence_siem_view, render_ioc_table


def extract_summary_alert_row(state: Optional[IncidentState]) -> Dict[str, Any]:
    """Extract the 4 essential summary alert fields for Section 1 (`00. Cảnh báo tổng (PI)`)."""
    if state is None:
        return {
            "incident_id": "N/A",
            "alert_type": "Chưa có cảnh báo",
            "alert_count": 0,
            "severity": "PENDING",
            "detected_devices": "Chưa xác định",
            "mode_label": "STANDBY",
            "is_incident": False,
        }

    telemetry = getattr(state, "workflow_telemetry", None) or {}
    trace = telemetry.get("correlation_trace") if isinstance(telemetry, dict) else None
    web_alert = telemetry.get("web_alert") if isinstance(telemetry, dict) else None
    triage = getattr(state, "triage_result", None)
    rca = getattr(state, "rca_result", None)

    alert_type = (
        getattr(state, "attack_type", None)
        or (web_alert or {}).get("attack_type")
        or (getattr(triage, "attack_type", None) if triage else None)
        or (getattr(rca, "confirmed_attack_type", None) if rca else None)
    )
    if not alert_type:
        if state.parsed_events:
            descs = [
                str((getattr(e, "raw_attributes", None) or {}).get("wazuh_rule_description") or "").strip()
                for e in state.parsed_events
            ]
            non_empty = [d for d in descs if d]
            alert_type = non_empty[0] if non_empty else f"Sự kiện {state.parsed_events[0].source_type}"
        elif state.raw_logs:
            alert_type = f"Log chờ phân tích ({state.raw_logs[0].log_source})"
        else:
            alert_type = "Đang chờ log mới"

    raw_cnt = len(getattr(state, "raw_logs", None) or [])
    parsed_cnt = len(getattr(state, "parsed_events", None) or [])
    alert_count = max(parsed_cnt, raw_cnt)

    sev_raw = getattr(state, "severity", None)
    if sev_raw is None and triage is not None:
        sev_raw = getattr(triage, "severity", None)
    if sev_raw is None and isinstance(web_alert, dict):
        sev_raw = web_alert.get("severity")
    if sev_raw is None and isinstance(trace, dict):
        sev_raw = ((trace.get("stages") or {}).get("detection") or {}).get("severity")
    if hasattr(sev_raw, "value"):
        severity = str(sev_raw.value).upper()
    elif sev_raw:
        severity = str(sev_raw).upper()
    else:
        severity = "PENDING"

    if triage is not None and not getattr(triage, "is_incident", True) and severity in ("LOW", "PENDING"):
        severity = "BENIGN"

    devices: List[str] = []
    for evt in getattr(state, "parsed_events", None) or []:
        host = str(getattr(evt, "host_name", None) or "").strip()
        if host and host.upper() != "UNKNOWN-HOST" and host not in devices:
            devices.append(host)
    if not devices and rca is not None:
        for host in getattr(rca, "affected_hosts", None) or []:
            h_str = str(host or "").strip()
            if h_str and h_str not in devices:
                devices.append(h_str)
    if not devices and isinstance(trace, dict):
        for host in ((trace.get("stages") or {}).get("cause") or {}).get("affected_hosts") or []:
            h_str = str(host or "").strip()
            if h_str and h_str not in devices:
                devices.append(h_str)
    detected_devices = ", ".join(devices) if devices else "Chưa xác định"

    mode_str = str((trace or {}).get("mode") or "passive").upper()
    pass_num = int((trace or {}).get("pass_number") or 1)
    return {
        "incident_id": str(state.incident_id or "N/A"),
        "alert_type": str(alert_type),
        "alert_count": int(alert_count),
        "severity": severity,
        "detected_devices": detected_devices,
        "mode_label": f"{mode_str} PASS {pass_num}",
        "is_incident": bool(triage and getattr(triage, "is_incident", False)),
    }


def _render_agent_llm_binding(agent_id: str) -> None:
    """Display active per-agent AI model and key isolation status without exposing secrets."""
    cfg = get_agent_llm_config(agent_id)
    model_name = str(cfg.get("model") or "N/A")
    mode_name = str(cfg.get("provider_mode") or "auto").upper()
    tier_name = str(cfg.get("tier") or "default").upper()
    key_source_label = "Riêng của Agent" if cfg.get("has_dedicated_key") else "Dùng chung (Fallback)"
    llm_box = (
        f'<div style="background:{colors.BG_SURFACE}; border:1px solid {colors.BORDER_DEFAULT}; '
        f'border-radius:8px; padding:12px 18px; margin-top:14px;">'
        f'<div style="color:{colors.SKY_LIGHT}; font-weight:800; font-size:1.02rem;">'
        f'Cấu hình AI Model chuyên biệt: <code>{html.escape(agent_id)}</code></div>'
        f'<div style="color:{colors.TEXT_BODY}; font-size:0.98rem; margin-top:6px;">'
        f'<strong>Provider:</strong> <code>{html.escape(mode_name)}</code> | '
        f'<strong>Model ({html.escape(tier_name)}):</strong> <code>{html.escape(model_name)}</code> | '
        f'<strong>Nguồn API Key:</strong> <code>{html.escape(key_source_label)}</code>'
        f'</div></div>'
    )
    try:
        st.markdown(llm_box, unsafe_allow_html=True)
    except Exception:
        pass


def _render_agent_rag_evidence(agent_id: str, state: Optional[IncidentState]) -> None:
    """Display scoped PI RAG collection binding and retrieved citations for an agent."""
    _render_agent_llm_binding(agent_id)
    short_name = agent_id.split("_", 1)[1] if "_" in agent_id else agent_id
    collection_name = f"pi_{short_name}"
    telemetry = (getattr(state, "workflow_telemetry", None) or {}) if state is not None else {}
    trace = telemetry.get("correlation_trace") if isinstance(telemetry, dict) else {}
    reasoning = (trace.get("stages") or {}).get("reasoning") if isinstance(trace, dict) else {}
    citations = (reasoning or {}).get("rag_citations") or []

    matched_items: List[str] = []
    for cit in citations:
        if isinstance(cit, dict):
            col = str(cit.get("collection") or cit.get("source_collection") or "").strip()
            title = str(cit.get("title") or cit.get("id") or "doc").strip()
            scope = str(cit.get("rag_scope") or "shared").strip()
            if not col or col == collection_name or agent_id in col or short_name in col:
                matched_items.append(f"[{scope}] {title} ({col or collection_name})")
        elif cit:
            matched_items.append(str(cit))

    if not matched_items and citations:
        for cit in citations[:3]:
            if isinstance(cit, dict):
                title = str(cit.get("title") or cit.get("id") or "doc").strip()
                col = str(cit.get("collection") or collection_name).strip()
                matched_items.append(f"{title} ({col})")

    cit_html = (
        "".join(f"<li><code>{html.escape(item)}</code></li>" for item in matched_items[:5])
        if matched_items
        else "<li>Chưa phát sinh trích dẫn RAG cho phiên hiện tại (sẵn sàng truy vấn khi phân tích).</li>"
    )
    box_html = (
        f'<div style="background:{colors.BG_SURFACE}; border:1px solid {colors.BORDER_DEFAULT}; '
        f'border-radius:8px; padding:14px 18px; margin-top:14px;">'
        f'<div style="color:{colors.SKY_LIGHT}; font-weight:800; font-size:1.05rem;">'
        f'Kho tri thức RAG chuyên biệt: <code>{html.escape(collection_name)}</code></div>'
        f'<ul style="color:{colors.TEXT_BODY}; font-size:1rem; margin:8px 0 0 18px;">{cit_html}</ul>'
        f'</div>'
    )
    try:
        st.markdown(box_html, unsafe_allow_html=True)
    except Exception:
        pass


def render_agent_sync_header(
    state: Optional[IncidentState],
    agent_code: str,
    agent_name: str,
    role_desc: str,
) -> None:
    """Render synchronized context header binding each sub-agent workspace to Section 1."""
    summary = extract_summary_alert_row(state)
    header_html = render_agent_sync_header_html(
        agent_code=agent_code,
        agent_name=agent_name,
        role_desc=role_desc,
        incident_id=summary["incident_id"],
        alert_type=summary["alert_type"],
        severity=summary["severity"],
        detected_devices=summary["detected_devices"],
    )
    try:
        st.markdown(header_html, unsafe_allow_html=True)
        if st.button("Quay lại Cảnh báo tổng (PI)", key=f"back_home_{agent_code}"):
            st.session_state["_pending_nav_target"] = NAV_ITEMS[0]
            st.rerun()
    except Exception:
        pass


def render_agent_01_ingestion_view(
    state: IncidentState,
    raw_alerts: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """Section 2 (`01. Agent Ingestion`): Filtered logs, ParsedEvent evidence, deobfuscation."""
    render_agent_sync_header(
        state,
        "AGENT 01",
        "Data Ingestion & Normalization",
        "Bóc tách log đa nguồn, loại bỏ log rỗng/nhiễu, giải mã lệnh và lưu trữ bằng chứng sạch.",
    )
    telemetry = getattr(state, "workflow_telemetry", None) or {}
    trace = telemetry.get("correlation_trace") if isinstance(telemetry, dict) else {}
    cause_stage = ((trace or {}).get("stages") or {}).get("cause") or {}
    kept_cnt = int(cause_stage.get("filtered_log_count") or len(state.parsed_events))
    dropped_cnt = int(cause_stage.get("dropped_empty_count") or 0)

    try:
        c1, c2, c3 = st.columns(3)
        c1.metric("Log thô tiếp nhận", f"{len(state.raw_logs)}")
        c2.metric("Log sạch giữ lại", f"{kept_cnt}")
        c3.metric("Log rỗng đã loại", f"{dropped_cnt}")

        if state.parsed_events:
            st.markdown("### Bằng chứng sự kiện đã chuẩn hóa (ParsedEvent)")
            rows = []
            for evt in state.parsed_events:
                attrs = getattr(evt, "raw_attributes", None) or {}
                rows.append(
                    {
                        "Event ID": evt.event_id,
                        "Nguồn": evt.source_type,
                        "Thiết bị": evt.host_name or "N/A",
                        "Người dùng": evt.user_name or "N/A",
                        "Tiến trình": evt.process_name or "N/A",
                        "IP nguồn -> đích": f"{evt.source_ip or '-'} -> {evt.dest_ip or '-'}",
                        "Lệnh giải mã": str(attrs.get("decoded_command") or evt.command_line or "-")[:120],
                    }
                )
            st.dataframe(rows, use_container_width=True)

        render_evidence_siem_view(state, raw_alerts=raw_alerts)
        _render_agent_rag_evidence("01_ingestion", state)
    except Exception:
        pass


def render_agent_02_triage_view(state: IncidentState) -> None:
    """Section 3 (`02. Agent Triage`): Error/anomaly verdict, ensemble confidence, CoT reasoning."""
    render_agent_sync_header(
        state,
        "AGENT 02",
        "Detection & Triage (SOC Tier 1)",
        "Phát hiện log lỗi hoặc bất thường, lọc dương tính giả và suy luận Chain-of-Thought.",
    )
    triage = getattr(state, "triage_result", None)
    try:
        if triage is None:
            st.info("Chưa có kết quả phân tích từ Agent Triage cho sự cố đang đồng bộ.")
            _render_agent_rag_evidence("02_triage", state)
            return

        sev_val = triage.severity.value if hasattr(triage.severity, "value") else str(triage.severity)
        verdict = "True Positive (Sự cố thật)" if triage.is_incident else "False Positive / Benign"
        c1, c2, c3 = st.columns(3)
        c1.metric("Kết luận Triage", verdict)
        c2.metric("Độ nguy hiểm", sev_val)
        c3.metric("Độ tin cậy", f"{int(float(triage.confidence_score or 0.0) * 100)}%")

        st.markdown("### Tóm tắt suy luận phát hiện")
        st.markdown(
            f'<div class="pi-alert-card">'
            f'<div><strong>Mô hình / Luật kích hoạt:</strong> <code>{html.escape(str(triage.rule_or_model or "N/A"))}</code></div>'
            f'<div style="margin-top:8px;">{html.escape(str(triage.summary or ""))}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

        cot_steps = getattr(triage, "cot_steps", None) or {}
        if isinstance(cot_steps, dict) and cot_steps:
            st.markdown("### Chuỗi suy luận 4 bước (Chain-of-Thought)")
            for step_key, step_val in cot_steps.items():
                st.markdown(f"- **{html.escape(str(step_key))}:** {html.escape(str(step_val))}")

        _render_agent_rag_evidence("02_triage", state)
    except Exception:
        pass


def render_agent_03_threat_intel_view(state: IncidentState) -> None:
    """Section 4 (`03. Agent Threat Intel`): IoC reputation evidence and MITRE mapping."""
    render_agent_sync_header(
        state,
        "AGENT 03",
        "Threat Intelligence (CTI & MITRE)",
        "Đối soát uy tín IoC (IP, Domain, Hash), ánh xạ MITRE ATT&CK và hiệu chỉnh mức độ đe dọa.",
    )
    try:
        render_ioc_table(state.threat_intel)
        st.divider()
        render_mitre_matrix(state.threat_intel, state.rca_result)
        _render_agent_rag_evidence("03_threat_intel", state)
    except Exception:
        pass


def render_agent_04_rca_view(state: IncidentState) -> None:
    """Section 5 (`04. Agent RCA`): Alert correlation, Patient Zero lineage, attack timeline."""
    render_agent_sync_header(
        state,
        "AGENT 04",
        "Root Cause Analysis & Alert Correlation",
        "Tương quan cảnh báo đa nguồn, dựng cây tiến trình và xác định nguyên nhân gốc rễ.",
    )
    try:
        render_correlation_trace_panel(state)
        rca = getattr(state, "rca_result", None)
        if rca is None:
            st.info("Chưa có dữ liệu phân tích nguyên nhân gốc rễ (RCA) cho sự cố này.")
        else:
            st.markdown("### Tóm tắt nguyên nhân gốc rễ")
            st.markdown(
                f'<div class="pi-alert-card">'
                f'<div><strong>Vector xâm nhập ban đầu:</strong> <code>{html.escape(str(rca.initial_access_vector or "Chưa xác định"))}</code></div>'
                f'<div style="margin-top:8px;">{html.escape(str(rca.root_cause_summary or ""))}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )
            render_process_tree(rca)
        _render_agent_rag_evidence("04_rca", state)
    except Exception:
        pass


def render_agent_05_response_view(
    state: IncidentState,
    orchestrator: Any = None,
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
    resume_from_interrupt_fn: Optional[Callable[..., IncidentState]] = None,
) -> None:
    """Section 6 (`05. Agent Response`): Feasibility analysis and advisory guidance only."""
    _ = (orchestrator, persist_fn, resume_from_interrupt_fn)
    render_agent_sync_header(
        state,
        "AGENT 05",
        "Response Advisory — Hướng Phản ứng Sự cố",
        "Đánh giá khả năng phản ứng và đề xuất hướng xử lý theo chuẩn NIST SP 800-61 (chỉ khuyến nghị, không tự động thực thi trực tiếp).",
    )
    try:
        st.markdown(
            f'<div class="pi-alert-card" style="border-left: 5px solid {colors.AMBER};">'
            f'<div style="color:{colors.AMBER_LIGHT}; font-weight:800; font-size:1.08rem;">'
            f'Phạm vi hoạt động (Advisory Only)</div>'
            f'<div style="margin-top:6px;">Hệ thống chỉ phân tích khả năng phản ứng và đề xuất hướng xử lý an toàn để chuyên viên cân nhắc triển khai, '
            f'không thực thi trực tiếp lệnh can thiệp lên hạ tầng từ giao diện này.</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

        summary = getattr(state, "response_strategy_summary", None)
        if summary and str(summary).strip():
            safe_sum = html.escape(str(summary).strip()).replace("\n", "<br/>")
            st.markdown(
                f'<div class="pi-alert-card" style="border-left: 5px solid {colors.SKY_LIGHT};">'
                f'<div style="color:{colors.SKY_LIGHT}; font-weight:800; font-size:1.1rem;">'
                f'Chiến lược Phản ứng Tổng hợp (NIST SP 800-61)</div>'
                f'<div style="margin-top:8px;">{safe_sum}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

        actions = list(getattr(state, "recommended_actions", None) or [])
        if not actions:
            st.info("Chưa có đề xuất hướng phản ứng nào cho sự cố đang đồng bộ.")
        else:
            st.markdown("### Phân tích khả năng & Hướng phản ứng đề xuất")
            table_rows: List[Dict[str, Any]] = []
            for idx, act in enumerate(actions, start=1):
                act_type = extract_action_type_str(act)
                target = str(getattr(act, "target", None) or "N/A")
                phase_obj = getattr(act, "phase", None)
                phase_str = phase_obj.value if hasattr(phase_obj, "value") else str(phase_obj or "CONTAINMENT")
                is_crit = is_critical_system_process(target)
                feasibility_note = (
                    "Không khả thi tự động: mục tiêu là tiến trình hệ thống trọng yếu, chỉ xem xét cô lập host thủ công."
                    if is_crit
                    else (
                        "Khả thi ở mức khuyến nghị triển khai có kiểm soát tại tường lửa/EDR."
                        if act_type in {"BLOCK_IP", "ISOLATE_HOST", "WAZUH_ACTIVE_RESPONSE"}
                        else "Khả thi ở mức hướng dẫn xử lý vận hành & khắc phục theo quy trình."
                    )
                )
                table_rows.append(
                    {
                        "STT": idx,
                        "Ưu tiên": f"P{int(getattr(act, 'priority', 3) or 3)}",
                        "Giai đoạn": phase_str,
                        "Hướng phản ứng": act_type,
                        "Mục tiêu": target,
                        "Đánh giá khả năng & Lưu ý an toàn": feasibility_note,
                    }
                )
            st.dataframe(table_rows, use_container_width=True)

            st.markdown("### Chi tiết hướng xử lý khuyến nghị")
            for idx, act in enumerate(actions, start=1):
                act_type = extract_action_type_str(act)
                target = str(getattr(act, "target", None) or "N/A")
                desc = str(getattr(act, "description", None) or "")
                prio = int(getattr(act, "priority", 3) or 3)
                is_crit = is_critical_system_process(target)
                border_col = colors.AMBER if is_crit else colors.SKY_LIGHT
                safety_tag = (
                    "Cảnh báo an toàn: Tiến trình hệ thống trọng yếu — không khuyến nghị diệt trực tiếp."
                    if is_crit
                    else "Khuyến nghị triển khai có kiểm soát sau khi đối chiếu tác động dịch vụ."
                )
                st.markdown(
                    f'<div class="pi-alert-card" style="border-left: 5px solid {border_col};">'
                    f'<div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px;">'
                    f'<strong style="color:{colors.TEXT_HEADING}; font-size:1.08rem;">'
                    f'Hướng xử lý #{idx}: {html.escape(act_type)} | Mục tiêu: <code>{html.escape(target)}</code></strong>'
                    f'<span style="color:{colors.SKY_LIGHT}; font-weight:800;">Mức ưu tiên P{prio}</span>'
                    f'</div>'
                    f'<div style="color:{colors.TEXT_BODY}; margin-top:6px;">{html.escape(desc)}</div>'
                    f'<div style="color:{colors.TEXT_MUTED}; font-size:0.96rem; margin-top:6px;">{html.escape(safety_tag)}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

            has_any_scripts = False
            script_blocks: List[Tuple[str, str, Optional[str], Optional[str], Optional[str], str]] = []
            for idx, act in enumerate(actions, start=1):
                bundle = getattr(act, "script_bundle", None)
                if bundle is None:
                    continue
                ps_cmd = getattr(bundle, "powershell_script", None) or getattr(bundle, "execute_script", None)
                bash_cmd = getattr(bundle, "bash_script", None) or getattr(bundle, "command", None)
                rb_cmd = getattr(bundle, "rollback_script", None)
                instr = str(getattr(bundle, "instructions", "") or "").strip()
                if ps_cmd or bash_cmd or rb_cmd or instr:
                    has_any_scripts = True
                    script_blocks.append(
                        (
                            f"#{idx} ({extract_action_type_str(act)} -> {getattr(act, 'target', 'N/A')})",
                            instr,
                            ps_cmd,
                            bash_cmd,
                            rb_cmd,
                            str(getattr(bundle, "bundle_id", "") or ""),
                        )
                    )
            if has_any_scripts:
                with st.expander("Lệnh / Quy trình tham khảo thủ công (SOC Handoff — Không tự động thực thi)", expanded=False):
                    for title_lbl, instr, ps_cmd, bash_cmd, rb_cmd, b_id in script_blocks:
                        header_suffix = f" | `{b_id}`" if b_id else ""
                        st.markdown(f"**{html.escape(title_lbl)}**{header_suffix}")
                        if instr:
                            st.caption(instr)
                        if ps_cmd:
                            st.caption("Windows PowerShell (Tham khảo):")
                            st.code(ps_cmd, language="powershell")
                        if bash_cmd:
                            st.caption("Linux / Router Firewall (Tham khảo):")
                            st.code(bash_cmd, language="bash")
                        if rb_cmd:
                            st.caption("Rollback tham khảo (nếu SOC đã triển khai thủ công):")
                            st.code(rb_cmd, language="powershell")

        _render_agent_rag_evidence("05_response", state)
    except Exception:
        pass


def _render_measured_timing_panel(state: IncidentState) -> None:
    """Render measured monotonic timing metrics (T_triage, T_advisory, T_report) & 6-Agent breakdown."""
    from src.lib.ui_formatters import get_incident_timing_summary_pure

    timing = get_incident_timing_summary_pure(state)
    st.markdown("### Thời gian thực đo & Phân rã 6 Agent")
    m1, m2, m3 = st.columns(3)
    m1.metric("T_triage (Automated MTTA)", str(timing.get("triage_latency_display") or "N/A"))
    m2.metric("T_advisory (Sinh hướng phản ứng)", str(timing.get("advisory_latency_display") or "N/A"))
    m3.metric("T_report (Tổng xuất Report)", str(timing.get("report_latency_display") or "N/A"))

    exec_mode = html.escape(str(timing.get("execution_mode_label") or "Deterministic / Rule-Fallback"))
    llm_ms = float(timing.get("llm_latency_ms") or 0.0)
    local_ms = float(timing.get("local_compute_ms") or 0.0)
    st.caption(
        f"Chế độ thực thi: {exec_mode} | LLM API Latency: {llm_ms:.2f} ms | "
        f"Xử lý cục bộ & RAG: {local_ms:.2f} ms | MTTC/MTTR doanh nghiệp: {timing.get('mttc_display')}"
    )

    stage_lat = dict(timing.get("stage_latencies_ms") or {})
    if stage_lat:
        stage_labels = [
            ("ingestion", "01. Ingestion"),
            ("triage", "02. Triage"),
            ("enrichment", "03. Threat Intel (Song song)"),
            ("rca", "04. RCA (Song song)"),
            ("response", "05. Response (Advisory)"),
            ("reporting", "06. Reporting"),
            ("closed_fp", "Closed False Positive"),
        ]
        rows = [
            {
                "Giai đoạn": label,
                "Độ trễ (ms)": round(float(stage_lat[k]), 2),
                "Ghi chú": "Song song CTI || RCA (tính đường găng max)" if k in {"enrichment", "rca"} else "Đo bằng time.perf_counter()",
            }
            for k, label in stage_labels
            if k in stage_lat
        ]
        if rows:
            st.dataframe(rows, use_container_width=True)


def _render_iconfree_dispatch_panel(
    state: IncidentState,
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
) -> None:
    """Render icon-free Gmail & Discord auto-dispatch status, .env config, and manual resend controls."""
    report = getattr(state, "final_report", None)
    if report is None:
        return

    from src.lib.config import (
        get_discord_webhook_url,
        get_project_root,
        get_smtp_app_password,
        get_smtp_host,
        get_smtp_port,
        get_smtp_user,
        get_soc_alert_email,
        load_project_env,
    )
    from src.lib.env_store import upsert_dotenv_values
    from src.lib.ui_formatters import safe_attr_get
    from src.modules.notifications.discord_notifier import mask_discord_webhook_url
    from src.modules.reporting.delivery import dispatch_report_notifications

    load_project_env(override=True)

    st.markdown("### Trạng thái gửi Báo cáo tự động (Gmail & Discord)")
    feedback = st.session_state.pop(f"ag06_dispatch_fb_{state.incident_id}", None)
    if isinstance(feedback, dict):
        lvl = str(feedback.get("level") or "info")
        msg = str(feedback.get("message") or "")
        if lvl == "success":
            st.success(msg)
        elif lvl == "warning":
            st.warning(msg)
        elif lvl == "error":
            st.error(msg)
        else:
            st.info(msg)

    wf_tel = safe_attr_get(state, "workflow_telemetry", {}) or {}
    email_obj = (
        safe_attr_get(report, "email_delivery", None)
        or safe_attr_get(state, "email_delivery", None)
        or (wf_tel.get("email_delivery") if isinstance(wf_tel, dict) else None)
    )
    discord_obj = (
        safe_attr_get(report, "discord_delivery", None)
        or safe_attr_get(state, "discord_delivery", None)
        or (wf_tel.get("discord_delivery") if isinstance(wf_tel, dict) else None)
    )

    e_status = str(safe_attr_get(email_obj, "status", "") or "CHƯA GỬI").upper()
    e_detail = str(safe_attr_get(email_obj, "detail", "") or "Sẵn sàng gửi tới Gmail SOC.")
    e_lat = safe_attr_get(email_obj, "latency_ms", None)
    d_status = str(safe_attr_get(discord_obj, "status", "") or "CHƯA GỬI").upper()
    d_detail = str(safe_attr_get(discord_obj, "detail", "") or "Sẵn sàng gửi tới Discord Webhook.")
    d_lat = safe_attr_get(discord_obj, "latency_ms", None)

    c_mail, c_disc = st.columns(2)
    with c_mail:
        st.markdown(
            f'<div class="pi-alert-card" style="border-left: 5px solid {colors.SKY_LIGHT};">'
            f'<div><strong style="color:{colors.TEXT_HEADING};">Kênh Gmail SMTP: {html.escape(e_status)}</strong></div>'
            f'<div style="color:{colors.TEXT_BODY}; margin-top:4px;">{html.escape(e_detail)}</div>'
            f'<div style="color:{colors.TEXT_MUTED}; font-size:0.92rem; margin-top:4px;">'
            f'Người nhận: {html.escape(get_soc_alert_email("king18022005@gmail.com"))}'
            + (f' | Latency: {float(e_lat):.2f} ms' if e_lat is not None else '')
            + '</div></div>',
            unsafe_allow_html=True,
        )
    with c_disc:
        curr_wh = get_discord_webhook_url("")
        masked_wh = mask_discord_webhook_url(curr_wh) or "Chưa cấu hình"
        st.markdown(
            f'<div class="pi-alert-card" style="border-left: 5px solid {colors.SKY_LIGHT};">'
            f'<div><strong style="color:{colors.TEXT_HEADING};">Kênh Discord Webhook: {html.escape(d_status)}</strong></div>'
            f'<div style="color:{colors.TEXT_BODY}; margin-top:4px;">{html.escape(d_detail)}</div>'
            f'<div style="color:{colors.TEXT_MUTED}; font-size:0.92rem; margin-top:4px;">'
            f'Webhook: {html.escape(masked_wh)}'
            + (f' | Latency: {float(d_lat):.2f} ms' if d_lat is not None else '')
            + '</div></div>',
            unsafe_allow_html=True,
        )

    with st.expander("Cấu hình & Gửi lại Gmail / Discord (.env)", expanded=False):
        target_email_in = st.text_input(
            "Email SOC nhận báo cáo (SOC_ALERT_EMAIL):",
            value=get_soc_alert_email("king18022005@gmail.com"),
            key=f"ag06_email_to_{state.incident_id}",
        )
        smtp_user_in = st.text_input(
            "Gmail gửi (SMTP_USER):",
            value=get_smtp_user(""),
            key=f"ag06_smtp_user_{state.incident_id}",
        )
        smtp_pwd_in = st.text_input(
            "Google App Password (SMTP_APP_PASSWORD):",
            value=get_smtp_app_password(""),
            type="password",
            key=f"ag06_smtp_pwd_{state.incident_id}",
        )
        discord_wh_in = st.text_input(
            "Discord Webhook URL (DISCORD_WEBHOOK_URL):",
            value=get_discord_webhook_url(""),
            type="password",
            key=f"ag06_discord_wh_{state.incident_id}",
        )
        b_save, b_mail, b_disc = st.columns(3)
        with b_save:
            if st.button("Lưu cấu hình (.env)", key=f"ag06_save_notif_{state.incident_id}", use_container_width=True):
                clean_pwd = re.sub(r"\s+", "", smtp_pwd_in or "")
                smtp_port = get_smtp_port(587)
                updates = {
                    "SOC_ALERT_EMAIL": (target_email_in or "").strip(),
                    "SMTP_USER": (smtp_user_in or "").strip(),
                    "SMTP_APP_PASSWORD": clean_pwd,
                    "SMTP_HOST": get_smtp_host("smtp.gmail.com"),
                    "SMTP_PORT": str(smtp_port),
                    "SMTP_USE_SSL": "true" if smtp_port == 465 else "false",
                    "DISCORD_WEBHOOK_URL": (discord_wh_in or "").strip(),
                }
                for k_name, v_str in updates.items():
                    os.environ[k_name] = v_str
                upsert_dotenv_values(get_project_root() / ".env", updates)
                if clean_pwd and len(clean_pwd) != 16:
                    st.session_state[f"ag06_dispatch_fb_{state.incident_id}"] = {
                        "level": "warning",
                        "message": f"Đã lưu vào .env, nhưng SMTP_APP_PASSWORD hiện có {len(clean_pwd)} ký tự (Google App Password chuẩn phải đủ 16 ký tự).",
                    }
                else:
                    st.session_state[f"ag06_dispatch_fb_{state.incident_id}"] = {
                        "level": "success",
                        "message": "Đã lưu cấu hình Gmail & Discord vào tệp .env.",
                    }
                st.rerun()
        with b_mail:
            if st.button("Gửi lại Gmail", key=f"ag06_resend_mail_{state.incident_id}", use_container_width=True):
                if (smtp_user_in or "").strip():
                    os.environ["SMTP_USER"] = (smtp_user_in or "").strip()
                clean_pwd = re.sub(r"\s+", "", smtp_pwd_in or "")
                if clean_pwd:
                    os.environ["SMTP_APP_PASSWORD"] = clean_pwd
                res = dispatch_report_notifications(
                    report,
                    state=state,
                    send_email=True,
                    send_discord=False,
                    force=True,
                    email_recipient=(target_email_in or "").strip() or None,
                ).get("email")
                if callable(persist_fn):
                    persist_fn(state)
                st.session_state[f"ag06_dispatch_fb_{state.incident_id}"] = {
                    "level": "success" if str(safe_attr_get(res, "status", "")).upper() == "SENT" else "warning",
                    "message": str(safe_attr_get(res, "detail", "") or "Đã xử lý gửi lại Gmail."),
                }
                st.rerun()
        with b_disc:
            if st.button("Gửi lại Discord", key=f"ag06_resend_disc_{state.incident_id}", use_container_width=True):
                res = dispatch_report_notifications(
                    report,
                    state=state,
                    send_email=False,
                    send_discord=True,
                    force=True,
                    discord_webhook_url=(discord_wh_in or "").strip() or None,
                ).get("discord")
                if callable(persist_fn):
                    persist_fn(state)
                st.session_state[f"ag06_dispatch_fb_{state.incident_id}"] = {
                    "level": "success" if str(safe_attr_get(res, "status", "")).upper() == "SENT" else "warning",
                    "message": str(safe_attr_get(res, "detail", "") or "Đã xử lý gửi lại Discord."),
                }
                st.rerun()


_UI_EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF\u23F0-\u23FF\u2700-\u27BF]+")


def _strip_ui_icons(text: str) -> str:
    return re.sub(r"\s{2,}", " ", _UI_EMOJI_RE.sub("", str(text or ""))).strip()


def render_agent_06_reporting_view(
    state: IncidentState,
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
    reset_pipeline_fn: Optional[Callable[[str, Optional[str]], Any]] = None,
) -> None:
    """Section 7 (`06. Agent Reporting`): CIA impact, timings, auto Gmail/Discord status & export."""
    render_agent_sync_header(
        state,
        "AGENT 06",
        "Reporting & Post-Incident Advisory",
        "Tổng hợp tác động CIA, thời gian thực đo 6 Agent, xuất báo cáo và gửi tự động Gmail/Discord.",
    )
    try:
        impact = extract_grounded_impact(state)
        c1, c2, c3 = st.columns(3)
        c1.metric("Bảo mật (C)", str(impact.get("c_level") or "N/A"))
        c2.metric("Toàn vẹn (I)", str(impact.get("i_level") or "N/A"))
        c3.metric("Sẵn sàng (A)", str(impact.get("a_level") or "N/A"))

        _render_measured_timing_panel(state)

        _, whys = extract_grounded_five_whys(state)
        _, ishi = extract_grounded_ishikawa(state)
        if whys:
            st.markdown("### Chuỗi nhân quả 5-Whys")
            for idx, item in enumerate(whys, start=1):
                st.markdown(f"**{idx}.** {html.escape(_strip_ui_icons(str(item)))}")
        if ishi:
            st.markdown("### Phân tích nhóm nguyên nhân Ishikawa")
            for factor in ishi:
                branch = html.escape(_strip_ui_icons(str(factor.get("branch") or "Nhóm")))
                weak = html.escape(_strip_ui_icons(str(factor.get("weakness") or factor.get("finding") or "")))
                st.markdown(f"- **{branch}:** {weak}")

        if state.final_report is not None:
            _render_iconfree_dispatch_panel(state, persist_fn=persist_fn)
            render_report_export_buttons(state.final_report, key_prefix=f"ag06_{state.incident_id}")
            with st.expander("Xem nội dung báo cáo Markdown", expanded=False):
                st.markdown(generate_markdown_report(state.final_report))
        else:
            render_reports_archive_view(
                state=state,
                persist_fn=persist_fn,
                reset_pipeline_fn=reset_pipeline_fn,
            )
        _render_agent_rag_evidence("06_reporting", state)
    except Exception:
        pass


__all__ = [
    "extract_summary_alert_row",
    "render_agent_sync_header",
    "render_agent_01_ingestion_view",
    "render_agent_02_triage_view",
    "render_agent_03_threat_intel_view",
    "render_agent_04_rca_view",
    "render_agent_05_response_view",
    "render_agent_06_reporting_view",
]
