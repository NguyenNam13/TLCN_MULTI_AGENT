# -*- coding: utf-8 -*-
"""
src/logic/dashboard_headless.py
Tier 1 headless integrity verification for the SOC dashboard, pipeline, RBAC, reporting, and copilot.
"""

import json
from typing import Any, Callable, Dict, Optional

import streamlit as st

from design.modules.hitl.hitl_manager import (
    get_action_rbac_warning,
    get_whitelist_guard_warning,
)
from src.lib.llm_router import HybridLLMProvider
from src.lib.pipeline_utils import call_with_supported_kwargs
from src.lib.rbac import (
    ROLE_SOC_ANALYST,
    ROLE_SOC_MANAGER,
    can_user_approve_action,
    is_critical_system_process,
    is_protected_process,
)
from src.lib.scenario_loader import create_initial_incident_state, load_scenario_alerts
from src.lib.schemas import IncidentStatus
from src.logic.copilot_flow import SOCCopilotEngine
from src.logic.reporting_flow import ReportingAgent
from src.logic.soc_pipeline_flow import create_full_soc_pipeline
from src.modules.dashboard.assessment_rca import (
    extract_mitre_data,
    format_process_tree_data,
    format_timeline_data,
)
from src.modules.dashboard.hitl_console import apply_hitl_action_decision
from src.modules.dashboard.kpi_and_banners import get_kpi_metrics
from src.modules.dashboard.reports_and_archive import (
    generate_docx_report,
    generate_json_report,
    generate_markdown_report,
)
from src.modules.dashboard.siem_and_cti import format_ioc_table_data
from src.modules.dashboard.workflow_diagram_view import (
    generate_mermaid_graph,
    get_graph_node_statuses,
    get_hitech_workflow_html,
)
from src.modules.hitl.hitl_manager import HITLManager


def _has_shared_rag_kb(orch: Any) -> bool:
    """Return True if orchestrator or its investigation/response/reporting agents hold a RAG KB."""
    if getattr(orch, "rag_kb", None) is not None:
        return True
    for attr in ("threat_intel_agent", "rca_agent", "response_agent", "reporting_agent"):
        agent = getattr(orch, attr, None)
        if agent is not None and (
            getattr(agent, "rag_kb", None) is not None or getattr(agent, "_rag_kb", None) is not None
        ):
            return True
    return False


def run_dashboard_headless_check(init_session_fn: Optional[Callable[[], Any]] = None) -> Dict[str, Any]:
    """Run headless verification across session init, scenarios, KPIs, DAG, 6-agent pipeline, RBAC, reports, and Copilot."""
    if init_session_fn is None:
        from src.logic.dashboard_flow import init_session_state

        init_session_fn = init_session_state

    # 0. Session initialization
    init_session_fn()
    if "orchestrator" not in st.session_state or "copilot_engine" not in st.session_state:
        raise RuntimeError("init_session_state không khởi tạo được orchestrator/copilot_engine")

    # 1. Scenario catalog loading
    for skey in ("malware", "phishing", "network_scan", "benign"):
        alerts, title = load_scenario_alerts(skey)
        if not alerts or not title:
            raise RuntimeError(f"Lỗi nạp kịch bản '{skey}'")

    # 2. Initial IncidentState creation
    alerts, _ = load_scenario_alerts("malware")
    state = create_initial_incident_state("malware", alerts)
    if not state.incident_id or len(state.raw_logs) == 0:
        raise RuntimeError("Khởi tạo IncidentState thất bại")

    # 3. KPI extraction
    kpis = get_kpi_metrics(state)
    expected_keys = (
        "incident_id",
        "status",
        "severity",
        "confidence_score",
        "raw_logs_count",
        "parsed_events_count",
        "ioc_count",
        "total_actions",
        "pending_actions",
        "approved_actions",
    )
    for k in expected_keys:
        if k not in kpis:
            raise KeyError(f"Thiếu trường KPI: {k}")

    # 4. StateGraph DAG, Mermaid & Archify Hitech workflow HTML
    mermaid_str = generate_mermaid_graph(state)
    if "flowchart" not in mermaid_str or "Ingestion" not in mermaid_str:
        raise ValueError("Mã Mermaid sinh ra không hợp lệ")

    node_statuses = get_graph_node_statuses(state)
    if len(node_statuses) != 7:
        raise ValueError(f"Số lượng node mong đợi là 7, nhận được: {len(node_statuses)}")

    hitech_html = get_hitech_workflow_html(state)
    for part in ("01 / TELEMETRY", "02 / AGENT RUNTIME", "EX / POLICY", "04 / TOOL EXECUTION"):
        if part not in hitech_html:
            raise ValueError(f"Hitech Workflow HTML thiếu phân vùng: {part}")
    if state.incident_id not in hitech_html:
        raise ValueError(f"Hitech Workflow HTML không nhúng incident_id '{state.incident_id}'")

    hitech_standby = get_hitech_workflow_html(None)
    if "01 / TELEMETRY" not in hitech_standby:
        raise ValueError("Hitech Workflow HTML chế độ Standby không hợp lệ")

    # 5. Deterministic 6-agent pipeline + HITL interrupt/resume
    shared_llm = HybridLLMProvider(provider_mode="deterministic", enable_fallback=True)
    orch = call_with_supported_kwargs(
        create_full_soc_pipeline,
        hitl_manager=HITLManager(),
        auto_approve=False,
        enable_parallel_investigation=False,
        llm_provider=shared_llm,
    )
    if orch.auto_approve is not False or orch.enable_parallel_investigation is not False:
        raise RuntimeError("Cấu hình mặc định của create_full_soc_pipeline không an toàn")
    for agent_attr in (
        "ingestion_agent",
        "triage_agent",
        "threat_intel_agent",
        "rca_agent",
        "response_agent",
        "reporting_agent",
    ):
        if getattr(orch, agent_attr, None) is None:
            raise RuntimeError(f"Pipeline thiếu agent '{agent_attr}'")

    is_paused, step_state = orch.execute_until_interrupt(state)
    if is_paused:
        final_state = orch.resume_after_hitl(
            state=step_state,
            analyst_approved=True,
            analyst_feedback="Chuyên viên phê duyệt trong bài kiểm tra headless",
        )
    else:
        final_state = step_state

    if final_state.status not in {IncidentStatus.RESOLVED, IncidentStatus.CLOSED_FALSE_POSITIVE}:
        raise RuntimeError(f"Trạng thái kết thúc không hợp lệ: {final_state.status}")

    # 6. IoC Table, MITRE Matrix, Process Tree & Timeline formatters
    ioc_rows = format_ioc_table_data(final_state.threat_intel)
    mitre_data = extract_mitre_data(final_state.threat_intel, final_state.rca_result)
    format_process_tree_data(final_state.rca_result)
    format_timeline_data(final_state.rca_result)
    if not isinstance(ioc_rows, list) or not isinstance(mitre_data, dict):
        raise TypeError("Định dạng dữ liệu IoC/MITRE không hợp lệ")

    # 7. HITL decision helper & RBAC / Protected Process Guard
    if final_state.recommended_actions:
        apply_hitl_action_decision(
            state=final_state,
            action_idx=0,
            decision="APPROVE",
            edited_target="192.168.1.99",
            edited_priority=1,
            edited_description="Điều chỉnh mục tiêu khẩn cấp",
            user_role=ROLE_SOC_MANAGER,
        )
        assert final_state.recommended_actions[0].is_approved is True
        assert final_state.recommended_actions[0].target == "192.168.1.99"

        apply_hitl_action_decision(
            state=final_state,
            action_idx=0,
            decision="REJECT",
        )
        assert final_state.recommended_actions[0].is_approved is False

        assert can_user_approve_action(ROLE_SOC_MANAGER, final_state.recommended_actions[0]) is True
        assert can_user_approve_action(ROLE_SOC_ANALYST, "ISOLATE_HOST") is False
        assert can_user_approve_action(ROLE_SOC_ANALYST, "BLOCK_IP") is True
        assert is_critical_system_process("svchost.exe") is True
        assert is_critical_system_process("lsass.exe") is True
        assert is_critical_system_process("explorer.exe") is True
        assert is_critical_system_process("powershell.exe") is False
        assert get_action_rbac_warning(requires_manager=not can_user_approve_action(ROLE_SOC_ANALYST, "ISOLATE_HOST")) is not None
        assert get_whitelist_guard_warning("lsass.exe", is_protected=is_protected_process("lsass.exe")) is not None

    # 8. ReportingAgent & MD/JSON/DOCX exports
    rep_agent = ReportingAgent(llm_provider=shared_llm)
    report_obj = final_state.final_report or rep_agent.generate_report(final_state)
    md_text = generate_markdown_report(report_obj)
    if "# " not in md_text or "Executive Summary" not in md_text:
        raise ValueError("Markdown report export không chứa tiêu đề chuẩn")

    json_text = generate_json_report(report_obj)
    json_obj = json.loads(json_text)
    if json_obj.get("report_id") != report_obj.report_id:
        raise ValueError("JSON report export sai report_id")

    docx_bytes = generate_docx_report(report_obj)
    if not docx_bytes or len(docx_bytes) < 1000:
        raise ValueError("DOCX report export trả về dữ liệu rỗng hoặc quá nhỏ")

    # 9. SOCCopilotEngine & shared provider compatibility
    copilot_engine = SOCCopilotEngine(llm_provider=shared_llm)
    if not hasattr(copilot_engine, "provider") or not copilot_engine.provider:
        raise ValueError("SOCCopilotEngine thiếu thuộc tính provider tương thích ngược")
    if not hasattr(copilot_engine.provider, "provider_type"):
        raise ValueError("Provider của SOCCopilotEngine không có thuộc tính provider_type")

    copilot_res = copilot_engine.process_message(
        "Tóm tắt sự cố này",
        state=final_state,
        chat_history=[],
    )
    if not copilot_res.response_text or len(copilot_res.response_text) < 20:
        raise ValueError("Trợ lý SOC trả về phản hồi rỗng hoặc không hợp lệ")

    return {
        "ok": True,
        "status": "PASS",
        "init_session_state_ok": True,
        "pipeline_agents": 6,
        "shared_llm_provider": True,
        "shared_rag_kb": _has_shared_rag_kb(orch),
        "reporting_ok": True,
        "copilot_ok": True,
        "incident_id": final_state.incident_id,
    }


__all__ = ["run_dashboard_headless_check"]
