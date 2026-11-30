# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting dashboard UI components, RBAC guards, and workflow diagrams."""

from src.core.rbac import (
    CRITICAL_SYSTEM_PROCESSES, DANGEROUS_ACTIONS, HIGH_RISK_ACTION_TYPES,
    LOW_MEDIUM_ACTION_TYPES, PERMISSION_MATRIX, PROTECTED_PROCESSES,
    ROLE_SOC_ANALYST, ROLE_SOC_MANAGER, ROLE_TIER1, SYSTEM_CRITICAL_PROCESSES,
    USER_ROLES, build_rbac_denied_payload, can_user_approve_action,
    check_action_permission, enforce_hitl_rbac, extract_action_type_str,
    get_action_rbac_warning, get_whitelist_guard_warning, has_permission,
    is_critical_system_process, is_dangerous_action, is_protected_process,
    normalize_role,
)
from src.modules.dashboard import (
    apply_hitl_action_decision, build_shared_llm_provider, build_streamlit_column_config,
    extract_mitre_data, format_ioc_table_data, format_llm_telemetry_data,
    format_process_tree_data, format_timeline_data, generate_mermaid_graph,
    get_graph_node_statuses, get_hitech_workflow_html, get_incident_timing_summary,
    get_kpi_metrics, get_parallel_agent_workflow_html, refresh_llm_health_status,
    render_agent_graph_status, render_attack_detection_banner, render_copilot_chat_view,
    render_evidence_siem_view, render_hitl_action_cards, render_hitech_agent_workflow,
    render_incident_assessment_view, render_incident_timing_banner, render_ioc_siem_view,
    render_ioc_table, render_ir_hitl_tab, render_ir_workflow_tab, render_kpi_cards,
    render_live_cti_hunter, render_llm_health_badge, render_llm_telemetry_panel,
    render_mitre_matrix, render_overview_home, render_parallel_agent_workflow,
    render_process_tree, render_reports_archive_view, render_response_strategy_callout,
    render_role_selector, render_sidebar_controls, render_webhook_panel,
)

__all__ = [
    "ROLE_SOC_ANALYST", "ROLE_TIER1", "ROLE_SOC_MANAGER", "USER_ROLES",
    "HIGH_RISK_ACTION_TYPES", "LOW_MEDIUM_ACTION_TYPES", "DANGEROUS_ACTIONS",
    "PROTECTED_PROCESSES", "SYSTEM_CRITICAL_PROCESSES", "CRITICAL_SYSTEM_PROCESSES",
    "PERMISSION_MATRIX", "normalize_role", "extract_action_type_str",
    "is_dangerous_action", "is_protected_process", "is_critical_system_process",
    "has_permission", "can_user_approve_action", "check_action_permission",
    "get_action_rbac_warning", "get_whitelist_guard_warning",
    "build_rbac_denied_payload", "enforce_hitl_rbac",
    "render_kpi_cards", "get_kpi_metrics", "render_attack_detection_banner",
    "render_incident_timing_banner", "get_incident_timing_summary",
    "render_agent_graph_status", "generate_mermaid_graph", "get_graph_node_statuses",
    "render_ioc_table", "format_ioc_table_data", "render_mitre_matrix", "extract_mitre_data",
    "render_process_tree", "format_process_tree_data", "format_timeline_data",
    "render_hitl_action_cards", "apply_hitl_action_decision", "render_response_strategy_callout",
    "render_llm_health_badge", "format_llm_telemetry_data", "render_llm_telemetry_panel",
    "build_shared_llm_provider", "refresh_llm_health_status",
    "render_hitech_agent_workflow", "get_hitech_workflow_html",
    "render_parallel_agent_workflow", "get_parallel_agent_workflow_html",
    "build_streamlit_column_config", "render_live_cti_hunter", "render_role_selector",
    "render_webhook_panel", "render_sidebar_controls", "render_overview_home",
    "render_incident_assessment_view", "render_evidence_siem_view", "render_ioc_siem_view",
    "render_ir_workflow_tab", "render_ir_hitl_tab", "render_copilot_chat_view",
    "render_reports_archive_view",
]
