# -*- coding: utf-8 -*-
"""Compatibility entrypoint & shim for `streamlit run src/ui/dashboard.py`."""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.logic.dashboard_flow import (  # noqa: E402
    ARCHIVE_NAV_ALIASES, GLOBAL_DASHBOARD_CSS, LAYOUT_RATIOS, NAV_ITEMS,
    NAV_LEGACY_ALIASES, PAGE_CONFIG, SCENARIO_CATALOG, VIEW_TAB_SPECS,
    IncidentStore, ReportingAgent, SOCCopilotEngine, StateGraphOrchestrator,
    _call_copilot_process_message, _call_execute_until_interrupt,
    _call_resume_from_interrupt, _cfg_bool, _cfg_int, _cfg_str,
    _extract_grounded_five_whys, _extract_grounded_impact,
    _extract_grounded_ishikawa, _extract_grounded_operational_metrics,
    _extract_grounded_verification_gate, _extract_raw_alert_dicts,
    _get_email_notifier_cls, _infer_current_node, _is_local_webhook_listening,
    _refresh_llm_health_status, _safe_field, _upsert_dotenv_values,
    auto_trigger_pipeline_if_needed, build_shared_llm_provider,
    create_full_soc_pipeline, create_initial_incident_state, format_vn_time,
    generate_docx_report, generate_json_report, generate_markdown_report,
    init_session_state, load_scenario_alerts, main, persist_incident_state,
    render_report_export_buttons, render_soc_email_dispatch_panel,
    reset_pipeline, resolve_scenario_file_path, run_dashboard_headless_check,
    run_full_pipeline, run_single_step,
)

if __name__ == "__main__":
    main()
