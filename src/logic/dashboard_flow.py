# -*- coding: utf-8 -*-
"""
src/logic/dashboard_flow.py
Tier 1 Streamlit SOC Dashboard workflow orchestration over `design/`, `src/lib/`, `src/modules/dashboard/`, and `src/logic/`.
"""

from datetime import datetime, timezone
import importlib
import inspect
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import streamlit as st

from design.logic.dashboard_flow import (
    ARCHIVE_NAV_ALIASES,
    GLOBAL_DASHBOARD_CSS,
    GLOBAL_DASHBOARD_STYLE_HTML,
    LAYOUT_RATIOS,
    NAV_ITEMS,
    NAV_LEGACY_ALIASES,
    PAGE_CONFIG,
    VIEW_TAB_SPECS,
)
from design.modules.dashboard.copilot_and_telemetry import get_copilot_welcome_message
from src.lib import config as soc_config
from src.lib.config import (
    get_project_root,
    get_wazuh_ova_ip,
    get_webhook_port,
    load_project_env,
)
from src.lib.env_store import is_local_webhook_listening, upsert_dotenv_values
from src.lib.grounded_report_views import (
    extract_grounded_five_whys,
    extract_grounded_impact,
    extract_grounded_ishikawa,
    extract_grounded_operational_metrics,
    extract_grounded_verification_gate,
)
from src.lib.incident_store import IncidentStore
from src.lib.pipeline_utils import (
    build_agent_llm_provider,
    call_with_supported_kwargs,
    infer_current_node,
)
from src.lib.rbac import ROLE_SOC_MANAGER
from src.lib.scenario_loader import (
    SCENARIO_CATALOG,
    create_initial_incident_state,
    extract_raw_alert_dicts,
    load_scenario_alerts,
    persist_incident_state,
    resolve_scenario_file_path,
)
from src.lib.schemas import IncidentReport, IncidentStatus, RawLogInput, SeverityLevel
from src.lib.state import IncidentState
from src.lib.time_utils import format_vn_time
from src.lib.ui_formatters import safe_attr_get
from src.logic.copilot_flow import SOCCopilotEngine
from src.logic.reporting_flow import ReportingAgent
from src.logic.soc_pipeline_flow import StateGraphOrchestrator, create_full_soc_pipeline
from src.modules.dashboard.agent_workspaces import (
    extract_summary_alert_row,
    render_agent_01_ingestion_view,
    render_agent_02_triage_view,
    render_agent_03_threat_intel_view,
    render_agent_04_rca_view,
    render_agent_05_response_view,
    render_agent_06_reporting_view,
    render_agent_sync_header,
)
from src.modules.dashboard.assessment_rca import (
    render_correlation_trace_panel,
    render_incident_assessment_view,
)
from src.modules.dashboard.copilot_and_telemetry import (
    build_shared_llm_provider,
    refresh_llm_health_status,
    render_copilot_chat_view,
    render_llm_telemetry_panel,
)
from src.modules.dashboard.hitl_console import render_ir_hitl_tab
from src.modules.dashboard.reports_and_archive import (
    generate_docx_report,
    generate_json_report,
    generate_markdown_report,
    render_report_export_buttons,
    render_reports_archive_view,
    render_soc_email_dispatch_panel,
)
from src.modules.dashboard.sidebar_and_home import (
    render_correlated_web_alerts_panel,
    render_overview_home,
    render_pi_active_request_panel,
    render_sidebar_controls,
)
from src.modules.dashboard.siem_and_cti import (
    render_evidence_siem_view,
    render_ioc_siem_view,
)
from src.modules.dashboard.workflow_diagram_view import render_ir_workflow_tab
from src.modules.hitl.hitl_manager import HITLManager

try:
    st.set_page_config(**PAGE_CONFIG)
except Exception:
    pass

PROJECT_ROOT = str(get_project_root())

# Legacy private-name aliases preserved for src.ui.dashboard & existing tests.
_is_local_webhook_listening = is_local_webhook_listening
_infer_current_node = infer_current_node
_upsert_dotenv_values = upsert_dotenv_values
_extract_raw_alert_dicts = extract_raw_alert_dicts
_safe_field = safe_attr_get
_extract_grounded_operational_metrics = extract_grounded_operational_metrics
_extract_grounded_five_whys = extract_grounded_five_whys
_extract_grounded_ishikawa = extract_grounded_ishikawa
_extract_grounded_impact = extract_grounded_impact
_extract_grounded_verification_gate = extract_grounded_verification_gate
_refresh_llm_health_status = refresh_llm_health_status


def _cfg_bool(fn_name: str, default: bool) -> bool:
    """Safely read a boolean setting from `src.lib.config` with default fallback."""
    fn = getattr(soc_config, fn_name, None)
    if callable(fn):
        try:
            return bool(fn(default=default))
        except TypeError:
            return bool(fn())
    return default


def _cfg_str(fn_name: str, default: str) -> str:
    """Safely read a string setting from `src.lib.config` with default fallback."""
    fn = getattr(soc_config, fn_name, None)
    if callable(fn):
        try:
            return str(fn(default=default))
        except TypeError:
            return str(fn())
    return default


def _cfg_int(fn_name: str, default: int) -> int:
    """Safely read an integer setting from `src.lib.config` with default fallback."""
    fn = getattr(soc_config, fn_name, None)
    if callable(fn):
        try:
            return int(fn(default=default))
        except TypeError:
            return int(fn())
    return default


def _get_email_notifier_cls() -> Optional[Any]:
    """Lazily resolve `SOCEmailNotifier` from Tier 2 notifications or tools shim."""
    for mod_name in ("src.modules.notifications.email_notifier", "src.tools.email_notifier"):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "SOCEmailNotifier", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    return None


def _call_copilot_process_message(
    copilot_engine: Any,
    user_message: str,
    state: IncidentState,
    chat_history: List[Dict[str, str]],
    user_role: Optional[str],
) -> Any:
    """Invoke `copilot_engine.process_message` passing `user_role` only when supported."""
    kwargs: Dict[str, Any] = {
        "user_message": user_message,
        "state": state,
        "chat_history": chat_history,
    }
    try:
        sig = inspect.signature(copilot_engine.process_message)
        if "user_role" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            kwargs["user_role"] = user_role
    except (TypeError, ValueError):
        kwargs["user_role"] = user_role
    return copilot_engine.process_message(**kwargs)


def _call_execute_until_interrupt(
    orch: Any,
    state: IncidentState,
    start_node: Optional[str] = None,
) -> Tuple[bool, IncidentState]:
    """Invoke `orch.execute_until_interrupt` forwarding `start_node` only when non-entry & supported."""
    kwargs: Dict[str, Any] = {}
    if start_node and start_node != "ingestion":
        try:
            sig = inspect.signature(orch.execute_until_interrupt)
            if "start_node" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            ):
                kwargs["start_node"] = start_node
        except (TypeError, ValueError):
            pass
    return orch.execute_until_interrupt(state, **kwargs)


def _call_resume_from_interrupt(
    orch: Any,
    state: IncidentState,
    allow_feedback_loop: bool = True,
) -> IncidentState:
    """Invoke `orch.resume_from_interrupt` passing `allow_feedback_loop` safely for legacy mocks."""
    kwargs: Dict[str, Any] = {"state": state}
    try:
        sig = inspect.signature(orch.resume_from_interrupt)
        if "allow_feedback_loop" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            kwargs["allow_feedback_loop"] = allow_feedback_loop
    except (TypeError, ValueError):
        pass
    return orch.resume_from_interrupt(**kwargs)


def _apply_reporting_email_settings(orch: Any) -> None:
    """Hot-reload `.env` and synchronize Gmail SMTP & Discord Webhook flags onto `orch.reporting_agent`."""
    load_project_env(override=True)
    rep_agent = getattr(orch, "reporting_agent", None)
    if rep_agent is None:
        return
    auto_email = _cfg_bool("is_auto_email_enabled", True)
    recipient = _cfg_str("get_soc_alert_email", "king18022005@gmail.com")
    rep_agent.auto_email_report = auto_email
    rep_agent.auto_send_email = auto_email
    rep_agent.email_recipient = recipient
    rep_agent.soc_recipient_email = recipient
    rep_agent.auto_discord_report = _cfg_bool("is_auto_discord_enabled", True)
    rep_agent.discord_webhook_url = _cfg_str("get_discord_webhook_url", "")


def _load_latest_live_wazuh_incident() -> Optional[IncidentState]:
    """Fetch the most recent live Wazuh webhook incident (`INC-WAZUH-*`) if stored."""
    try:
        store = IncidentStore()
        live_incidents = [
            inc for inc in store.list_incidents(limit=20)
            if inc.incident_id.startswith("INC-WAZUH-")
        ]
        return live_incidents[0] if live_incidents else None
    except Exception:
        return None


def _sync_live_incident_to_session(inc: IncidentState) -> None:
    """Store a loaded live IncidentState and its derived raw alerts & node into session state."""
    st.session_state.incident_state = inc
    st.session_state.raw_alerts = extract_raw_alert_dicts(inc)
    st.session_state.current_node = infer_current_node(inc)


def init_session_state() -> None:
    """Initialize Streamlit session state with shared LLM provider, 6-agent pipeline, Copilot, and initial incident."""
    load_project_env()

    if "llm_provider" not in st.session_state:
        st.session_state.llm_provider = build_shared_llm_provider()

    if "orchestrator" not in st.session_state:
        orch = call_with_supported_kwargs(
            create_full_soc_pipeline,
            hitl_manager=HITLManager(),
            auto_approve=False,
            enable_parallel_investigation=_cfg_bool("is_parallel_investigation_enabled", True),
            llm_provider=st.session_state.llm_provider,
        )
        _apply_reporting_email_settings(orch)
        st.session_state.orchestrator = orch

    if "copilot_engine" not in st.session_state:
        st.session_state.copilot_engine = SOCCopilotEngine(
            llm_provider=build_agent_llm_provider(
                "pi_copilot",
                fallback_provider=st.session_state.llm_provider,
            )
        )

    if "copilot_messages" not in st.session_state:
        st.session_state.copilot_messages = [
            {"role": "assistant", "content": get_copilot_welcome_message()}
        ]

    if "evidence_source_mode" not in st.session_state:
        st.session_state.evidence_source_mode = "live_wazuh"
    if "selected_sample_scenario" not in st.session_state:
        st.session_state.selected_sample_scenario = "malware"
    if "selected_scenario_key" not in st.session_state:
        st.session_state.selected_scenario_key = "live_wazuh"
    if "soar_execution_mode" not in st.session_state:
        st.session_state.soar_execution_mode = "auto_soar"

    if "incident_state" not in st.session_state:
        selected_key = st.session_state.selected_scenario_key
        loaded_live = _load_latest_live_wazuh_incident() if selected_key == "live_wazuh" else None
        if loaded_live is not None:
            _sync_live_incident_to_session(loaded_live)
        else:
            alerts, _ = load_scenario_alerts(selected_key)
            st.session_state.raw_alerts = alerts
            st.session_state.incident_state = create_initial_incident_state(selected_key, alerts)
            st.session_state.current_node = infer_current_node(st.session_state.incident_state)

    if "current_node" not in st.session_state:
        st.session_state.current_node = infer_current_node(st.session_state.get("incident_state"))
    if "user_role" not in st.session_state:
        st.session_state.user_role = ROLE_SOC_MANAGER
    if "llm_health_status" not in st.session_state:
        st.session_state.llm_health_status = None
    if "traced_incident_id" not in st.session_state:
        st.session_state.traced_incident_id = None


def reset_pipeline(scenario_key: str, custom_content: Optional[str] = None) -> None:
    """Reset the active orchestration state to Live Wazuh (latest or standby) or a selected scenario."""
    st.session_state.pop("_auto_triggered_key", None)
    st.session_state["traced_incident_id"] = None
    if scenario_key == "live_wazuh":
        st.session_state.selected_scenario_key = "live_wazuh"
        st.session_state.evidence_source_mode = "live_wazuh"
        latest_inc = _load_latest_live_wazuh_incident()
        if latest_inc is not None:
            _sync_live_incident_to_session(latest_inc)
            try:
                st.toast(f"Đã nạp sự cố Live Wazuh mới nhất: {latest_inc.incident_id}")
            except Exception:
                pass
            return

        webhook_port = get_webhook_port()
        now = datetime.now(timezone.utc)
        st.session_state.raw_alerts = []
        st.session_state.incident_state = IncidentState(
            incident_id=f"INC-WAZUH-STANDBY-{now.strftime('%H%M%S')}",
            status=IncidentStatus.NEW,
            raw_logs=[],
            created_at=now,
            updated_at=now,
        )
        st.session_state.current_node = "ingestion"
        try:
            st.toast(f"Đang ở chế độ Live Wazuh (Standby). Cổng Webhook :{webhook_port}...")
        except Exception:
            pass
        return

    alerts, _ = load_scenario_alerts(scenario_key, custom_content)
    st.session_state.raw_alerts = alerts
    st.session_state.selected_scenario_key = scenario_key
    st.session_state.incident_state = create_initial_incident_state(scenario_key, alerts)
    st.session_state.current_node = "ingestion"


def run_full_pipeline() -> None:
    """Execute the full StateGraph flow according to `soar_execution_mode`."""
    state = st.session_state.incident_state
    if not state.raw_logs:
        ova_ip = get_wazuh_ova_ip()
        webhook_port = get_webhook_port()
        st.warning(
            "**Chưa có cảnh báo nào từ Wazuh SIEM để điều tra.**\n\n"
            f"- Nếu đang ở chế độ **Live Wazuh**: Vui lòng khởi động máy ảo Wazuh OVA ({ova_ip}) "
            f"và gửi cảnh báo về Webhook `:{webhook_port}/api/v1/wazuh-alert`.\n"
            "- Hoặc chọn **Kịch bản kiểm nghiệm mẫu** trên menu bên trái."
        )
        return

    orch = st.session_state.orchestrator
    soar_mode = st.session_state.get("soar_execution_mode", "auto_soar")

    curr_node = st.session_state.get("current_node")
    if state.status == IncidentStatus.AWAITING_APPROVAL:
        curr_node = "hitl_approval"
    elif state.status == IncidentStatus.CONTAINED:
        curr_node = "reporting"
    start_node = curr_node if (curr_node is not None and curr_node != "ingestion") else None

    prev_auto_approve = getattr(orch, "auto_approve", False)
    _apply_reporting_email_settings(orch)

    if hasattr(orch, "auto_approve"):
        if soar_mode == "auto_soar":
            orch.auto_approve = True
        elif soar_mode == "semi_hitl":
            orch.auto_approve = False

    try:
        with st.spinner("Các AI Agents đang phối hợp điều tra và phản ứng sự cố..."):
            is_paused, updated_state = _call_execute_until_interrupt(
                orch=orch,
                state=state,
                start_node=start_node,
            )
    finally:
        if hasattr(orch, "auto_approve"):
            orch.auto_approve = prev_auto_approve

    st.session_state.incident_state = updated_state

    if is_paused:
        st.session_state.current_node = "hitl_approval"
        st.warning(
            "**Pipeline đã tạm dừng tại điểm ngắt HITL.** "
            "Có hành động can thiệp yêu cầu chuyên viên SOC phê duyệt tại mục **05. Agent Response**."
        )
        try:
            st.toast("Đã tạm dừng tại điểm ngắt HITL tại mục 05. Agent Response.")
        except Exception:
            pass
    else:
        st.session_state.current_node = infer_current_node(updated_state)
        saved_path = persist_incident_state(updated_state)
        if saved_path:
            try:
                st.toast(f"Đã tự động lưu sự cố {updated_state.incident_id} vào kho lưu trữ.")
            except Exception:
                pass
        if updated_state.final_report is not None:
            em = getattr(updated_state, "email_delivery", None) or getattr(updated_state.final_report, "email_delivery", None)
            dc = getattr(updated_state, "discord_delivery", None) or getattr(updated_state.final_report, "discord_delivery", None)
            em_st = str((em.get("status") if isinstance(em, dict) else getattr(em, "status", "")) or "CHƯA GỬI").upper()
            dc_st = str((dc.get("status") if isinstance(dc, dict) else getattr(dc, "status", "")) or "CHƯA GỬI").upper()
            try:
                st.toast(f"Tự động gửi báo cáo — Gmail: {em_st} | Discord: {dc_st}")
            except Exception:
                pass


def auto_trigger_pipeline_if_needed() -> bool:
    """Automatically run investigation/response in `auto_soar` or `semi_hitl` modes."""
    soar_mode = st.session_state.get("soar_execution_mode", "auto_soar")
    if soar_mode not in ("auto_soar", "semi_hitl"):
        return False

    state = st.session_state.get("incident_state")
    if state is None or not getattr(state, "raw_logs", None):
        return False

    should_run = state.status == IncidentStatus.NEW or (
        soar_mode == "auto_soar" and state.status == IncidentStatus.AWAITING_APPROVAL
    )
    if not should_run:
        return False

    trigger_sig = (state.incident_id, str(state.status), soar_mode)
    if st.session_state.get("_auto_triggered_key") == trigger_sig:
        return False

    st.session_state["_auto_triggered_key"] = trigger_sig
    run_full_pipeline()
    return True


def run_single_step() -> None:
    """Execute one Agent node step in the StateGraph."""
    curr_node = st.session_state.current_node
    if not curr_node:
        st.info("Pipeline đã hoàn tất hoặc không còn bước nào cần thực thi.")
        return

    state = st.session_state.incident_state
    if not state.raw_logs:
        ova_ip = get_wazuh_ova_ip()
        st.warning(
            f"⚠️ **Chưa có cảnh báo nào từ Wazuh SIEM!** Vui lòng khởi động Wazuh OVA ({ova_ip}) "
            "hoặc chọn kịch bản mẫu từ menu bên trái."
        )
        return

    orch = st.session_state.orchestrator
    with st.spinner(f"Đang thực thi Agent Node: `{curr_node}`..."):
        next_node, updated_state = orch.step(curr_node, state)
        st.session_state.incident_state = updated_state
        st.session_state.current_node = next_node
        if next_node is None or updated_state.final_report is not None:
            persist_incident_state(updated_state)


def _attach_live_wazuh_watcher(selected_source_mode: str) -> None:
    """Register Streamlit 3-second polling fragment for incoming live Wazuh incidents."""
    if (
        selected_source_mode != "live_wazuh"
        or st.session_state.get("soar_execution_mode", "auto_soar") == "manual"
        or not hasattr(st, "fragment")
    ):
        return

    @st.fragment(run_every="3s")
    def _live_wazuh_auto_watcher() -> None:
        try:
            latest_inc = _load_latest_live_wazuh_incident()
            if latest_inc is None:
                return
            cur_inc = st.session_state.get("incident_state")
            latest_sig = (
                latest_inc.incident_id,
                str(latest_inc.updated_at),
                str(getattr(latest_inc.status, "value", latest_inc.status)),
            )
            cur_sig = (
                (
                    cur_inc.incident_id,
                    str(cur_inc.updated_at),
                    str(getattr(cur_inc.status, "value", cur_inc.status)),
                )
                if cur_inc is not None
                else None
            )
            if latest_sig != cur_sig:
                if (
                    cur_inc is not None
                    and cur_inc.incident_id == latest_inc.incident_id
                    and cur_inc.updated_at >= latest_inc.updated_at
                    and len(cur_inc.history) >= len(latest_inc.history)
                ):
                    return
                _sync_live_incident_to_session(latest_inc)
                st.rerun()
        except Exception:
            pass

    _live_wazuh_auto_watcher()


def _sync_orchestrator_provider(new_provider: Any) -> None:
    """Propagate an updated LLM gateway provider into `st.session_state.orchestrator`."""
    st.session_state.llm_provider = new_provider
    orch = st.session_state.get("orchestrator")
    if orch is not None and hasattr(orch, "set_llm_provider"):
        orch.set_llm_provider(new_provider)


def run_dashboard_headless_check() -> Dict[str, Any]:
    """Delegate headless integrity check to `src.logic.dashboard_headless`."""
    from src.logic.dashboard_headless import run_dashboard_headless_check as _impl

    return _impl(init_session_fn=init_session_state)


def main() -> None:
    """Main Streamlit SOC Dashboard entrypoint dispatching sidebar, watchers, and 7 views."""
    try:
        st.set_page_config(**PAGE_CONFIG)
    except Exception:
        pass
    load_project_env()
    init_session_state()

    if GLOBAL_DASHBOARD_STYLE_HTML:
        st.markdown(GLOBAL_DASHBOARD_STYLE_HTML, unsafe_allow_html=True)

    state: IncidentState = st.session_state.incident_state
    selected_nav, selected_source_mode = render_sidebar_controls(
        state=state,
        run_full_pipeline_fn=run_full_pipeline,
        run_single_step_fn=run_single_step,
        reset_pipeline_fn=reset_pipeline,
        refresh_health_fn=_refresh_llm_health_status,
    )

    if auto_trigger_pipeline_if_needed():
        state = st.session_state.incident_state
        try:
            st.rerun()
        except Exception:
            pass

    _attach_live_wazuh_watcher(selected_source_mode)

    resolved_nav = NAV_LEGACY_ALIASES.get(selected_nav, selected_nav)
    if resolved_nav == NAV_ITEMS[0]:
        render_overview_home(
            state=state,
            run_full_pipeline_fn=run_full_pipeline,
            reset_pipeline_fn=reset_pipeline,
        )
    elif resolved_nav == NAV_ITEMS[1]:
        render_agent_01_ingestion_view(state, raw_alerts=st.session_state.get("raw_alerts", []))
    elif resolved_nav == NAV_ITEMS[2]:
        render_agent_02_triage_view(state)
    elif resolved_nav == NAV_ITEMS[3]:
        render_agent_03_threat_intel_view(state)
    elif resolved_nav == NAV_ITEMS[4]:
        render_agent_04_rca_view(state)
    elif resolved_nav == NAV_ITEMS[5]:
        render_agent_05_response_view(
            state=state,
            orchestrator=st.session_state.get("orchestrator"),
            persist_fn=persist_incident_state,
            resume_from_interrupt_fn=_call_resume_from_interrupt,
        )
    elif resolved_nav in ARCHIVE_NAV_ALIASES or resolved_nav == NAV_ITEMS[6]:
        render_agent_06_reporting_view(
            state=state,
            persist_fn=persist_incident_state,
            reset_pipeline_fn=reset_pipeline,
        )


__all__ = [
    "PAGE_CONFIG",
    "NAV_ITEMS",
    "NAV_LEGACY_ALIASES",
    "ARCHIVE_NAV_ALIASES",
    "VIEW_TAB_SPECS",
    "LAYOUT_RATIOS",
    "GLOBAL_DASHBOARD_CSS",
    "PROJECT_ROOT",
    "SCENARIO_CATALOG",
    "resolve_scenario_file_path",
    "extract_raw_alert_dicts",
    "_extract_raw_alert_dicts",
    "load_scenario_alerts",
    "create_initial_incident_state",
    "persist_incident_state",
    "generate_markdown_report",
    "generate_json_report",
    "generate_docx_report",
    "render_report_export_buttons",
    "render_soc_email_dispatch_panel",
    "_cfg_bool",
    "_cfg_str",
    "_cfg_int",
    "_get_email_notifier_cls",
    "_is_local_webhook_listening",
    "_infer_current_node",
    "_upsert_dotenv_values",
    "_safe_field",
    "_extract_grounded_operational_metrics",
    "_extract_grounded_five_whys",
    "_extract_grounded_ishikawa",
    "_extract_grounded_impact",
    "_extract_grounded_verification_gate",
    "_call_copilot_process_message",
    "_call_execute_until_interrupt",
    "_call_resume_from_interrupt",
    "_refresh_llm_health_status",
    "build_shared_llm_provider",
    "render_correlation_trace_panel",
    "render_correlated_web_alerts_panel",
    "render_pi_active_request_panel",
    "init_session_state",
    "reset_pipeline",
    "run_full_pipeline",
    "auto_trigger_pipeline_if_needed",
    "run_single_step",
    "run_dashboard_headless_check",
    "main",
]
