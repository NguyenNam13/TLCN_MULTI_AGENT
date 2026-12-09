# -*- coding: utf-8 -*-
"""Minimalist, icon-free Sidebar navigation and Section 1 (`00. Cảnh báo tổng (PI)`) view."""

from datetime import datetime, timezone
import html
from typing import Any, Callable, Dict, List, Optional, Tuple

import streamlit as st

from design.logic.dashboard_flow import (
    NAV_ITEMS,
    NAV_LEGACY_ALIASES,
    SAMPLE_SCENARIO_LABELS,
    SOAR_MODE_LABELS,
    SOURCE_MODE_LABELS,
    VIEW_TAB_SPECS,
)
from design.modules.dashboard.sidebar_and_home import (
    render_collapsed_alert_card_html,
    render_role_badge_html,
    render_sidebar_brand_html,
    render_webhook_status_html,
)
from design.tokens import colors, status_labels
from src.lib.config import get_wazuh_host_ip, get_wazuh_ova_ip, get_webhook_port
from src.lib.env_store import is_local_webhook_listening
from src.lib.incident_store import IncidentStore
from src.lib.pipeline_utils import infer_current_node
from src.lib.rbac import ROLE_SOC_MANAGER
from src.lib.scenario_loader import (
    create_initial_incident_state,
    extract_raw_alert_dicts,
    load_scenario_alerts,
)
from src.lib.schemas import IncidentStatus
from src.lib.state import IncidentState
from src.modules.dashboard.copilot_and_telemetry import (
    refresh_llm_health_status,
    render_copilot_chat_view,
)


def _default_reset_pipeline(scenario_key: str, custom_content: Optional[str] = None) -> None:
    """Local session-state pipeline reset fallback using Tier 3 `src.lib.scenario_loader`."""
    st.session_state.pop("_auto_triggered_key", None)
    st.session_state["traced_incident_id"] = None
    if scenario_key == "live_wazuh":
        st.session_state.selected_scenario_key = "live_wazuh"
        st.session_state.evidence_source_mode = "live_wazuh"
        try:
            store = IncidentStore()
            live_incidents = [
                inc for inc in store.list_incidents(limit=20)
                if inc.incident_id.startswith("INC-WAZUH-")
            ]
            if live_incidents:
                latest_inc = live_incidents[0]
                st.session_state.incident_state = latest_inc
                st.session_state.raw_alerts = extract_raw_alert_dicts(latest_inc)
                st.session_state.current_node = infer_current_node(latest_inc)
                return
        except Exception:
            pass

        now = datetime.now(timezone.utc)
        inc_id = f"INC-WAZUH-STANDBY-{now.strftime('%H%M%S')}"
        st.session_state.raw_alerts = []
        st.session_state.incident_state = IncidentState(
            incident_id=inc_id,
            status=IncidentStatus.NEW,
            raw_logs=[],
            created_at=now,
            updated_at=now,
        )
        st.session_state.current_node = "ingestion"
        return

    alerts, _ = load_scenario_alerts(scenario_key, custom_content)
    st.session_state.raw_alerts = alerts
    st.session_state.selected_scenario_key = scenario_key
    st.session_state.incident_state = create_initial_incident_state(scenario_key, alerts)
    st.session_state.current_node = "ingestion"


def render_role_selector() -> str:
    """Render icon-free sidebar RBAC role selector and badge (SOC Manager only)."""
    st.markdown("**Vai trò Vận hành (RBAC):**")
    role_options = [ROLE_SOC_MANAGER]
    current_role = st.session_state.get("user_role", ROLE_SOC_MANAGER)
    if current_role not in role_options:
        current_role = ROLE_SOC_MANAGER
    selected_role = st.selectbox(
        "Chọn vai trò vận hành:",
        options=role_options,
        index=0,
        key="user_role_select",
        label_visibility="collapsed",
    )
    st.session_state["user_role"] = selected_role
    st.markdown(
        render_role_badge_html(
            is_manager=True,
            role_label=selected_role,
        ),
        unsafe_allow_html=True,
    )
    return selected_role


def render_webhook_panel(
    reset_pipeline_fn: Optional[Callable[[str, Optional[str]], Any]] = None,
) -> None:
    """Render icon-free live Wazuh Webhook Receiver status card and reload button."""
    ova_ip = get_wazuh_ova_ip()
    host_ip = get_wazuh_host_ip()
    webhook_port = get_webhook_port()
    webhook_listening = is_local_webhook_listening(webhook_port)

    st.markdown(
        render_webhook_status_html(
            webhook_listening=webhook_listening,
            host_ip=host_ip,
            webhook_port=webhook_port,
            ova_ip=ova_ip,
        ),
        unsafe_allow_html=True,
    )
    if st.button("Nạp cảnh báo mới từ Wazuh", width='stretch'):
        st.session_state.evidence_source_mode = "live_wazuh"
        reset_cb = reset_pipeline_fn or _default_reset_pipeline
        reset_cb("live_wazuh", None)
        st.rerun()


def render_sidebar_controls(
    state: IncidentState,
    run_full_pipeline_fn: Optional[Callable[[], Any]] = None,
    run_single_step_fn: Optional[Callable[[], Any]] = None,
    reset_pipeline_fn: Optional[Callable[[str, Optional[str]], Any]] = None,
    refresh_health_fn: Optional[Callable[[Any], Any]] = None,
) -> Tuple[str, str]:
    """Render minimalist 7-section icon-free sidebar controls."""
    reset_cb = reset_pipeline_fn or _default_reset_pipeline
    _ = refresh_health_fn or refresh_llm_health_status

    with st.sidebar:
        st.markdown(render_sidebar_brand_html(), unsafe_allow_html=True)

        st.markdown("**Điều hướng 7 mục (PI + 6 Agents):**")
        nav_options = list(NAV_ITEMS)
        pending_nav = st.session_state.pop("_pending_nav_target", None)
        if pending_nav in NAV_LEGACY_ALIASES:
            pending_nav = NAV_LEGACY_ALIASES[pending_nav]
        if pending_nav in nav_options:
            st.session_state["main_nav_radio"] = pending_nav
        elif "main_nav_radio" not in st.session_state or st.session_state["main_nav_radio"] not in nav_options:
            st.session_state["main_nav_radio"] = nav_options[0]

        selected_nav = st.radio(
            "Điều hướng hệ thống:",
            options=nav_options,
            key="main_nav_radio",
            label_visibility="collapsed",
        )

        st.divider()
        st.markdown("**Nguồn log & Thực thi:**")
        source_keys = list(SOURCE_MODE_LABELS.keys())
        current_mode = st.session_state.get("evidence_source_mode", "live_wazuh")
        if current_mode not in SOURCE_MODE_LABELS:
            current_mode = "live_wazuh"

        selected_source_mode = st.selectbox(
            "Nguồn dữ liệu:",
            options=source_keys,
            format_func=lambda k: SOURCE_MODE_LABELS[k],
            index=source_keys.index(current_mode),
        )

        custom_json_content: Optional[str] = None
        target_scenario_key = "live_wazuh"

        if selected_source_mode == "live_wazuh":
            target_scenario_key = "live_wazuh"
            render_webhook_panel(reset_pipeline_fn=reset_cb)
        elif selected_source_mode == "sample_datasets":
            sample_keys = list(SAMPLE_SCENARIO_LABELS.keys())
            curr_sample = st.session_state.get("selected_sample_scenario", "malware")
            if curr_sample not in SAMPLE_SCENARIO_LABELS:
                curr_sample = "malware"
            selected_sample = st.selectbox(
                "Tập dữ liệu mẫu:",
                options=sample_keys,
                format_func=lambda k: SAMPLE_SCENARIO_LABELS[k],
                index=sample_keys.index(curr_sample),
            )
            st.session_state.selected_sample_scenario = selected_sample
            target_scenario_key = selected_sample
        elif selected_source_mode == "custom":
            target_scenario_key = "custom"
            uploaded_file = st.file_uploader("Chọn file .json cảnh báo:", type=["json"])
            if uploaded_file:
                custom_json_content = uploaded_file.read().decode("utf-8")

        mode_changed = selected_source_mode != st.session_state.get("evidence_source_mode")
        scenario_changed = target_scenario_key != st.session_state.get("selected_scenario_key")
        if mode_changed or scenario_changed:
            st.session_state.evidence_source_mode = selected_source_mode
            reset_cb(target_scenario_key, custom_json_content)
            st.rerun()

        st.session_state.soar_execution_mode = "auto_soar"
        st.caption(f"Chế độ phân tích: {SOAR_MODE_LABELS['auto_soar']}")

        _ = run_single_step_fn
        if selected_source_mode in {"sample_datasets", "custom"}:
            if st.button("Phân tích lại", width='stretch', type="primary"):
                reset_cb(target_scenario_key, custom_json_content)
                if callable(run_full_pipeline_fn):
                    run_full_pipeline_fn()
                st.rerun()

        st.divider()
        render_role_selector()
        status_disp = status_labels.STATUS_DISPLAY_MAP.get(state.status.value, state.status.value)
        st.caption(f"Sự cố đồng bộ: {state.incident_id} | Trạng thái phân tích: {status_disp}")

    return selected_nav, selected_source_mode


def render_correlated_web_alerts_panel(
    state: Optional[IncidentState] = None,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Render icon-free correlated Web alerts feed from IncidentStore (PI Passive/Active modes)."""
    from src.modules.dashboard.agent_workspaces import extract_summary_alert_row

    alerts: List[Dict[str, Any]] = []
    seen_ids = set()
    candidates: List[IncidentState] = []
    if state is not None and (getattr(state, "raw_logs", None) or getattr(state, "parsed_events", None)):
        candidates.append(state)
    try:
        candidates.extend(IncidentStore().list_incidents(limit=max(1, int(limit) * 2)))
    except Exception:
        pass

    for inc in candidates:
        if inc.incident_id in seen_ids:
            continue
        seen_ids.add(inc.incident_id)
        row = extract_summary_alert_row(inc)
        row["summary"] = str(getattr(getattr(inc, "triage_result", None), "summary", "") or "")
        alerts.append(row)
        if len(alerts) >= limit:
            break

    try:
        st.markdown("### Luồng Cảnh báo Web Tương quan")
        if not alerts:
            st.caption("Chưa có cảnh báo nào được tiếp nhận từ hệ thống log.")
        else:
            cards = [
                render_collapsed_alert_card_html(
                    incident_id=al["incident_id"],
                    alert_type=al["alert_type"],
                    alert_count=al["alert_count"],
                    severity=al["severity"],
                    detected_devices=al["detected_devices"],
                    is_expanded=False,
                )
                for al in alerts
            ]
            st.markdown("".join(cards), unsafe_allow_html=True)
    except Exception:
        pass
    return alerts


def render_pi_active_request_panel(
    state: Optional[IncidentState],
    on_active_result: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Render icon-free Active Mode PI Request form allowing Pass-2 deep analysis."""
    result: Optional[Dict[str, Any]] = None
    try:
        st.markdown("### Trợ lý AI — PI Active Mode (Phân tích log lần 2)")
        with st.form("pi_active_request_form", clear_on_submit=False):
            user_query = st.text_input(
                "Nhập yêu cầu cho Agent PI điều phối:",
                placeholder="Ví dụ: Phân tích sâu nguyên nhân gốc rễ, IoC độc hại và đề xuất cô lập an toàn",
                key="pi_active_query_input",
            )
            submitted = st.form_submit_button("Gửi yêu cầu phân tích lần 2")

        if submitted:
            cleaned = str(user_query or "").strip()
            if not cleaned:
                st.warning("Vui lòng nhập yêu cầu điều tra trước khi gửi.")
            else:
                from src.logic.pi_flow import PIController
                from src.modules.dashboard.assessment_rca import render_correlation_trace_panel

                orch = st.session_state.get("orchestrator") if hasattr(st, "session_state") else None
                llm_prov = st.session_state.get("llm_provider") if hasattr(st, "session_state") else None
                controller = PIController(
                    shared_rag_kb=getattr(orch, "rag_kb", None),
                    llm_provider=llm_prov,
                    enable_llm=llm_prov is not None,
                    enable_rag=True,
                )
                result = controller.handle_active_request(
                    cleaned,
                    incident_id=getattr(state, "incident_id", None),
                    state=state,
                )
                if hasattr(st, "session_state"):
                    if isinstance(result.get("state"), IncidentState):
                        st.session_state.incident_state = result["state"]
                    st.session_state["last_pi_active_result"] = result
                if callable(on_active_result):
                    on_active_result(result)

                delegated = ", ".join(html.escape(str(a)) for a in (result.get("delegated_agents") or []))
                st.success(
                    f"Phân tích lần 2 hoàn tất ({result.get('intent', 'active')}): "
                    f"Ủy quyền [{delegated or 'N/A'}]"
                )
                updated_state = result.get("state") or state
                render_correlation_trace_panel(updated_state)
    except Exception:
        pass
    return result


def _collect_consolidated_incidents(active_state: Optional[IncidentState], limit: int = 500) -> List[IncidentState]:
    """Collect active state and persisted incidents without duplicates."""
    items: List[IncidentState] = []
    seen = set()
    if active_state is not None:
        items.append(active_state)
        seen.add(active_state.incident_id)
    try:
        for inc in IncidentStore().list_incidents(limit=limit):
            if inc.incident_id not in seen:
                items.append(inc)
                seen.add(inc.incident_id)
    except Exception:
        pass
    return items


def _incident_status_value(inc: IncidentState) -> str:
    """Return the normalized status code of an incident (e.g. 'NEW')."""
    status = getattr(inc, "status", None)
    if hasattr(status, "value"):
        return str(status.value)
    return str(status or "").upper()


_STATUS_FILTER_GROUPS: Dict[str, Tuple[str, ...]] = {
    "__ALL__": (),
    "__PROCESSING__": ("NEW", "TRIAGED", "INVESTIGATING"),
    "AWAITING_APPROVAL": ("AWAITING_APPROVAL",),
    "RESOLVED": ("RESOLVED",),
    "__FALSE_POSITIVE__": ("CLOSED_FALSE_POSITIVE",),
}

_STATUS_FILTER_LABELS: Dict[str, str] = {
    "__ALL__": "Tất cả trạng thái (ALL)",
    "__PROCESSING__": "Đang xử lý tự động (NEW / TRIAGED / INVESTIGATING)",
    "AWAITING_APPROVAL": "Chờ SOC phê duyệt (AWAITING_APPROVAL)",
    "RESOLVED": "Đã xử lý xong (RESOLVED)",
    "__FALSE_POSITIVE__": "Dương tính giả (FALSE_POSITIVE / BENIGN)",
}


def _incident_matches_status_group(inc: IncidentState, group: str) -> bool:
    """Return True if the incident belongs to the selected status filter group."""
    statuses = _STATUS_FILTER_GROUPS.get(group)
    if statuses is None or not statuses:
        return True
    return _incident_status_value(inc) in statuses


def _render_traced_incident_details(
    inc: IncidentState,
    run_full_pipeline_fn: Optional[Callable[[], Any]] = None,
) -> None:
    """Render the 3 minimalist pillars (`Truy vết`, `Bằng chứng`, `Trợ lý AI`) ONLY when expanded."""
    from src.modules.dashboard.assessment_rca import render_correlation_trace_panel

    tab_labels = VIEW_TAB_SPECS.get(
        "pi_trace",
        ["Truy vết tổng quan", "Bằng chứng tổng hợp", "Trợ lý AI"],
    )
    tab_trace, tab_evidence, tab_ai = st.tabs(tab_labels)

    with tab_trace:
        from src.lib.ui_formatters import get_incident_timing_summary_pure

        render_correlation_trace_panel(inc)
        timing_sum = get_incident_timing_summary_pure(inc)
        tm1, tm2, tm3 = st.columns(3)
        tm1.metric("T_triage (Automated MTTA)", str(timing_sum.get("triage_latency_display") or "N/A"))
        tm2.metric("T_advisory (Sinh hướng phản ứng)", str(timing_sum.get("advisory_latency_display") or "N/A"))
        tm3.metric("T_report (Tổng xuất Report)", str(timing_sum.get("report_latency_display") or "N/A"))
        if not inc.triage_result and inc.raw_logs and callable(run_full_pipeline_fn):
            if st.button("Chạy phân tích tổng hợp cho cảnh báo này", key=f"run_traced_{inc.incident_id}", type="primary"):
                run_full_pipeline_fn()
                st.rerun()

        st.markdown("#### Đồng bộ sang không gian 6 Agent con:")
        btn_cols = st.columns(6)
        for idx, (col_obj, nav_label) in enumerate(zip(btn_cols, NAV_ITEMS[1:7]), start=1):
            with col_obj:
                if st.button(nav_label, key=f"jump_agent_{inc.incident_id}_{idx}", width='stretch'):
                    st.session_state.incident_state = inc
                    st.session_state.raw_alerts = extract_raw_alert_dicts(inc)
                    st.session_state.current_node = infer_current_node(inc)
                    st.session_state["_pending_nav_target"] = nav_label
                    st.rerun()

    with tab_evidence:
        st.markdown("#### Bằng chứng log đã lọc & Chỉ số cốt lõi")
        if inc.parsed_events:
            ev_rows = [
                {
                    "Event ID": evt.event_id,
                    "Nguồn": evt.source_type,
                    "Thiết bị": evt.host_name or "N/A",
                    "Tiến trình": evt.process_name or "N/A",
                    "Lệnh": str(evt.command_line or "-")[:100],
                    "IP đích": evt.dest_ip or "-",
                }
                for evt in inc.parsed_events[:20]
            ]
            st.dataframe(ev_rows, width='stretch')
        else:
            st.info("Chưa có sự kiện ParsedEvent đã lọc trong cảnh báo này.")

        if inc.threat_intel and inc.threat_intel.extracted_iocs:
            st.markdown("#### Chỉ số xâm phạm (IoC) phát hiện")
            ioc_rows = [
                {
                    "Loại": i.ioc_type,
                    "Giá trị": i.value,
                    "Điểm": i.reputation_score,
                    "Độc hại": "Có" if i.is_malicious else "Không",
                }
                for i in inc.threat_intel.extracted_iocs[:15]
            ]
            st.dataframe(ioc_rows, width='stretch')

        if inc.rca_result and inc.rca_result.root_cause_summary:
            st.markdown(f"**Nguyên nhân gốc (RCA):** {inc.rca_result.root_cause_summary}")

    with tab_ai:
        render_pi_active_request_panel(inc)
        st.divider()
        render_copilot_chat_view(
            state=inc,
            copilot_engine=st.session_state.get("copilot_engine"),
        )


def render_overview_home(
    state: IncidentState,
    run_full_pipeline_fn: Optional[Callable[[], Any]] = None,
    reset_pipeline_fn: Optional[Callable[[str, Optional[str]], Any]] = None,
) -> None:
    """Render Section 1 (`00. Cảnh báo tổng (PI)`): collapsed alerts, Tracing, Evidence, AI Assistant."""
    _ = reset_pipeline_fn
    st.markdown("# 00. Cảnh báo tổng (PI)")
    st.caption(
        "Hiển thị tối giản cảnh báo thu gọn (Loại cảnh báo, Số lượng, Độ nguy hiểm, Thiết bị phát hiện). "
        "Nhấn Truy vết để mở chi tiết, bằng chứng và Trợ lý AI."
    )

    incidents = _collect_consolidated_incidents(state)
    traced_id = st.session_state.get("traced_incident_id")

    selected_status: Optional[str] = None
    if incidents:
        selected_status = st.selectbox(
            "Lọc theo trạng thái sự kiện:",
            options=list(_STATUS_FILTER_GROUPS.keys()),
            format_func=lambda v: _STATUS_FILTER_LABELS.get(v, v),
            key="pi_status_group_filter",
            index=0,
        )
        incidents = [
            inc for inc in incidents
            if _incident_matches_status_group(inc, selected_status)
        ]

    if not incidents:
        if selected_status and selected_status != "__ALL__":
            st.info("Không có sự kiện nào khớp với bộ lọc trạng thái đã chọn.")
        else:
            st.info("Chưa có cảnh báo nào được ghi nhận.")
    else:
        from src.modules.dashboard.agent_workspaces import extract_summary_alert_row

        for inc in incidents:
            row = extract_summary_alert_row(inc)
            is_expanded = traced_id == inc.incident_id
            col_card, col_btn = st.columns([5.2, 1.0])
            with col_card:
                st.markdown(
                    render_collapsed_alert_card_html(
                        incident_id=row["incident_id"],
                        alert_type=row["alert_type"],
                        alert_count=row["alert_count"],
                        severity=row["severity"],
                        detected_devices=row["detected_devices"],
                        is_expanded=is_expanded,
                    ),
                    unsafe_allow_html=True,
                )
            with col_btn:
                st.write("")
                btn_label = "Thu gọn" if is_expanded else "Truy vết"
                if st.button(
                    btn_label,
                    key=f"trace_toggle_{inc.incident_id}",
                    type="primary" if not is_expanded else "secondary",
                    width='stretch',
                ):
                    if is_expanded:
                        st.session_state["traced_incident_id"] = None
                    else:
                        st.session_state["traced_incident_id"] = inc.incident_id
                        st.session_state.incident_state = inc
                        st.session_state.raw_alerts = extract_raw_alert_dicts(inc)
                        st.session_state.current_node = infer_current_node(inc)
                    st.rerun()

            if is_expanded:
                with st.container(border=True):
                    _render_traced_incident_details(inc, run_full_pipeline_fn=run_full_pipeline_fn)

    if traced_id is None:
        st.divider()
        with st.expander("Trợ lý AI (PI Active Mode — Phân tích theo yêu cầu)", expanded=False):
            render_pi_active_request_panel(state)


__all__ = [
    "render_role_selector",
    "render_webhook_panel",
    "render_sidebar_controls",
    "render_correlated_web_alerts_panel",
    "render_pi_active_request_panel",
    "render_overview_home",
]
