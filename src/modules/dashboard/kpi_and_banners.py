# -*- coding: utf-8 -*-
"""KPI cards, hero standby/detection banners, and 4-column IR timing banner for SOC Dashboard."""

from typing import Any, Dict, Optional

import streamlit as st

from design.logic.dashboard_flow import LAYOUT_RATIOS
from design.modules.dashboard.kpi_and_banners import (
    build_kpi_card_specs,
    render_attack_detection_banner_html,
    render_incident_timing_banner_html,
    render_standby_banner_html,
)
from design.tokens import typography
from src.lib.config import get_wazuh_ova_ip, get_webhook_port
from src.lib.schemas import IncidentStatus
from src.lib.state import IncidentState
from src.lib.time_utils import ensure_utc, format_vn_time
from src.lib.ui_formatters import get_incident_timing_summary_pure, get_kpi_metrics_pure


def get_kpi_metrics(state: Optional[IncidentState]) -> Dict[str, Any]:
    """Extract the 16 core KPI metrics from `IncidentState` for UI display and tests."""
    return get_kpi_metrics_pure(state)


def get_incident_timing_summary(state: Optional[IncidentState]) -> Dict[str, Any]:
    """Extract grounded MTTA/MTTC/MTTR, SLA, and email delivery summary from `IncidentState`."""
    return get_incident_timing_summary_pure(state)


def render_attack_detection_banner(state: Optional[IncidentState]) -> None:
    """Render either the Wazuh Standby banner or the Attack/Benign detection hero banner."""
    if not state:
        return

    if not state.raw_logs and state.status == IncidentStatus.NEW:
        wazuh_ova_ip = get_wazuh_ova_ip()
        webhook_port = get_webhook_port()
        banner_html = render_standby_banner_html(
            incident_id=state.incident_id,
            wazuh_ova_ip=wazuh_ova_ip,
            webhook_port=webhook_port,
        )
        st.markdown(banner_html, unsafe_allow_html=True)
        return

    metrics = get_kpi_metrics(state)
    attack_type = str(metrics.get("attack_type", "Chưa xác định"))
    attack_cat = str(metrics.get("attack_category", "UNKNOWN"))
    severity = str(metrics.get("severity", "UNKNOWN"))
    confidence_pct = int(float(metrics.get("confidence_score", 0.0) or 0.0) * 100)

    is_benign = bool(
        attack_cat == "BENIGN"
        or severity == "LOW"
        or (state.triage_result and not state.triage_result.is_incident)
    )

    initial_vector = "Chưa xác định"
    if state.rca_result and state.rca_result.initial_access_vector:
        initial_vector = state.rca_result.initial_access_vector
    elif state.triage_result and state.triage_result.summary:
        initial_vector = state.triage_result.summary[:60] + "..."

    banner_html = render_attack_detection_banner_html(
        incident_id=state.incident_id,
        attack_type=attack_type,
        initial_vector=initial_vector,
        severity=severity,
        confidence_pct=confidence_pct,
        is_benign=is_benign,
    )
    st.markdown(banner_html, unsafe_allow_html=True)


def render_kpi_cards(state: Optional[IncidentState]) -> None:
    """Render the 6 core KPI `st.metric` cards in a 6-column row."""
    metrics = get_kpi_metrics(state)
    specs = build_kpi_card_specs(metrics)
    cols = st.columns(LAYOUT_RATIOS.get("kpi_6", 6))

    for col, spec in zip(cols, specs):
        with col:
            st.metric(
                label=spec["label"],
                value=spec["value"],
                delta=spec.get("delta"),
                delta_color=spec.get("delta_color", "normal"),
                help=spec.get("help"),
            )


def render_incident_timing_banner(state: Optional[IncidentState]) -> Dict[str, Any]:
    """Render the 4-column Dark SOC timing banner (`data-testid='incident_timing_banner'`) and return summary."""
    summary = get_incident_timing_summary(state)

    recv_dt = ensure_utc(summary.get("received_at"))
    triaged_dt = ensure_utc(summary.get("triaged_at"))
    responded_dt = ensure_utc(summary.get("responded_at"))
    resolved_dt = ensure_utc(summary.get("resolved_at"))

    cur_status = getattr(state, "status", None) if state is not None else None
    payload: Dict[str, Any] = dict(summary)
    payload["incident_id"] = getattr(state, "incident_id", "N/A") if state is not None else "N/A"
    payload["raw_logs_count"] = len(getattr(state, "raw_logs", None) or []) if state is not None else 0
    payload["status"] = cur_status.value if hasattr(cur_status, "value") else str(cur_status or "")
    payload["received_time_display"] = (
        format_vn_time(recv_dt, typography.VN_DATETIME_BANNER_FORMAT) if recv_dt is not None else None
    )
    payload["triaged_time_display"] = (
        format_vn_time(triaged_dt, typography.VN_DATETIME_SHORT_FORMAT) if triaged_dt is not None else None
    )
    payload["responded_time_display"] = (
        format_vn_time(responded_dt, typography.VN_DATETIME_SHORT_FORMAT) if responded_dt is not None else None
    )
    payload["resolved_time_display"] = (
        format_vn_time(resolved_dt, typography.VN_DATETIME_SHORT_FORMAT) if resolved_dt is not None else None
    )

    banner_html = render_incident_timing_banner_html(payload)
    try:
        st.markdown(banner_html, unsafe_allow_html=True)
    except Exception:
        pass

    return summary


__all__ = [
    "get_kpi_metrics",
    "get_incident_timing_summary",
    "render_attack_detection_banner",
    "render_kpi_cards",
    "render_incident_timing_banner",
]
