# -*- coding: utf-8 -*-
"""StateGraph DAG node status mapping, Mermaid graph, Parallel DAG & Archify workflow views."""

from typing import Any, Callable, Dict, List, Optional

import streamlit as st
import streamlit.components.v1 as components

from design.logic.dashboard_flow import IR_DIAGRAM_MODE_OPTIONS
from design.modules.dashboard.workflow_diagram_view import (
    generate_mermaid_graph_markup,
    load_archify_workflow_asset,
    render_parallel_agent_workflow_html,
)
from design.tokens.colors import DAG_NODE_STATUS_COLORS
from design.tokens.spacing import IFRAME_HEIGHTS
from design.tokens.status_labels import NODE_STATUS_BADGES
from design.tokens.typography import VN_DATETIME_SHORT_FORMAT
from src.lib.config import get_webhook_port
from src.lib.mitre_catalog import DEFAULT_WORKFLOW_NODES
from src.lib.schemas import IncidentStatus
from src.lib.state import IncidentState
from src.lib.time_utils import format_vn_time
from src.modules.dashboard.copilot_and_telemetry import render_llm_telemetry_panel


def get_graph_node_statuses(state: Optional[IncidentState]) -> List[Dict[str, Any]]:
    """Determine live execution status, badge, color, latency, and timestamps for 7 DAG nodes."""
    if state is None:
        return [
            {
                "id": node_id,
                "name": name,
                "description": desc,
                "status": "PENDING",
                "badge": NODE_STATUS_BADGES["PENDING"],
                "color": DAG_NODE_STATUS_COLORS["PENDING"],
                "latency_ms": None,
            }
            for node_id, name, desc in DEFAULT_WORKFLOW_NODES
        ]

    executed_nodes = {t.node: t for t in (state.history or [])}
    checkpoints = state.checkpoints or {}
    exec_metrics = getattr(state, "execution_metrics", None) or {}
    wf_telemetry = getattr(state, "workflow_telemetry", None) or {}
    node_latencies = {
        **(wf_telemetry.get("node_latencies_ms") or {}),
        **(exec_metrics.get("node_latencies_ms") or {}),
    }

    has_parallel_done = (
        "parallel_investigation" in executed_nodes
        or "parallel_investigation" in checkpoints
        or "rca_correlation" in executed_nodes
        or "rca_correlation" in checkpoints
    )

    results: List[Dict[str, Any]] = []
    last_executed = state.history[-1].node if state.history else None

    for node_id, name, desc in DEFAULT_WORKFLOW_NODES:
        is_executed = node_id in executed_nodes or node_id in checkpoints
        if node_id in ("enrichment", "rca") and has_parallel_done:
            is_executed = True

        if node_id == "ingestion" and len(state.parsed_events) > 0:
            is_executed = True
        elif node_id == "triage" and state.triage_result is not None:
            is_executed = True
        elif node_id == "enrichment" and state.threat_intel is not None:
            is_executed = True
        elif node_id == "rca" and state.rca_result is not None:
            is_executed = True
        elif node_id == "response" and len(state.recommended_actions) > 0:
            is_executed = True
        elif node_id == "hitl_approval":
            if state.status == IncidentStatus.AWAITING_APPROVAL:
                is_executed = False
            else:
                actions = state.recommended_actions or []
                has_hitl_approved_transition = any(
                    t.node == "hitl_approval" and t.to_status != IncidentStatus.AWAITING_APPROVAL
                    for t in (state.history or [])
                )
                all_req_decided = (
                    bool(actions)
                    and any(a.require_human_approval and a.is_approved is not None for a in actions)
                    and not any(a.require_human_approval and a.is_approved is None for a in actions)
                )
                is_executed = bool(
                    state.analyst_approved is not None
                    or state.status in {IncidentStatus.CONTAINED, IncidentStatus.RESOLVED}
                    or has_hitl_approved_transition
                    or all_req_decided
                )
        elif node_id == "reporting" and state.final_report is not None:
            is_executed = True

        is_fp_skip = bool(
            state.status == IncidentStatus.CLOSED_FALSE_POSITIVE
            and node_id in {"enrichment", "rca", "response", "hitl_approval"}
        )

        if is_fp_skip:
            status = "SKIPPED"
            badge = NODE_STATUS_BADGES["SKIPPED"]
            color = DAG_NODE_STATUS_COLORS["SKIPPED"]
        elif node_id == "hitl_approval" and state.status == IncidentStatus.AWAITING_APPROVAL:
            status = "ACTIVE"
            badge = NODE_STATUS_BADGES["HITL_ACTIVE"]
            color = DAG_NODE_STATUS_COLORS["HITL_ACTIVE"]
        elif is_executed:
            status = "COMPLETED"
            badge = NODE_STATUS_BADGES["COMPLETED"]
            color = DAG_NODE_STATUS_COLORS["COMPLETED"]
        elif node_id == last_executed:
            status = "ACTIVE"
            badge = NODE_STATUS_BADGES["ACTIVE"]
            color = DAG_NODE_STATUS_COLORS["ACTIVE"]
        else:
            status = "PENDING"
            badge = NODE_STATUS_BADGES["PENDING"]
            color = DAG_NODE_STATUS_COLORS["PENDING"]

        raw_lat = node_latencies.get(node_id)
        latency_ms = float(raw_lat) if isinstance(raw_lat, (int, float)) and not isinstance(raw_lat, bool) else None

        results.append(
            {
                "id": node_id,
                "name": name,
                "description": desc,
                "status": status,
                "badge": badge,
                "color": color,
                "latency_ms": latency_ms,
                "timestamp": executed_nodes[node_id].timestamp.isoformat() if node_id in executed_nodes else None,
                "message": executed_nodes[node_id].message if node_id in executed_nodes else None,
            }
        )

    return results


def generate_mermaid_graph(state: Optional[IncidentState]) -> str:
    """Generate Dark SOC horizontal Mermaid `flowchart LR` string reflecting current node states."""
    node_statuses = {n["id"]: n["status"] for n in get_graph_node_statuses(state)}
    is_fp_closed = bool(state and state.status == IncidentStatus.CLOSED_FALSE_POSITIVE)
    return generate_mermaid_graph_markup(node_statuses=node_statuses, is_fp_closed=is_fp_closed)


def get_parallel_agent_workflow_html(state: Optional[IncidentState] = None) -> str:
    """Build standalone HTML/CSS/SVG for the 1410x520 Hitech Parallel Agent Workflow canvas."""
    node_status_map: Dict[str, str] = {}
    node_latency_map: Dict[str, Optional[float]] = {}
    if state is not None:
        for item in get_graph_node_statuses(state):
            node_status_map[item["id"]] = item["status"]
            if item.get("latency_ms") is not None:
                node_latency_map[item["id"]] = item["latency_ms"]
        exec_metrics = getattr(state, "execution_metrics", None) or {}
        raw_lats = exec_metrics.get("node_latencies_ms") or {}
        if isinstance(raw_lats, dict):
            for k, v in raw_lats.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    node_latency_map[k] = float(v)

    state_status = getattr(state, "status", None) if state is not None else None
    is_fp_closed = bool(state is not None and state_status == IncidentStatus.CLOSED_FALSE_POSITIVE)
    is_resolved = bool(state is not None and state_status == IncidentStatus.RESOLVED)
    is_contained = bool(state is not None and state_status == IncidentStatus.CONTAINED)
    has_raw_or_parsed = bool(
        state is not None and (getattr(state, "raw_logs", None) or getattr(state, "parsed_events", None))
    )
    has_feedback = bool(state is not None and getattr(state, "reanalysis_count", 0) > 0)

    return render_parallel_agent_workflow_html(
        node_statuses=node_status_map,
        node_latencies_ms=node_latency_map,
        webhook_port=get_webhook_port(),
        is_fp_closed=is_fp_closed,
        is_resolved=is_resolved,
        is_contained=is_contained,
        has_raw_or_parsed=has_raw_or_parsed,
        has_feedback=has_feedback,
        standby=(state is None),
    )


def render_parallel_agent_workflow(
    state: Optional[IncidentState] = None,
    height: Optional[int] = None,
) -> None:
    """Embed the Parallel Agent Workflow diagram in a Streamlit iframe."""
    iframe_h = height if height is not None else IFRAME_HEIGHTS.get("parallel_default", 560)
    html_code = get_parallel_agent_workflow_html(state)
    components.html(html_code, height=iframe_h, scrolling=True)


def render_agent_graph_status(state: Optional[IncidentState]) -> None:
    """Render the real-time Parallel Multi-Agent StateGraph DAG section."""
    st.subheader("🌐 Tiến trình Thực thi Thời gian thực (Multi-Agent StateGraph DAG)")
    render_parallel_agent_workflow(state, height=IFRAME_HEIGHTS.get("parallel", 580))


def get_hitech_workflow_html(state: Optional[IncidentState] = None) -> str:
    """Load the static 4-Lanes Archify Workflow HTML and inject port & escaped `incident_id`."""
    incident_id = state.incident_id if state and state.incident_id else None
    return load_archify_workflow_asset(
        incident_id=incident_id,
        webhook_port=get_webhook_port(),
    )


def render_hitech_agent_workflow(
    state: Optional[IncidentState] = None,
    height: Optional[int] = None,
) -> None:
    """Embed the 4-Lanes Hitech Archify workflow diagram inside a Streamlit iframe."""
    iframe_h = height if height is not None else IFRAME_HEIGHTS.get("archify", 740)
    html_code = get_hitech_workflow_html(state)
    components.html(html_code, height=iframe_h, scrolling=True)


def render_ir_workflow_tab(
    state: IncidentState,
    render_telemetry_fn: Optional[Callable[[IncidentState], Any]] = None,
) -> None:
    """Render IR Workflow tab: diagram toggle, LLM telemetry panel, transition log, checkpoints."""
    diagram_view = st.radio(
        "Chế độ hiển thị Quy trình Điều phối:",
        options=IR_DIAGRAM_MODE_OPTIONS,
        horizontal=True,
        index=0,
        label_visibility="collapsed",
    )

    if "Tiến trình" in diagram_view or "song song" in diagram_view:
        render_agent_graph_status(state)
    else:
        st.subheader("⚡ Sơ đồ Logic Luồng Hoạt động (Archify Multi-Agent StateGraph Workflow)")
        render_hitech_agent_workflow(state, height=IFRAME_HEIGHTS.get("archify", 740))

    st.divider()
    if callable(render_telemetry_fn):
        render_telemetry_fn(state)
    else:
        render_llm_telemetry_panel(state)

    st.divider()
    st.subheader("📜 Nhật ký Chuyển dịch Trạng thái (State Transition History)")
    if state.history:
        history_rows = []
        for idx, rec in enumerate(state.history, start=1):
            ts_str = format_vn_time(rec.timestamp, VN_DATETIME_SHORT_FORMAT)
            history_rows.append(
                {
                    "Bước": idx,
                    "Thời gian": ts_str,
                    "Node Thực thi": rec.node,
                    "Từ Trạng thái": rec.from_status.value if hasattr(rec.from_status, "value") else str(rec.from_status),
                    "Đến Trạng thái": rec.to_status.value if hasattr(rec.to_status, "value") else str(rec.to_status),
                    "Thông điệp": rec.message or "N/A",
                }
            )
        st.dataframe(history_rows, use_container_width=True)
    else:
        st.caption("Chưa có bước chuyển dịch nào được ghi nhận.")

    with st.expander("🔍 Chi tiết Checkpoints Snapshot", expanded=False):
        st.json(state.checkpoints)


def render_workflow_diagram_view(
    state: IncidentState,
    render_telemetry_fn: Optional[Callable[[IncidentState], Any]] = None,
) -> None:
    """View wrapper rendering the StateGraph DAG, Archify diagram, telemetry, and history."""
    render_ir_workflow_tab(state, render_telemetry_fn=render_telemetry_fn)


__all__ = [
    "get_graph_node_statuses",
    "generate_mermaid_graph",
    "render_agent_graph_status",
    "get_parallel_agent_workflow_html",
    "render_parallel_agent_workflow",
    "get_hitech_workflow_html",
    "render_hitech_agent_workflow",
    "render_ir_workflow_tab",
    "render_workflow_diagram_view",
]
