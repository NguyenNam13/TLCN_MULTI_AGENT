# -*- coding: utf-8 -*-
"""HTML/CSS/SVG/Mermaid presentation builders for StateGraph DAG and Archify Workflow."""

import html
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from design.tokens import animations, colors, spacing, typography

_MERMAID_NODE_MAPPING: Tuple[Tuple[str, str], ...] = (
    ("ingestion", "Ingestion"),
    ("triage", "Triage"),
    ("enrichment", "Enrichment"),
    ("rca", "RCA"),
    ("response", "Response"),
    ("hitl_approval", "HITL"),
    ("reporting", "Reporting"),
)

_STATE_CLASS_MAP: Dict[str, str] = {
    "COMPLETED": "state-completed",
    "ACTIVE": "state-active",
    "PENDING": "state-pending",
    "SKIPPED": "state-skipped",
}


def _normalize_node_statuses(
    node_statuses: Optional[Union[Dict[str, str], List[Dict[str, Any]]]],
) -> Dict[str, str]:
    """Normalize dict or node-status record list into `{node_id: STATUS}`."""
    if not node_statuses:
        return {}
    if isinstance(node_statuses, list):
        return {
            str(item["id"]): str(item.get("status", "PENDING")).upper()
            for item in node_statuses
            if isinstance(item, dict) and "id" in item
        }
    return {str(k): str(v or "PENDING").upper() for k, v in node_statuses.items()}


def generate_mermaid_graph_markup(
    node_statuses: Optional[Union[Dict[str, str], List[Dict[str, Any]]]] = None,
    is_fp_closed: bool = False,
) -> str:
    """Generate Mermaid `flowchart LR` markup with Dark SOC theme variables and node classes."""
    status_map = _normalize_node_statuses(node_statuses)
    theme_lines: List[str] = []
    theme_items = list(colors.MERMAID_THEME_VARS.items())
    for idx, (key, val) in enumerate(theme_items):
        comma = "," if idx < len(theme_items) - 1 else ""
        if isinstance(val, bool):
            formatted_val = "true" if val else "false"
        else:
            formatted_val = f"'{val}'"
        theme_lines.append(f"    '{key}': {formatted_val}{comma}")

    lines: List[str] = [
        "%%{init: {",
        "  'theme': 'base',",
        "  'themeVariables': {",
        *theme_lines,
        "  }",
        "}}%%",
        "flowchart LR",
        '    Start["🚀 Bắt đầu: Raw Logs / Wazuh Alert"]',
        '    Ingestion["1. Ingestion Agent"]',
        '    Triage["2. Triage Agent"]',
        '    Enrichment["3. Threat Intel CTI"]',
        '    RCA["4. Root Cause Analysis"]',
        '    Response["5. Response Agent"]',
        '    HITL{{"🛑 Cổng Phê duyệt HITL"}}',
        '    Reporting["6. Reporting Agent"]',
        '    ClosedFP["📁 Đóng: False Positive"]',
        '    End["🏁 Hoàn tất Phân tích & Báo cáo"]',
        "",
        "    Start --> Ingestion",
        "    Ingestion --> Triage",
        "    Triage -->|⚡ True Positive (Song song)| Enrichment",
        "    Triage -->|⚡ True Positive (Song song)| RCA",
        "    Triage -.->|False Positive| ClosedFP",
        "    Enrichment -.->|CTI Context Feed| RCA",
        "    Enrichment --> Response",
        "    RCA --> Response",
        "    Response --> HITL",
        "    HITL -->|Duyệt ✓| Reporting",
        "    HITL -.->|Từ chối / Hiệu chỉnh ↺| Response",
        "    Reporting --> End",
        "",
    ]

    for cls_name, cls_style in colors.MERMAID_CLASS_DEFS.items():
        lines.append(f"    classDef {cls_name} {cls_style}")

    lines.extend(
        [
            "",
            "    class Start,End terminal;",
            "    class ClosedFP skipped;",
        ]
    )

    for nid, code_name in _MERMAID_NODE_MAPPING:
        st_val = status_map.get(nid, "PENDING").lower()
        if nid == "hitl_approval" and st_val == "active":
            lines.append("    class HITL hitlGate;")
        else:
            lines.append(f"    class {code_name} {st_val};")

    if is_fp_closed:
        lines.append("    class ClosedFP completed;")

    return "\n".join(lines)


def get_parallel_workflow_css() -> str:
    """Return CSS stylesheet for the 1410x520 Hitech Parallel Agent Workflow canvas."""
    pf_left, pf_top, pf_w, pf_h = spacing.PARALLEL_FRAME_RECT
    return f"""
    * {{
        box-sizing: border-box;
        margin: 0;
        padding: 0;
        font-family: {typography.FONT_SANS};
        user-select: none;
    }}
    body {{
        background-color: transparent;
        color: {colors.TEXT_PRIMARY};
        overflow: hidden;
        display: flex;
        justify-content: center;
        align-items: center;
        min-height: 100vh;
    }}
    .font-mono {{
        font-family: {typography.FONT_MONO};
    }}
    .workflow-canvas {{
        width: {spacing.CANVAS_WIDTH}px;
        height: {spacing.CANVAS_HEIGHT}px;
        position: relative;
        background: {colors.BG_CANVAS};
        background-image:
            radial-gradient(rgba(56, 189, 248, 0.08) 1.5px, transparent 1.5px),
            linear-gradient(to right, rgba(255, 255, 255, 0.015) 1px, transparent 1px),
            linear-gradient(to bottom, rgba(255, 255, 255, 0.015) 1px, transparent 1px);
        background-size: 26px 26px, 130px 130px, 130px 130px;
        border: 1px solid {colors.BORDER_SUBTLE};
        border-radius: {spacing.RADII['canvas']};
        box-shadow: {animations.SHADOWS['canvas']};
    }}
    .parallel-frame {{
        position: absolute;
        left: {pf_left}px;
        top: {pf_top}px;
        width: {pf_w}px;
        height: {pf_h}px;
        border: 1.5px dashed rgba(168, 85, 247, 0.5);
        background: rgba(168, 85, 247, 0.03);
        border-radius: {spacing.RADII['frame']};
        padding: {spacing.PADDINGS['frame']};
        z-index: 1;
        box-shadow: {animations.SHADOWS['parallel_frame']};
    }}
    .frame-title {{
        font-size: {typography.FONT_SIZES['frame_title']};
        font-weight: {typography.FONT_WEIGHTS['extrabold']};
        color: {colors.PURPLE_LIGHT};
        text-transform: uppercase;
        letter-spacing: {typography.LETTER_SPACINGS['wide']};
        display: flex;
        align-items: center;
        gap: {spacing.GAPS['sm']};
    }}
    .card-node {{
        position: absolute;
        width: {spacing.NODE_WIDTH}px;
        height: {spacing.NODE_HEIGHT}px;
        background: {colors.BG_CARD};
        border-radius: {spacing.RADII['node']};
        padding: {spacing.PADDINGS['node']};
        display: flex;
        align-items: center;
        gap: {spacing.GAPS['node']};
        z-index: 2;
        transition: {animations.TRANSITIONS['node_hover']};
    }}
    .card-node:hover {{
        transform: translateY(-2px);
    }}
    .card-hitl {{
        border: 1.5px dashed {colors.AMBER} !important;
        background: {colors.BG_HITL_CARD} !important;
        box-shadow: {animations.SHADOWS['hitl_glow']} !important;
    }}
    .icon-container {{
        width: {spacing.ICON_SIZE}px;
        height: {spacing.ICON_SIZE}px;
        border-radius: {spacing.RADII['card_lg']};
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: {typography.FONT_SIZES['icon']};
        flex-shrink: 0;
    }}
    .node-text {{
        display: flex;
        flex-direction: column;
        justify-content: center;
        overflow: hidden;
        flex: 1;
    }}
    .title-row {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: {spacing.GAPS['xs']};
    }}
    .title {{
        font-size: {typography.FONT_SIZES['card_title']};
        font-weight: {typography.FONT_WEIGHTS['bold']};
        color: {colors.TEXT_WHITE};
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }}
    .subtitle {{
        font-size: {typography.FONT_SIZES['card_subtitle']};
        color: {colors.TEXT_MUTED};
        margin-top: 2px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }}
    .badge-status {{
        font-size: {typography.FONT_SIZES['badge']};
        font-weight: {typography.FONT_WEIGHTS['extrabold']};
        padding: {spacing.PADDINGS['badge']};
        border-radius: {spacing.RADII['badge']};
        text-transform: uppercase;
        letter-spacing: {typography.LETTER_SPACINGS['badge']};
        white-space: nowrap;
    }}
    .badge-completed {{
        background: rgba(16, 185, 129, 0.15);
        color: {colors.EMERALD_LIGHT};
        border: 1px solid rgba(16, 185, 129, 0.4);
    }}
    .badge-active {{
        background: rgba(251, 191, 36, 0.15);
        color: {colors.AMBER_LIGHT};
        border: 1px solid rgba(251, 191, 36, 0.4);
        display: flex;
        align-items: center;
        gap: {spacing.GAPS['xs']};
    }}
    .badge-hitl {{
        background: rgba(245, 158, 11, 0.25) !important;
        color: {colors.AMBER_PALE} !important;
        border: 1px solid {colors.AMBER} !important;
        display: flex;
        align-items: center;
        gap: {spacing.GAPS['xs']};
    }}
    .badge-pending {{
        background: rgba(51, 65, 85, 0.3);
        color: {colors.TEXT_DIM};
        border: 1px solid {colors.BORDER_DEFAULT};
    }}
    .badge-skipped {{
        background: rgba(30, 41, 59, 0.3);
        color: {colors.TEXT_DIM};
        border: 1px dashed {colors.BORDER_MUTED};
    }}
    .dot-pulse {{
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background-color: {colors.AMBER_LIGHT};
        box-shadow: {animations.SHADOWS['dot_amber']};
        animation: dot-anim 1.2s infinite;
    }}
    .dot-pulse-orange {{
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background-color: {colors.AMBER};
        box-shadow: {animations.SHADOWS['dot_orange']};
        animation: dot-anim 1.2s infinite;
    }}
    {animations.KEYFRAMES_DOT_ANIM.strip()}
    .state-completed {{
        border: 1.5px solid {colors.EMERALD};
        box-shadow: {animations.SHADOWS['completed_glow']};
    }}
    .state-completed .icon-container {{
        background: rgba(16, 185, 129, 0.18);
        border: 1px solid rgba(16, 185, 129, 0.35);
        color: {colors.EMERALD_LIGHT};
    }}
    .state-active {{
        border: 1.5px solid {colors.AMBER_LIGHT};
        animation: active-glow-anim 1.8s infinite alternate;
    }}
    .state-active .icon-container {{
        background: rgba(251, 191, 36, 0.2);
        border: 1px solid rgba(251, 191, 36, 0.5);
        color: {colors.AMBER_LIGHT};
    }}
    {animations.KEYFRAMES_ACTIVE_GLOW_ANIM.strip()}
    .state-pending {{
        border: 1px solid {colors.BORDER_PENDING};
        background: {colors.BG_PENDING};
        box-shadow: {animations.SHADOWS['pending']};
    }}
    .state-pending .icon-container {{
        background: rgba(30, 41, 59, 0.4);
        border: 1px solid {colors.BORDER_SUBTLE};
        color: {colors.TEXT_DIM};
    }}
    .state-pending .title {{
        color: {colors.TEXT_MUTED};
    }}
    .state-pending .subtitle {{
        color: {colors.BORDER_MUTED};
    }}
    .state-skipped {{
        border: 1.5px dashed {colors.BORDER_MUTED};
        background: {colors.BG_SKIPPED};
        opacity: 0.4;
        box-shadow: none;
    }}
    .state-skipped .icon-container {{
        background: rgba(30, 41, 59, 0.2);
        border: 1px dashed {colors.BORDER_MUTED};
        color: {colors.TEXT_DIM};
    }}
    .state-skipped .title {{
        color: {colors.TEXT_DIM};
    }}
    .state-skipped .subtitle {{
        color: {colors.BORDER_MUTED};
    }}
    .port {{
        position: absolute;
        width: {spacing.PORT_SIZE}px;
        height: {spacing.PORT_SIZE}px;
        border-radius: 50%;
        border: 2px solid {colors.BG_CANVAS};
        top: 50%;
        transform: translateY(-50%);
    }}
    .port-in-left {{ left: -5px; background: {colors.SKY_LIGHT}; }}
    .port-out-right {{ right: -5px; background: {colors.PURPLE}; }}
    .port-in-right {{ right: -5px; background: {colors.SKY_LIGHT}; }}
    .port-out-left {{ left: -5px; background: {colors.EMERALD}; }}
    .port-in-top {{ top: -5px; left: 50%; transform: translateX(-50%); background: {colors.SKY_LIGHT}; }}
    .port-in-bottom {{ bottom: -5px; left: 50%; transform: translateX(-50%); background: {colors.SKY_LIGHT}; }}
    .port-out-bottom {{ bottom: -5px; left: 50%; transform: translateX(-50%); background: {colors.PURPLE}; }}
    .port-out-top {{ top: -5px; left: 50%; transform: translateX(-50%); background: {colors.AMBER}; }}
    .svg-layer {{
        position: absolute;
        top: 0;
        left: 0;
        width: 100%;
        height: 100%;
        z-index: 1;
        pointer-events: none;
    }}
    .edge-badge {{
        position: absolute;
        padding: 3px 8px;
        border-radius: {spacing.RADII['badge_md']};
        font-size: {typography.FONT_SIZES['edge_badge']};
        font-weight: {typography.FONT_WEIGHTS['extrabold']};
        transform: translate(-50%, -50%);
        z-index: 3;
        white-space: nowrap;
        background: {colors.BG_SURFACE};
        box-shadow: {animations.SHADOWS['edge_badge']};
    }}
    """.strip()


def get_parallel_workflow_svg_defs() -> str:
    """Return the 6 SVG arrow marker definitions for the Parallel DAG canvas."""
    return animations.SVG_ARROW_MARKERS


def _edge_attr(src_st: str, active_color: str, active_marker: str) -> str:
    """Build SVG stroke and marker attributes for a DAG connector edge."""
    if src_st in {"COMPLETED", "ACTIVE"}:
        return f'stroke="{active_color}" stroke-width="2.5" marker-end="url(#{active_marker})"'
    if src_st == "SKIPPED":
        return (
            f'stroke="{colors.DAG_EDGE_COLORS["gray"]}" stroke-width="1.8" '
            'stroke-dasharray="6 6" marker-end="url(#arrow-gray)"'
        )
    return (
        f'stroke="{colors.DAG_EDGE_COLORS["pending"]}" stroke-width="1.8" '
        'stroke-dasharray="4 4" marker-end="url(#arrow-gray)"'
    )


def _node_badge_html(
    st_val: str,
    latencies: Dict[str, Optional[float]],
    node_id: Optional[str] = None,
) -> str:
    """Render status badge HTML with optional millisecond latency for a regular DAG node."""
    if st_val == "COMPLETED":
        lat = latencies.get(node_id) if node_id else None
        lat_txt = f" • {lat:.0f}ms" if isinstance(lat, (int, float)) else ""
        return f'<span class="badge-status badge-completed font-mono">✓ OK{html.escape(lat_txt)}</span>'
    if st_val == "ACTIVE":
        return '<span class="badge-status badge-active font-mono"><span class="dot-pulse"></span> RUNNING</span>'
    if st_val == "SKIPPED":
        return '<span class="badge-status badge-skipped font-mono">SKIPPED</span>'
    return '<span class="badge-status badge-pending font-mono">PENDING</span>'


def _hitl_badge_html(st_val: str, latencies: Dict[str, Optional[float]]) -> str:
    """Render status badge HTML for the HITL Human Checkpoint node."""
    if st_val == "COMPLETED":
        lat = latencies.get("hitl_approval")
        lat_txt = f" • {lat:.0f}ms" if isinstance(lat, (int, float)) else ""
        return f'<span class="badge-status badge-completed font-mono">✓ APPROVED{html.escape(lat_txt)}</span>'
    if st_val == "ACTIVE":
        return '<span class="badge-status badge-hitl font-mono"><span class="dot-pulse-orange"></span> AWAITING APPROVAL</span>'
    if st_val == "SKIPPED":
        return '<span class="badge-status badge-skipped font-mono">SKIPPED</span>'
    return (
        f'<span class="badge-status font-mono" '
        f'style="background:rgba(245,158,11,0.15);color:{colors.AMBER_LIGHT};border:1px solid {colors.AMBER_DARK};">'
        "HUMAN GATE</span>"
    )


def render_parallel_agent_workflow_html(
    node_statuses: Optional[Union[Dict[str, str], List[Dict[str, Any]]]] = None,
    node_latencies_ms: Optional[Dict[str, Optional[float]]] = None,
    webhook_port: Union[int, str] = 8000,
    is_fp_closed: bool = False,
    is_resolved: bool = False,
    is_contained: bool = False,
    has_raw_or_parsed: bool = False,
    has_feedback: bool = False,
    standby: bool = False,
) -> str:
    """Render standalone 1410x520 Hitech Parallel Agent Workflow HTML/CSS/SVG canvas."""
    status_map = _normalize_node_statuses(node_statuses)
    latencies = dict(node_latencies_ms or {})
    safe_port = html.escape(str(webhook_port))

    if "start" in status_map:
        st_start = status_map["start"]
    elif standby:
        st_start = "PENDING"
    elif has_raw_or_parsed:
        st_start = "COMPLETED"
    else:
        st_start = "ACTIVE"

    st_ingestion = status_map.get("ingestion", "PENDING")
    st_triage = status_map.get("triage", "PENDING")
    st_enrichment = status_map.get("enrichment", "PENDING")
    st_rca = status_map.get("rca", "PENDING")
    st_response = status_map.get("response", "PENDING")
    st_hitl = status_map.get("hitl_approval", "PENDING")
    st_reporting = status_map.get("reporting", "PENDING")

    if "resolved" in status_map:
        st_resolved = status_map["resolved"]
    elif is_resolved:
        st_resolved = "COMPLETED"
    elif is_contained:
        st_resolved = "ACTIVE"
    else:
        st_resolved = "PENDING"

    st_fp = status_map.get("closed_fp", "COMPLETED" if is_fp_closed else "SKIPPED")

    edge_start_ing = _edge_attr(st_start, colors.DAG_EDGE_COLORS["green"], "arrow-green")
    edge_ing_tri = _edge_attr(st_ingestion, colors.DAG_EDGE_COLORS["green"], "arrow-green")
    if is_fp_closed:
        edge_tri_ti = _edge_attr("SKIPPED", colors.DAG_EDGE_COLORS["purple"], "arrow-purple")
        edge_tri_rca = _edge_attr("SKIPPED", colors.DAG_EDGE_COLORS["pink"], "arrow-pink")
        edge_tri_fp = f'stroke="{colors.DAG_EDGE_COLORS["green"]}" stroke-width="2.5" marker-end="url(#arrow-green)"'
    else:
        edge_tri_ti = _edge_attr(st_triage, colors.DAG_EDGE_COLORS["purple"], "arrow-purple")
        edge_tri_rca = _edge_attr(st_triage, colors.DAG_EDGE_COLORS["pink"], "arrow-pink")
        edge_tri_fp = (
            f'stroke="{colors.DAG_EDGE_COLORS["gray"]}" stroke-width="1.8" '
            'stroke-dasharray="6 6" marker-end="url(#arrow-gray)"'
        )
    edge_ti_resp = _edge_attr(st_enrichment, colors.DAG_EDGE_COLORS["purple"], "arrow-purple")
    edge_rca_resp = _edge_attr(st_rca, colors.DAG_EDGE_COLORS["pink"], "arrow-pink")
    edge_resp_hitl = _edge_attr(st_response, colors.DAG_EDGE_COLORS["blue"], "arrow-blue")
    edge_hitl_rep = _edge_attr(st_hitl, colors.DAG_EDGE_COLORS["green"], "arrow-green")
    edge_rep_res = _edge_attr(st_reporting, colors.DAG_EDGE_COLORS["green"], "arrow-green")

    join_active = (
        not is_fp_closed
        and st_enrichment in {"COMPLETED", "ACTIVE"}
        and st_rca in {"COMPLETED", "ACTIVE"}
    )
    edge_cti_rca_join = (
        f'stroke="{colors.DAG_EDGE_COLORS["join_active"]}" stroke-width="2" stroke-dasharray="4 3"'
        if join_active
        else f'stroke="{colors.DAG_EDGE_COLORS["gray"]}" stroke-width="1.6" stroke-dasharray="4 4"'
    )
    join_badge_color = colors.SKY_LIGHT if join_active else colors.TEXT_DIM
    join_badge_border = colors.SKY_DARK if join_active else colors.BORDER_MUTED

    tp_badge_color = colors.TEXT_DIM if is_fp_closed else colors.SKY_LIGHT
    tp_badge_border = colors.BORDER_MUTED if is_fp_closed else colors.SKY_DARK
    fp_badge_color = colors.EMERALD_LIGHT if is_fp_closed else colors.TEXT_MUTED
    fp_badge_border = f"1px solid {colors.EMERALD}" if is_fp_closed else f"1px dashed {colors.BORDER_MUTED}"

    edge_feedback = (
        f'stroke="{colors.AMBER}" stroke-width="2.2" stroke-dasharray="6 4" marker-end="url(#arrow-orange)"'
        if has_feedback
        else f'stroke="{colors.AMBER_DARK}" stroke-width="1.6" stroke-dasharray="4 4" marker-end="url(#arrow-orange)"'
    )

    def _cls(st_val: str) -> str:
        return _STATE_CLASS_MAP.get(st_val, "state-pending")

    def _pos(node_key: str) -> str:
        x, y = spacing.NODE_COORDS[node_key]
        return f"left: {x}px; top: {y}px;"

    def _epos(badge_key: str) -> str:
        x, y = spacing.EDGE_BADGE_COORDS[badge_key]
        return f"left: {x}px; top: {y}px;"

    css_text = get_parallel_workflow_css()
    svg_defs = get_parallel_workflow_svg_defs()

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<title>Sơ Đồ Tiến Trình Điều Phối SOC Multi-Agent (LangGraph StateGraph DAG)</title>
<style>
{css_text}
</style>
</head>
<body>

<div class="workflow-canvas">
    <div class="parallel-frame">
        <div class="frame-title font-mono">⚡ PARALLEL AGENTS (Song song)</div>
    </div>

    <svg class="svg-layer" viewBox="0 0 {spacing.CANVAS_WIDTH} {spacing.CANVAS_HEIGHT}">
{svg_defs}
        <path d="M 320 89 L 370 89" {edge_start_ing} fill="none" />
        <path d="M 665 89 L 715 89" {edge_ing_tri} fill="none" />
        <path d="M 1010 89 C 1045 89, 1045 67, 1072 67" {edge_tri_ti} fill="none" />
        <path d="M 1010 89 C 1045 89, 1045 179, 1072 179" {edge_tri_rca} fill="none" />
        <path id="edge-cti-rca-join" d="M 1220 106 L 1220 140" {edge_cti_rca_join} fill="none">
            <title>CTI ↔ RCA Correlation Join</title>
        </path>
        <path d="M 862 128 L 862 165" {edge_tri_fp} fill="none" />
        <path d="M 1367 67 C 1405 67, 1405 312, 1367 312" {edge_ti_resp} fill="none" />
        <path d="M 1367 179 C 1390 179, 1390 326, 1367 326" {edge_rca_resp} fill="none" />
        <path d="M 1072 319 L 1010 319" {edge_resp_hitl} fill="none" />
        <path d="M 715 319 L 665 319" {edge_hitl_rep} fill="none" />
        <path d="M 920 358 C 920 415, 1180 415, 1180 358" {edge_feedback} fill="none" />
        <path d="M 370 319 L 320 319" {edge_rep_res} fill="none" />
    </svg>

    <div class="edge-badge font-mono" style="{_epos('tp')} color: {tp_badge_color}; border: 1px solid {tp_badge_border};">⚡ True Positive</div>
    <div class="edge-badge font-mono" title="CTI ↔ RCA Correlation Join" style="{_epos('join')} color: {join_badge_color}; border: 1px dashed {join_badge_border}; font-size: 9px; padding: 1px 6px;">🔗 CTI↔RCA Join</div>
    <div class="edge-badge font-mono" style="{_epos('fp')} color: {fp_badge_color}; border: {fp_badge_border};">False Positive (Short-circuit)</div>
    <div class="edge-badge font-mono" style="{_epos('approve')} color: {colors.EMERALD_LIGHT}; border: 1px solid {colors.EMERALD_DARK}; font-size: 9px; padding: 1px 5px;">Duyệt ✓</div>
    <div class="edge-badge font-mono" style="{_epos('feedback')} color: {colors.AMBER_LIGHT}; border: 1px dashed {colors.AMBER}; font-size: 9px; padding: 2px 6px;">Từ chối / Hiệu chỉnh ↺ (retry_response / retry_rca)</div>

    <div class="card-node {_cls(st_start)}" style="{_pos('start')}">
        <div class="icon-container">📡</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">Bắt đầu: Wazuh Logs</span>
                {_node_badge_html(st_start, latencies)}
            </div>
            <div class="subtitle">Wazuh OVA Webhook :{safe_port}</div>
        </div>
        <div class="port port-out-right"></div>
    </div>

    <div class="card-node {_cls(st_ingestion)}" style="{_pos('ingestion')}">
        <div class="port port-in-left"></div>
        <div class="icon-container">📥</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">1. Ingestion Agent</span>
                {_node_badge_html(st_ingestion, latencies, 'ingestion')}
            </div>
            <div class="subtitle">Deobfuscator &amp; Normalize</div>
        </div>
        <div class="port port-out-right"></div>
    </div>

    <div class="card-node {_cls(st_triage)}" style="{_pos('triage')}">
        <div class="port port-in-left"></div>
        <div class="icon-container">⚖️</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">2. Triage Agent</span>
                {_node_badge_html(st_triage, latencies, 'triage')}
            </div>
            <div class="subtitle">Parallel 3-Model Ensemble</div>
        </div>
        <div class="port port-out-right"></div>
        <div class="port port-out-bottom"></div>
    </div>

    <div class="card-node {_cls(st_enrichment)}" style="{_pos('enrichment')}">
        <div class="port port-in-left"></div>
        <div class="icon-container">🌐</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">3. Threat Intel CTI</span>
                {_node_badge_html(st_enrichment, latencies, 'enrichment')}
            </div>
            <div class="subtitle">VirusTotal + AbuseIPDB CTI</div>
        </div>
        <div class="port port-out-right"></div>
        <div class="port port-out-bottom"></div>
    </div>

    <div class="card-node {_cls(st_rca)}" style="{_pos('rca')}">
        <div class="port port-in-left"></div>
        <div class="port port-in-top"></div>
        <div class="icon-container">🔬</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">4. Root Cause Analysis</span>
                {_node_badge_html(st_rca, latencies, 'rca')}
            </div>
            <div class="subtitle">Process Tree &amp; Patient Zero</div>
        </div>
        <div class="port port-out-right"></div>
    </div>

    <div class="card-node {_cls(st_response)}" style="{_pos('response')}">
        <div class="port port-out-left"></div>
        <div class="icon-container">🛡️</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">5. Response Agent</span>
                {_node_badge_html(st_response, latencies, 'response')}
            </div>
            <div class="subtitle">NIST SP 800-61 &amp; RAG Remediation</div>
        </div>
        <div class="port port-in-right"></div>
        <div class="port port-in-bottom" style="left: 36%;"></div>
    </div>

    <div class="card-node card-hitl {_cls(st_hitl)}" style="{_pos('hitl_approval')}">
        <div class="port port-in-right"></div>
        <div class="icon-container" style="color: {colors.AMBER}; background: rgba(245, 158, 11, 0.2); border: 1px solid rgba(245, 158, 11, 0.5);">🛑</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title" style="color: {colors.AMBER_CREAM};">Cổng Phê duyệt HITL</span>
                {_hitl_badge_html(st_hitl, latencies)}
            </div>
            <div class="subtitle" style="color: {colors.AMBER_LIGHT};">Chuyên viên [Human Checkpoint]</div>
        </div>
        <div class="port port-out-left"></div>
        <div class="port port-out-bottom" style="left: 70%; background: {colors.AMBER};"></div>
    </div>

    <div class="card-node {_cls(st_reporting)}" style="{_pos('reporting')}">
        <div class="port port-in-right"></div>
        <div class="icon-container">📝</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">6. Reporting Agent</span>
                {_node_badge_html(st_reporting, latencies, 'reporting')}
            </div>
            <div class="subtitle">NIST .docx/MD • Gmail SOC</div>
        </div>
        <div class="port port-out-left"></div>
    </div>

    <div class="card-node {_cls(st_resolved)}" style="{_pos('resolved')}">
        <div class="port port-in-right"></div>
        <div class="icon-container">🏁</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">Hoàn tất Phân tích &amp; Báo cáo</span>
                {_node_badge_html(st_resolved, latencies)}
            </div>
            <div class="subtitle">Đã xuất Báo cáo — Chờ SOC xử lý</div>
        </div>
    </div>

    <div class="card-node {_cls(st_fp)}" style="{_pos('closed_fp')}">
        <div class="port port-in-top"></div>
        <div class="icon-container">📁</div>
        <div class="node-text font-mono">
            <div class="title-row">
                <span class="title">Đóng: False Positive</span>
                {_node_badge_html(st_fp, latencies)}
            </div>
            <div class="subtitle">Lưu vết Audit Log &amp; Đóng [END]</div>
        </div>
    </div>
</div>

</body>
</html>"""


def load_archify_workflow_asset(
    incident_id: Optional[str] = None,
    webhook_port: Union[int, str] = 8000,
) -> str:
    """Load static compiled `soc_workflow_archify.html` and inject port & escaped incident_id."""
    design_root = Path(__file__).resolve().parents[2]
    repo_root = Path(__file__).resolve().parents[3]
    candidates = (
        design_root / "assets" / "soc_workflow_archify.html",
        repo_root / "src" / "ui" / "assets" / "soc_workflow_archify.html",
    )

    archify_path = next((p for p in candidates if p.is_file()), None)
    if archify_path is None:
        return "<div>Sơ đồ Archify Workflow không khả dụng</div>"

    content = archify_path.read_text(encoding="utf-8")
    safe_id = html.escape(str(incident_id or "INC-STANDBY-2026"))
    safe_port = html.escape(str(webhook_port))
    content = content.replace(":8000", f":{safe_port}")
    return content.replace(
        "<title>Quy trình Điều phối SOC Multi-Agent",
        f"<title>Quy trình Điều phối SOC Multi-Agent [{safe_id}]",
    )
