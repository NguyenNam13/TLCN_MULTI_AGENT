# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting Hitech/Parallel workflow diagrams from `src.modules.dashboard.workflow_diagram_view`."""

from src.modules.dashboard.workflow_diagram_view import (
    generate_mermaid_graph,
    get_graph_node_statuses,
    get_hitech_workflow_html,
    get_parallel_agent_workflow_html,
    render_agent_graph_status,
    render_hitech_agent_workflow,
    render_ir_workflow_tab,
    render_parallel_agent_workflow,
    render_workflow_diagram_view,
)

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
