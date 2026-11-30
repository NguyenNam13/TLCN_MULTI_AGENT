# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `ReportingAgent` and reporting exporters/extractors."""

from src.lib.prompts import REPORTING_AGENT_SYSTEM_PROMPT
from src.logic.reporting_flow import (
    DEFAULT_DOCX_ORGANIZATION_NAME,
    DEFAULT_ORGANIZATION_NAME,
    UNMEASURED_METRIC_LABEL,
    ReportingAgent,
)
from src.modules.reporting import (
    build_action_plan,
    build_detailed_findings,
    build_executive_summary,
    build_ioc_table,
    export_docx,
    export_json,
    export_markdown,
    extract_mitre_mapping,
    extract_scope,
    generate_docx_report,
    resolve_severity,
    resolve_status_display,
)

_extract_mitre_mapping = extract_mitre_mapping
_extract_scope = extract_scope
_resolve_severity = resolve_severity
_resolve_status_display = resolve_status_display

__all__ = [
    "REPORTING_AGENT_SYSTEM_PROMPT",
    "DEFAULT_ORGANIZATION_NAME",
    "DEFAULT_DOCX_ORGANIZATION_NAME",
    "UNMEASURED_METRIC_LABEL",
    "ReportingAgent",
    "build_executive_summary",
    "build_detailed_findings",
    "build_ioc_table",
    "build_action_plan",
    "extract_mitre_mapping",
    "_extract_mitre_mapping",
    "extract_scope",
    "export_markdown",
    "export_json",
    "export_docx",
    "generate_docx_report",
]
