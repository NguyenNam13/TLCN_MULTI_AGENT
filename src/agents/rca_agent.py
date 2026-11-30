# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `RCAAgent` and RCA constants/helpers."""

from src.lib.mitre_catalog import MITRE_TACTIC_ORDER
from src.lib.prompts import RCA_AGENT_SYSTEM_PROMPT
from src.logic.rca_flow import RCAAgent
from src.modules.rca import (
    BENIGN_SYSTEM_PARENTS,
    BROWSER_AND_VIEWER_APPS,
    LOLBINS,
    OFFICE_APPLICATIONS,
    WEB_SERVER_APPS,
    analyze_rca_events,
    analyze_rca_state,
    build_attack_timeline,
    build_process_tree,
    correlate_rca_with_threat_intel,
    generate_llm_root_cause_narrative,
    generate_root_cause_summary,
    identify_initial_access_vector,
    infer_mitre_tactics,
)

__all__ = [
    "RCA_AGENT_SYSTEM_PROMPT",
    "MITRE_TACTIC_ORDER",
    "OFFICE_APPLICATIONS",
    "BROWSER_AND_VIEWER_APPS",
    "WEB_SERVER_APPS",
    "BENIGN_SYSTEM_PARENTS",
    "LOLBINS",
    "RCAAgent",
    "build_process_tree",
    "identify_initial_access_vector",
    "build_attack_timeline",
    "infer_mitre_tactics",
    "generate_root_cause_summary",
    "analyze_rca_events",
    "generate_llm_root_cause_narrative",
    "analyze_rca_state",
    "correlate_rca_with_threat_intel",
]
