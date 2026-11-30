# -*- coding: utf-8 -*-
"""Tầng 2 RCA modules: Process Forest, Timeline & Classification, và LLM Cognitive Synthesizer."""

from .attack_classifier_and_timeline import (
    analyze_rca_events,
    build_attack_timeline,
    classify_confirmed_attack_and_scope,
    generate_root_cause_summary,
    identify_initial_access_vector,
    infer_mitre_tactics,
)
from .process_tree_builder import (
    BENIGN_SYSTEM_PARENTS,
    BROWSER_AND_VIEWER_APPS,
    LOLBINS,
    OFFICE_APPLICATIONS,
    WEB_SERVER_APPS,
    assign_malicious_origin,
    build_process_tree,
    extract_decoded_command_maps,
    extract_process_info,
    topological_sort_tree,
)
from .rca_llm_synthesizer import (
    analyze_rca_state,
    build_rag_context_snippet,
    correlate_rca_with_threat_intel,
    generate_llm_root_cause_narrative,
    merge_llm_analysis_into_state,
)

__all__ = [
    "OFFICE_APPLICATIONS",
    "BROWSER_AND_VIEWER_APPS",
    "WEB_SERVER_APPS",
    "BENIGN_SYSTEM_PARENTS",
    "LOLBINS",
    "extract_process_info",
    "topological_sort_tree",
    "assign_malicious_origin",
    "build_process_tree",
    "extract_decoded_command_maps",
    "identify_initial_access_vector",
    "build_attack_timeline",
    "infer_mitre_tactics",
    "generate_root_cause_summary",
    "classify_confirmed_attack_and_scope",
    "analyze_rca_events",
    "build_rag_context_snippet",
    "merge_llm_analysis_into_state",
    "generate_llm_root_cause_narrative",
    "analyze_rca_state",
    "correlate_rca_with_threat_intel",
]
