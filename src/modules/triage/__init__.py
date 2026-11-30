# -*- coding: utf-8 -*-
"""Tầng 2 Triage modules: Fast Routing, SecurityGuard, Model A/B/C và Consensus Engine."""

from .consensus_engine import (
    build_fast_path_model_results,
    build_single_model_consensus,
    calculate_consensus,
)
from .fast_routing_and_guard import (
    build_event_search_blob,
    has_suspicious_or_injection_signal,
    infer_guard_severity,
    is_eligible_for_fast_triage,
    is_routine_wazuh_benign_event,
    is_safe_local_evtx_logon,
    is_suspicious_external_ip,
    scan_events_for_prompt_injection,
)
from .heuristic_evaluator import (
    check_trained_profile_match,
    evaluate_behavioral_ml,
    evaluate_heuristic,
    load_trained_profiles,
)
from .llm_cot_reasoner import (
    build_triage_cot_prompt,
    call_llm_for_triage,
    evaluate_llm_cot,
)
from .mitre_ioc_classifier import (
    classify_attack_category_and_type,
    evaluate_mitre_ioc,
    infer_tactics_from_mitre,
    parse_attack_category,
    resolve_threat_intel_tools,
)

__all__ = [
    "build_event_search_blob",
    "is_suspicious_external_ip",
    "has_suspicious_or_injection_signal",
    "is_routine_wazuh_benign_event",
    "is_safe_local_evtx_logon",
    "is_eligible_for_fast_triage",
    "infer_guard_severity",
    "scan_events_for_prompt_injection",
    "load_trained_profiles",
    "check_trained_profile_match",
    "evaluate_heuristic",
    "evaluate_behavioral_ml",
    "build_triage_cot_prompt",
    "call_llm_for_triage",
    "evaluate_llm_cot",
    "resolve_threat_intel_tools",
    "parse_attack_category",
    "infer_tactics_from_mitre",
    "evaluate_mitre_ioc",
    "classify_attack_category_and_type",
    "build_fast_path_model_results",
    "build_single_model_consensus",
    "calculate_consensus",
]
