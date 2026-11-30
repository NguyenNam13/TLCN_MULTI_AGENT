# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `TriageAgent` and triage module functions."""

from src.lib.prompts import TRIAGE_AGENT_SYSTEM_PROMPT
from src.logic.triage_flow import TriageAgent
from src.modules.pipeline import builtin_heuristic_triage
from src.modules.triage import (
    build_fast_path_model_results,
    build_single_model_consensus,
    calculate_consensus,
    classify_attack_category_and_type,
    evaluate_behavioral_ml,
    evaluate_heuristic,
    evaluate_llm_cot,
    evaluate_mitre_ioc,
    infer_tactics_from_mitre,
    is_eligible_for_fast_triage,
    load_trained_profiles,
    scan_events_for_prompt_injection,
)

__all__ = [
    "TRIAGE_AGENT_SYSTEM_PROMPT",
    "TriageAgent",
    "builtin_heuristic_triage",
    "build_fast_path_model_results",
    "build_single_model_consensus",
    "calculate_consensus",
    "classify_attack_category_and_type",
    "evaluate_behavioral_ml",
    "evaluate_heuristic",
    "evaluate_llm_cot",
    "evaluate_mitre_ioc",
    "infer_tactics_from_mitre",
    "is_eligible_for_fast_triage",
    "load_trained_profiles",
    "scan_events_for_prompt_injection",
]
