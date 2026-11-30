# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `ResponseAgent`, `ResponseRecommendationAgent`, and response helpers."""

from src.lib.prompts import RESPONSE_AGENT_SYSTEM_PROMPT
from src.logic.response_flow import (
    HIGH_RISK_ACTIONS,
    LOW_RISK_ACTIONS,
    SYSTEM_ACCOUNTS,
    ResponseAgent,
    ResponseRecommendationAgent,
)
from src.modules.response import (
    classify_attack_scenario,
    collect_valid_targets,
    deduplicate_and_sort_actions,
    determine_approval_requirement,
    is_host_isolate_action,
    synthesize_rag_response_strategy,
)

_is_host_isolate_action = is_host_isolate_action

__all__ = [
    "RESPONSE_AGENT_SYSTEM_PROMPT",
    "HIGH_RISK_ACTIONS",
    "LOW_RISK_ACTIONS",
    "SYSTEM_ACCOUNTS",
    "ResponseAgent",
    "ResponseRecommendationAgent",
    "is_host_isolate_action",
    "_is_host_isolate_action",
    "classify_attack_scenario",
    "collect_valid_targets",
    "deduplicate_and_sort_actions",
    "determine_approval_requirement",
    "synthesize_rag_response_strategy",
]
