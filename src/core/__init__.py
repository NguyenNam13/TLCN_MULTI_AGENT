# -*- coding: utf-8 -*-
"""Compatibility facade package `src.core` re-exporting `src.core.*` shim modules."""

from src.core.config import (
    get_llm_max_retries, get_llm_model, get_llm_model_fast, get_llm_model_reasoning,
    get_llm_provider_mode, get_llm_timeout, get_max_body_size, get_ollama_model,
    get_ollama_url, get_omnirouter_api_key, get_omnirouter_endpoint, get_project_root,
    get_wazuh_allowed_ips, get_wazuh_host_ip, get_wazuh_min_level, get_wazuh_ova_ip,
    get_webhook_port, is_parallel_investigation_enabled, load_project_env,
)
from src.core.hitl_manager import DecisionType, HITLDecision, HITLManager, HITLSessionStore
from src.core.incident_store import IncidentStore
from src.core.orchestrator import END, START, StateGraphOrchestrator, create_full_soc_pipeline
from src.core.rbac import (
    DANGEROUS_ACTIONS, HIGH_RISK_ACTION_TYPES, LOW_MEDIUM_ACTION_TYPES,
    PERMISSION_MATRIX, PROTECTED_PROCESSES, ROLE_SOC_ANALYST, ROLE_SOC_MANAGER,
    ROLE_TIER1, SYSTEM_CRITICAL_PROCESSES, USER_ROLES, build_rbac_denied_payload,
    can_user_approve_action, check_action_permission, enforce_hitl_rbac,
    extract_action_type_str, get_action_rbac_warning, get_whitelist_guard_warning,
    has_permission, is_critical_system_process, is_dangerous_action,
    is_protected_process, normalize_role,
)
from src.core.schemas import (
    ActionScriptBundle, ActionType, AttackCategory, CAPAItem, CIADimension,
    DeepRCABreakdown, HighFidelityProcessNode, ImpactAssessment, IncidentPhase,
    IncidentReport, IncidentStatus, IoCItem, LLMCallTelemetry, LLMHealthStatus,
    OperationalMetrics, ParsedEvent, ProcessNode, RawLogInput, RecommendedAction,
    RootCauseAnalysis, SeverityLevel, ThreatIntelEnrichment, TriageOutput,
    VerificationGateItem, WazuhAlert,
)
from src.core.security_guard import detect_prompt_injection, wrap_untrusted_log
from src.core.state import IncidentState, IncidentStateDict, StateTransition
from src.core.time_utils import ensure_utc, format_duration_vi, format_vn_time, now_utc, now_vn, to_vn_time

__all__ = [
    "load_project_env", "get_project_root", "get_wazuh_ova_ip", "get_wazuh_host_ip",
    "get_webhook_port", "get_wazuh_allowed_ips", "get_wazuh_min_level", "get_max_body_size",
    "get_llm_provider_mode", "get_llm_model", "get_llm_model_fast", "get_llm_model_reasoning",
    "get_omnirouter_api_key", "get_omnirouter_endpoint", "get_ollama_url", "get_ollama_model",
    "get_llm_timeout", "get_llm_max_retries", "is_parallel_investigation_enabled",
    "ROLE_SOC_ANALYST", "ROLE_TIER1", "ROLE_SOC_MANAGER", "USER_ROLES",
    "HIGH_RISK_ACTION_TYPES", "LOW_MEDIUM_ACTION_TYPES", "DANGEROUS_ACTIONS",
    "PROTECTED_PROCESSES", "SYSTEM_CRITICAL_PROCESSES", "PERMISSION_MATRIX",
    "normalize_role", "extract_action_type_str", "is_dangerous_action",
    "is_protected_process", "is_critical_system_process", "has_permission",
    "can_user_approve_action", "check_action_permission", "get_action_rbac_warning",
    "get_whitelist_guard_warning", "build_rbac_denied_payload", "enforce_hitl_rbac",
    "SeverityLevel", "IncidentStatus", "ActionType", "IncidentPhase", "AttackCategory",
    "RawLogInput", "ParsedEvent", "TriageOutput", "IoCItem", "ThreatIntelEnrichment",
    "ProcessNode", "HighFidelityProcessNode", "RootCauseAnalysis", "ActionScriptBundle",
    "RecommendedAction", "OperationalMetrics", "CIADimension", "ImpactAssessment",
    "DeepRCABreakdown", "VerificationGateItem", "CAPAItem", "IncidentReport", "WazuhAlert",
    "LLMHealthStatus", "LLMCallTelemetry", "IncidentState", "StateTransition",
    "IncidentStateDict", "IncidentStore", "StateGraphOrchestrator", "create_full_soc_pipeline",
    "START", "END", "DecisionType", "HITLDecision", "HITLManager", "HITLSessionStore",
    "detect_prompt_injection", "wrap_untrusted_log", "ensure_utc", "to_vn_time",
    "format_vn_time", "format_duration_vi", "now_utc", "now_vn",
]
