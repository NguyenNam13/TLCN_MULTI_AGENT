# -*- coding: utf-8 -*-
"""Gói định tuyến LLM đa tầng, Circuit Breaker, Telemetry Scope và Deterministic CoT."""

from src.lib.llm_client import (
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_OMNIROUTER_API_KEY,
    DEFAULT_OMNIROUTER_ENDPOINT,
    DEFAULT_OPENROUTER_ENDPOINT,
)

from .deterministic_engine import build_deterministic_text, deterministic_cot_generate
from .hybrid_provider import HybridLLMProvider
from .resilience_and_health import (
    QuotaExhaustedError,
    clear_key_model_cooldowns,
    compute_retry_delay,
    evaluate_health_status,
    is_connection_error,
    is_daily_quota_exhausted,
    is_key_model_on_cooldown,
    is_rate_limit_or_overload_error,
    mark_key_model_cooldown,
    post_with_retry,
    probe_ollama,
    probe_omnirouter,
)
from .telemetry_scope import (
    attach_telemetry_to_state,
    begin_telemetry_scope,
    end_telemetry_scope,
    estimate_tokens,
    summarize_telemetry_history,
    telemetry_scope,
)

__all__ = [
    "HybridLLMProvider",
    "begin_telemetry_scope",
    "end_telemetry_scope",
    "telemetry_scope",
    "attach_telemetry_to_state",
    "estimate_tokens",
    "summarize_telemetry_history",
    "deterministic_cot_generate",
    "build_deterministic_text",
    "QuotaExhaustedError",
    "clear_key_model_cooldowns",
    "is_connection_error",
    "is_daily_quota_exhausted",
    "is_key_model_on_cooldown",
    "is_rate_limit_or_overload_error",
    "mark_key_model_cooldown",
    "compute_retry_delay",
    "post_with_retry",
    "probe_omnirouter",
    "probe_ollama",
    "evaluate_health_status",
    "DEFAULT_OMNIROUTER_API_KEY",
    "DEFAULT_OPENROUTER_ENDPOINT",
    "DEFAULT_OMNIROUTER_ENDPOINT",
    "DEFAULT_MODEL",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_OLLAMA_MODEL",
]
