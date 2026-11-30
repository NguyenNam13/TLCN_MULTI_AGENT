# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `HybridLLMProvider` and telemetry helpers from `src.lib.llm_router`."""

from src.lib.llm_client import LLMClientConfig, extract_json_str, iter_clean_lines
from src.lib.llm_router import (
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_OMNIROUTER_API_KEY,
    DEFAULT_OMNIROUTER_ENDPOINT,
    DEFAULT_OPENROUTER_ENDPOINT,
    HybridLLMProvider,
    attach_telemetry_to_state,
    begin_telemetry_scope,
    build_deterministic_text,
    compute_retry_delay,
    deterministic_cot_generate,
    end_telemetry_scope,
    estimate_tokens,
    evaluate_health_status,
    is_connection_error,
    post_with_retry,
    probe_ollama,
    probe_omnirouter,
    summarize_telemetry_history,
    telemetry_scope,
)

_extract_json_str = extract_json_str
_iter_clean_lines = iter_clean_lines

__all__ = [
    "DEFAULT_OMNIROUTER_API_KEY",
    "DEFAULT_OPENROUTER_ENDPOINT",
    "DEFAULT_OMNIROUTER_ENDPOINT",
    "DEFAULT_MODEL",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_OLLAMA_MODEL",
    "LLMClientConfig",
    "HybridLLMProvider",
    "begin_telemetry_scope",
    "end_telemetry_scope",
    "telemetry_scope",
    "attach_telemetry_to_state",
    "estimate_tokens",
    "summarize_telemetry_history",
    "deterministic_cot_generate",
    "build_deterministic_text",
    "is_connection_error",
    "compute_retry_delay",
    "post_with_retry",
    "probe_omnirouter",
    "probe_ollama",
    "evaluate_health_status",
    "extract_json_str",
    "_extract_json_str",
    "iter_clean_lines",
    "_iter_clean_lines",
]
