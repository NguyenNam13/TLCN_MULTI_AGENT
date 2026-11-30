# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `src.lib.security_guard`."""

from src.lib.security_guard import (
    EMPTY_UNTRUSTED_VALUES,
    PROMPT_INJECTION_PATTERNS,
    UNTRUSTED_LOG_SECURITY_HEADER,
    VIETNAMESE_INJECTION_PATTERNS,
    _normalize_for_injection_scan,
    detect_prompt_injection,
    inspect_and_wrap_untrusted,
    sanitize_compact_field,
    sanitize_prompt_text,
    scan_incident_state_for_injections,
    wrap_compact_untrusted,
    wrap_untrusted_field,
    wrap_untrusted_log,
    wrap_untrusted_with_flags,
)

__all__ = [
    "UNTRUSTED_LOG_SECURITY_HEADER",
    "EMPTY_UNTRUSTED_VALUES",
    "PROMPT_INJECTION_PATTERNS",
    "VIETNAMESE_INJECTION_PATTERNS",
    "_normalize_for_injection_scan",
    "detect_prompt_injection",
    "sanitize_prompt_text",
    "wrap_untrusted_log",
    "inspect_and_wrap_untrusted",
    "sanitize_compact_field",
    "wrap_compact_untrusted",
    "wrap_untrusted_with_flags",
    "wrap_untrusted_field",
    "scan_incident_state_for_injections",
]
