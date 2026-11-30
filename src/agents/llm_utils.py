# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting structured LLM invocation helpers from `src.lib.llm_client`."""

from src.lib.llm_client.structured_caller import (
    extract_call_telemetry,
    extract_json_str,
    generate_structured_output,
    invoke_structured_llm,
    is_live_llm_provider,
    parse_llm_json_to_model,
    resolve_llm_provider,
    supported_kwargs,
)

_supported_kwargs = supported_kwargs
_extract_call_telemetry = extract_call_telemetry
_resolve_llm_provider = resolve_llm_provider
_is_live_llm_provider = is_live_llm_provider

__all__ = [
    "invoke_structured_llm",
    "extract_json_str",
    "parse_llm_json_to_model",
    "extract_call_telemetry",
    "resolve_llm_provider",
    "is_live_llm_provider",
    "generate_structured_output",
    "supported_kwargs",
]
