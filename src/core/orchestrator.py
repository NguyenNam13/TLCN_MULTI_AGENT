# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `src.logic.soc_pipeline_flow` and pipeline helper aliases."""

from src.lib.pipeline_utils import (
    build_default_llm_provider as _build_default_llm_provider,
    build_default_rag_kb as _build_default_rag_kb,
    compute_event_signature as _compute_event_signature,
    compute_raw_log_key as _compute_raw_log_key,
    filter_supported_kwargs as _filter_supported_kwargs,
    instantiate_agent_safe as _instantiate_agent_safe,
)
from src.logic.soc_pipeline_flow import (
    ALLOWED_MSGPACK_MODULES,
    END,
    HAS_LANGGRAPH,
    LG_END,
    LG_START,
    START,
    JsonPlusSerializer,
    LangGraphStateGraph,
    MemorySaver,
    StateGraphOrchestrator,
    create_full_soc_pipeline,
    create_soc_pipeline,
    execute_until_interrupt,
    resume_from_interrupt,
    run_pipeline,
    to_mermaid,
)

_ALLOWED_MSGPACK_MODULES = ALLOWED_MSGPACK_MODULES

__all__ = [
    "START",
    "END",
    "HAS_LANGGRAPH",
    "LG_START",
    "LG_END",
    "LangGraphStateGraph",
    "MemorySaver",
    "JsonPlusSerializer",
    "ALLOWED_MSGPACK_MODULES",
    "_ALLOWED_MSGPACK_MODULES",
    "StateGraphOrchestrator",
    "create_full_soc_pipeline",
    "create_soc_pipeline",
    "run_pipeline",
    "execute_until_interrupt",
    "resume_from_interrupt",
    "to_mermaid",
]
