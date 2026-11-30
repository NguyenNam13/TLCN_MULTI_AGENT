# -*- coding: utf-8 -*-
"""Compatibility facade package `src.copilot` re-exporting Copilot engine and LLM provider."""

from src.copilot.engine import (
    ALLOWED_COPILOT_TOOLS,
    COPILOT_TOOLS_SCHEMA,
    MAX_TOOL_ROUNDS,
    RAG_CONTEXT_MAX_CHARS,
    CopilotIntent,
    CopilotResponse,
    SOCCopilotEngine,
)
from src.copilot.llm_provider import HybridLLMProvider

__all__ = [
    "HybridLLMProvider",
    "SOCCopilotEngine",
    "CopilotIntent",
    "CopilotResponse",
    "MAX_TOOL_ROUNDS",
    "RAG_CONTEXT_MAX_CHARS",
    "ALLOWED_COPILOT_TOOLS",
    "COPILOT_TOOLS_SCHEMA",
]
