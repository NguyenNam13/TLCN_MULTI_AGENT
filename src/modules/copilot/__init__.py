# -*- coding: utf-8 -*-
"""
src/modules/copilot/__init__.py
Layer 2 exports for the SOC AI Copilot engine modules.
"""

from src.modules.copilot.conversation_loop import (
    MAX_TOOL_ROUNDS,
    build_base_system_prompt,
    build_messages,
    build_security_alert_response,
    call_provider_generate,
    deterministic_tool_fallback,
    run_tool_calling_loop,
)
from src.modules.copilot.hitl_executor import (
    build_protected_process_denial,
    execute_hitl_intent,
    handle_approve_intent,
    handle_reject_intent,
    handle_rollback_intent,
    is_action_protected_process,
)
from src.modules.copilot.intent_and_context import (
    RAG_CONTEXT_MAX_CHARS,
    CopilotIntent,
    CopilotResponse,
    classify_intent,
    extract_action_id,
    is_inquiry_question,
    retrieve_copilot_rag_context,
    serialize_incident_context,
)
from src.modules.copilot.tool_handlers import (
    ALLOWED_COPILOT_TOOLS,
    COPILOT_TOOLS_SCHEMA,
    execute_tool_call,
    infer_ioc_type,
    parse_tool_arguments,
    tool_deobfuscate_command,
    tool_hitl_action_proposal,
    tool_lookup_ioc,
    tool_query_rag_mitre,
)

__all__ = [
    "MAX_TOOL_ROUNDS",
    "RAG_CONTEXT_MAX_CHARS",
    "ALLOWED_COPILOT_TOOLS",
    "COPILOT_TOOLS_SCHEMA",
    "CopilotIntent",
    "CopilotResponse",
    "serialize_incident_context",
    "is_inquiry_question",
    "classify_intent",
    "extract_action_id",
    "retrieve_copilot_rag_context",
    "is_action_protected_process",
    "build_protected_process_denial",
    "handle_approve_intent",
    "handle_reject_intent",
    "handle_rollback_intent",
    "execute_hitl_intent",
    "infer_ioc_type",
    "tool_lookup_ioc",
    "tool_query_rag_mitre",
    "tool_deobfuscate_command",
    "tool_hitl_action_proposal",
    "parse_tool_arguments",
    "execute_tool_call",
    "build_base_system_prompt",
    "build_security_alert_response",
    "build_messages",
    "call_provider_generate",
    "deterministic_tool_fallback",
    "run_tool_calling_loop",
]
