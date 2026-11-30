"""Response action builder and RAG strategy presentation templates."""

from design.modules.response.action_builder import (
    GENERIC_PROC_DESCRIPTIONS,
    format_action_description,
    format_customized_description,
    format_feedback_kill_description,
    format_response_strategy_prompt,
    format_response_transition_message,
    format_user_containment_description,
)
from design.modules.response.rag_strategy import (
    DEFAULT_FALLBACK_RAG_GUIDANCE,
    FALLBACK_RAG_GUIDANCE_TEMPLATE,
    GUIDANCE_PREFIX_TAGS,
    LEGACY_GUIDANCE_TAGS,
    append_guidance_tag,
    format_fallback_rag_guidance,
)

__all__ = [
    "DEFAULT_FALLBACK_RAG_GUIDANCE",
    "FALLBACK_RAG_GUIDANCE_TEMPLATE",
    "GENERIC_PROC_DESCRIPTIONS",
    "GUIDANCE_PREFIX_TAGS",
    "LEGACY_GUIDANCE_TAGS",
    "append_guidance_tag",
    "format_action_description",
    "format_customized_description",
    "format_fallback_rag_guidance",
    "format_feedback_kill_description",
    "format_response_strategy_prompt",
    "format_response_transition_message",
    "format_user_containment_description",
]
