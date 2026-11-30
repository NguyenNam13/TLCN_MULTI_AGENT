"""Copilot HITL executor cards and conversation framing templates."""

from design.modules.copilot.conversation_loop import (
    COPILOT_BASE_SYSTEM_PROMPT,
    append_local_findings_to_reply,
    format_deterministic_fallback_prompt,
    format_deterministic_tool_finding,
    format_rag_reference_block,
    render_security_guard_alert,
)
from design.modules.copilot.hitl_executor import (
    format_approve_all_result,
    format_approve_single_result,
    format_copilot_rbac_denied,
    format_missing_action_id_warning,
    format_multiple_pending_prompt,
    format_no_pending_actions_message,
    format_reject_all_result,
    format_reject_single_result,
    format_rollback_all_result,
    format_rollback_single_result,
    format_whitelist_guard_denied,
)

__all__ = [
    "COPILOT_BASE_SYSTEM_PROMPT",
    "append_local_findings_to_reply",
    "format_approve_all_result",
    "format_approve_single_result",
    "format_copilot_rbac_denied",
    "format_deterministic_fallback_prompt",
    "format_deterministic_tool_finding",
    "format_missing_action_id_warning",
    "format_multiple_pending_prompt",
    "format_no_pending_actions_message",
    "format_rag_reference_block",
    "format_reject_all_result",
    "format_reject_single_result",
    "format_rollback_all_result",
    "format_rollback_single_result",
    "format_whitelist_guard_denied",
    "render_security_guard_alert",
]
