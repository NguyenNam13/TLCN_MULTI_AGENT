"""HITL & RBAC presentation helpers for safety warnings and permission denials."""

from design.modules.hitl.hitl_manager import (
    format_hitl_transition_message,
    format_rbac_denied_payload,
    format_rollback_summary,
    format_safety_guard_warning,
    get_action_rbac_warning,
    get_whitelist_guard_warning,
)

__all__ = [
    "format_hitl_transition_message",
    "format_rbac_denied_payload",
    "format_rollback_summary",
    "format_safety_guard_warning",
    "get_action_rbac_warning",
    "get_whitelist_guard_warning",
]
