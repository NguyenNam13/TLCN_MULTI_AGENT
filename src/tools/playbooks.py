# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting SOAR playbooks from `src.modules.wazuh.playbooks`."""

from src.logic.wazuh_tool_flow import get_playbook_actions_for_category
from src.modules.wazuh.playbooks import (
    CRITICAL_SYSTEM_PROCESSES,
    PROTECTED_PROCESSES,
    ResponsePlaybooks,
    create_bundle,
    is_critical_system_process,
)

__all__ = [
    "CRITICAL_SYSTEM_PROCESSES",
    "PROTECTED_PROCESSES",
    "ResponsePlaybooks",
    "create_bundle",
    "is_critical_system_process",
    "get_playbook_actions_for_category",
]
