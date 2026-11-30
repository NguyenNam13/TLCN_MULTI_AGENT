"""Wazuh NIST SP 800-61 playbook text and bundle instruction templates."""

from design.modules.wazuh.playbooks import (
    BUNDLE_TEMPLATES,
    PLAYBOOK_TEMPLATES,
    format_bundle_texts,
    format_playbook_action_description,
)

__all__ = [
    "BUNDLE_TEMPLATES",
    "PLAYBOOK_TEMPLATES",
    "format_bundle_texts",
    "format_playbook_action_description",
]
