"""Email HTML and plain-text notification templates."""

from design.modules.notifications.email_notifier import (
    build_html_summary,
    build_plain_text_summary,
    describe_action_status_label,
    get_severity_palette,
)

__all__ = [
    "build_html_summary",
    "build_plain_text_summary",
    "describe_action_status_label",
    "get_severity_palette",
]
