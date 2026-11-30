# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `SOCEmailNotifier` from `src.modules.notifications.email_notifier`."""

from src.modules.notifications.email_notifier import (
    DEFAULT_SENDER_FALLBACK_EMAIL,
    DEFAULT_SOC_RECIPIENT,
    SOCEmailNotifier,
    build_html_summary,
)

__all__ = [
    "DEFAULT_SOC_RECIPIENT",
    "DEFAULT_SENDER_FALLBACK_EMAIL",
    "SOCEmailNotifier",
    "build_html_summary",
]
