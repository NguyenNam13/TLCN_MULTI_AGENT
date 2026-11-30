# -*- coding: utf-8 -*-
"""Compatibility facade package `src.api` re-exporting webhook server APIs."""

from src.api.webhook_server import DEFAULT_SECRET, WebhookService, app, create_app, get_app, main

__all__ = [
    "DEFAULT_SECRET",
    "WebhookService",
    "create_app",
    "get_app",
    "app",
    "main",
]
