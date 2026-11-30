# -*- coding: utf-8 -*-
"""
src/modules/webhook/__init__.py
Public Layer 2 exports for Wazuh Webhook authentication and Starlette ASGI receiver.
"""

from src.modules.webhook.webhook_app import (
    DEFAULT_SECRET,
    WebhookService,
    app,
    create_app,
    get_app,
    main,
)
from src.modules.webhook.webhook_auth import (
    check_rule_level_gate,
    compute_hmac_sha256,
    extract_alert_metadata,
    extract_auth_credentials,
    is_ip_allowed,
    parse_and_validate_alert_payload,
    resolve_webhook_secret,
    verify_auth,
)

__all__ = [
    "DEFAULT_SECRET",
    "WebhookService",
    "create_app",
    "get_app",
    "app",
    "main",
    "compute_hmac_sha256",
    "resolve_webhook_secret",
    "is_ip_allowed",
    "extract_auth_credentials",
    "verify_auth",
    "parse_and_validate_alert_payload",
    "extract_alert_metadata",
    "check_rule_level_gate",
]
