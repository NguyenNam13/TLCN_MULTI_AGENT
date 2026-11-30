# -*- coding: utf-8 -*-
"""Compatibility shim for `uvicorn src.api.webhook_server:app` and webhook services."""

from src.logic.webhook_flow import (
    DEFAULT_SECRET,
    WebhookService,
    app,
    compute_hmac_sha256,
    create_app,
    get_app,
    main,
    verify_auth,
)
from src.modules.webhook.webhook_auth import (
    check_rule_level_gate,
    extract_alert_metadata,
    extract_auth_credentials,
    is_ip_allowed,
    parse_and_validate_alert_payload,
    resolve_webhook_secret,
)

__all__ = [
    "DEFAULT_SECRET",
    "compute_hmac_sha256",
    "verify_auth",
    "resolve_webhook_secret",
    "is_ip_allowed",
    "extract_auth_credentials",
    "parse_and_validate_alert_payload",
    "extract_alert_metadata",
    "check_rule_level_gate",
    "WebhookService",
    "create_app",
    "get_app",
    "app",
    "main",
]

if __name__ == "__main__":
    main()
