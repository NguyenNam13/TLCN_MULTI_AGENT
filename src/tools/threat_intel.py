# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting CTI tools and indicator catalogs from `src.modules.wazuh`."""

from src.logic.wazuh_tool_flow import lookup_indicators_batch
from src.modules.wazuh import (
    KNOWN_ATTACK_PATTERNS,
    KNOWN_CLEAN_DOMAINS,
    KNOWN_CLEAN_HASHES,
    KNOWN_CLEAN_IPS,
    KNOWN_CLEAN_URLS,
    KNOWN_MALICIOUS_DOMAINS,
    KNOWN_MALICIOUS_HASHES,
    KNOWN_MALICIOUS_IPS,
    KNOWN_MALICIOUS_URLS,
    ThreatIntelTools,
)

__all__ = [
    "ThreatIntelTools",
    "KNOWN_MALICIOUS_IPS",
    "KNOWN_CLEAN_IPS",
    "KNOWN_MALICIOUS_DOMAINS",
    "KNOWN_CLEAN_DOMAINS",
    "KNOWN_MALICIOUS_URLS",
    "KNOWN_CLEAN_URLS",
    "KNOWN_MALICIOUS_HASHES",
    "KNOWN_CLEAN_HASHES",
    "KNOWN_ATTACK_PATTERNS",
    "lookup_indicators_batch",
]
