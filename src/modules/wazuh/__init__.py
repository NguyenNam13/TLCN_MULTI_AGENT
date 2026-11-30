# -*- coding: utf-8 -*-
"""Wazuh SIEM integration, alert streaming, NIST SP 800-61 playbooks, and CTI tools."""

from src.modules.wazuh.client import WazuhClientTool
from src.modules.wazuh.playbooks import (
    CRITICAL_SYSTEM_PROCESSES,
    PROTECTED_PROCESSES,
    ResponsePlaybooks,
    create_bundle,
    is_critical_system_process,
)
from src.modules.wazuh.streamer import WazuhAlertStreamer
from src.modules.wazuh.threat_intel_catalog import (
    KNOWN_ATTACK_PATTERNS,
    KNOWN_CLEAN_DOMAINS,
    KNOWN_CLEAN_HASHES,
    KNOWN_CLEAN_IPS,
    KNOWN_CLEAN_URLS,
    KNOWN_MALICIOUS_DOMAINS,
    KNOWN_MALICIOUS_HASHES,
    KNOWN_MALICIOUS_IPS,
    KNOWN_MALICIOUS_URLS,
)
from src.modules.wazuh.threat_intel_client import ThreatIntelTools

__all__ = [
    "WazuhClientTool",
    "WazuhAlertStreamer",
    "ResponsePlaybooks",
    "CRITICAL_SYSTEM_PROCESSES",
    "PROTECTED_PROCESSES",
    "is_critical_system_process",
    "create_bundle",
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
]
