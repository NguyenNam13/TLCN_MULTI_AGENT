# -*- coding: utf-8 -*-
"""
src/logic/wazuh_tool_flow.py
Tier 1 Wazuh SIEM, CTI lookup, and SOAR playbook orchestration facade over `src.modules.wazuh`.
"""

from typing import Any, Dict, List, Optional, Sequence

from src.lib import config as soc_config
from src.lib.schemas import IoCItem, ParsedEvent, RecommendedAction, WazuhAlert
from src.modules.wazuh import (
    CRITICAL_SYSTEM_PROCESSES,
    KNOWN_ATTACK_PATTERNS,
    KNOWN_CLEAN_DOMAINS,
    KNOWN_CLEAN_HASHES,
    KNOWN_CLEAN_IPS,
    KNOWN_CLEAN_URLS,
    KNOWN_MALICIOUS_DOMAINS,
    KNOWN_MALICIOUS_HASHES,
    KNOWN_MALICIOUS_IPS,
    KNOWN_MALICIOUS_URLS,
    PROTECTED_PROCESSES,
    ResponsePlaybooks,
    ThreatIntelTools,
    WazuhAlertStreamer,
    WazuhClientTool,
    create_bundle,
    is_critical_system_process,
)


def load_and_parse_wazuh_alerts(
    source: Any,
    *,
    min_level: Optional[int] = None,
    max_level: Optional[int] = None,
    groups: Optional[List[str]] = None,
    max_alerts: Optional[int] = None,
) -> List[ParsedEvent]:
    """Stream Wazuh alerts from a file or collection and convert them into `ParsedEvent` items."""
    soc_config.load_project_env()
    streamer = WazuhAlertStreamer(
        source=source,
        min_level=min_level,
        max_level=max_level,
        groups=groups,
    )
    alerts = streamer.get_all_alerts()
    if max_alerts is not None and max_alerts > 0:
        alerts = alerts[:max_alerts]

    parsed: List[ParsedEvent] = []
    for item in alerts:
        alert_obj = item if isinstance(item, WazuhAlert) else WazuhClientTool.parse_alert_dict(item)
        parsed.append(WazuhClientTool.convert_to_parsed_event(alert_obj))
    return parsed


def lookup_indicators_batch(
    *,
    ips: Optional[Sequence[str]] = None,
    domains: Optional[Sequence[str]] = None,
    urls: Optional[Sequence[str]] = None,
    hashes: Optional[Sequence[str]] = None,
) -> List[IoCItem]:
    """Perform batch threat intelligence reputation lookups across IP/domain/URL/hash indicators."""
    soc_config.load_project_env()
    results: List[IoCItem] = []
    for ip_val in ips or ():
        results.append(ThreatIntelTools.lookup_ip(str(ip_val)))
    for dom_val in domains or ():
        results.append(ThreatIntelTools.lookup_domain(str(dom_val)))
    for url_val in urls or ():
        results.append(ThreatIntelTools.lookup_url(str(url_val)))
    for hash_val in hashes or ():
        results.append(ThreatIntelTools.lookup_hash(str(hash_val)))
    return results


def get_playbook_actions_for_category(
    category: str,
    **kwargs: Any,
) -> List[RecommendedAction]:
    """Resolve standardized SOAR playbook actions for a given attack category."""
    return ResponsePlaybooks.get_playbook_for_category(category, **kwargs)


__all__ = [
    "CRITICAL_SYSTEM_PROCESSES",
    "PROTECTED_PROCESSES",
    "KNOWN_MALICIOUS_IPS",
    "KNOWN_CLEAN_IPS",
    "KNOWN_MALICIOUS_DOMAINS",
    "KNOWN_CLEAN_DOMAINS",
    "KNOWN_MALICIOUS_URLS",
    "KNOWN_CLEAN_URLS",
    "KNOWN_MALICIOUS_HASHES",
    "KNOWN_CLEAN_HASHES",
    "KNOWN_ATTACK_PATTERNS",
    "WazuhClientTool",
    "WazuhAlertStreamer",
    "ResponsePlaybooks",
    "ThreatIntelTools",
    "create_bundle",
    "is_critical_system_process",
    "load_and_parse_wazuh_alerts",
    "lookup_indicators_batch",
    "get_playbook_actions_for_category",
]
