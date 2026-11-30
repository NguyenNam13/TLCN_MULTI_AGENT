# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `ThreatIntelAgent` and CTI/MITRE helpers."""

from src.lib.prompts import THREAT_INTEL_AGENT_SYSTEM_PROMPT
from src.logic.threat_intel_flow import ThreatIntelAgent
from src.modules.threat_intel import (
    DOMAIN_REGEX,
    HEX_MD5_REGEX,
    HEX_SHA256_REGEX,
    URL_REGEX,
    analyze_cti_with_llm,
    build_cti_enrichment_summary,
    compute_threat_score,
    extract_iocs,
    format_cti_transition_message,
    is_private_ip,
    lookup_iocs_parallel,
    map_deterministic_and_rag_mitre,
    match_behavioral_mitre_ids,
)

__all__ = [
    "THREAT_INTEL_AGENT_SYSTEM_PROMPT",
    "ThreatIntelAgent",
    "URL_REGEX",
    "DOMAIN_REGEX",
    "HEX_MD5_REGEX",
    "HEX_SHA256_REGEX",
    "is_private_ip",
    "extract_iocs",
    "lookup_iocs_parallel",
    "compute_threat_score",
    "match_behavioral_mitre_ids",
    "map_deterministic_and_rag_mitre",
    "analyze_cti_with_llm",
    "build_cti_enrichment_summary",
    "format_cti_transition_message",
]
