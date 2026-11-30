# -*- coding: utf-8 -*-
"""Tầng 2 Threat Intel modules: trích xuất & tra cứu IoC, ánh xạ MITRE/RAG và CTI LLM."""

from .cti_llm_analyzer import (
    analyze_cti_with_llm,
    build_cti_enrichment_summary,
    build_cti_llm_prompt,
    format_cti_transition_message,
)
from .ioc_extractor_and_lookup import (
    DOMAIN_REGEX,
    HEX_MD5_REGEX,
    HEX_SHA256_REGEX,
    URL_REGEX,
    compute_threat_score,
    extract_iocs,
    is_private_ip,
    lookup_iocs_parallel,
    resolve_threat_intel_tools,
)
from .mitre_behavioral_rag_mapper import (
    extract_concise_behavior_parts,
    is_trivial_benign_event,
    map_deterministic_and_rag_mitre,
    match_behavioral_mitre_ids,
    rag_hit_matches_query,
)

__all__ = [
    "URL_REGEX",
    "DOMAIN_REGEX",
    "HEX_MD5_REGEX",
    "HEX_SHA256_REGEX",
    "resolve_threat_intel_tools",
    "is_private_ip",
    "extract_iocs",
    "lookup_iocs_parallel",
    "compute_threat_score",
    "is_trivial_benign_event",
    "match_behavioral_mitre_ids",
    "rag_hit_matches_query",
    "extract_concise_behavior_parts",
    "map_deterministic_and_rag_mitre",
    "build_cti_llm_prompt",
    "analyze_cti_with_llm",
    "build_cti_enrichment_summary",
    "format_cti_transition_message",
]
