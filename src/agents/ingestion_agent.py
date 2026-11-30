# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `IngestionAgent` and ingestion helpers."""

from src.lib.prompts import INGESTION_AGENT_SYSTEM_PROMPT
from src.logic.ingestion_flow import IngestionAgent
from src.modules.ingestion import (
    append_event_idempotent,
    build_initial_incident_state,
    decode_base64_command,
    dedup_existing_state_events_and_iocs,
    deduplicate_preliminary_iocs,
    dispatch_raw_log_parser,
    enrich_event_command_and_iocs,
    extract_preliminary_iocs,
    load_alerts_via_streamer,
    needs_llm_fallback,
    parse_alert_to_event,
    parse_unstructured_with_llm,
    parse_wazuh_alert_item,
    parse_zeek_log_item,
    process_ingestion_state,
)

__all__ = [
    "INGESTION_AGENT_SYSTEM_PROMPT",
    "IngestionAgent",
    "decode_base64_command",
    "extract_preliminary_iocs",
    "deduplicate_preliminary_iocs",
    "enrich_event_command_and_iocs",
    "needs_llm_fallback",
    "parse_unstructured_with_llm",
    "load_alerts_via_streamer",
    "parse_alert_to_event",
    "parse_wazuh_alert_item",
    "parse_zeek_log_item",
    "append_event_idempotent",
    "build_initial_incident_state",
    "dispatch_raw_log_parser",
    "dedup_existing_state_events_and_iocs",
    "process_ingestion_state",
]
