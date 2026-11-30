# -*- coding: utf-8 -*-
"""Multi-source log parsing, streaming ingestion, and idempotent IncidentState normalization."""

from __future__ import annotations

import importlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from src.lib.log_parsers import (
    LogParserTool,
    convert_wazuh_alert_to_parsed_event,
    parse_wazuh_alert_dict,
)
from src.lib.network_utils import deduplicate_ioc_items, deduplicate_preliminary_iocs
from src.lib.pipeline_utils import compute_event_signature, compute_raw_log_key
from src.lib.schemas import IncidentStatus, ParsedEvent, RawLogInput, WazuhAlert
from src.lib.state import IncidentState

from .enrichment_and_llm_fallback import (
    enrich_event_command_and_iocs,
    needs_llm_fallback,
    parse_unstructured_with_llm,
)

logger = logging.getLogger("DataIngestionAgent")


class _DefaultWazuhClientAdapter:
    """Fallback adapter backed by `src.lib.log_parsers` when `src.modules.wazuh.client` is unavailable."""

    @staticmethod
    def parse_alert_dict(data: Dict[str, Any]) -> WazuhAlert:
        return parse_wazuh_alert_dict(data)

    @staticmethod
    def convert_to_parsed_event(alert: WazuhAlert) -> ParsedEvent:
        return convert_wazuh_alert_to_parsed_event(alert)


def _resolve_wazuh_client(wazuh_client: Optional[Any] = None) -> Any:
    """Resolve `WazuhClientTool` via injection or lazy lookup, falling back to `src.lib.log_parsers`."""
    if wazuh_client is not None:
        return wazuh_client
    try:
        mod = importlib.import_module("src.modules.wazuh.client")
        cls = getattr(mod, "WazuhClientTool", None)
        if cls is not None:
            return cls
    except Exception:
        pass
    return _DefaultWazuhClientAdapter


def _load_alerts_fallback(
    input_data: Union[str, List[Any]],
    *,
    min_level: Optional[int] = None,
    groups: Optional[List[str]] = None,
    wazuh_client: Optional[Any] = None,
) -> List[WazuhAlert]:
    """Read JSON/NDJSON file or list into filtered `WazuhAlert` items without external streamer."""
    client = _resolve_wazuh_client(wazuh_client)
    raw_items: List[Any] = []
    if isinstance(input_data, str):
        if not os.path.exists(input_data):
            raise FileNotFoundError(f"Tệp cảnh báo không tồn tại: {input_data}")
        with open(input_data, "r", encoding="utf-8") as fh:
            content = fh.read().strip()
        if content.startswith("["):
            loaded = json.loads(content)
            if isinstance(loaded, list):
                raw_items = loaded
        else:
            for line in content.splitlines():
                line_s = line.strip()
                if not line_s:
                    continue
                try:
                    raw_items.append(json.loads(line_s))
                except json.JSONDecodeError:
                    continue
    else:
        raw_items = list(input_data)

    target_groups = {g.lower() for g in groups} if groups else None
    alerts: List[WazuhAlert] = []
    for item in raw_items:
        if isinstance(item, WazuhAlert):
            alert = item
        elif isinstance(item, dict):
            alert = client.parse_alert_dict(item)
        else:
            continue
        if min_level is not None and alert.rule.level < min_level:
            continue
        if target_groups is not None:
            alert_groups = {g.lower() for g in (alert.rule.groups or [])}
            if not any(g in alert_groups for g in target_groups):
                continue
        alerts.append(alert)
    return alerts


def load_alerts_via_streamer(
    input_data: Union[str, WazuhAlert, Dict[str, Any], List[Any], Tuple[Any, ...]],
    *,
    min_level: Optional[int] = None,
    groups: Optional[List[str]] = None,
    streamer_cls: Optional[Any] = None,
    wazuh_client: Optional[Any] = None,
) -> List[Any]:
    """Load and filter alerts from file path, sequence, or single alert via `WazuhAlertStreamer`."""
    if not isinstance(input_data, (str, list, tuple)):
        return [input_data]

    resolved_streamer = streamer_cls
    if resolved_streamer is None:
        try:
            mod = importlib.import_module("src.modules.wazuh.streamer")
            resolved_streamer = getattr(mod, "WazuhAlertStreamer", None)
        except Exception:
            resolved_streamer = None

    if resolved_streamer is not None:
        if isinstance(input_data, str):
            streamer = resolved_streamer.from_file(input_data, min_level=min_level, groups=groups)
        else:
            streamer = resolved_streamer.from_list(list(input_data), min_level=min_level, groups=groups)
        return streamer.get_all_alerts()

    return _load_alerts_fallback(
        list(input_data) if isinstance(input_data, tuple) else input_data,
        min_level=min_level,
        groups=groups,
        wazuh_client=wazuh_client,
    )


def parse_alert_to_event(
    alert_input: Union[WazuhAlert, Dict[str, Any]],
    *,
    wazuh_client: Optional[Any] = None,
) -> ParsedEvent:
    """Convert a `WazuhAlert` or raw Wazuh dict into an enriched `ParsedEvent`."""
    client = _resolve_wazuh_client(wazuh_client)
    if isinstance(alert_input, dict):
        alert = client.parse_alert_dict(alert_input)
    elif isinstance(alert_input, WazuhAlert):
        alert = alert_input
    else:
        raise TypeError(f"Kiểu dữ liệu alert không được hỗ trợ: {type(alert_input)}")

    event = client.convert_to_parsed_event(alert)
    return enrich_event_command_and_iocs(event)


def append_event_idempotent(
    state: IncidentState,
    parsed_evt: ParsedEvent,
    raw_key: Optional[str] = None,
) -> bool:
    """Append `parsed_evt` to `state.parsed_events` if its raw key and signature are unseen."""
    ingested_keys = state.workflow_telemetry.setdefault("ingested_raw_keys", [])
    if raw_key and raw_key in ingested_keys:
        return False

    existing_sigs = {compute_event_signature(e) for e in state.parsed_events}
    evt_sig = compute_event_signature(parsed_evt)
    added = False
    if evt_sig not in existing_sigs:
        state.parsed_events.append(parsed_evt)
        added = True
    if raw_key and raw_key not in ingested_keys:
        ingested_keys.append(raw_key)
    return added


def parse_wazuh_alert_item(
    alert_input: Union[WazuhAlert, Dict[str, Any], str],
    state: Optional[IncidentState] = None,
    *,
    wazuh_client: Optional[Any] = None,
) -> ParsedEvent:
    """Parse one Wazuh alert (JSON string, dict, or `WazuhAlert`) and optionally append to state."""
    if isinstance(alert_input, str):
        raw_key = compute_raw_log_key("wazuh", alert_input)
        try:
            payload_data = json.loads(alert_input)
            parsed_evt = parse_alert_to_event(payload_data, wazuh_client=wazuh_client)
        except Exception:
            parsed_evt = enrich_event_command_and_iocs(LogParserTool.parse_wazuh_alert(alert_input))
    else:
        payload_str = (
            alert_input.model_dump_json()
            if isinstance(alert_input, WazuhAlert)
            else json.dumps(alert_input, ensure_ascii=False)
        )
        raw_key = compute_raw_log_key("WazuhSIEM", payload_str)
        parsed_evt = parse_alert_to_event(alert_input, wazuh_client=wazuh_client)

    if state is not None:
        append_event_idempotent(state, parsed_evt, raw_key=raw_key)
    return parsed_evt


def parse_zeek_log_item(
    log_input: Union[Dict[str, Any], str],
    state: Optional[IncidentState] = None,
) -> ParsedEvent:
    """Parse one Zeek conn.log record preserving `zeek_ts` and optionally append idempotently."""
    parsed_evt = LogParserTool.parse_zeek_conn(log_input)
    try:
        payload_obj = json.loads(log_input) if isinstance(log_input, str) else log_input
        if isinstance(payload_obj, dict) and payload_obj.get("ts") is not None:
            parsed_evt.raw_attributes["zeek_ts"] = str(payload_obj.get("ts"))
    except Exception:
        pass
    enrich_event_command_and_iocs(parsed_evt)
    if state is not None:
        raw_key = compute_raw_log_key("zeek", log_input)
        append_event_idempotent(state, parsed_evt, raw_key=raw_key)
    return parsed_evt


def build_initial_incident_state(
    alerts: Union[WazuhAlert, List[WazuhAlert], Dict[str, Any], List[Dict[str, Any]]],
    incident_id: Optional[str] = None,
    *,
    wazuh_client: Optional[Any] = None,
) -> IncidentState:
    """Build a deduplicated `IncidentState(status=NEW)` from one or more Wazuh alerts."""
    alert_list: List[Union[WazuhAlert, Dict[str, Any]]] = (
        list(alerts) if isinstance(alerts, (list, tuple)) else [alerts]
    )

    now = datetime.now(timezone.utc)
    resolved_id = incident_id or f"INC-WAZUH-{int(now.timestamp())}-{uuid.uuid4().hex[:6].upper()}"

    parsed_events: List[ParsedEvent] = []
    raw_logs: List[RawLogInput] = []
    seen_raw_keys: Set[str] = set()
    seen_event_sigs: Set[Tuple[Any, ...]] = set()
    ingested_raw_keys: List[str] = []

    for raw_alert in alert_list:
        if isinstance(raw_alert, WazuhAlert):
            payload_str = raw_alert.model_dump_json()
        elif isinstance(raw_alert, dict):
            payload_str = json.dumps(raw_alert, ensure_ascii=False)
        else:
            payload_str = str(raw_alert)

        raw_key = compute_raw_log_key("WazuhSIEM", payload_str)
        if raw_key in seen_raw_keys:
            continue

        parsed_evt = parse_alert_to_event(raw_alert, wazuh_client=wazuh_client)
        evt_sig = compute_event_signature(parsed_evt)
        seen_raw_keys.add(raw_key)
        ingested_raw_keys.append(raw_key)

        if evt_sig in seen_event_sigs:
            continue
        seen_event_sigs.add(evt_sig)

        parsed_events.append(parsed_evt)
        raw_logs.append(
            RawLogInput(
                log_source="WazuhSIEM",
                raw_payload=payload_str,
                collected_at=now,
            )
        )

    state = IncidentState(
        incident_id=resolved_id,
        status=IncidentStatus.NEW,
        created_at=now,
        updated_at=now,
        raw_logs=raw_logs,
        parsed_events=parsed_events,
    )
    state.workflow_telemetry["ingested_raw_keys"] = ingested_raw_keys
    return state


def dispatch_raw_log_parser(
    source: str,
    payload: Any,
    *,
    wazuh_client: Optional[Any] = None,
) -> Tuple[ParsedEvent, bool, bool]:
    """Dispatch a raw log payload to its source-specific parser (`(event, already_enriched, used_generic)`)."""
    src = (source or "").lower()
    parsed_evt: Optional[ParsedEvent] = None
    already_enriched = False
    used_generic_or_error = False

    try:
        if "wazuh" in src:
            if isinstance(payload, str):
                try:
                    payload_data = json.loads(payload)
                    parsed_evt = parse_alert_to_event(payload_data, wazuh_client=wazuh_client)
                    already_enriched = True
                except Exception:
                    parsed_evt = LogParserTool.parse_wazuh_alert(payload)
            else:
                parsed_evt = parse_alert_to_event(payload, wazuh_client=wazuh_client)
                already_enriched = True
        elif "sysmon" in src:
            parsed_evt = LogParserTool.parse_sysmon(payload)
        elif "zeek" in src:
            parsed_evt = parse_zeek_log_item(payload)
            already_enriched = True
        elif "suricata" in src or "nids" in src or "ids" in src:
            parsed_evt = LogParserTool.parse_suricata_alert(payload)
        elif "linux" in src or "syslog" in src or "ssh" in src or "auditd" in src:
            parsed_evt = LogParserTool.parse_linux_syslog(payload)
        elif "web" in src or "apache" in src or "nginx" in src or "http" in src:
            parsed_evt = LogParserTool.parse_web_log(payload)
        elif "evtx" in src or "windows" in src:
            parsed_evt = LogParserTool.parse_windows_evtx(payload)
        else:
            used_generic_or_error = True
            parsed_evt = LogParserTool.parse_generic_wazuh(payload)
    except Exception as ex:
        logger.warning(f"[DataIngestionAgent] Lỗi khi bóc tách log từ nguồn '{src}': {ex}")
        used_generic_or_error = True
        try:
            parsed_evt = LogParserTool.parse_generic_wazuh(payload)
        except Exception as inner_ex:
            parsed_evt = ParsedEvent(
                event_id=f"UNKNOWN-{uuid.uuid4().hex[:6]}",
                timestamp=datetime.now(timezone.utc),
                source_type=src or "Unknown",
                command_line=str(payload)[:200],
                raw_attributes={"error": str(inner_ex), "raw_payload": str(payload)[:200]},
            )

    if parsed_evt is None:
        used_generic_or_error = True
        parsed_evt = LogParserTool.parse_generic_wazuh(payload)

    return parsed_evt, already_enriched, used_generic_or_error


def dedup_existing_state_events_and_iocs(state: IncidentState) -> Set[Tuple[Any, ...]]:
    """Deduplicate pre-existing `state.parsed_events` and `state.threat_intel` IoCs; return signature set."""
    deduped_existing: List[ParsedEvent] = []
    seen_event_sigs: Set[Tuple[Any, ...]] = set()
    for existing_evt in state.parsed_events:
        if existing_evt.raw_attributes.get("preliminary_iocs"):
            existing_evt.raw_attributes["preliminary_iocs"] = deduplicate_preliminary_iocs(
                existing_evt.raw_attributes["preliminary_iocs"]
            )
        sig = compute_event_signature(existing_evt)
        if sig not in seen_event_sigs:
            seen_event_sigs.add(sig)
            deduped_existing.append(existing_evt)
    if len(deduped_existing) != len(state.parsed_events):
        state.parsed_events = deduped_existing

    if state.threat_intel and getattr(state.threat_intel, "extracted_iocs", None):
        deduped_iocs = deduplicate_ioc_items(state.threat_intel.extracted_iocs)
        state.threat_intel.extracted_iocs = deduped_iocs
        state.threat_intel.indicators = deduped_iocs

    return seen_event_sigs


def process_ingestion_state(
    state: IncidentState,
    *,
    llm_provider: Any = None,
    system_prompt: Optional[str] = None,
    enable_llm_fallback: bool = False,
    enable_security_guard: bool = True,
    wazuh_client: Optional[Any] = None,
) -> IncidentState:
    """Idempotently parse `state.raw_logs` into `state.parsed_events`, enriching commands & IoCs."""
    seen_event_sigs = dedup_existing_state_events_and_iocs(state)
    ingested_keys = state.workflow_telemetry.setdefault("ingested_raw_keys", [])
    seen_raw_keys = set(ingested_keys)

    for raw_item in state.raw_logs:
        raw_key = compute_raw_log_key(raw_item.log_source, raw_item.raw_payload)
        if raw_key in seen_raw_keys:
            continue

        source = (raw_item.log_source or "").lower()
        payload = raw_item.raw_payload
        parsed_evt, already_enriched, used_generic_or_error = dispatch_raw_log_parser(
            source,
            payload,
            wazuh_client=wazuh_client,
        )

        if needs_llm_fallback(
            parsed_evt,
            payload,
            enable_llm_fallback=enable_llm_fallback,
            llm_provider=llm_provider,
            used_generic_or_error=used_generic_or_error,
        ):
            llm_evt, inj_detected, inj_reason = parse_unstructured_with_llm(
                source,
                payload,
                llm_provider=llm_provider,
                system_prompt=system_prompt,
                enable_security_guard=enable_security_guard,
                incident_state=state,
            )
            if llm_evt is not None:
                parsed_evt = llm_evt
                already_enriched = False
            else:
                parsed_evt.raw_attributes["parsed_by"] = "deterministic_parser"
                if inj_detected:
                    parsed_evt.raw_attributes["prompt_injection_detected"] = True
                    parsed_evt.raw_attributes["prompt_injection_reason"] = (
                        inj_reason or "Detected prompt injection"
                    )
        else:
            parsed_evt.raw_attributes.setdefault("parsed_by", "deterministic_parser")

        if not already_enriched:
            try:
                enrich_event_command_and_iocs(parsed_evt)
            except Exception as ex:
                logger.debug(f"[DataIngestionAgent] Bỏ qua lỗi hậu xử lý deobfuscation/IoC: {ex}")

        evt_sig = compute_event_signature(parsed_evt)
        if evt_sig not in seen_event_sigs:
            seen_event_sigs.add(evt_sig)
            state.parsed_events.append(parsed_evt)

        seen_raw_keys.add(raw_key)
        ingested_keys.append(raw_key)

    dedup_existing_state_events_and_iocs(state)
    return state


__all__ = [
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
