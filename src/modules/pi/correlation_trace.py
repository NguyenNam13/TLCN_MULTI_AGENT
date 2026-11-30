# -*- coding: utf-8 -*-
"""
src/modules/pi/correlation_trace.py
FilteredLogStore, log meaningfulness filter, 4-stage CorrelationTrace builder, and Web alert payload.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from src.lib.config import get_project_root
from src.lib.schemas import ParsedEvent
from src.lib.state import IncidentState

logger = logging.getLogger("PICorrelationTrace")

_NOISE_RAW_PAYLOADS = frozenset({"", "{}", "[]", "null", "none", "heartbeat", "keepalive", "ping", "pong"})
_NOISE_DESCRIPTIONS = frozenset({"heartbeat", "keepalive", "healthcheck", "ping"})


def _get_field(obj: Any, key: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(key)
    return getattr(obj, key, None)


def is_meaningful_event(event: Any) -> bool:
    """Return True if `event` contains real structured telemetry or substantive payload (not empty/heartbeat)."""
    if event is None:
        return False

    structured_fields = (
        "command_line",
        "process_name",
        "process_path",
        "source_ip",
        "dest_ip",
        "user_name",
        "file_hash",
        "parent_process",
        "parent_command_line",
    )
    for fname in structured_fields:
        val = _get_field(event, fname)
        if val is not None and str(val).strip() not in ("", "unknown", "N/A", "null", "None"):
            return True

    raw_attrs = _get_field(event, "raw_attributes")
    if isinstance(raw_attrs, dict):
        rule_id = raw_attrs.get("wazuh_rule_id") or raw_attrs.get("rule_id")
        rule_desc = str(raw_attrs.get("wazuh_rule_description") or raw_attrs.get("description") or "").strip()
        if rule_id and rule_desc and rule_desc.lower() not in _NOISE_DESCRIPTIONS:
            return True

        meaningful_attrs = {
            k: v
            for k, v in raw_attrs.items()
            if k not in ("raw_payload", "parse_error")
            and v is not None
            and str(v).strip().lower() not in _NOISE_RAW_PAYLOADS
        }
        if meaningful_attrs:
            return True

        raw_payload = str(raw_attrs.get("raw_payload") or "").strip()
        if raw_payload and raw_payload.lower() not in _NOISE_RAW_PAYLOADS:
            try:
                parsed_json = json.loads(raw_payload)
                if isinstance(parsed_json, dict):
                    non_empty = {
                        k: v
                        for k, v in parsed_json.items()
                        if v not in (None, "", [], {}) and str(v).strip().lower() not in _NOISE_RAW_PAYLOADS
                    }
                    return bool(non_empty)
                if isinstance(parsed_json, list):
                    return len(parsed_json) > 0
            except Exception:
                return len(raw_payload) >= 6

    raw_payload_top = _get_field(event, "raw_payload")
    if raw_payload_top is not None:
        cleaned = str(raw_payload_top).strip()
        if cleaned and cleaned.lower() not in _NOISE_RAW_PAYLOADS:
            return True

    return False


class FilteredLogStore:
    """Thread-safe atomic JSON store persisting meaningful filtered logs under `data/filtered_logs/`."""

    def __init__(self, storage_dir: Optional[Union[str, Path]] = None):
        if storage_dir is None:
            storage_dir = get_project_root() / "data" / "filtered_logs"
        self.storage_dir = str(storage_dir)
        os.makedirs(self.storage_dir, exist_ok=True)
        self._lock = threading.Lock()

    def _get_file_path(self, incident_id: str) -> str:
        safe_id = "".join(c for c in str(incident_id) if c.isalnum() or c in ("-", "_"))
        if not safe_id:
            safe_id = "unknown"
        return os.path.join(self.storage_dir, f"{safe_id}.json")

    def save_filtered_logs(
        self,
        incident_id: str,
        events: Sequence[Union[ParsedEvent, Dict[str, Any]]],
        *,
        dropped_count: int = 0,
        dropped_reasons: Optional[List[str]] = None,
        log_source: str = "wazuh",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Atomically persist filtered meaningful events for `incident_id`."""
        serialized_events: List[Dict[str, Any]] = []
        for evt in events:
            if isinstance(evt, ParsedEvent):
                serialized_events.append(evt.model_dump(mode="json"))
            elif isinstance(evt, dict):
                serialized_events.append(dict(evt))

        record = {
            "incident_id": str(incident_id),
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "log_source": str(log_source or "wazuh"),
            "kept_count": len(serialized_events),
            "dropped_count": int(dropped_count),
            "dropped_reasons": list(dropped_reasons or []),
            "events": serialized_events,
            "metadata": dict(metadata or {}),
        }
        file_path = self._get_file_path(incident_id)
        payload = json.dumps(record, ensure_ascii=False, indent=2, default=str)

        with self._lock:
            with tempfile.NamedTemporaryFile("w", dir=self.storage_dir, delete=False, encoding="utf-8") as tf:
                tf.write(payload)
                tmp_name = tf.name
            os.replace(tmp_name, file_path)
        return file_path

    def load_filtered_logs(self, incident_id: str) -> Optional[Dict[str, Any]]:
        file_path = self._get_file_path(incident_id)
        if not os.path.exists(file_path):
            return None
        try:
            with self._lock:
                with open(file_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            return data if isinstance(data, dict) else None
        except Exception as exc:
            logger.warning("Failed reading filtered logs %s: %s", file_path, exc)
            return None

    def load_parsed_events(self, incident_id: str) -> List[ParsedEvent]:
        record = self.load_filtered_logs(incident_id)
        if not record:
            return []
        events: List[ParsedEvent] = []
        for item in record.get("events") or []:
            if isinstance(item, dict):
                try:
                    events.append(ParsedEvent.model_validate(item))
                except Exception:
                    continue
        return events

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        if not os.path.isdir(self.storage_dir):
            return []
        entries: List[tuple[str, float]] = []
        with self._lock:
            with os.scandir(self.storage_dir) as it:
                for entry in it:
                    if entry.is_file() and entry.name.endswith(".json") and not entry.name.endswith(".tmp"):
                        try:
                            entries.append((entry.path, entry.stat().st_mtime))
                        except OSError:
                            continue
        entries.sort(key=lambda pair: pair[1], reverse=True)

        summaries: List[Dict[str, Any]] = []
        for path, _ in entries[: max(1, int(limit))]:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    summaries.append(
                        {
                            "incident_id": data.get("incident_id"),
                            "saved_at": data.get("saved_at"),
                            "log_source": data.get("log_source"),
                            "kept_count": data.get("kept_count", len(data.get("events") or [])),
                            "dropped_count": data.get("dropped_count", 0),
                        }
                    )
            except Exception:
                continue
        return summaries

    def delete_filtered_logs(self, incident_id: str) -> bool:
        file_path = self._get_file_path(incident_id)
        with self._lock:
            if os.path.exists(file_path):
                os.remove(file_path)
                return True
        return False


def build_correlation_trace(
    state: IncidentState,
    *,
    mode: str = "passive",
    pass_number: int = 1,
    user_request: Optional[str] = None,
    delegated_agents: Optional[Sequence[str]] = None,
    rag_citations: Optional[Sequence[Any]] = None,
    skill_results: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the grounded 4-stage CorrelationTrace (`cause -> reasoning -> detection -> presentation`)."""
    triage = state.triage_result
    ti = state.threat_intel
    rca = state.rca_result
    report = state.final_report

    # 1. Cause (Nguyên nhân)
    process_lineage = []
    patient_zero = None
    if rca is not None:
        for node in rca.process_tree or []:
            node_dict = {
                "process_id": node.process_id,
                "process_name": node.process_name,
                "parent_id": node.parent_id,
                "command_line": node.command_line,
                "is_malicious_origin": bool(node.is_malicious_origin),
                "host_name": node.host_name,
            }
            process_lineage.append(node_dict)
            if node.is_malicious_origin and patient_zero is None:
                patient_zero = node_dict

    cause_stage = {
        "label_vi": "Nguyên nhân",
        "initial_access_vector": (
            rca.initial_access_vector
            if rca is not None
            else ("Không phải sự cố (Benign)" if (triage and not triage.is_incident) else "Chưa xác định")
        ),
        "patient_zero": patient_zero,
        "process_lineage": process_lineage,
        "attack_timeline": list(rca.attack_timeline) if rca is not None else [],
        "attack_scope": rca.attack_scope if rca is not None else None,
        "root_cause_summary": rca.root_cause_summary if rca is not None else (triage.summary if triage else ""),
    }

    # 2. Reasoning (Suy luận)
    wazuh_rules: List[Dict[str, Any]] = []
    for evt in state.parsed_events or []:
        attrs = evt.raw_attributes or {}
        if attrs.get("wazuh_rule_id"):
            wazuh_rules.append(
                {
                    "rule_id": str(attrs.get("wazuh_rule_id")),
                    "level": attrs.get("wazuh_rule_level"),
                    "description": attrs.get("wazuh_rule_description"),
                }
            )

    mitre_tactics = sorted(
        {
            *(list(triage.primary_mitre_tactics) if triage else []),
            *(list(rca.mitre_tactics) if rca else []),
        }
    )
    reasoning_stage = {
        "label_vi": "Suy luận",
        "triage_summary": triage.summary if triage else "",
        "triage_rule_or_model": triage.rule_or_model if triage else "",
        "cti_summary": ti.enrichment_summary if ti else "",
        "mitre_tactics": mitre_tactics,
        "correlation_evidence": list(rca.attack_timeline) if rca else [],
        "analyst_feedback": state.analyst_feedback,
        "rag_citations": list(rag_citations or []),
        "skill_stages": sorted(list((skill_results or {}).keys())),
    }

    # 3. Detection (Phát hiện)
    severity_val = (
        triage.severity.value
        if (triage and hasattr(triage.severity, "value"))
        else (str(triage.severity) if triage else "LOW")
    )
    iocs_list = [
        {
            "ioc_type": item.ioc_type,
            "value": item.value,
            "is_malicious": bool(item.is_malicious),
            "reputation_score": item.reputation_score,
            "threat_actor": item.threat_actor,
        }
        for item in (ti.extracted_iocs if ti else [])
    ]
    detection_stage = {
        "label_vi": "Phát hiện",
        "is_incident": bool(triage.is_incident) if triage is not None else False,
        "severity": severity_val,
        "confidence_score": float(triage.confidence_score) if triage is not None else 0.0,
        "attack_type": state.attack_type or (triage.attack_type if triage else None),
        "attack_category": (
            triage.attack_category.value
            if (triage and triage.attack_category and hasattr(triage.attack_category, "value"))
            else (str(triage.attack_category) if (triage and triage.attack_category) else None)
        ),
        "event_count": len(state.parsed_events or []),
        "iocs": iocs_list,
        "mitre_techniques": list(ti.mitre_techniques) if ti else [],
        "wazuh_rules": wazuh_rules,
    }

    # 4. Presentation (Hiển thị)
    actions_list = [
        {
            "action_id": act.action_id,
            "action_type": act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type),
            "target": act.target,
            "priority": act.priority,
            "require_human_approval": bool(act.require_human_approval),
            "is_approved": act.is_approved,
            "description": act.description,
        }
        for act in (state.recommended_actions or [])
    ]
    hitl_pending = sum(
        1 for act in (state.recommended_actions or []) if act.require_human_approval and act.is_approved is None
    )
    is_inc = detection_stage["is_incident"]
    status_val = state.status.value if hasattr(state.status, "value") else str(state.status)

    presentation_stage = {
        "label_vi": "Hiển thị",
        "status": status_val,
        "report_id": report.report_id if report else None,
        "executive_summary": (
            report.executive_summary
            if report
            else (triage.summary if triage else "Đã hoàn tất phân tích log.")
        ),
        "response_strategy_summary": state.response_strategy_summary,
        "recommended_actions": actions_list,
        "hitl_pending_count": hitl_pending,
        "web_alert_ready": bool(is_inc),
        "operational_metrics": state.get_timing_summary(),
    }

    return {
        "incident_id": state.incident_id,
        "mode": str(mode),
        "pass_number": int(pass_number),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "user_request": user_request,
        "delegated_agents": list(delegated_agents or []),
        "stages": {
            "cause": cause_stage,
            "reasoning": reasoning_stage,
            "detection": detection_stage,
            "presentation": presentation_stage,
        },
    }


def build_web_alert_payload(state: IncidentState, trace: Dict[str, Any]) -> Dict[str, Any]:
    """Build structured Web alert payload from `IncidentState` and 4-stage `CorrelationTrace`."""
    stages = trace.get("stages") or {}
    det = stages.get("detection") or {}
    pres = stages.get("presentation") or {}
    cause = stages.get("cause") or {}

    return {
        "alert_id": f"WEB-{uuid.uuid4().hex[:8].upper()}",
        "incident_id": state.incident_id,
        "pushed_at": datetime.now(timezone.utc).isoformat(),
        "is_incident": bool(det.get("is_incident", False)),
        "severity": det.get("severity", "LOW"),
        "confidence_score": det.get("confidence_score", 0.0),
        "attack_type": det.get("attack_type"),
        "status": pres.get("status"),
        "initial_access_vector": cause.get("initial_access_vector"),
        "summary": pres.get("executive_summary", ""),
        "recommended_actions_count": len(pres.get("recommended_actions") or []),
        "hitl_pending_count": pres.get("hitl_pending_count", 0),
        "mitre_techniques": det.get("mitre_techniques") or [],
        "iocs": det.get("iocs") or [],
        "correlation_trace": trace,
    }


__all__ = [
    "FilteredLogStore",
    "is_meaningful_event",
    "build_correlation_trace",
    "build_web_alert_payload",
]
