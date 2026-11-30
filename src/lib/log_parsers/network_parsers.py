# -*- coding: utf-8 -*-
"""Bộ phân tích log mạng Zeek conn.log và Suricata IDS/NIDS."""

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Union

from src.lib.schemas import ParsedEvent

from .syslog_web_parsers import parse_generic_wazuh, parse_log_timestamp, safe_parse_port


def parse_zeek_conn(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích log kết nối mạng Zeek conn.log thành ParsedEvent."""
    try:
        data = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        if not isinstance(data, dict):
            data = {"raw": str(raw_payload)}
    except Exception:
        return parse_generic_wazuh(raw_payload)

    raw_ts = data.get("ts")
    if raw_ts is None:
        raw_ts = data.get("timestamp") or data.get("@timestamp")

    return ParsedEvent(
        event_id="Zeek-conn",
        timestamp=parse_log_timestamp(raw_ts),
        source_type="Zeek",
        source_ip=data.get("id.orig_h"),
        source_port=data.get("id.orig_p"),
        dest_ip=data.get("id.resp_h"),
        dest_port=data.get("id.resp_p"),
        raw_attributes={
            "proto": data.get("proto"),
            "conn_state": data.get("conn_state"),
            "history": data.get("history"),
            "service": data.get("service"),
        },
    )


def parse_suricata_alert(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích cảnh báo Suricata IDS/NIDS (JSON hoặc dict) thành ParsedEvent."""
    try:
        data = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        if not isinstance(data, dict):
            data = {"raw": str(raw_payload)}
    except Exception:
        return parse_generic_wazuh(raw_payload)

    alert_info = data.get("alert", {}) if isinstance(data.get("alert"), dict) else {}
    sig = alert_info.get("signature") or data.get("signature") or "Suricata Alert"
    raw_ts = data.get("timestamp") or data.get("@timestamp") or data.get("ts")

    return ParsedEvent(
        event_id=f"Suricata-{data.get('event_type', 'alert')}-{uuid.uuid4().hex[:6]}",
        timestamp=parse_log_timestamp(raw_ts),
        source_type="Suricata",
        host_name=data.get("host") or data.get("hostname") or "NIDS-SENSOR",
        user_name=None,
        process_name="suricata",
        command_line=sig,
        source_ip=data.get("src_ip"),
        source_port=safe_parse_port(data.get("src_port")),
        dest_ip=data.get("dest_ip"),
        dest_port=safe_parse_port(data.get("dest_port")),
        raw_attributes={
            "proto": data.get("proto"),
            "signature": sig,
            "category": alert_info.get("category"),
            "severity": alert_info.get("severity"),
            "suricata_alert": alert_info,
        },
    )
