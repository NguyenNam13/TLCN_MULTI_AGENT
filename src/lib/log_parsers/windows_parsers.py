# -*- coding: utf-8 -*-
"""Bộ phân tích log Sysmon, Windows EVTX và chuẩn hóa cảnh báo Wazuh SIEM."""

import json
from datetime import datetime, timezone
from typing import Any, Dict, Union

from src.lib.schemas import (
    ParsedEvent,
    WazuhAgentInfo,
    WazuhAlert,
    WazuhMitreInfo,
    WazuhRuleInfo,
)

from .syslog_web_parsers import (
    extract_encoded_powershell_payload,
    extract_syslog_ip_and_user,
    parse_generic_wazuh,
    parse_log_timestamp,
    safe_parse_port,
)


def extract_win_eventdata_fields(alert_data: Dict[str, Any]) -> Dict[str, Any]:
    """Trích xuất hợp nhất các trường tiến trình, mạng và định danh từ khối win.eventdata."""
    win_data = alert_data.get("win", {}) if isinstance(alert_data, dict) else {}
    eventdata = win_data.get("eventdata", {}) if isinstance(win_data, dict) else {}
    system_data = win_data.get("system", {}) if isinstance(win_data, dict) else {}

    process_path = eventdata.get("image") or eventdata.get("ImagePath")
    process_name = process_path.split("\\")[-1] if process_path else None
    cmd_line = eventdata.get("commandLine") or eventdata.get("CommandLine")
    parent_image = eventdata.get("parentImage")
    parent_process = parent_image.split("\\")[-1] if parent_image else None

    source_ip = (
        eventdata.get("sourceIp")
        or eventdata.get("SourceIp")
        or eventdata.get("IpAddress")
        or eventdata.get("ipAddress")
    )
    dest_ip = (
        eventdata.get("destinationIp")
        or eventdata.get("DestinationIp")
        or eventdata.get("destinationIP")
    )
    dest_port = safe_parse_port(eventdata.get("destinationPort"))
    source_port = safe_parse_port(eventdata.get("sourcePort") or eventdata.get("SourcePort"))
    file_hash = eventdata.get("hashes") or eventdata.get("Hashes")
    user_name = (
        eventdata.get("user")
        or eventdata.get("TargetUserName")
        or eventdata.get("targetUserName")
        or eventdata.get("AccountName")
    )

    return {
        "process_path": process_path,
        "process_name": process_name,
        "command_line": cmd_line,
        "parent_process": parent_process,
        "parent_command_line": eventdata.get("parentCommandLine") or eventdata.get("ParentCommandLine"),
        "source_ip": source_ip,
        "source_port": source_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "file_hash": file_hash,
        "user_name": user_name,
        "system_event_id": system_data.get("eventID"),
        "target_filename": eventdata.get("targetFilename") or eventdata.get("TargetFilename"),
        "script_block_text": eventdata.get("scriptBlockText") or eventdata.get("ScriptBlockText"),
        "process_id": eventdata.get("processId") or eventdata.get("ProcessId"),
        "parent_process_id": eventdata.get("parentProcessId") or eventdata.get("ParentProcessId"),
        "target_object": eventdata.get("targetObject") or eventdata.get("TargetObject"),
        "target_image": eventdata.get("targetImage") or eventdata.get("TargetImage"),
        "granted_access": eventdata.get("grantedAccess") or eventdata.get("GrantedAccess"),
        "logon_type": eventdata.get("logonType") or eventdata.get("LogonType"),
        "status": eventdata.get("status") or eventdata.get("Status"),
        "sub_status": eventdata.get("subStatus") or eventdata.get("SubStatus"),
    }


def parse_sysmon(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích log Sysmon (chuỗi JSON hoặc dict) thành ParsedEvent."""
    try:
        data = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        if not isinstance(data, dict):
            data = {"raw": str(raw_payload)}
    except Exception:
        return parse_generic_wazuh(raw_payload)

    event_id = str(data.get("EventID", "1"))
    cmd_line = data.get("CommandLine", "")
    raw_attrs: Dict[str, Any] = {}
    encoded_payload = extract_encoded_powershell_payload(str(cmd_line) if cmd_line else None)
    if encoded_payload:
        raw_attrs["encoded_payload"] = encoded_payload

    image = data.get("Image")
    parent_image = data.get("ParentImage")
    raw_ts = (
        data.get("UtcTime")
        or data.get("TimeCreated")
        or data.get("timestamp")
        or data.get("@timestamp")
    )
    return ParsedEvent(
        event_id=f"Sysmon-{event_id}",
        timestamp=parse_log_timestamp(raw_ts),
        source_type="Sysmon",
        host_name=data.get("Computer", "UNKNOWN-HOST"),
        user_name=data.get("User", "UNKNOWN-USER"),
        process_name=image.split("\\")[-1] if image else None,
        process_path=image,
        command_line=str(cmd_line),
        parent_process=parent_image.split("\\")[-1] if parent_image else None,
        source_ip=data.get("SourceIp"),
        source_port=safe_parse_port(data.get("SourcePort")),
        dest_ip=data.get("DestinationIp"),
        dest_port=safe_parse_port(data.get("DestinationPort")),
        file_hash=data.get("Hashes"),
        raw_attributes=raw_attrs,
    )


def parse_windows_evtx(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích log Windows Security EVTX (Event ID 4624, 4625, 7045) thành ParsedEvent."""
    try:
        data = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        if not isinstance(data, dict):
            data = {"raw": str(raw_payload)}
    except Exception:
        return parse_generic_wazuh(raw_payload)

    event_id = str(data.get("EventID", "UNKNOWN"))
    raw_ts = (
        data.get("TimeCreated")
        or data.get("SystemTime")
        or data.get("UtcTime")
        or data.get("timestamp")
        or data.get("@timestamp")
    )
    return ParsedEvent(
        event_id=f"EVTX-{event_id}",
        timestamp=parse_log_timestamp(raw_ts),
        source_type="WindowsSecurity",
        host_name=data.get("WorkstationName", "UNKNOWN-PC"),
        user_name=data.get("TargetUserName", data.get("AccountName")),
        source_ip=data.get("IpAddress"),
        source_port=safe_parse_port(data.get("IpPort")),
        raw_attributes={
            "LogonType": data.get("LogonType"),
            "ServiceName": data.get("ServiceName"),
            "ImagePath": data.get("ImagePath"),
            "TargetDomainName": data.get("TargetDomainName"),
        },
    )


def parse_wazuh_alert_dict(data: Dict[str, Any]) -> WazuhAlert:
    """Chuyển đổi dictionary cảnh báo Wazuh thô thành đối tượng WazuhAlert."""
    rule_data = data.get("rule", {})
    mitre_data = rule_data.get("mitre")
    mitre_obj = None
    if mitre_data:
        mitre_obj = WazuhMitreInfo(
            id=mitre_data.get("id", []),
            tactic=mitre_data.get("tactic", []),
            technique=mitre_data.get("technique", []),
        )

    rule_obj = WazuhRuleInfo(
        id=str(rule_data.get("id", "0")),
        level=int(rule_data.get("level", 0)),
        description=rule_data.get("description", "No description"),
        groups=rule_data.get("groups", []),
        mitre=mitre_obj,
    )

    agent_data = data.get("agent", {})
    agent_obj = WazuhAgentInfo(
        id=str(agent_data.get("id", "000")),
        name=agent_data.get("name", "wazuh-agent"),
        ip=agent_data.get("ip"),
    )

    alert_data = data.get("data") if isinstance(data.get("data"), dict) else {}
    win_data = alert_data.get("win") if isinstance(alert_data.get("win"), dict) else {}
    win_sys = win_data.get("system") if isinstance(win_data.get("system"), dict) else {}
    raw_ts = data.get("timestamp") or data.get("@timestamp") or win_sys.get("systemTime")
    return WazuhAlert(
        id=str(data.get("id", data.get("_id", "wazuh-alert-default"))),
        timestamp=parse_log_timestamp(raw_ts),
        rule=rule_obj,
        agent=agent_obj,
        full_log=data.get("full_log"),
        data=data.get("data", {}),
        syscheck=data.get("syscheck") if isinstance(data.get("syscheck"), dict) else None,
    )


def convert_wazuh_alert_to_parsed_event(alert: WazuhAlert) -> ParsedEvent:
    """Chuẩn hóa một WazuhAlert sang ParsedEvent, hợp nhất Windows EVTX, Linux Syslog và Suricata."""
    generic_data = alert.data if isinstance(alert.data, dict) else {}
    win_fields = extract_win_eventdata_fields(generic_data)

    process_path = win_fields["process_path"]
    process_name = win_fields["process_name"]
    cmd_line = win_fields["command_line"]
    parent_process = win_fields["parent_process"]
    parent_cmd_line = win_fields.get("parent_command_line")
    source_ip = win_fields["source_ip"]
    dest_ip = win_fields["dest_ip"]
    dest_port = win_fields["dest_port"]
    source_port = win_fields["source_port"]
    file_hash = win_fields["file_hash"]
    user_name = win_fields["user_name"]
    syscheck_data = alert.syscheck if isinstance(getattr(alert, "syscheck", None), dict) else {}
    if not syscheck_data and isinstance(generic_data.get("syscheck"), dict):
        syscheck_data = generic_data.get("syscheck") or {}
    if not file_hash and syscheck_data:
        file_hash = syscheck_data.get("sha256_after") or syscheck_data.get("md5_after") or syscheck_data.get("sha1_after")

    if not process_path:
        process_path = generic_data.get("program_name") or generic_data.get("command")
    if not process_name and process_path:
        process_name = str(process_path).replace("\\", "/").split("/")[-1]
    if not cmd_line:
        if win_fields.get("script_block_text"):
            cmd_line = str(win_fields["script_block_text"])
        elif syscheck_data.get("path"):
            sc_evt = syscheck_data.get("event") or "modified"
            cmd_line = f"FIM {sc_evt}: {syscheck_data.get('path')}"
        else:
            cmd_line = (
                generic_data.get("command")
                or generic_data.get("url")
                or generic_data.get("request")
                or alert.full_log
            )
    if not source_ip:
        source_ip = (
            generic_data.get("srcip")
            or generic_data.get("src_ip")
            or generic_data.get("remote_ip")
            or generic_data.get("clientip")
            or generic_data.get("hostname")
        )
    if not dest_ip:
        dest_ip = (
            generic_data.get("dstip")
            or generic_data.get("dest_ip")
            or generic_data.get("dst_ip")
        )
    if not user_name:
        user_name = (
            generic_data.get("srcuser")
            or generic_data.get("dstuser")
            or generic_data.get("user")
            or generic_data.get("username")
        )

    suricata = generic_data.get("alert", {}) if isinstance(generic_data, dict) else {}
    if suricata and isinstance(suricata, dict):
        if not source_ip:
            source_ip = generic_data.get("src_ip")
        if not dest_ip:
            dest_ip = generic_data.get("dest_ip")
        if not cmd_line and suricata.get("signature"):
            cmd_line = suricata.get("signature")

    if alert.full_log:
        fallback_ip, fallback_user = extract_syslog_ip_and_user(alert.full_log)
        if not source_ip:
            source_ip = fallback_ip
        if not user_name:
            user_name = fallback_user

    if not source_ip and alert.agent and alert.agent.ip:
        source_ip = alert.agent.ip

    if alert.full_log and not cmd_line:
        cmd_line = alert.full_log[:500]

    if not dest_port:
        dest_port = safe_parse_port(
            generic_data.get("dstport")
            or generic_data.get("dest_port")
            or generic_data.get("dst_port")
        )
    if not source_port:
        source_port = safe_parse_port(
            generic_data.get("srcport") or generic_data.get("src_port")
        )

    raw_attrs: Dict[str, Any] = {
        "wazuh_alert_id": alert.id,
        "wazuh_rule_id": alert.rule.id,
        "wazuh_rule_level": alert.rule.level,
        "wazuh_rule_description": alert.rule.description,
        "wazuh_agent_id": alert.agent.id,
        "wazuh_agent_name": alert.agent.name,
        "wazuh_groups": alert.rule.groups,
    }
    if alert.full_log:
        raw_attrs["full_log"] = alert.full_log
    for attr_key, field_key in (
        ("targetFilename", "target_filename"),
        ("scriptBlockText", "script_block_text"),
        ("process_id", "process_id"),
        ("parent_process_id", "parent_process_id"),
        ("target_object", "target_object"),
        ("target_image", "target_image"),
        ("granted_access", "granted_access"),
        ("logonType", "logon_type"),
        ("status", "status"),
        ("subStatus", "sub_status"),
    ):
        if win_fields.get(field_key):
            raw_attrs[attr_key] = win_fields[field_key]
    if syscheck_data:
        if syscheck_data.get("path"):
            raw_attrs["syscheck_path"] = syscheck_data.get("path")
        if syscheck_data.get("event"):
            raw_attrs["syscheck_event"] = syscheck_data.get("event")
        if syscheck_data.get("sha256_after"):
            raw_attrs["syscheck_sha256_after"] = syscheck_data.get("sha256_after")
    if alert.rule.mitre and alert.rule.mitre.id:
        raw_attrs["wazuh_mitre_ids"] = alert.rule.mitre.id
    if isinstance(suricata, dict) and suricata.get("signature"):
        raw_attrs["suricata_signature"] = suricata.get("signature")
    if generic_data.get("proto"):
        raw_attrs["proto"] = generic_data.get("proto")

    encoded_payload = extract_encoded_powershell_payload(cmd_line)
    if encoded_payload:
        raw_attrs["encoded_payload"] = encoded_payload

    event_id = win_fields["system_event_id"] or f"Wazuh-Rule-{alert.rule.id}"
    return ParsedEvent(
        event_id=f"Wazuh-{event_id}",
        timestamp=alert.timestamp,
        source_type="WazuhSIEM",
        host_name=alert.agent.name,
        user_name=user_name,
        process_name=process_name,
        process_path=process_path,
        command_line=cmd_line,
        parent_process=parent_process,
        parent_command_line=parent_cmd_line,
        source_ip=source_ip,
        source_port=source_port,
        dest_ip=dest_ip,
        dest_port=dest_port,
        file_hash=file_hash,
        raw_attributes=raw_attrs,
    )


def parse_wazuh_alert(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích cảnh báo Wazuh SIEM (JSON string hoặc dict) thành ParsedEvent."""
    data = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
    alert = parse_wazuh_alert_dict(data)
    return convert_wazuh_alert_to_parsed_event(alert)
