# -*- coding: utf-8 -*-
"""Bộ phân tích log Linux Syslog, Web Server và fallback tổng quát cho SIEM."""

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple, Union

from src.lib.schemas import ParsedEvent

_IPV4_SEARCH_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_EXPLICIT_USER_RE = re.compile(
    r"(?:invalid\s+user|user\s+name|user|account)[\s=:]+([a-zA-Z0-9_\.\-]+)",
    re.IGNORECASE,
)
_CONTEXT_USER_RE = re.compile(
    r"(?:for|by|as)\s+(?:user\s+|account\s+|invalid\s+)?([a-zA-Z0-9_\.\-]+)"
    r"(?:\s+from|\s+at|\s+on|\s*[,;:]|\s*$)",
    re.IGNORECASE,
)
_POWERSHELL_ENC_RE = re.compile(
    r"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?",
    re.IGNORECASE,
)
_STOPWORDS_EXPLICIT = frozenset({"invalid", "unknown", "none", "a", "an", "the"})
_STOPWORDS_CONTEXT = frozenset(
    {"invalid", "user", "unknown", "none", "a", "an", "the", "authentication", "failed", "password"}
)


def safe_parse_port(value: Any) -> Optional[int]:
    """Chuyển đổi giá trị cổng mạng sang int an toàn, trả None nếu không hợp lệ."""
    if not value:
        return None
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def parse_log_timestamp(raw_ts: Any) -> datetime:
    """Chuyển đổi timestamp từ log (ISO-8601, epoch giây/ms, hoặc datetime) sang UTC datetime."""
    if raw_ts is None or raw_ts == "":
        return datetime.now(timezone.utc)
    if isinstance(raw_ts, datetime):
        return raw_ts.replace(tzinfo=timezone.utc) if raw_ts.tzinfo is None else raw_ts.astimezone(timezone.utc)
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        ts_val = float(raw_ts)
        if ts_val > 1e12:
            ts_val /= 1000.0
        try:
            return datetime.fromtimestamp(ts_val, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return datetime.now(timezone.utc)
    text = str(raw_ts).strip()
    if not text:
        return datetime.now(timezone.utc)
    try:
        ts_val = float(text)
        if ts_val > 1e12:
            ts_val /= 1000.0
        return datetime.fromtimestamp(ts_val, tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        pass
    normalized = text
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif len(normalized) >= 5 and normalized[-5] in ("+", "-") and normalized[-4:].isdigit():
        normalized = normalized[:-2] + ":" + normalized[-2:]
    try:
        dt = datetime.fromisoformat(normalized)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def extract_encoded_powershell_payload(cmd_line: Optional[str]) -> Optional[str]:
    """Trích xuất chuỗi Base64 đi sau tham số -e/-ec/-enc/-encodedcommand nếu có."""
    if not cmd_line:
        return None
    match = _POWERSHELL_ENC_RE.search(str(cmd_line))
    return match.group(1) if match else None


def extract_syslog_ip_and_user(raw_text: str) -> Tuple[Optional[str], Optional[str]]:
    """Trích xuất địa chỉ IPv4 nguồn và tên tài khoản từ dòng syslog thô bằng regex."""
    if not raw_text:
        return None, None

    ip_match = _IPV4_SEARCH_RE.search(raw_text)
    src_ip = ip_match.group(1) if ip_match else None

    user_name: Optional[str] = None
    explicit_m = _EXPLICIT_USER_RE.search(raw_text)
    if explicit_m and explicit_m.group(1).lower() not in _STOPWORDS_EXPLICIT:
        user_name = explicit_m.group(1).strip()
    else:
        context_m = _CONTEXT_USER_RE.search(raw_text)
        if context_m and context_m.group(1).lower() not in _STOPWORDS_CONTEXT:
            user_name = context_m.group(1).strip()

    return src_ip, user_name


def _try_parse_json_dict(raw_payload: Union[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Chuyển payload sang dict nếu là dict hoặc chuỗi JSON hợp lệ."""
    if isinstance(raw_payload, dict):
        return raw_payload
    if isinstance(raw_payload, str):
        try:
            parsed = json.loads(raw_payload)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None
    return None


def parse_linux_syslog(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích Linux Syslog (SSH, sudo, PAM, auditd, cron) thành ParsedEvent."""
    data = _try_parse_json_dict(raw_payload)
    if isinstance(data, dict):
        src_ip = data.get("srcip") or data.get("src_ip")
        user_name = data.get("srcuser") or data.get("dstuser") or data.get("user")
        prog = data.get("program_name") or data.get("process") or "syslog"
        cmd = data.get("command") or data.get("full_log") or prog
        host = data.get("hostname") or data.get("host") or "LINUX-SERVER"
        raw_ts = data.get("timestamp") or data.get("@timestamp") or data.get("ts")
        return ParsedEvent(
            event_id=f"LinuxSyslog-{prog}-{uuid.uuid4().hex[:6]}",
            timestamp=parse_log_timestamp(raw_ts),
            source_type="LinuxSyslog",
            host_name=host,
            user_name=user_name,
            process_name=prog,
            command_line=str(cmd),
            source_ip=src_ip,
            raw_attributes={"program_name": prog, "syslog_data": data},
        )

    raw_text = str(raw_payload)
    src_ip, user_name = extract_syslog_ip_and_user(raw_text)
    prog_match = re.search(r"\b([a-zA-Z0-9_\-\.]+)(?:\[\d+\])?:\s+", raw_text)
    prog = prog_match.group(1) if prog_match else "linux-daemon"

    return ParsedEvent(
        event_id=f"LinuxSyslog-{prog}-{uuid.uuid4().hex[:6]}",
        timestamp=datetime.now(timezone.utc),
        source_type="LinuxSyslog",
        host_name="LINUX-SERVER",
        user_name=user_name,
        process_name=prog,
        command_line=raw_text[:500],
        source_ip=src_ip,
        raw_attributes={"raw_log": raw_text[:500]},
    )


def parse_web_log(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Phân tích Web Server logs (Apache, Nginx, IIS access/error) thành ParsedEvent."""
    data = _try_parse_json_dict(raw_payload)
    if isinstance(data, dict):
        src_ip = data.get("clientip") or data.get("srcip") or data.get("remote_ip")
        req = data.get("request") or data.get("url") or data.get("command") or ""
        status = data.get("status") or data.get("response_code")
        raw_ts = data.get("timestamp") or data.get("@timestamp") or data.get("ts")
        return ParsedEvent(
            event_id=f"WebLog-{uuid.uuid4().hex[:6]}",
            timestamp=parse_log_timestamp(raw_ts),
            source_type="WebServer",
            host_name=data.get("host") or data.get("server_name") or "WEB-SERVER",
            user_name=data.get("srcuser") or data.get("user"),
            process_name=data.get("program_name") or "nginx",
            command_line=str(req),
            source_ip=src_ip,
            raw_attributes={"status_code": status, "method": data.get("method"), "web_data": data},
        )

    raw_text = str(raw_payload)
    ip_match = _IPV4_SEARCH_RE.search(raw_text)
    src_ip = ip_match.group(1) if ip_match else None
    req_match = re.search(r'"([A-Z]+\s+[^"\s]+(?:\s+HTTP/[\d\.]+)?)"', raw_text)
    req = req_match.group(1) if req_match else raw_text[:300]

    return ParsedEvent(
        event_id=f"WebLog-{uuid.uuid4().hex[:6]}",
        timestamp=datetime.now(timezone.utc),
        source_type="WebServer",
        host_name="WEB-SERVER",
        user_name=None,
        process_name="webserver",
        command_line=req,
        source_ip=src_ip,
        raw_attributes={"raw_log": raw_text[:500]},
    )


def parse_generic_wazuh(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
    """Parser tổng quát an toàn cho mọi định dạng log không có parser chuyên biệt."""
    try:
        if isinstance(raw_payload, str):
            try:
                data = json.loads(raw_payload)
            except Exception:
                data = {"full_log": raw_payload}
        elif isinstance(raw_payload, dict):
            data = raw_payload
        else:
            data = {"raw_payload": str(raw_payload)}

        if isinstance(data, dict) and "rule" in data:
            from .windows_parsers import parse_wazuh_alert

            return parse_wazuh_alert(data)

        full_text = str(data.get("full_log") or data.get("message") or raw_payload)
        ip_match = _IPV4_SEARCH_RE.search(full_text)
        src_ip = data.get("srcip") or data.get("src_ip") or (ip_match.group(1) if ip_match else None)
        dest_ip = data.get("dstip") or data.get("dest_ip")

        user_match = re.search(r"(?:user|for|by|from)\s+([\w.@-]+)", full_text, re.IGNORECASE)
        user_name = data.get("srcuser") or data.get("user") or (user_match.group(1) if user_match else None)
        cmd_line = data.get("command") or data.get("commandLine") or data.get("CommandLine") or full_text[:400]
        proc_name = (
            data.get("program_name")
            or data.get("process")
            or data.get("Image", "").split("\\")[-1]
            or "generic_process"
        )

        raw_ts = (
            data.get("timestamp")
            or data.get("@timestamp")
            or data.get("ts")
            or data.get("UtcTime")
        )
        return ParsedEvent(
            event_id=f"Generic-{uuid.uuid4().hex[:6]}",
            timestamp=parse_log_timestamp(raw_ts),
            source_type="GenericLog",
            host_name=data.get("host") or data.get("Computer") or "UNKNOWN-HOST",
            user_name=user_name,
            process_name=proc_name,
            command_line=str(cmd_line),
            source_ip=src_ip,
            dest_ip=dest_ip,
            raw_attributes={"original_data": data if isinstance(data, dict) else str(data)[:500]},
        )
    except Exception as err:
        return ParsedEvent(
            event_id=f"Fallback-{uuid.uuid4().hex[:6]}",
            timestamp=datetime.now(timezone.utc),
            source_type="UnparsedRaw",
            host_name="UNKNOWN-HOST",
            command_line=str(raw_payload)[:300],
            raw_attributes={"error": str(err), "raw_preview": str(raw_payload)[:200]},
        )
