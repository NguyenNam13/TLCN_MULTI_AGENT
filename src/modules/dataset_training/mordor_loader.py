# -*- coding: utf-8 -*-
"""
src/modules/dataset_training/mordor_loader.py
Mordor / OTRF Security Datasets JSONL loader, event normalizer, and scenario metadata inference.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from src.lib.event_mitre_utils import safe_int
from src.lib.schemas import AttackCategory, ParsedEvent
from src.lib.time_utils import ensure_utc, now_utc

# High-sensitivity EventIDs across Sysmon, Windows Security, System, and PowerShell
SUSPICIOUS_EVENT_IDS = {
    # Sysmon
    "1", "3", "7", "8", "10", "11", "12", "13", "15", "22", "23",
    # Windows Security
    "1102", "4624", "4625", "4648", "4656", "4661", "4663", "4672",
    "4688", "4697", "4698", "4702", "4720", "4732", "4740", "4768",
    "4769", "4776", "4798", "4799", "5140", "5145", "5156", "5158",
    # Windows System
    "104", "7045",
    # PowerShell
    "400", "800", "4103", "4104",
}

SUSPICIOUS_KEYWORDS = (
    "powershell",
    "httplistener",
    "promptforcredential",
    "sharpview",
    "mimikatz",
    "lsass",
    "dumpert",
    "ntds",
    "ntdsutil",
    "wsman",
    "winrm",
    "userinitmprlogonscript",
    "currentversion\\run",
    "bitsadmin",
    "invoke-",
    "downloadstring",
    "bypass",
    "hidden",
    "-enc",
    "encodedcommand",
    "vssadmin",
    "wbadmin",
    "bcdedit",
    "wevtutil",
    "certutil",
    "schtasks",
    "net.http",
    "samr",
    "domain admins",
    "credui",
)

_TIMESTAMP_KEYS = ("@timestamp", "TimeCreated", "UtcTime", "EventTime", "timestamp")
_USER_KEYS = ("SubjectUserName", "TargetUserName", "User", "AccountName", "user_name")
_PROCESS_PATH_KEYS = (
    "NewProcessName",
    "Image",
    "ProcessName",
    "SourceImage",
    "Application",
    "TargetImage",
    "HostApplication",
    "process_path",
)
_COMMAND_LINE_KEYS = ("CommandLine", "ScriptBlockText", "Payload", "ContextInfo", "command_line")
_SOURCE_IP_KEYS = ("SourceAddress", "IpAddress", "SourceIp", "ClientAddress", "source_ip")
_DEST_IP_KEYS = ("DestAddress", "DestinationIp", "dest_ip")

_MORDOR_SCENARIO_RULES: Tuple[
    Tuple[Tuple[str, ...], str, List[str], str, List[str], str], ...
] = (
    (
        ("httplistener",),
        "Execution / C2 HttpListener (PowerShell System.Net.HttpListener)",
        ["T1059.001", "T1071.001"],
        AttackCategory.MALWARE.value,
        ["Execution", "Command and Control"],
        "Kịch bản Mordor thực thi PowerShell khởi tạo máy chủ HTTP Listener cục bộ "
        "(System.Net.HttpListener) và tương tác mạng qua cổng HTTP.",
    ),
    (
        ("promptforcreds", "input_capture"),
        "Credential Access / GUI Input Capture (PowerShell PromptForCredential)",
        ["T1056.002", "T1059.001"],
        AttackCategory.CREDENTIAL_ACCESS.value,
        ["Credential Access", "Collection", "Execution"],
        "Kịch bản Mordor thu thập thông tin đăng nhập qua hộp thoại giả mạo GUI "
        "($host.ui.PromptForCredential / CredUIPromptForWindowsCredentials) bằng PowerShell.",
    ),
    (
        ("sharpview", "pcre_net"),
        "Discovery / SharpView Active Directory Enumeration",
        ["T1087.002", "T1087", "T1018", "T1046", "T1078.002"],
        AttackCategory.RECONNAISSANCE.value,
        ["Discovery"],
        "Kịch bản Mordor sử dụng công cụ SharpView.exe dò quét tài khoản miền Active Directory, "
        "Domain Controllers, SMB shares (IPC$/SAMR) và cấu trúc mạng nội bộ.",
    ),
    (
        ("lsass", "dumpert"),
        "Credential Access / LSASS Memory Dump via Syscalls",
        ["T1003.001"],
        AttackCategory.CREDENTIAL_ACCESS.value,
        ["Credential Access"],
        "Kịch bản Mordor trích xuất bộ nhớ tiến trình LSASS (lsass.exe) thông qua "
        "Dumpert direct system calls nhằm đánh cắp thông tin xác thực NTLM/Kerberos.",
    ),
    (
        ("ntds", "ntdsutil"),
        "Credential Access / NTDS.dit Active Directory Dump",
        ["T1003.003"],
        AttackCategory.CREDENTIAL_ACCESS.value,
        ["Credential Access"],
        "Kịch bản Mordor trích xuất cơ sở dữ liệu Active Directory (NTDS.dit) "
        "bằng tiện ích ntdsutil.exe và Volume Shadow Copy.",
    ),
    (
        ("smb", "covenant_copy"),
        "Lateral Movement / SMB Admin Share Copy",
        ["T1021.002"],
        AttackCategory.LATERAL_MOVEMENT.value,
        ["Lateral Movement"],
        "Kịch bản Mordor di chuyển ngang (Lateral Movement) và sao chép payload "
        "qua chia sẻ quản trị SMB (C$, ADMIN$).",
    ),
    (
        ("wsman", "winrm"),
        "Lateral Movement / WinRM WSMan Automation",
        ["T1021.006"],
        AttackCategory.LATERAL_MOVEMENT.value,
        ["Lateral Movement", "Execution"],
        "Kịch bản Mordor di chuyển ngang và thực thi lệnh từ xa thông qua dịch vụ "
        "Windows Remote Management (WinRM / WSMan Automation).",
    ),
    (
        ("userinitmprlogonscript", "logonscript"),
        "Persistence / Logon Script Modification",
        ["T1037.001"],
        AttackCategory.PRIVILEGE_ESCALATION.value,
        ["Persistence", "Privilege Escalation"],
        "Kịch bản Mordor duy trì quyền truy cập (Persistence) bằng cách thiết lập "
        "script đăng nhập qua khóa Registry UserInitMprLogonScript.",
    ),
    (
        ("run_keys", "registry_modification"),
        "Persistence / Registry Run Keys Modification",
        ["T1547.001"],
        AttackCategory.PRIVILEGE_ESCALATION.value,
        ["Persistence", "Privilege Escalation"],
        "Kịch bản Mordor chỉnh sửa khóa Registry Run / RunOnce nhằm duy trì quyền "
        "truy cập tự động khi người dùng đăng nhập.",
    ),
    (
        ("service_mod", "fax"),
        "Privilege Escalation / Windows Service Modification",
        ["T1543.003"],
        AttackCategory.PRIVILEGE_ESCALATION.value,
        ["Persistence", "Privilege Escalation"],
        "Kịch bản Mordor leo thang đặc quyền và duy trì truy cập qua việc chỉnh sửa "
        "đường dẫn thực thi của dịch vụ Windows (Fax service).",
    ),
    (
        ("bitsadmin",),
        "Defense Evasion & C2 / BITSAdmin Tool Transfer",
        ["T1197", "T1105"],
        AttackCategory.MALWARE.value,
        ["Defense Evasion", "Persistence", "Command and Control"],
        "Kịch bản Mordor lạm dụng công cụ hệ thống bitsadmin.exe để tải xuống "
        "kịch bản/mã độc từ máy chủ bên ngoài.",
    ),
)


def parse_mordor_timestamp(raw_obj: Dict[str, Any]) -> datetime:
    """Extract and normalize an event timestamp across Mordor telemetry fields."""
    for key in _TIMESTAMP_KEYS:
        val = raw_obj.get(key)
        if not val:
            continue
        dt = ensure_utc(str(val).strip())
        if dt is not None:
            return dt
    return now_utc()


def normalize_mordor_source_type(raw_obj: Dict[str, Any]) -> str:
    """Normalize source_type into Sysmon, PowerShell, WindowsSecurity, or WindowsSystem."""
    channel = str(raw_obj.get("Channel", "")).strip()
    source_name = str(raw_obj.get("SourceName", "")).strip()
    combined = f"{channel} {source_name}".lower()

    if "sysmon" in combined:
        return "Sysmon"
    if "powershell" in combined:
        return "PowerShell"
    if "security-auditing" in combined or "security" in channel.lower():
        return "WindowsSecurity"
    if "system" in channel.lower():
        return "WindowsSystem"
    return "WindowsSystem"


def extract_mordor_hash(raw_obj: Dict[str, Any]) -> Optional[str]:
    """Extract SHA256/MD5/SHA1 hash from direct fields or Sysmon Hashes string."""
    for direct_key in ("SHA256", "MD5", "SHA1", "Hash", "file_hash"):
        if raw_obj.get(direct_key):
            return str(raw_obj[direct_key]).strip()

    hashes_str = raw_obj.get("Hashes")
    if isinstance(hashes_str, str) and hashes_str.strip():
        for algo in ("SHA256", "MD5", "SHA1", "IMPHASH"):
            match = re.search(rf"{algo}=([A-Fa-f0-9]+)", hashes_str, re.IGNORECASE)
            if match:
                return match.group(1)
        return hashes_str.strip()
    return None


def _first_non_dash_str(raw_obj: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[str]:
    for key in keys:
        val = raw_obj.get(key)
        if val and str(val).strip() not in ("-", ""):
            return str(val).strip()
    return None


def parse_mordor_event(raw_obj: Dict[str, Any]) -> ParsedEvent:
    """Convert one Mordor JSON event record into a normalized `ParsedEvent`."""
    if not isinstance(raw_obj, dict):
        raise ValueError("raw_obj phải là một dictionary hợp lệ.")

    event_id = str(raw_obj.get("EventID", raw_obj.get("event_id", "0"))).strip()
    timestamp = parse_mordor_timestamp(raw_obj)
    source_type = normalize_mordor_source_type(raw_obj)

    host_name = raw_obj.get("Hostname") or raw_obj.get("Computer") or raw_obj.get("host_name")
    if host_name is not None:
        host_name = str(host_name).strip()

    user_name = _first_non_dash_str(raw_obj, _USER_KEYS)
    if not user_name and raw_obj.get("Message"):
        msg_match = re.search(r"Account Name:\s+([^\r\n\t]+)", str(raw_obj.get("Message", "")))
        if msg_match:
            candidate = msg_match.group(1).strip()
            if candidate and candidate != "-":
                user_name = candidate

    process_path = _first_non_dash_str(raw_obj, _PROCESS_PATH_KEYS)
    process_name = raw_obj.get("process_name")
    if not process_name and process_path:
        process_name = process_path.replace("\\", "/").split("/")[-1]
    elif not process_name and source_type == "PowerShell":
        process_name = "powershell.exe"

    command_line: Optional[str] = None
    for c_key in _COMMAND_LINE_KEYS:
        c_val = raw_obj.get(c_key)
        if c_val and str(c_val).strip():
            command_line = str(c_val).strip()
            break
    if not command_line and raw_obj.get("Message"):
        msg_text = str(raw_obj["Message"]).strip()
        cmd_match = re.search(
            r"(?:Process Command Line|CommandLine|Host Application)\s*[:=]\s*([^\r\n]+)",
            msg_text,
        )
        if cmd_match and cmd_match.group(1).strip():
            command_line = cmd_match.group(1).strip()
        else:
            command_line = msg_text[:600]

    parent_process = raw_obj.get("ParentImage") or raw_obj.get("ParentProcessName") or raw_obj.get("parent_process")
    if parent_process is not None:
        parent_process = str(parent_process).strip()

    parent_command_line = raw_obj.get("ParentCommandLine") or raw_obj.get("parent_command_line")
    if parent_command_line is not None:
        parent_command_line = str(parent_command_line).strip()

    source_ip: Optional[str] = None
    for sip_key in _SOURCE_IP_KEYS:
        val = raw_obj.get(sip_key)
        if val and str(val).strip() not in ("-", "::1", "127.0.0.1", ""):
            source_ip = str(val).strip()
            break

    dest_ip = _first_non_dash_str(raw_obj, _DEST_IP_KEYS)
    source_port = safe_int(
        raw_obj.get("SourcePort") or raw_obj.get("IpPort") or raw_obj.get("source_port"),
        default=None,
        min_val=0,
        max_val=65535,
    )
    dest_port = safe_int(
        raw_obj.get("DestPort") or raw_obj.get("DestinationPort") or raw_obj.get("dest_port"),
        default=None,
        min_val=0,
        max_val=65535,
    )
    file_hash = extract_mordor_hash(raw_obj)

    raw_attributes = {
        "channel": raw_obj.get("Channel"),
        "source_name": raw_obj.get("SourceName"),
        "category": raw_obj.get("Category"),
        "severity": raw_obj.get("Severity"),
        "keywords": raw_obj.get("Keywords"),
        "target_object": raw_obj.get("TargetObject"),
        "granted_access": raw_obj.get("GrantedAccess"),
        "share_name": raw_obj.get("ShareName"),
        "relative_target_name": raw_obj.get("RelativeTargetName"),
    }
    raw_attributes = {k: v for k, v in raw_attributes.items() if v is not None}

    return ParsedEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_type=source_type,
        host_name=host_name,
        user_name=user_name,
        process_name=process_name,
        process_path=process_path,
        command_line=command_line,
        parent_process=parent_process,
        parent_command_line=parent_command_line,
        source_ip=source_ip,
        source_port=source_port,
        dest_ip=dest_ip,
        dest_port=dest_port,
        file_hash=file_hash,
        raw_attributes=raw_attributes,
    )


def is_suspicious_event(event: ParsedEvent, raw_obj: Optional[Dict[str, Any]] = None) -> bool:
    """Return True if a parsed Mordor event matches sensitive EventIDs or attack keywords."""
    if str(event.event_id) in SUSPICIOUS_EVENT_IDS:
        return True

    raw = raw_obj or {}
    text_parts = [
        event.process_name or "",
        event.process_path or "",
        event.command_line or "",
        str(raw.get("Message", "")),
        str(raw.get("ScriptBlockText", "")),
    ]
    blob = " ".join(text_parts).lower()
    return any(kw in blob for kw in SUSPICIOUS_KEYWORDS)


def load_mordor_file(
    file_path: str,
    max_events: int = 500,
    only_suspicious: bool = False,
) -> List[ParsedEvent]:
    """Load and parse a Mordor JSONL dataset file into `ParsedEvent` objects."""
    if not os.path.exists(file_path):
        return []

    events: List[ParsedEvent] = []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if max_events and len(events) >= max_events:
                break
            line_str = line.strip()
            if not line_str:
                continue
            try:
                raw_obj = json.loads(line_str)
                if not isinstance(raw_obj, dict):
                    continue
                parsed = parse_mordor_event(raw_obj)
                if only_suspicious and not is_suspicious_event(parsed, raw_obj):
                    continue
                events.append(parsed)
            except Exception:
                continue

    return events


def infer_mordor_scenario_meta(filename: str) -> Dict[str, Any]:
    """Infer scenario name, MITRE ATT&CK IDs, tactics, and AttackCategory from Mordor filename."""
    lower_name = str(filename or "").lower()
    for tokens, scenario_name, mitre_techs, attack_cat, tactics, desc in _MORDOR_SCENARIO_RULES:
        if any(tok in lower_name for tok in tokens):
            return {
                "scenario_name": scenario_name,
                "mitre_techniques": list(mitre_techs),
                "attack_category": attack_cat,
                "tactics": list(tactics),
                "description": desc,
            }
    return {
        "scenario_name": f"Mordor Security Dataset ({filename})",
        "mitre_techniques": ["T1059.001"],
        "attack_category": AttackCategory.UNKNOWN.value,
        "tactics": ["Execution"],
        "description": f"Kịch bản sự kiện an ninh Mordor trích xuất từ {filename}.",
    }


_infer_mordor_scenario_meta = infer_mordor_scenario_meta

__all__ = [
    "SUSPICIOUS_EVENT_IDS",
    "SUSPICIOUS_KEYWORDS",
    "parse_mordor_timestamp",
    "normalize_mordor_source_type",
    "extract_mordor_hash",
    "parse_mordor_event",
    "is_suspicious_event",
    "load_mordor_file",
    "infer_mordor_scenario_meta",
    "_infer_mordor_scenario_meta",
]
