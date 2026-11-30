# -*- coding: utf-8 -*-
"""
src/modules/evaluation/dataset_fixtures.py
Static benchmark scenario metadata, benign Wazuh alert-fatigue templates, and
Mordor/LogHub filtering constants for stratified dataset construction.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from src.lib.schemas import ActionType, AttackCategory, SeverityLevel

FIXED_EVAL_TS = datetime(2026, 10, 15, 9, 0, 0, tzinfo=timezone.utc)

WAZUH_SCENARIO_SPECS: Dict[str, Dict[str, Any]] = {
    "wazuh_alerts_scenario1_phishing.json": {
        "case_id": "WAZUH-ID-01",
        "title": "Wazuh Scenario 1: Password Spray & Domain Credential Access",
        "is_incident": True,
        "severity": SeverityLevel.HIGH,
        "category": AttackCategory.CREDENTIAL_ACCESS,
        "mitre_ids": ["T1110.003", "T1078.002", "T1078", "T1087.002"],
        "patient_zero": None,
        "keywords": ["4625", "4624", "185.220.101.5"],
        "actions": [ActionType.BLOCK_IP, ActionType.REVOKE_USER, ActionType.RESET_PASSWORD],
    },
    "wazuh_alerts_scenario2_malware.json": {
        "case_id": "WAZUH-ID-02",
        "title": "Wazuh Scenario 2: Office Macro PowerShell Encoded Payload & Schtasks Persistence",
        "is_incident": True,
        "severity": SeverityLevel.CRITICAL,
        "category": AttackCategory.MALWARE,
        "mitre_ids": ["T1059.001", "T1027", "T1105", "T1071.001", "T1053.005"],
        "patient_zero": "powershell.exe",
        "keywords": ["winword", "powershell", "schtasks", "194.26.29.112"],
        "actions": [ActionType.ISOLATE_HOST, ActionType.BLOCK_IP, ActionType.KILL_PROCESS],
    },
    "wazuh_alerts_scenario3_network_scan.json": {
        "case_id": "WAZUH-ID-03",
        "title": "Wazuh Scenario 3: Network Sweep, Port Scan & SharpView AD Recon",
        "is_incident": True,
        "severity": SeverityLevel.HIGH,
        "category": AttackCategory.RECONNAISSANCE,
        "mitre_ids": ["T1018", "T1046", "T1595.002"],
        "patient_zero": None,
        "keywords": ["icmp", "syn", "192.168.100.10"],
        "actions": [ActionType.BLOCK_IP, ActionType.ISOLATE_HOST],
    },
    "wazuh_alerts_scenario4_benign.json": {
        "case_id": "WAZUH-ID-04",
        "title": "Wazuh Scenario 4: Routine Interactive Windows Logon (Benign)",
        "is_incident": False,
        "severity": SeverityLevel.LOW,
        "category": AttackCategory.BENIGN,
        "mitre_ids": [],
        "patient_zero": None,
        "keywords": [],
        "actions": [],
    },
}

# 12 realistic benign / alert-fatigue Wazuh events
WAZUH_BENIGN_TEMPLATES: List[
    Tuple[str, str, str, int, str, List[str], str, str, str, str, str, str, Optional[str]]
] = [
    (
        "WAZUH-BEN-01",
        "Routine Interactive Logon Type 2 (Rule 60100)",
        "60100",
        3,
        "Windows logon success - routine user interactive session",
        ["windows", "authentication_success"],
        "4624",
        "WIN10-FIN-02",
        "CORP\\lminh",
        "C:\\Windows\\System32\\winlogon.exe",
        "winlogon.exe interactive logon Type 2",
        "10.10.1.42",
        None,
    ),
    (
        "WAZUH-BEN-02",
        "Workstation Unlock Logon Type 7 (Rule 60100)",
        "60100",
        3,
        "Windows logon success - routine workstation unlock",
        ["windows", "authentication_success"],
        "4624",
        "WIN10-HR-04",
        "CORP\\tlan",
        "C:\\Windows\\System32\\lsass.exe",
        "Routine session unlock LogonType 7",
        "10.10.1.58",
        None,
    ),
    (
        "WAZUH-BEN-03",
        "Windows Update Client Routine Sync",
        "60100",
        3,
        "Routine Windows Update check (wuauclt.exe)",
        ["windows", "system"],
        "1",
        "WIN10-WS-11",
        "NT AUTHORITY\\SYSTEM",
        "C:\\Windows\\System32\\wuauclt.exe",
        "wuauclt.exe /DetectNow /RunHandlerComServer",
        "10.10.2.11",
        None,
    ),
    (
        "WAZUH-BEN-04",
        "Windows Defender Signature Update",
        "60100",
        3,
        "Routine Windows Defender definition update",
        ["windows", "antivirus"],
        "1",
        "WIN10-WS-12",
        "NT AUTHORITY\\SYSTEM",
        "C:\\Program Files\\Windows Defender\\MpCmdRun.exe",
        "MpCmdRun.exe -SignatureUpdate -MMPC",
        "10.10.2.12",
        None,
    ),
    (
        "WAZUH-BEN-05",
        "Internal File Server Robocopy Backup",
        "60100",
        3,
        "Routine scheduled internal robocopy backup",
        ["windows", "sysmon"],
        "1",
        "SRV-FILE-01",
        "CORP\\svc_backup",
        "C:\\Windows\\System32\\robocopy.exe",
        "robocopy.exe D:\\Shares\\Finance \\\\10.10.5.10\\Backup\\Finance /MIR /NP",
        "10.10.5.5",
        "10.10.5.10",
    ),
    (
        "WAZUH-BEN-06",
        "Routine DNS Resolution to Public Resolver 8.8.8.8",
        "60100",
        3,
        "Routine DNS lookup to corporate secondary resolver 8.8.8.8",
        ["windows", "dns"],
        "22",
        "WIN10-DEV-03",
        "CORP\\nhai",
        "C:\\Windows\\System32\\dns-client.exe",
        "DNS query updates.example.com -> 8.8.8.8",
        "10.10.4.21",
        "8.8.8.8",
    ),
    (
        "WAZUH-BEN-07",
        "Routine DNS Resolution to Cloudflare 1.1.1.1",
        "60100",
        3,
        "Routine DNS lookup to resolver 1.1.1.1",
        ["windows", "dns"],
        "22",
        "WIN10-DEV-06",
        "CORP\\pthao",
        "C:\\Windows\\System32\\svchost.exe",
        "DNS query ntp.ubuntu.com -> 1.1.1.1",
        "10.10.4.29",
        "1.1.1.1",
    ),
    (
        "WAZUH-BEN-08",
        "SSH Key Authentication Success (Rule 5715)",
        "5715",
        3,
        "SSHD authentication success with authorized publickey",
        ["syslog", "sshd", "authentication_success"],
        "5715",
        "APP-LNX-01",
        "deploy",
        "/usr/sbin/sshd",
        "Accepted publickey for deploy from 10.10.2.15 port 50122 ssh2",
        "10.10.2.15",
        None,
    ),
    (
        "WAZUH-BEN-09",
        "Scheduled Group Policy Refresh (gpupdate)",
        "60100",
        3,
        "Routine Group Policy background refresh",
        ["windows", "sysmon"],
        "1",
        "WIN10-WS-18",
        "NT AUTHORITY\\SYSTEM",
        "C:\\Windows\\System32\\gpupdate.exe",
        "gpupdate.exe /Target:Computer /Wait:0",
        "10.10.1.77",
        None,
    ),
    (
        "WAZUH-BEN-10",
        "Routine NTP Time Sync Service",
        "60100",
        3,
        "Routine Windows Time Service synchronization",
        ["windows", "system"],
        "3",
        "WIN10-WS-22",
        "NT AUTHORITY\\LOCAL SERVICE",
        "C:\\Windows\\System32\\svchost.exe",
        "svchost.exe -k LocalService -p -s W32Time",
        "10.10.1.82",
        "10.10.0.2",
    ),
    (
        "WAZUH-BEN-11",
        "Internal Git Fetch from Corporate GitLab",
        "60100",
        3,
        "Routine developer git fetch from internal repository",
        ["windows", "sysmon"],
        "1",
        "DEV-WS-09",
        "CORP\\vkhanh",
        "C:\\Program Files\\Git\\cmd\\git.exe",
        "git.exe fetch origin main --prune",
        "10.10.4.45",
        "10.10.3.20",
    ),
    (
        "WAZUH-BEN-12",
        "Routine User Logoff Event 4634 (Rule 60100)",
        "60100",
        3,
        "Windows user logoff - routine end of shift",
        ["windows", "authentication_success"],
        "4634",
        "WIN10-ACC-01",
        "CORP\\mchau",
        "C:\\Windows\\System32\\winlogon.exe",
        "Event 4634: An account was logged off",
        "10.10.1.91",
        None,
    ),
]

# Events in Mordor setup/teardown that are noisy or pre-clear artifacts rather than clean background
MORDOR_BENIGN_SKIP_EIDS: FrozenSet[str] = frozenset(
    {
        "1",
        "7",
        "8",
        "10",
        "11",
        "12",
        "13",
        "104",
        "1102",
        "4103",
        "4104",
        "4688",
        "4697",
        "4698",
        "7045",
    }
)

MORDOR_ATTACK_KEYWORDS: Tuple[str, ...] = (
    "bitsadmin",
    "ntdsutil",
    "vssadmin",
    "dumpert",
    "lsass",
    "fax",
    "sharpview",
    "userinitmprlogonscript",
    "wsman",
    "wsmprovhost",
    "admin$",
    "c$",
    "currentversion\\run",
    "promptforcredential",
    "creduiprompt",
    "httplistener",
    "invoke-",
    "powershell",
    "encodedcommand",
)

MORDOR_BENIGN_EXCLUDE_KEYWORDS: Tuple[str, ...] = MORDOR_ATTACK_KEYWORDS + (
    "mimikatz",
    "cmd.exe",
    "audit log",
    "runonce",
)

LOGHUB_FILE_SPECS: Tuple[Tuple[str, str, str], ...] = (
    ("OpenSSH_2k.log", "LinuxSyslog", "SSH"),
    ("Linux_2k.log", "LinuxSyslog", "LNX"),
    ("Apache_2k.log", "WebServer", "WEB"),
)


def build_benign_wazuh_alert_dict(
    cid: str,
    rule_id: str,
    lvl: int,
    desc: str,
    groups: List[str],
    eid: str,
    host: str,
    user: str,
    img: str,
    cmd: str,
    sip: str,
    dip: Optional[str],
) -> Dict[str, Any]:
    """Construct a normalized Wazuh JSON payload dictionary for benign benchmark events."""
    return {
        "id": f"eval-{cid}",
        "timestamp": FIXED_EVAL_TS.isoformat(),
        "rule": {"id": rule_id, "level": lvl, "description": desc, "groups": groups},
        "agent": {"id": "050", "name": host, "ip": sip},
        "full_log": cmd,
        "data": {
            "win": {
                "system": {"eventID": eid, "computer": host},
                "eventdata": {
                    "image": img,
                    "commandLine": cmd,
                    "user": user,
                    "sourceIp": sip,
                    **({"destinationIp": dip} if dip else {}),
                },
            }
        },
    }


__all__ = [
    "FIXED_EVAL_TS",
    "WAZUH_SCENARIO_SPECS",
    "WAZUH_BENIGN_TEMPLATES",
    "MORDOR_BENIGN_SKIP_EIDS",
    "MORDOR_ATTACK_KEYWORDS",
    "MORDOR_BENIGN_EXCLUDE_KEYWORDS",
    "LOGHUB_FILE_SPECS",
    "build_benign_wazuh_alert_dict",
]
