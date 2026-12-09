# -*- coding: utf-8 -*-
"""Model C: MITRE ATT&CK / IoC evaluator and deterministic attack category classifier."""

from __future__ import annotations

import importlib
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.lib.event_mitre_utils import (
    extract_event_mitre_ids,
    infer_tactics_from_mitre,
    resolve_credential_subtype,
    resolve_malware_subtype,
)
from src.lib.network_utils import DEFAULT_CLEAN_IPS
from src.lib.schemas import AttackCategory, IoCItem, ParsedEvent, SeverityLevel

from .fast_routing_and_guard import build_event_search_blob

_HIGH_RISK_TECHNIQUES = frozenset({
    "T1059.001", "T1027", "T1105", "T1071.001", "T1053.005", "T1078.002", "T1110.003",
    "T1003.001", "T1003.002", "T1003.003", "T1486", "T1490",
})
_RECON_TECHNIQUES = frozenset({"T1018", "T1046", "T1595.002", "T1087.002"})


class _FallbackThreatIntelTools:
    """Minimal fallback when `src.modules.wazuh.threat_intel_client` is not yet loaded."""

    KNOWN_CLEAN_IPS = DEFAULT_CLEAN_IPS

    @staticmethod
    def match_mitre_technique(keyword: str) -> List[Dict[str, str]]:
        return []

    @staticmethod
    def lookup_ip(ip: str) -> IoCItem:
        return IoCItem(ioc_type="IP", value=ip, reputation_score=0, is_malicious=False, details={})


def resolve_threat_intel_tools(tools: Optional[Any] = None) -> Any:
    """Resolve `ThreatIntelTools` via explicit injection or lazy import from `src.modules.wazuh`."""
    if tools is not None:
        return tools
    try:
        mod = importlib.import_module("src.modules.wazuh.threat_intel_client")
        cls = getattr(mod, "ThreatIntelTools", None)
        if cls is not None:
            return cls
    except Exception:
        pass
    return _FallbackThreatIntelTools


def parse_attack_category(value: Any) -> Optional[AttackCategory]:
    """Convert string/enum into a valid `AttackCategory` or return None."""
    if isinstance(value, AttackCategory):
        return value
    if not value:
        return None
    try:
        return AttackCategory(str(value).strip().upper())
    except Exception:
        return None


def evaluate_mitre_ioc(
    events: List[ParsedEvent],
    *,
    tools: Optional[Any] = None,
) -> Dict[str, Any]:
    """Model C: Evaluate MITRE ATT&CK techniques and public IoC reputation."""
    if not events:
        return {
            "model": "Model-C-MITRE-IoC",
            "is_incident": False,
            "abstain": True,
            "confidence_score": 0.30,
            "severity": SeverityLevel.LOW,
            "score": 0.0,
            "rationale": "Không có dữ liệu sự kiện để đối chiếu MITRE/IoC.",
        }

    ti_tools = resolve_threat_intel_tools(tools)
    clean_ips = getattr(ti_tools, "KNOWN_CLEAN_IPS", DEFAULT_CLEAN_IPS) or DEFAULT_CLEAN_IPS
    mitre_ids: Set[str] = set()
    malicious_iocs: List[IoCItem] = []
    suspicious_public_ips: Set[str] = set()

    for evt in events:
        rule_mitre = evt.raw_attributes.get("wazuh_mitre_ids", [])
        for mid in rule_mitre:
            mitre_ids.add(mid)

        cmd_full = f"{evt.command_line or ''} {evt.raw_attributes.get('decoded_command', '')}"
        if cmd_full.strip():
            cmd_full_lower = cmd_full.lower()
            matches = ti_tools.match_mitre_technique(cmd_full)
            for m in matches:
                mid = m.get("mitre_id")
                if (
                    mid == "T1071.001"
                    and "beacon" not in cmd_full_lower
                    and not re.search(r"(?<![a-z0-9])c2(?![a-z0-9])", cmd_full_lower)
                ):
                    continue
                if mid:
                    mitre_ids.add(mid)

        prelim_iocs = evt.raw_attributes.get("preliminary_iocs", [])
        for item in prelim_iocs:
            if item.get("type") == "IP" and item.get("is_public"):
                ip_val = str(item.get("value") or "").strip()
                if not ip_val:
                    continue
                ioc_res = ti_tools.lookup_ip(ip_val)
                if ioc_res.is_malicious:
                    malicious_iocs.append(ioc_res)
                    suspicious_public_ips.add(ip_val)
                elif ip_val not in clean_ips and ip_val != "168.63.129.16":
                    suspicious_public_ips.add(ip_val)

    score = 0.0
    matched_high = mitre_ids.intersection(_HIGH_RISK_TECHNIQUES)
    score += len(matched_high) * 25.0

    matched_recon = mitre_ids.intersection(_RECON_TECHNIQUES)
    score += len(matched_recon) * 15.0

    if malicious_iocs:
        score += 40.0
    elif suspicious_public_ips:
        score += 20.0

    if not mitre_ids and not suspicious_public_ips:
        return {
            "model": "Model-C-MITRE-IoC",
            "is_incident": False,
            "abstain": True,
            "confidence_score": 0.30,
            "severity": SeverityLevel.LOW,
            "score": 5.0,
            "mitre_techniques": [],
            "rationale": "Không phát hiện kỹ thuật MITRE ATT&CK hoặc IoC độc hại nào liên quan (Model C bỏ phiếu trắng / abstain).",
        }

    normalized_score = min(100.0, max(20.0, score))
    is_incident = normalized_score >= 25.0

    if normalized_score >= 80.0 or any(m in _HIGH_RISK_TECHNIQUES for m in mitre_ids):
        sev = SeverityLevel.CRITICAL if len(matched_high) >= 2 or malicious_iocs else SeverityLevel.HIGH
    elif normalized_score >= 40.0:
        sev = SeverityLevel.MEDIUM
    else:
        sev = SeverityLevel.LOW

    if is_incident:
        confidence = 0.92 if malicious_iocs or len(matched_high) >= 2 else 0.85
        abstain = False
    else:
        confidence = 0.35
        abstain = True

    clean_mitre_ids = sorted([str(m).strip() for m in mitre_ids if m and str(m).strip()])
    rationale = f"MITRE phát hiện {len(clean_mitre_ids)} kỹ thuật ({', '.join(clean_mitre_ids)}). "
    if malicious_iocs:
        rationale += f"Xác nhận {len(malicious_iocs)} IoC độc hại từ CTI: {[i.value for i in malicious_iocs]}."
    elif suspicious_public_ips:
        rationale += f"Ghi nhận {len(suspicious_public_ips)} IP ngoại lai: {list(suspicious_public_ips)}."

    return {
        "model": "Model-C-MITRE-IoC",
        "is_incident": is_incident,
        "abstain": abstain,
        "confidence_score": confidence,
        "severity": sev,
        "score": normalized_score,
        "mitre_techniques": sorted(list(mitre_ids)),
        "rationale": rationale,
    }


def classify_attack_category_and_type(
    events: List[ParsedEvent],
    mitre_techs: Optional[Iterable[str]] = None,
) -> Tuple[AttackCategory, str, List[str]]:
    """Deterministically infer `(attack_category, attack_type, primary_mitre_tactics)` from events."""
    resolved_mitre: Set[str] = {str(m).strip().upper() for m in (mitre_techs or ()) if m}
    resolved_mitre.update(extract_event_mitre_ids(events, keys=("wazuh_mitre_ids",)))

    all_cmds = " ".join([build_event_search_blob(e) for e in events]).lower()
    all_descs = " ".join(
        [str((e.raw_attributes or {}).get("wazuh_rule_description", "")) for e in events]
    ).lower()
    all_groups = {
        str(g).lower()
        for e in events
        for g in ((e.raw_attributes or {}).get("wazuh_groups", []) or [])
        if g
    }
    all_sources = {(e.source_type or "").lower() for e in events}
    all_event_ids = {str(e.event_id) for e in events}
    all_rule_ids = {str((e.raw_attributes or {}).get("wazuh_rule_id", "")) for e in events}
    combined_cmd_desc = f"{all_cmds} {all_descs}"

    is_web = (
        any(
            k in combined_cmd_desc
            for k in (
                "web exploit", "sql injection", "web shell", "webshell",
                "path traversal", "w3wp", "httpd", "nginx", "tomcat",
                "apache", "php-cgi", "mod_jk", "workerenv in error state",
            )
        )
        or bool(re.search(r"\b(?:sqli|xss|rce)\b", combined_cmd_desc))
        or any(g in all_groups for g in ("web", "web_app", "web_attack"))
        or any(t.startswith("T1190") for t in resolved_mitre)
    )

    is_cred = (
        any(
            k in combined_cmd_desc
            for k in (
                "failed logins", "logon failure", "unusual external ip", "credential",
                "password", "spray", "brute force", "bruteforce", "promptforcreds",
                "promptforcredential", "creduiprompt", "wincredui.dll", "credui.dll",
                "bad password", "credential enumeration", "special privileges",
                "mimikatz", "dumpert", "sekurlsa", "sam dump", "ntds.dit",
                "reg save", "hklm\\sam", "hklm\\system", "hklm\\security", "sam hive",
                "ntdsutil", "harddiskvolumeshadowcopy", "kerberoast",
                "failed password", "invalid user", "authentication failure",
                "authentication error", "possible break-in attempt",
                "user unknown", "bad username", "comsvcs.dll", "minidump",
            )
        )
        or any(rid in {"60105", "60106", "60115", "60122", "60204"} for rid in all_rule_ids)
        or any("4625" in eid for eid in all_event_ids)
        or any(g in all_groups for g in ("authentication_failed", "authentication_failure"))
        or any(t.startswith(("T1110", "T1078", "T1003", "T1056")) for t in resolved_mitre)
    )

    is_privesc = (
        any(
            k in combined_cmd_desc
            for k in (
                "uac bypass", "fodhelper", "eventvwr", "sudo ", "suid", "setuid",
                "getsystem", "token impersonation", "juicypotato",
                "printspoofer", "privilege escalation", "elevate privileges",
                "userinitmprlogonscript", "currentversion\\run", "binpath=", "t1543.003",
                "__eventfilter", "root\\subscription", "commandlineeventconsumer",
            )
        )
        or bool(re.search(r"\bseimpersonate\b", combined_cmd_desc))
        or bool(re.search(r"\bsc(?:\.exe)?\s+config\b", combined_cmd_desc))
        or any(
            t.startswith(("T1548", "T1134", "T1068", "T1543", "T1037", "T1547", "T1546"))
            for t in resolved_mitre
        )
        or ("privilege_escalation" in all_groups and not is_cred)
    )

    is_lateral = (
        any(
            k in combined_cmd_desc
            for k in (
                "psexec", "wmiexec", "smbexec", "winrm", "wsmprovhost",
                "pass-the-hash", "pass the hash", "overpass", "lateral movement",
                "remote desktop", "rdp hijack", "dcom", "seenabledelegationprivilege",
            )
        )
        or ("wsman" in combined_cmd_desc and "bitsadmin" not in combined_cmd_desc)
        or bool(re.search(r"pipename:\s*\\lsass", combined_cmd_desc))
        or bool(re.search(r"\\\\[^\\\s]+\\(?:admin|c)\$", combined_cmd_desc))
        or any(t.startswith(("T1021", "T1550", "T1570")) for t in resolved_mitre)
        or ("lateral_movement" in all_groups)
    )

    is_recon = (
        any(
            k in combined_cmd_desc
            for k in (
                "sweep", "echo request", "syn packet", "banner grabbing",
                "port scan", "port_scan", "network_scan", "icmp sweep",
                "host discovery", "sharpview", "get-objectacl", "domain admins",
            )
        )
        or bool(re.search(r"\bscan(?:ning)?\b", combined_cmd_desc))
        or any(rid in {"5710", "5712", "5715"} for rid in all_rule_ids)
        or any(g in all_groups for g in ("network_scan", "reconnaissance"))
        or any("zeek" in src for src in all_sources)
        or any(t.startswith(("T1046", "T1018", "T1595", "T1087")) for t in resolved_mitre)
    )

    has_encoded_payload = any(
        "encoded_payload" in (e.raw_attributes or {}) or "decoded_command" in (e.raw_attributes or {})
        for e in events
    )
    is_malware = (
        any(
            k in combined_cmd_desc
            for k in (
                "powershell", "-enc", "encodedcommand", "downloadstring", "webclient",
                "schtasks", "malware", "trojan", "emotet", "reverse shell",
                "beacon", "payload.exe", "payload.ps1", "certutil", "meterpreter",
                "bitsadmin", "httplistener", "regsvr32", "vssadmin", "mshta", "msbuild",
                "ransomware", "ransom", ".locked", "cipher /w", "sdiagnhost",
                "executable file", "file created", "filecreate",
            )
        )
        or bool(re.search(r"(?<![a-z0-9])c2(?![a-z0-9])", combined_cmd_desc))
        or has_encoded_payload
        or any(g in all_groups for g in ("malware", "c2", "sysmon_file_create"))
        or any(
            t.startswith(("T1059", "T1027", "T1071", "T1105", "T1053", "T1197", "T1486", "T1490"))
            for t in resolved_mitre
        )
    )

    if is_web:
        return AttackCategory.WEB_ATTACK, "Exploit Public-Facing Web Application", ["Initial Access", "Execution"]
    if is_privesc:
        return AttackCategory.PRIVILEGE_ESCALATION, "Privilege Escalation & Token Abuse", ["Privilege Escalation"]
    if is_lateral:
        return AttackCategory.LATERAL_MOVEMENT, "Lateral Movement & Remote Execution", ["Lateral Movement"]
    if is_cred:
        cred_type, cred_tactics = resolve_credential_subtype(combined_cmd_desc, resolved_mitre)
        return AttackCategory.CREDENTIAL_ACCESS, cred_type, cred_tactics
    if is_recon:
        return AttackCategory.RECONNAISSANCE, "Network Scanning & Service Discovery", ["Reconnaissance", "Discovery"]
    if is_malware:
        malware_type = resolve_malware_subtype(
            combined_cmd_desc,
            all_groups,
            resolved_mitre,
            has_encoded_payload=has_encoded_payload,
        )
        tactics = infer_tactics_from_mitre(resolved_mitre) or ["Execution", "Defense Evasion"]
        if malware_type == "Endpoint Malware & C2 Reverse Shell":
            tactics = ["Execution", "Command and Control", "Defense Evasion"]
        return AttackCategory.MALWARE, malware_type, tactics
    if all_descs.strip() or any(e.process_name for e in events):
        return AttackCategory.UNKNOWN, "Host System & Process Anomaly", infer_tactics_from_mitre(resolved_mitre)
    return AttackCategory.UNKNOWN, "Unclassified Security Incident", infer_tactics_from_mitre(resolved_mitre)


__all__ = [
    "resolve_threat_intel_tools",
    "parse_attack_category",
    "infer_tactics_from_mitre",
    "evaluate_mitre_ioc",
    "classify_attack_category_and_type",
]
