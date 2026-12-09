# -*- coding: utf-8 -*-
"""Context extraction, IP classification, and NIST SP 800-61 scenario classification for Response."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from src.lib.event_mitre_utils import extract_event_mitre_ids
from src.lib.network_utils import is_private_ip
from src.lib.rbac import is_protected_process
from src.lib.state import IncidentState

SYSTEM_ACCOUNTS: Set[str] = {
    "system",
    "local service",
    "network service",
    "anonymous logon",
    "dwm-1",
    "umfd-1",
}

WEB_SERVER_PROCS: Tuple[str, ...] = (
    "nginx",
    "apache",
    "httpd",
    "iis",
    "w3wp",
    "tomcat",
    "php",
)

SHELL_NAMES: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "bash",
    "sh",
    "nc",
    "php-cgi",
    "cmd",
    "powershell",
    "pwsh",
    "nc.exe",
    "netcat",
}

WEB_ATTACK_KEYWORDS: Tuple[str, ...] = (
    "web_attack",
    "web attack",
    "sql injection",
    "sqli",
    "xss",
    "cross-site scripting",
    "webshell",
    "web shell",
    "exploit public-facing",
)

RECON_KEYWORDS: Tuple[str, ...] = (
    "reconnaissance",
    "network scanning",
    "port scan",
    "icmp sweep",
    "service discovery",
    "syn scan",
)

RANSOMWARE_KEYWORDS: Tuple[str, ...] = (
    "ransomware",
    "vssadmin",
    "shadow copy",
    "shadowcopy",
    "data encrypted",
)

PRIVESC_KEYWORDS: Tuple[str, ...] = (
    "privilege_escalation",
    "privilege escalation",
    "leo thang đặc quyền",
    "sudo",
)


def is_private_response_ip(ip_str: Optional[str]) -> bool:
    """Check whether an IP is internal/loopback/link-local while keeping RFC 5737 test nets external."""
    return is_private_ip(
        ip_str,
        allow_doc_test_nets=True,
        invalid_as_private=False,
        empty_as_private=True,
    )


def _is_critical_process(process_name: str, playbooks: Optional[Any] = None) -> bool:
    if is_protected_process(process_name):
        return True
    checker = getattr(playbooks, "is_critical_system_process", None) if playbooks is not None else None
    return bool(callable(checker) and checker(process_name))


def extract_response_context(
    state: IncidentState,
    playbooks: Optional[Any] = None,
) -> Dict[str, Any]:
    """Extract target hosts, users, processes, external/source IPs, and Wazuh agents from IncidentState."""
    hosts: Set[str] = set()
    users: Set[str] = set()
    processes: Set[str] = set()
    external_ips: Set[str] = set()
    source_ips: Set[str] = set()
    wazuh_agents: List[Dict[str, Optional[str]]] = []

    for event in state.parsed_events:
        if event.host_name and event.host_name not in {"UNKNOWN-HOST", ""}:
            hosts.add(event.host_name)

        if event.user_name and event.user_name.lower() not in SYSTEM_ACCOUNTS:
            users.add(event.user_name)

        if event.process_name:
            processes.add(event.process_name)

        if event.dest_ip and not is_private_response_ip(event.dest_ip):
            external_ips.add(event.dest_ip)

        if event.source_ip:
            if not is_private_response_ip(event.source_ip):
                external_ips.add(event.source_ip)
            elif event.source_ip.strip() not in {"127.0.0.1", "::1"}:
                source_ips.add(event.source_ip.strip())

        raw_attrs = event.raw_attributes or {}
        agent_id = raw_attrs.get("wazuh_agent_id")
        if agent_id:
            wazuh_agents.append(
                {
                    "id": str(agent_id),
                    "name": raw_attrs.get("wazuh_agent_name") or event.host_name or f"agent-{agent_id}",
                    "ip": event.source_ip or event.dest_ip,
                }
            )

    if state.threat_intel:
        for ioc in state.threat_intel.extracted_iocs:
            if ioc.ioc_type.upper() == "IP" and not is_private_response_ip(ioc.value):
                external_ips.add(ioc.value)

    if state.rca_result and state.rca_result.process_tree:
        for node in state.rca_result.process_tree:
            if not node.process_name:
                continue
            if not node.is_malicious_origin and _is_critical_process(node.process_name, playbooks=playbooks):
                continue
            processes.add(node.process_name)

    return {
        "hosts": sorted(hosts),
        "users": sorted(users),
        "processes": sorted(processes),
        "external_ips": sorted(external_ips),
        "source_ips": sorted(source_ips),
        "wazuh_agents": wazuh_agents,
    }


def collect_valid_targets(
    state: IncidentState,
    context: Optional[Dict[str, Any]] = None,
    playbooks: Optional[Any] = None,
) -> Set[str]:
    """Collect normalized lowercase valid target identifiers present in incident context."""
    ctx = context if context is not None else extract_response_context(state, playbooks=playbooks)
    valid_targets: Set[str] = set()
    for key in ("hosts", "users", "processes", "external_ips", "source_ips"):
        for val in ctx.get(key, []):
            if val and str(val).strip():
                valid_targets.add(str(val).strip().lower())
    for ag in ctx.get("wazuh_agents", []):
        if isinstance(ag, dict):
            if ag.get("id"):
                valid_targets.add(f"agent-{str(ag['id']).strip().lower()}")
            if ag.get("name"):
                valid_targets.add(str(ag["name"]).strip().lower())
            if ag.get("ip"):
                valid_targets.add(str(ag["ip"]).strip().lower())
    return valid_targets


def classify_attack_scenario(
    state: IncidentState,
    context: Dict[str, Any],
) -> Dict[str, Any]:
    """Classify the incident into NIST SP 800-61 response scenario flags."""
    rca = state.rca_result
    triage = state.triage_result
    cti = state.threat_intel
    processes: List[str] = context.get("processes", [])
    hosts: List[str] = context.get("hosts", [])
    users: List[str] = context.get("users", [])

    triage_cat_str = ""
    if triage and triage.attack_category:
        triage_cat_str = str(
            triage.attack_category.value
            if hasattr(triage.attack_category, "value")
            else triage.attack_category
        ).upper()

    triage_type = triage.attack_type.lower() if triage and triage.attack_type else ""
    rca_type = rca.confirmed_attack_type.lower() if rca and rca.confirmed_attack_type else ""
    rca_vector = rca.initial_access_vector.lower() if rca and rca.initial_access_vector else ""
    summary_text = triage.summary.lower() if triage and triage.summary else ""
    combined_text = f"{triage_type} {rca_type} {rca_vector} {summary_text}"
    cmd_lines_text = " ".join((e.command_line or "").lower() for e in state.parsed_events)

    mitre_techniques = {m.lower() for m in (cti.mitre_techniques if cti else [])}
    mitre_techniques.update(
        m.lower() for m in extract_event_mitre_ids(state.parsed_events, keys=("wazuh_mitre_ids",))
    )
    event_rule_ids = {
        str((e.raw_attributes or {}).get("wazuh_rule_id") or "").strip()
        for e in state.parsed_events
    }
    event_groups = {
        str(g).strip().lower()
        for e in state.parsed_events
        for g in ((e.raw_attributes or {}).get("wazuh_groups") or [])
        if g
    }
    event_ids = {str(e.event_id or "").lower() for e in state.parsed_events}
    event_descs = " ".join(
        str((e.raw_attributes or {}).get("wazuh_rule_description") or "").lower()
        for e in state.parsed_events
    )
    all_auth_text = f"{combined_text} {event_descs} {cmd_lines_text}"

    has_web_service = any(
        w in combined_text
        or any(w in p.lower() for p in processes)
        or any(w in (e.parent_process or "").lower() for e in state.parsed_events)
        for w in WEB_SERVER_PROCS
    )

    is_web_attack = (
        triage_cat_str == "WEB_ATTACK"
        or any(kw in combined_text for kw in WEB_ATTACK_KEYWORDS)
        or ("rce" in combined_text and has_web_service)
        or "t1190" in mitre_techniques
        or "t1505.003" in mitre_techniques
    )

    is_reconnaissance = (
        triage_cat_str == "RECONNAISSANCE"
        or any(kw in combined_text for kw in RECON_KEYWORDS)
        or "t1046" in mitre_techniques
        or "t1595" in mitre_techniques
    )

    is_ransomware = (
        any(kw in combined_text or kw in cmd_lines_text for kw in RANSOMWARE_KEYWORDS)
        or "t1486" in mitre_techniques
        or "t1490" in mitre_techniques
    )

    is_privilege_escalation = (
        triage_cat_str == "PRIVILEGE_ESCALATION"
        or any(kw in combined_text for kw in PRIVESC_KEYWORDS)
        or "t1548" in mitre_techniques
        or "t1068" in mitre_techniques
        or any(m.startswith("t1548.") for m in mitre_techniques)
    )

    is_specialized_scenario = (
        is_web_attack or is_reconnaissance or is_ransomware or is_privilege_escalation
    )

    has_brute_force_signal = (
        any(
            kw in all_auth_text
            for kw in (
                "brute force",
                "brute-force",
                "bruteforce",
                "password spraying",
                "multiple failed",
                "failed logins",
                "failed logon",
                "failed password",
            )
        )
        or "t1110" in mitre_techniques
        or bool(event_rule_ids & {"60122", "60204", "60105"})
        or bool(event_groups & {"authentication_failed", "authentication_failures"})
        or any("4625" in eid for eid in event_ids)
    )
    has_auth_success = (
        bool(event_groups & {"authentication_success"})
        or any("4624" in eid for eid in event_ids)
        or "logon success" in all_auth_text
        or "compromised" in all_auth_text
    )
    has_c2_or_exec_or_dump = (
        "c2" in all_auth_text
        or "command and control" in all_auth_text
        or "reverse shell" in all_auth_text
        or "downloadstring" in cmd_lines_text
        or "powershell" in all_auth_text
        or bool(processes)
        or is_ransomware
        or is_web_attack
        or is_privilege_escalation
        or any(m.startswith(("t1059", "t1071", "t1105", "t1486", "t1003")) for m in mitre_techniques)
    )
    is_brute_force = (
        has_brute_force_signal
        and not has_c2_or_exec_or_dump
        and not has_auth_success
        and "phish" not in all_auth_text
        and "t1566" not in mitre_techniques
    )

    if "winrm" in all_auth_text or "wsman" in all_auth_text or "5985" in all_auth_text:
        brute_force_protocol = "winrm"
    elif "smb" in all_auth_text or "445" in all_auth_text:
        brute_force_protocol = "smb"
    elif "rdp" in all_auth_text or "3389" in all_auth_text:
        brute_force_protocol = "rdp"
    elif "ssh" in all_auth_text or "22" in all_auth_text:
        brute_force_protocol = "ssh"
    else:
        brute_force_protocol = "winrm"

    if is_brute_force:
        is_phishing_or_credential = False
        is_malware_or_c2 = False
    elif is_specialized_scenario:
        is_phishing_or_credential = (
            "phish" in combined_text
            or "credential" in combined_text
            or "brute" in combined_text
            or "t1110" in mitre_techniques
            or "t1566" in mitre_techniques
        )
        is_malware_or_c2 = False
    else:
        is_phishing_or_credential = (
            "phish" in rca_vector
            or "credential" in rca_vector
            or "brute" in rca_vector
            or "account" in rca_vector
            or "logon" in rca_vector
            or "rdp" in rca_vector
            or "t1078" in mitre_techniques
            or "t1110" in mitre_techniques
            or "t1003" in mitre_techniques
            or "t1566" in mitre_techniques
            or bool(users)
        )
        is_malware_or_c2 = (
            "malware" in rca_vector
            or "macro" in rca_vector
            or "exploit" in rca_vector
            or "powershell" in summary_text
            or "trojan" in summary_text
            or bool(processes)
            or bool(hosts)
            or not is_phishing_or_credential
        )

    return {
        "triage_cat_str": triage_cat_str,
        "mitre_techniques": mitre_techniques,
        "is_web_attack": is_web_attack,
        "is_reconnaissance": is_reconnaissance,
        "is_ransomware": is_ransomware,
        "is_privilege_escalation": is_privilege_escalation,
        "is_specialized_scenario": is_specialized_scenario,
        "is_brute_force": is_brute_force,
        "brute_force_protocol": brute_force_protocol,
        "is_phishing_or_credential": is_phishing_or_credential,
        "is_malware_or_c2": is_malware_or_c2,
    }


__all__ = [
    "PRIVESC_KEYWORDS",
    "RANSOMWARE_KEYWORDS",
    "RECON_KEYWORDS",
    "SHELL_NAMES",
    "SYSTEM_ACCOUNTS",
    "WEB_ATTACK_KEYWORDS",
    "WEB_SERVER_PROCS",
    "classify_attack_scenario",
    "collect_valid_targets",
    "extract_response_context",
    "is_private_response_ip",
]
