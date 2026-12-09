# -*- coding: utf-8 -*-
"""Initial access vector identification, UTC/ICT attack timeline, MITRE tactics, and DFIR summary."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from design.modules.rca.attack_classifier_and_timeline import (
    format_root_cause_summary,
    format_timeline_action_desc,
    format_timeline_entry,
)
from src.lib.event_mitre_utils import (
    extract_decoded_command,
    extract_event_mitre_ids,
    infer_tactics_from_mitre,
    resolve_credential_subtype,
    resolve_malware_subtype,
    safe_int,
)
from src.lib.mitre_catalog import MITRE_TACTIC_ORDER
from src.lib.network_utils import is_private_ip
from src.lib.schemas import ParsedEvent, ProcessNode, RootCauseAnalysis, ThreatIntelEnrichment
from src.lib.time_utils import ensure_utc, format_vn_time

from .process_tree_builder import (
    BROWSER_AND_VIEWER_APPS,
    LOLBINS,
    OFFICE_APPLICATIONS,
    WEB_SERVER_APPS,
    build_process_tree,
)

logger = logging.getLogger("RCAAgent")


def identify_initial_access_vector(
    events: List[ParsedEvent],
    process_tree: List[ProcessNode],
) -> str:
    """Classify the initial access vector (Spearphishing Macro, Brute-Force, Web Exploit, Drive-by, etc.)."""
    if not events and not process_tree:
        return "Unknown / Insufficient Data"

    all_proc_names = {n.process_name.lower() for n in process_tree}
    for e in events:
        if e.process_name:
            all_proc_names.add(e.process_name.lower())
        if e.parent_process:
            all_proc_names.add(e.parent_process.lower())

    all_cmds_lower = " ".join([e.command_line or "" for e in events] + [n.command_line for n in process_tree]).lower()
    all_descriptions = " ".join([str(e.raw_attributes.get("wazuh_rule_description", "")) for e in events]).lower()
    all_rule_ids = {str(e.raw_attributes.get("wazuh_rule_id", "")) for e in events}
    all_groups = {g.lower() for e in events for g in e.raw_attributes.get("wazuh_groups", [])}

    has_office = any(app in all_proc_names for app in OFFICE_APPLICATIONS)
    macro_indicators = (".docm", ".xlsm", ".doc", ".xls", ".vbs", "macro", "invoice", "attachment", "phishing")
    has_macro_keywords = any(kw in all_cmds_lower or kw in all_descriptions for kw in macro_indicators)
    if has_office or ("winword" in all_cmds_lower) or ("excel" in all_cmds_lower):
        return "Spearphishing Attachment (Office Macro)"
    if has_macro_keywords and any(p in all_proc_names for p in ("powershell.exe", "cmd.exe", "wscript.exe")):
        return "Spearphishing Attachment (Office Macro)"

    brute_force_terms = (
        "failed logins", "multiple failed", "brute force", "brute-force",
        "password spraying", "remoteinteractive", "authentication_failed",
        "failed logon", "failed password",
    )
    has_brute_force = (
        any(term in all_descriptions or term in all_cmds_lower for term in brute_force_terms)
        or ("authentication_failed" in all_groups or "authentication_failures" in all_groups)
        or any(rid in {"60105", "60115", "60122", "60204", "5710", "5712"} for rid in all_rule_ids)
        or any("4625" in e.event_id for e in events)
    )
    if has_brute_force:
        all_ports = {str(e.dest_port) for e in events if e.dest_port}
        all_logon_types = {
            str((e.raw_attributes or {}).get("logonType") or (e.raw_attributes or {}).get("LogonType") or "")
            for e in events
        }
        proto_text = f"{all_descriptions} {all_cmds_lower}"
        if "winrm" in proto_text or "wsman" in proto_text or "5985" in all_ports or "5986" in all_ports:
            return "External Remote Services (WinRM / NTLM Brute-Force)"
        if "smb" in proto_text or "445" in all_ports:
            return "External Remote Services (SMB Brute-Force)"
        if "rdp" in proto_text or "remoteinteractive" in proto_text or "3389" in all_ports or "10" in all_logon_types:
            return "External Remote Services (RDP Brute-Force)"
        if "ssh" in proto_text or "sshd" in proto_text or "22" in all_ports or any(rid in {"5710", "5712"} for rid in all_rule_ids):
            return "External Remote Services (SSH Brute-Force)"
        if "3" in all_logon_types or any("4625" in e.event_id for e in events) or any(rid in {"60122", "60204", "60105"} for rid in all_rule_ids):
            return "External Remote Services (Network Logon / NTLM Brute-Force)"
        return "External Remote Services (Authentication Brute-Force)"

    has_web_server = any(app in all_proc_names for app in WEB_SERVER_APPS)
    web_exploit_terms = ("w3wp", "httpd", "nginx", "tomcat", "webshell", "cve-", "sql injection", "upload")
    has_web_indicators = (
        has_web_server
        or any(term in all_descriptions or term in all_cmds_lower for term in web_exploit_terms)
        or bool(re.search(r"\b(?:sqli|xss|rce)\b", f"{all_descriptions} {all_cmds_lower}"))
    )
    if has_web_indicators:
        if any(p in all_proc_names for p in ("cmd.exe", "powershell.exe", "sh", "bash")):
            return "Exploit Public-Facing Application (Web Exploit)"

    has_browser = any(app in all_proc_names for app in BROWSER_AND_VIEWER_APPS)
    drive_by_terms = ("http://", "https://", "download", "urlcache", "drive-by", "browser_exploit")
    if has_browser and any(term in all_cmds_lower or term in all_descriptions for term in drive_by_terms):
        return "Drive-by Compromise (Malicious Web Link)"

    if any(rid in {"60106", "60100"} for rid in all_rule_ids) or "unusual external ip" in all_descriptions:
        return "Valid Accounts (Compromised Credentials)"

    if any(k in all_cmds_lower or k in all_descriptions for k in ("reg save", "hklm\\sam", "hklm\\system", "hklm\\security", "mimikatz", "sekurlsa", "lsass", "comsvcs.dll", "ntdsutil")):
        return "Local Credential Dumping Execution"

    if any(k in all_cmds_lower or k in all_descriptions for k in ("vssadmin", "ransom", ".locked", "wbadmin delete", "cipher /w")):
        return "Local Ransomware / Destructive Execution"

    if any(p in all_proc_names for p in ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe")) or "powershell" in all_cmds_lower:
        return "Suspicious Script / PowerShell Execution"

    if (
        any(k in all_descriptions for k in ("file created", "filecreate", "dropped", "executable", "binary"))
        or "sysmon_file_create" in all_groups
        or any(p in LOLBINS for p in all_proc_names)
    ):
        return "Suspicious Binary Drop / LOLBin Execution"

    if process_tree:
        return "Untrusted Local Process Execution"

    return "Unknown / Unclassified Initial Access"


def build_attack_timeline(events: List[ParsedEvent]) -> List[str]:
    """Build UTC/ICT chronological timeline using `src.lib.time_utils` and `design.modules.rca` templates."""
    if not events:
        return ["Không có sự kiện nào được ghi nhận để phân tích dòng thời gian."]

    def _event_utc(e: ParsedEvent) -> datetime:
        return ensure_utc(e.timestamp) or datetime.now(timezone.utc)

    sorted_events = sorted(events, key=_event_utc)
    timeline: List[str] = []

    for evt in sorted_events:
        utc_ts = _event_utc(evt)
        ts_utc_str = utc_ts.strftime("%Y-%m-%d %H:%M:%S UTC")
        ts_ict_str = format_vn_time(utc_ts, "%H:%M:%S ICT")
        proc = evt.process_name or (evt.process_path.replace("/", "\\").split("\\")[-1] if evt.process_path else "System")

        raw = evt.raw_attributes or {}
        event_id = evt.event_id
        event_id_clean = event_id.strip()
        num_match = re.search(r"(?:sysmon|evtx|rule|wazuh)?[-_:\s]*(\d+)", event_id_clean, re.IGNORECASE)
        event_num = num_match.group(1) if num_match else ""
        groups = [g.lower() for g in raw.get("wazuh_groups", [])]

        if (
            event_num == "11"
            or "file" in event_id_clean.lower()
            or "sysmon_file_create" in groups
            or "syscheck" in groups
            or "targetFilename" in raw
            or "target_filename" in raw
            or "syscheck_path" in raw
        ):
            target_file = (
                raw.get("targetFilename")
                or raw.get("target_filename")
                or raw.get("syscheck_path")
                or raw.get("target_object")
            )
            if not target_file:
                path_match = re.search(r"([A-Za-z]:\\[^\s'\"<>|]+)", str(evt.command_line or raw.get("full_log") or ""))
                target_file = path_match.group(1) if path_match else (evt.file_hash or "tệp tin đích (không rõ đường dẫn)")
            action_desc = format_timeline_action_desc(
                "file",
                proc_name=proc,
                file_path=target_file,
                rule_desc=raw.get("wazuh_rule_description") or "File Creation",
            )
        elif event_num == "3" or "sysmon_network_connect" in groups or "zeek" in evt.source_type.lower() or (evt.dest_ip and not evt.command_line):
            action_desc = format_timeline_action_desc(
                "network",
                proc_name=proc,
                src_ip=evt.source_ip or "Local",
                dst_ip=evt.dest_ip or "unknown",
                dst_port=evt.dest_port or "?",
                rule_desc=raw.get("wazuh_rule_description") or "Outbound Connection",
            )
        elif event_num in ("4624", "4625") or "logon" in event_id_clean.lower() or "authentication_failed" in groups or "authentication_success" in groups:
            status_str = "thành công" if event_num == "4624" or "authentication_success" in groups else "thất bại (Failed Logon / Spray)"
            user_str = evt.user_name or "Unknown User"
            ip_str = evt.source_ip or "Local"
            action_desc = format_timeline_action_desc(
                "auth",
                user_name=user_str,
                description=f"Xác thực {status_str} từ nguồn {ip_str}",
            )
        elif event_num in ("1", "4688") or "sysmon_process_creation" in groups or evt.command_line:
            cmd_display = evt.command_line or proc
            if len(cmd_display) > 120:
                cmd_display = cmd_display[:117] + "..."
            decoded_cmd = extract_decoded_command(evt)
            if decoded_cmd:
                dec_disp = decoded_cmd if len(decoded_cmd) <= 120 else decoded_cmd[:117] + "..."
                cmd_display = f"{cmd_display} | Decoded: {dec_disp}"
            action_desc = format_timeline_action_desc(
                "process",
                proc_name=proc,
                pid=raw.get("process_id") or raw.get("pid") or "?",
                ppid=raw.get("parent_process_id") or raw.get("ppid") or evt.parent_process or "?",
                cmd_part=cmd_display,
            )
        else:
            rule_desc = raw.get("wazuh_rule_description") or f"Cảnh báo bảo mật {event_id}"
            action_desc = format_timeline_action_desc("alert", description=rule_desc)

        timeline.append(format_timeline_entry(ts_utc_str, ts_ict_str, proc, action_desc))

    return timeline


def infer_mitre_tactics(
    events: List[ParsedEvent],
    initial_vector: str,
    threat_intel: Optional[ThreatIntelEnrichment] = None,
    *,
    rag_kb: Optional[Any] = None,
    enable_rag: bool = True,
) -> List[str]:
    """Infer ordered MITRE ATT&CK tactic chain from events, ThreatIntel, and optional RAG KB."""
    detected: Set[str] = set()
    valid_tactics_map: Dict[str, str] = {t.lower(): t for t in MITRE_TACTIC_ORDER}

    all_cmds = " ".join([e.command_line or "" for e in events]).lower()
    all_descs = " ".join([str(e.raw_attributes.get("wazuh_rule_description", "")) for e in events]).lower()
    all_groups = {g.lower() for e in events for g in e.raw_attributes.get("wazuh_groups", [])}

    is_failed_auth_only = bool(
        events
        and not any(e.process_name for e in events)
        and (
            "authentication_failed" in all_groups
            or "authentication_failures" in all_groups
            or any("4625" in str(e.event_id) for e in events)
        )
        and not any("4624" in str(e.event_id) or "authentication_success" in ((e.raw_attributes or {}).get("wazuh_groups") or []) for e in events)
    )
    if "Unknown" not in initial_vector and "Insufficient" not in initial_vector and not is_failed_auth_only:
        detected.add("Initial Access")

    has_proc_exec = any(bool(e.process_name or e.process_path) for e in events)
    if (
        has_proc_exec
        or any(p in all_cmds for p in ("powershell", "cmd.exe", "wscript", "cscript", "certutil", "mshta"))
        or any(g in all_groups for g in ("sysmon_process_creation", "execution"))
    ):
        detected.add("Execution")

    if "schtasks" in all_cmds or "currentversion\\run" in all_cmds or "persistence" in all_groups or "persistence" in all_descs:
        detected.add("Persistence")

    if any(term in all_cmds for term in ("-enc", "encodedcommand", "-windowstyle hidden", "bypass", "-w hidden")) or any(
        term in all_descs for term in ("obfuscated", "encoded", "defense evasion")
    ):
        detected.add("Defense Evasion")

    if (
        ("authentication_failed" in all_groups)
        or any("4625" in e.event_id for e in events)
        or any(term in all_descs for term in ("failed logins", "spray", "mimikatz", "credential"))
    ):
        detected.add("Credential Access")

    if any(term in all_cmds for term in ("whoami", "net user", "net localgroup", "ipconfig", "systeminfo", "quser", "port_scan")):
        detected.add("Discovery")

    if (
        any(e.dest_ip for e in events)
        or any(term in all_cmds for term in ("downloadstring", "webclient", "invoke-webrequest", "http://", "https://", "curl", "wget"))
        or any(g in all_groups for g in ("sysmon_network_connect", "c2"))
    ):
        detected.add("Command and Control")

    all_mitre_ids: List[str] = []
    if threat_intel and threat_intel.mitre_techniques:
        for tid in threat_intel.mitre_techniques:
            tid_norm = str(tid).strip().upper()
            if tid_norm and tid_norm not in all_mitre_ids:
                all_mitre_ids.append(tid_norm)
    for tid_norm in extract_event_mitre_ids(events):
        if tid_norm not in all_mitre_ids:
            all_mitre_ids.append(tid_norm)

    detected.update(infer_tactics_from_mitre(all_mitre_ids, ordered=False))

    if enable_rag and rag_kb is not None and hasattr(rag_kb, "get_mitre_technique"):
        for t_id in all_mitre_ids:
            try:
                tech_info = rag_kb.get_mitre_technique(t_id)
                if isinstance(tech_info, dict) and tech_info.get("tactic"):
                    for part in re.split(r"[,;/]", str(tech_info["tactic"])):
                        canonical = valid_tactics_map.get(part.strip().lower())
                        if canonical:
                            detected.add(canonical)
            except Exception as exc:
                logger.debug(f"Tra cứu RAG tactic cho {t_id} thất bại: {exc}")

    ordered = [t for t in MITRE_TACTIC_ORDER if t in detected]
    if not ordered and events:
        ordered = ["Initial Access", "Execution"]
    return ordered


def generate_root_cause_summary(
    initial_vector: str,
    patient_zero: Optional[ProcessNode],
    process_tree: List[ProcessNode],
    tactics: List[str],
    timeline: List[str],
    threat_intel: Optional[ThreatIntelEnrichment] = None,
) -> str:
    """Assemble the 6-section Tier-3 DFIR root-cause summary via `design.modules.rca`."""
    pz_info = "Không xác định được tiến trình gốc"
    if patient_zero:
        pz_info = f"{patient_zero.process_name} (PID: {patient_zero.process_id}) [Lệnh: {patient_zero.command_line}]"

    tactics_str = " -> ".join(tactics) if tactics else "N/A"
    tree_flow = " -> ".join([n.process_name for n in process_tree]) if process_tree else "N/A"

    c2_info = "Không ghi nhận máy chủ C2 ngoài mạng."
    if threat_intel:
        iocs = threat_intel.extracted_iocs or threat_intel.indicators or []
        malicious_c2 = []
        for ioc in iocs:
            if ioc.is_malicious and ioc.value:
                score_txt = f", score={ioc.reputation_score}" if ioc.reputation_score is not None else ""
                malicious_c2.append(f"{ioc.value} ({ioc.ioc_type}{score_txt})")
        c2_parts: List[str] = []
        if malicious_c2:
            c2_parts.append(f"Kết nối máy chủ C2 độc hại: {', '.join(malicious_c2)}")
        if threat_intel.related_threat_actors:
            c2_parts.append(f"Nhóm đe dọa (Threat Actors): {', '.join(threat_intel.related_threat_actors)}")
        if c2_parts:
            c2_info = " | ".join(c2_parts)

    return format_root_cause_summary(
        initial_vector=initial_vector,
        patient_zero_info=pz_info,
        tree_flow=tree_flow,
        process_count=len(process_tree),
        tactics_str=tactics_str,
        c2_info=c2_info,
        timeline_count=len(timeline),
        patient_zero_name=patient_zero.process_name if patient_zero else None,
    )


def classify_confirmed_attack_and_scope(
    events: List[ParsedEvent],
    process_tree: List[ProcessNode],
    initial_vector: str,
    patient_zero: Optional[ProcessNode],
) -> Tuple[str, str]:
    """Determine `(confirmed_attack_type, attack_scope)` prioritizing Web/Cred/Recon before Malware."""
    all_descs = " ".join([str((e.raw_attributes or {}).get("wazuh_rule_description", "")) for e in events]).lower()
    all_cmds = " ".join([e.command_line or "" for e in events] + [n.command_line for n in process_tree]).lower()
    all_rule_ids = {str((e.raw_attributes or {}).get("wazuh_rule_id", "")) for e in events}
    all_groups = {
        str(g).lower()
        for e in events
        for g in ((e.raw_attributes or {}).get("wazuh_groups", []) or [])
        if g
    }
    all_proc_names = {n.process_name.lower() for n in process_tree if n.process_name}
    for e in events:
        if e.process_name:
            all_proc_names.add(e.process_name.lower())
        if e.parent_process:
            all_proc_names.add(e.parent_process.lower())

    all_proc_stems = {p.rsplit(".", 1)[0] for p in all_proc_names}
    web_server_stems = {w.rsplit(".", 1)[0] for w in WEB_SERVER_APPS} | {"apache2"}
    combined_text = f"{all_cmds} {all_descs}"

    is_routine_benign = all(
        str((e.raw_attributes or {}).get("wazuh_rule_id", "")) == "60100"
        or (
            (safe_int((e.raw_attributes or {}).get("wazuh_rule_level"), 0) or 0) <= 4
            and "routine" in str((e.raw_attributes or {}).get("wazuh_rule_description", "")).lower()
        )
        for e in events
    ) and not patient_zero

    is_web = (
        "Exploit Public-Facing Application" in initial_vector
        or any(app in all_proc_names for app in WEB_SERVER_APPS)
        or any(stem in web_server_stems for stem in all_proc_stems)
        or any(k in combined_text for k in ("webshell", "web shell", "sql injection", "union select", "path traversal", "web exploit"))
        or bool(re.search(r"\b(?:sqli|xss|rce)\b", combined_text))
        or any(g in all_groups for g in ("web", "web_app", "web_attack"))
    )
    is_cred = (
        "Brute-Force" in initial_vector
        or "Compromised Credentials" in initial_vector
        or any(
            term in combined_text
            for term in (
                "failed logins", "multiple failed", "password spraying", "unusual external ip",
                "credential", "failed password", "invalid user", "authentication failure",
                "mimikatz", "sekurlsa", "comsvcs.dll", "minidump", "ntdsutil", "ntds.dit", "dumpert",
                "reg save", "hklm\\sam", "hklm\\system", "hklm\\security", "sam hive", "sam dump",
            )
        )
        or any(rid in {"60105", "60106", "60115", "60122", "60204"} for rid in all_rule_ids)
        or any("4625" in str(e.event_id) for e in events)
        or any("authentication_failed" in g or "authentication_failure" in g for g in all_groups)
    )
    is_recon = (
        any(
            term in combined_text
            for term in (
                "sweep", "echo request", "syn packet", "port scan", "port_scan",
                "network_scan", "icmp sweep", "host discovery", "reconnaissance",
                "banner grabbing", "nmap", "masscan", "sharpview",
            )
        )
        or bool(re.search(r"(?<![a-z0-9_])scan(?:ning)?(?![a-z0-9_])", combined_text))
        or any(rid in {"5710", "5712", "5715"} for rid in all_rule_ids)
        or any(g in all_groups for g in ("network_scan", "reconnaissance", "port_scan", "vulnerability_scan"))
    )
    has_encoded_payload = any(
        "encoded_payload" in (e.raw_attributes or {}) or "decoded_command" in (e.raw_attributes or {})
        for e in events
    )
    resolved_mitre = extract_event_mitre_ids(events)
    is_malware = (
        any(
            k in initial_vector.lower()
            for k in (
                "spearphishing attachment", "office macro", "drive-by", "macro",
                "malware", "powershell", "c2", "trojan", "ransomware", "binary drop",
            )
        )
        or any(
            k in combined_text
            for k in (
                "powershell", "-enc", "encodedcommand", "downloadstring", "webclient",
                "schtasks", "malware", "trojan", "emotet", "reverse shell",
                "beacon", "payload.exe", "payload.ps1", "certutil", "meterpreter",
                "bitsadmin", "mshta", "regsvr32", "vssadmin", "ransomware",
                "ransom", ".locked", "cipher /w", "sdiagnhost", "executable file",
                "file created", "filecreate",
            )
        )
        or bool(re.search(r"(?<![a-z0-9])c2(?![a-z0-9])", combined_text))
        or has_encoded_payload
        or any(g in all_groups for g in ("malware", "c2", "sysmon_file_create"))
        or any(p in LOLBINS for p in all_proc_names)
    )

    if is_routine_benign:
        return (
            "Normal Administrative Activity (Benign)",
            "Nội bộ máy trạm - Hoạt động người dùng hợp lệ (Không có nguy cơ lây lan)",
        )
    if is_web:
        confirmed_attack_type = "Exploit Public-Facing Web Application"
    elif is_cred:
        confirmed_attack_type, _ = resolve_credential_subtype(combined_text, resolved_mitre)
    elif is_recon:
        confirmed_attack_type = "Network Scanning & Service Discovery"
    elif is_malware:
        confirmed_attack_type = resolve_malware_subtype(
            combined_text,
            all_groups,
            resolved_mitre,
            has_encoded_payload=has_encoded_payload,
        )
    else:
        confirmed_attack_type = "Host System & Process Anomaly"

    hosts = sorted({e.host_name for e in events if e.host_name and e.host_name.upper() not in {"UNKNOWN", ""}})
    users = sorted({e.user_name for e in events if e.user_name and e.user_name.upper() not in {"UNKNOWN", ""}})
    c2_ips = sorted({
        e.dest_ip
        for e in events
        if e.dest_ip and not is_private_ip(e.dest_ip, allow_doc_test_nets=True, invalid_as_private=True)
    })

    scope_parts: List[str] = []
    if hosts:
        scope_parts.append(f"Máy trạm {', '.join(hosts)}")
    if users:
        scope_parts.append(f"Tài khoản {', '.join(users)}")
    if c2_ips:
        scope_parts.append(f"Kết nối C2 ngoại lai {', '.join(c2_ips)}")
    attack_scope = " | ".join(scope_parts) if scope_parts else "Phạm vi nội bộ máy trạm"
    return confirmed_attack_type, attack_scope


def analyze_rca_events(
    events: List[ParsedEvent],
    threat_intel: Optional[ThreatIntelEnrichment] = None,
    *,
    rag_kb: Optional[Any] = None,
    enable_rag: bool = True,
) -> RootCauseAnalysis:
    """Run full deterministic DFIR RCA pipeline over `ParsedEvent` list."""
    logger.info(f"RCAAgent tiếp nhận {len(events)} sự kiện an ninh để phân tích.")
    if not events:
        return RootCauseAnalysis(
            initial_access_vector="Unknown / Insufficient Data",
            attack_timeline=["Không có sự kiện nào được ghi nhận để phân tích."],
            process_tree=[],
            mitre_tactics=[],
            root_cause_summary="Không đủ dữ liệu sự kiện để tái hiện cây tiến trình và nguyên nhân gốc rễ.",
            confirmed_attack_type="Unknown / Insufficient Data",
            attack_scope="Không xác định phạm vi",
        )

    process_tree = build_process_tree(events)
    patient_zero = next((n for n in process_tree if n.is_malicious_origin), None)
    initial_vector = identify_initial_access_vector(events, process_tree)
    attack_timeline = build_attack_timeline(events)
    mitre_tactics = infer_mitre_tactics(
        events,
        initial_vector,
        threat_intel,
        rag_kb=rag_kb,
        enable_rag=enable_rag,
    )
    confirmed_attack_type, attack_scope = classify_confirmed_attack_and_scope(
        events,
        process_tree,
        initial_vector,
        patient_zero,
    )
    summary = generate_root_cause_summary(
        initial_vector=initial_vector,
        patient_zero=patient_zero,
        process_tree=process_tree,
        tactics=mitre_tactics,
        timeline=attack_timeline,
        threat_intel=threat_intel,
    )

    return RootCauseAnalysis(
        initial_access_vector=initial_vector,
        attack_timeline=attack_timeline,
        process_tree=process_tree,
        mitre_tactics=mitre_tactics,
        root_cause_summary=summary,
        confirmed_attack_type=confirmed_attack_type,
        attack_scope=attack_scope,
    )


__all__ = [
    "identify_initial_access_vector",
    "build_attack_timeline",
    "infer_mitre_tactics",
    "generate_root_cause_summary",
    "classify_confirmed_attack_and_scope",
    "analyze_rca_events",
]
