# -*- coding: utf-8 -*-
"""13 Mordor/LogHub behavioral MITRE rules, CTI actor mapping, and precision-guarded RAG lookup."""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Dict, List, Optional, Set

from src.lib.event_mitre_utils import extract_decoded_command, safe_int
from src.lib.schemas import IoCItem, ParsedEvent
from src.lib.security_guard import sanitize_prompt_text

from .ioc_extractor_and_lookup import resolve_threat_intel_tools

logger = logging.getLogger("ThreatIntelAgent")

_SC_SERVICE_MOD_REGEX = re.compile(r"\bsc(?:\.exe)?\s+(?:config|create)\b", re.IGNORECASE)
_SMB_ADMIN_SHARE_REGEX = re.compile(r"\\\\[^\\\s]+\\(?:admin|c)\$", re.IGNORECASE)

_WINDOWS_EVENT_BOILERPLATE_PREFIXES = (
    "the handle to an object was closed",
    "a handle to an object was requested",
    "an attempt was made to access an object",
    "a process has exited",
    "a privileged service was called",
    "a token right was adjusted",
    "process accessed:",
    "the windows filtering platform has permitted",
    "special privileges assigned to new logon",
    "an account was successfully logged on",
    "group membership information",
    "an account was logged off",
)

_GENERIC_MITRE_NAME_WORDS = frozenset({
    "system", "binary", "proxy", "execution", "command", "scripting",
    "interpreter", "windows", "linux", "service", "services", "account",
    "accounts", "discovery", "remote", "local", "network", "file", "files",
    "process", "registry", "access", "control", "inhibit", "recovery",
    "indicator", "removal", "clear", "event", "logs", "data", "encrypted",
    "impact", "valid", "domain", "tool", "transfer", "ingress", "obfuscated",
    "encoded", "information", "modify", "create", "capture", "input", "gui",
    "credential", "credentials", "dumping", "memory", "application", "layer",
    "protocol", "protocols", "scheduled", "task", "tasks", "empire", "userland",
    "security", "dataset", "breach", "bank", "cloud", "exploit", "public",
    "facing", "brute", "force", "elevation", "mechanism", "abuse", "theft",
    "external", "internal", "native", "standard", "other", "using", "from",
    "with", "host", "client", "server", "session", "interactive", "script",
    "scripts", "shell", "software", "hardware", "device", "user", "users",
    "group", "groups", "permission", "permissions", "privilege", "privileges",
    "signed", "indirect", "automated", "default", "caching", "share", "shares",
    "admin", "admins", "net",
})


def is_trivial_benign_event(evt: ParsedEvent, has_malicious_iocs: bool) -> bool:
    """Identify trivial benign events (e.g. `ping 8.8.8.8`, routine logon) to skip RAG."""
    raw_attrs = evt.raw_attributes or {}
    cmd = (evt.command_line or "").strip()
    decoded = extract_decoded_command(evt) or ""
    desc = str(raw_attrs.get("wazuh_rule_description") or "").strip()
    rule_id = str(raw_attrs.get("wazuh_rule_id") or "").strip()
    lvl = safe_int(raw_attrs.get("wazuh_rule_level"), 0) or 0
    groups = [str(g).lower() for g in (raw_attrs.get("wazuh_groups") or []) if g]

    if has_malicious_iocs or lvl >= 5 or decoded:
        return False
    if rule_id in {"60100", "5715"} and 1 <= lvl <= 4:
        return True
    if 1 <= lvl <= 4 and "routine" in desc.lower() and (
        "authentication_success" in groups
        or any(g in {"windows", "system", "antivirus", "dns", "sysmon", "sshd"} for g in groups)
    ):
        return True
    if desc:
        return False
    if not cmd:
        return True
    cmd_lower = cmd.lower()
    if "[notice]" in cmd_lower or "session opened for user" in cmd_lower or "accepted publickey" in cmd_lower:
        return True
    return bool(
        re.match(
            r"^(?:ping|tracert|traceroute|nslookup|dig|ipconfig|ifconfig|hostname|echo|date|pwd|ls|dir)"
            r"(?:\s+[\w\.\-:\/]+){0,3}$",
            cmd_lower,
        )
    )


def match_behavioral_mitre_ids(evt: ParsedEvent) -> Set[str]:
    """Map standardized Mordor/LogHub/Windows/Linux behavioral patterns (13 rule groups) to MITRE IDs."""
    matched: Set[str] = set()
    raw_attrs = evt.raw_attributes or {}
    target_obj = str(raw_attrs.get("target_object") or "")
    share_name = str(raw_attrs.get("share_name") or "")
    rel_target = str(raw_attrs.get("relative_target_name") or "")
    rule_desc = str(raw_attrs.get("wazuh_rule_description") or "")
    decoded_cmd = extract_decoded_command(evt) or ""

    proc_lower = (evt.process_name or "").strip().lower()
    parent_lower = (evt.parent_process or "").strip().lower()
    eid_str = str(evt.event_id or "").strip()
    src_lower = (evt.source_type or "").strip().lower()
    granted_access = str(raw_attrs.get("granted_access") or "").strip().lower()

    evt_blob = " ".join(
        str(p)
        for p in (
            evt.process_name,
            evt.process_path,
            evt.command_line,
            decoded_cmd,
            target_obj,
            share_name,
            rel_target,
            rule_desc,
        )
        if p
    ).lower()

    if not evt_blob:
        return matched

    # 1. NTDS.dit / AD database extraction
    if "ntdsutil" in evt_blob or (
        ("ntds.dit" in evt_blob or "\\windows\\ntds\\" in evt_blob)
        and any(k in evt_blob for k in ("shadow", "ifm", "esedb", "copy"))
    ):
        matched.add("T1003.003")

    # 2. LSASS memory dumping
    suspicious_lsass_access = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff"}
    if (
        "dumpert" in evt_blob
        or "outflank-dumpert" in evt_blob
        or "mimikatz" in evt_blob
        or "sekurlsa" in evt_blob
        or "lsass.dmp" in evt_blob
        or ("comsvcs" in evt_blob and "minidump" in evt_blob)
        or ("procdump" in evt_blob and "lsass" in evt_blob)
        or (
            eid_str == "10"
            and "targetimage:" in evt_blob
            and "lsass.exe" in evt_blob
            and granted_access in suspicious_lsass_access
        )
    ):
        matched.add("T1003.001")

    # 2b. SAM / SYSTEM / SECURITY Registry Hive dumping (T1003.002)
    if (
        ("reg" in evt_blob and "save" in evt_blob and any(h in evt_blob for h in ("hklm\\sam", "hklm\\system", "hklm\\security")))
        or "\\system32\\config\\sam" in evt_blob
        or any(tok in evt_blob for tok in ("sam.hive", "sam.save", "sam.bak"))
        or ("esentutl" in evt_blob and "sam" in evt_blob)
    ):
        matched.add("T1003.002")

    # 3. BITSAdmin tool transfer
    if "bitsadmin" in evt_blob:
        matched.add("T1197")
        if any(k in evt_blob for k in ("/transfer", "/download", "/addfile", "http://", "https://")):
            matched.add("T1105")

    # 4. Windows Service creation / modification
    if (
        _SC_SERVICE_MOD_REGEX.search(evt_blob)
        or ("services.exe" in parent_lower and any(s in proc_lower for s in ("powershell", "cmd", "pwsh")))
        or eid_str in {"7045", "4697"}
    ):
        matched.add("T1543.003")

    # 5. Active Directory discovery
    if (
        "sharpview" in evt_blob
        or "powerview" in evt_blob
        or "get-objectacl" in evt_blob
        or "get-netuser" in evt_blob
        or "get-domainuser" in evt_blob
        or "get-netcomputer" in evt_blob
        or "get-domaincomputer" in evt_blob
        or ("samaccountname" in evt_blob and "domain admins" in evt_blob)
    ):
        matched.update({"T1087.002", "T1087", "T1018"})

    # 6. Logon script persistence
    if "userinitmprlogonscript" in evt_blob:
        matched.add("T1037.001")

    # 7. Registry Run / RunOnce persistence
    if "currentversion\\run" in evt_blob or "currentversion\\runonce" in evt_blob:
        matched.add("T1547.001")

    # 8. SMB Admin share lateral movement
    share_lower = share_name.strip().lower()
    if _SMB_ADMIN_SHARE_REGEX.search(evt_blob) or share_lower.endswith(("\\admin$", "\\c$")):
        matched.add("T1021.002")

    # 9. WinRM / WSMan lateral movement
    if (
        "wsmprovhost" in evt_blob
        or ("wsman" in evt_blob and eid_str != "4656")
        or "enter-pssession" in evt_blob
        or ("invoke-command" in evt_blob and ("-computername" in evt_blob or "winrm" in evt_blob))
        or (eid_str == "4672" and "seenabledelegationprivilege" in evt_blob)
    ):
        matched.add("T1021.006")

    # 10. GUI credential prompt / CredUI capture
    if (
        "promptforcredential" in evt_blob
        or "creduiprompt" in evt_blob
        or ("powershell" in proc_lower and ("credui.dll" in evt_blob or "wincredui.dll" in evt_blob))
    ):
        matched.add("T1056.002")

    # 11. PowerShell HttpListener / WebClient C2
    if "httplistener" in evt_blob or "system.net.httplistener" in evt_blob:
        matched.update({"T1059.001", "T1071.001"})
    elif "powershell" in proc_lower and any(
        k in evt_blob for k in ("system.net.webclient", "downloadstring", "invoke-webrequest", "invoke-restmethod")
    ):
        matched.update({"T1059.001", "T1071.001"})

    # 12. SSH & Linux PAM brute force / credential abuse
    auth_fail_markers = (
        "failed password", "invalid user", "possible break-in attempt",
        "authentication failure", "authentication error",
        "maximum authentication attempts", "bad username", "user unknown",
    )
    if any(k in evt_blob for k in auth_fail_markers):
        matched.add("T1110")
        if any(k in evt_blob for k in ("for root", "user=root", "for admin", "user=admin", "uid=0")):
            matched.add("T1078")
    if "sudo" in evt_blob and any(
        k in evt_blob for k in ("authentication failure", "incorrect password", "not in sudoers", "command=")
    ):
        matched.add("T1548.003")

    # 13. Apache / Web server exploit & worker anomaly
    if (
        ("mod_jk" in evt_blob and "error" in evt_blob and ("workerenv" in evt_blob or "child init" in evt_blob))
        or (
            (src_lower in {"webserver", "apache", "nginx", "http"} or any(w in proc_lower for w in ("httpd", "apache", "nginx", "webserver")))
            and any(
                w in evt_blob
                for w in ("union select", "../", "<script", "eval(", "cmd=", "/etc/passwd", "sql injection", "xss", "jndi:", "workerenv in error")
            )
        )
    ):
        matched.add("T1190")

    return matched


def rag_hit_matches_query(hit: Dict[str, Any], behavior_query: str) -> bool:
    """Verify whether a RAG MITRE hit shares distinctive non-generic tokens with `behavior_query`."""
    q_lower = (behavior_query or "").lower()
    if not q_lower:
        return False
    tid = str(hit.get("technique_id") or "").strip().lower()
    if tid and re.search(rf"(?<![a-z0-9]){re.escape(tid)}(?![a-z0-9])", q_lower):
        return True
    raw_name = str(hit.get("name") or "")
    clean_name = re.sub(r"\([^)]*\)", " ", raw_name).lower()
    tokens = [
        tok
        for tok in re.findall(r"[a-z0-9_.\-]{4,}", clean_name)
        if tok not in _GENERIC_MITRE_NAME_WORDS
    ]
    if not tokens:
        return False
    return any(re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", q_lower) for tok in tokens)


def extract_concise_behavior_parts(evt: ParsedEvent) -> List[str]:
    """Extract concise behavioral parts while filtering Windows Event Log boilerplate."""
    raw_attrs = evt.raw_attributes or {}
    decoded_cmd = extract_decoded_command(evt) or ""
    rule_desc = str(raw_attrs.get("wazuh_rule_description") or "").strip()
    target_obj = str(raw_attrs.get("target_object") or "").strip()
    share_name = str(raw_attrs.get("share_name") or "").strip()
    eid_str = str(evt.event_id or "").strip()
    proc_lower = (evt.process_name or "").strip().lower()

    if (
        eid_str in {"4656", "4658", "4663", "4670", "4672", "4673", "4689", "4690", "5154", "5156", "5158"}
        and proc_lower in {"lsass.exe", "svchost.exe", "services.exe", "explorer.exe", "windowsazureguestagent.exe", "waappagent.exe", "system", ""}
        and not (target_obj or share_name or decoded_cmd or rule_desc)
    ):
        return []

    if (
        eid_str in {"3", "13"}
        and proc_lower == "lsass.exe"
        and not any(
            k in f"{target_obj} {evt.command_line or ''}".lower()
            for k in ("wdigest", "\\control\\lsa", "sekurlsa", "dumpert", "mimikatz", "logonscript", "\\run")
        )
    ):
        return []

    if (
        eid_str == "18"
        and proc_lower in {"dns.exe", "svchost.exe", "services.exe"}
        and "pipename: \\lsass" in (evt.command_line or "").lower()
    ):
        return []

    parts: List[str] = []
    for candidate in (evt.process_name, decoded_cmd, rule_desc, target_obj, share_name, evt.parent_process):
        if candidate and str(candidate).strip():
            parts.append(str(candidate).strip())

    cmd = (evt.command_line or "").strip()
    if cmd and not cmd.lower().startswith(_WINDOWS_EVENT_BOILERPLATE_PREFIXES):
        first_line = cmd.splitlines()[0].strip()
        if first_line:
            parts.append(first_line[:220])
    return parts


def map_deterministic_and_rag_mitre(
    events: List[ParsedEvent],
    ioc_items: List[IoCItem],
    *,
    tools: Optional[Any] = None,
    rag_kb_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
    rag_mitre_threshold: float = 0.28,
    enable_security_guard: bool = True,
) -> Dict[str, Any]:
    """Map MITRE techniques from SIEM metadata, behavioral rules, CTI IoCs, and RAG semantic retrieval."""
    client = resolve_threat_intel_tools(tools)
    techniques: Set[str] = set()
    malicious_iocs = [ioc for ioc in ioc_items if ioc.is_malicious]
    has_malicious_iocs = bool(malicious_iocs)
    has_explicit_siem_mitre = False
    behavior_parts: List[str] = []
    seen_behavior_parts: Set[str] = set()
    max_rule_level = 0

    for evt in events:
        raw_attrs = evt.raw_attributes or {}
        lvl = safe_int(raw_attrs.get("wazuh_rule_level"), 0) or 0
        if lvl > max_rule_level:
            max_rule_level = lvl

        for attr_key in ("mitre_ids", "wazuh_mitre_ids"):
            w_mitre = raw_attrs.get(attr_key) or []
            if isinstance(w_mitre, list):
                for m_id in w_mitre:
                    if isinstance(m_id, str) and m_id.strip().upper().startswith("T"):
                        techniques.add(m_id.strip().upper())
                        has_explicit_siem_mitre = True

        decoded_cmd = extract_decoded_command(evt) or ""
        combined = " ".join(
            part for part in (evt.process_name or "", evt.command_line or "", decoded_cmd, evt.parent_process or "") if part
        )
        if combined:
            for m in client.match_mitre_technique(combined):
                mid = m.get("mitre_id")
                if (
                    mid == "T1071.001"
                    and "beacon" not in combined.lower()
                    and not re.search(r"(?<![a-z0-9])c2(?![a-z0-9])", combined.lower())
                ):
                    continue
                if mid:
                    techniques.add(mid)

        techniques.update(match_behavioral_mitre_ids(evt))

        if not is_trivial_benign_event(evt, has_malicious_iocs):
            for part in extract_concise_behavior_parts(evt):
                part_key = part.lower()
                if part_key not in seen_behavior_parts:
                    seen_behavior_parts.add(part_key)
                    behavior_parts.append(part)

    for ioc in malicious_iocs:
        cats = ioc.details.get("categories", []) if isinstance(ioc.details, dict) else []
        actor = (ioc.threat_actor or "").lower()

        if isinstance(ioc.details, dict):
            feed_mitre = ioc.details.get("mitre_ids") or []
            if isinstance(feed_mitre, list):
                for m_id in feed_mitre:
                    if isinstance(m_id, str) and m_id.strip().upper().startswith("T"):
                        techniques.add(m_id.strip().upper())

        for cat in cats:
            cat_lower = str(cat).lower()
            if "c2" in cat_lower or "botnet" in cat_lower or "beacon" in cat_lower:
                techniques.add("T1071.001")
            if "phishing" in cat_lower:
                techniques.add("T1566.002")
            if "credential" in cat_lower or "stealer" in cat_lower:
                techniques.add("T1003.001")
            if "ransomware" in cat_lower:
                techniques.add("T1486")

        if "cobalt strike" in actor:
            techniques.add("T1071.001")
        if "mimikatz" in actor:
            techniques.add("T1003.001")
        if "redline" in actor:
            techniques.add("T1555")
        if "lazarus" in actor:
            techniques.add("T1059.001")

        if ioc.threat_actor and str(ioc.threat_actor).lower() not in seen_behavior_parts:
            seen_behavior_parts.add(str(ioc.threat_actor).lower())
            behavior_parts.append(str(ioc.threat_actor))
        for cat in cats:
            if cat and str(cat).lower() not in seen_behavior_parts:
                seen_behavior_parts.add(str(cat).lower())
                behavior_parts.append(str(cat))

    rag_mitre_context: List[Dict[str, Any]] = []
    rag_techniques_added = 0
    had_deterministic_techniques = bool(techniques)
    existing_bases = {t.split(".")[0] for t in techniques}
    raw_behavior_query = " ".join(behavior_parts).strip()
    if enable_security_guard and raw_behavior_query:
        behavior_query = sanitize_prompt_text(raw_behavior_query, max_len=600)
    else:
        behavior_query = raw_behavior_query[:600]

    if enable_rag and (behavior_parts or has_malicious_iocs or max_rule_level >= 5):
        if behavior_query and callable(rag_kb_getter):
            kb = rag_kb_getter()
            if kb is not None:
                try:
                    hits = kb.query_mitre_technique(behavior_query, n_results=3)
                except Exception as ex:
                    logger.debug(f"[ThreatIntelAgent] Lỗi query_mitre_technique: {ex}")
                    hits = []

                seen_rag_ids: Set[str] = set()
                for hit_idx, hit in enumerate(hits or []):
                    if len(rag_mitre_context) >= 3:
                        break
                    if not isinstance(hit, dict):
                        continue
                    score_val = float(hit.get("score", 0.0) or 0.0)
                    if score_val < rag_mitre_threshold:
                        continue
                    tid = str(hit.get("technique_id") or "").strip().upper()
                    if not tid.startswith("T") or tid in seen_rag_ids:
                        continue
                    seen_rag_ids.add(tid)

                    tid_base = tid.split(".")[0]
                    should_promote = False
                    if tid not in techniques and rag_techniques_added < 1:
                        if not had_deterministic_techniques:
                            if score_val >= max(rag_mitre_threshold, 0.72) or (
                                score_val >= max(rag_mitre_threshold, 0.55)
                                and rag_hit_matches_query(hit, behavior_query)
                            ):
                                should_promote = True
                        else:
                            if (
                                tid_base not in existing_bases
                                and (
                                    score_val >= max(rag_mitre_threshold, 0.75)
                                    or (hit_idx == 0 and score_val >= max(rag_mitre_threshold, 0.55))
                                )
                                and (score_val >= 0.90 or rag_hit_matches_query(hit, behavior_query))
                            ):
                                should_promote = True

                    if should_promote:
                        techniques.add(tid)
                        existing_bases.add(tid_base)
                        rag_techniques_added += 1

                    rag_mitre_context.append({
                        "technique_id": tid,
                        "name": str(hit.get("name") or ""),
                        "tactic": str(hit.get("tactic") or ""),
                        "detection": str(hit.get("detection") or ""),
                        "mitigations": str(hit.get("mitigations") or ""),
                        "score": round(score_val, 4),
                    })

    if "T1003.002" in techniques and "T1003.001" in techniques:
        evidence_blob = " ".join(
            [
                str(getattr(e, "process_name", "") or "")
                + " "
                + str(getattr(e, "command_line", "") or "")
                + " "
                + str((getattr(e, "raw_attributes", None) or {}).get("wazuh_rule_description", ""))
                for e in events
            ]
        ).lower()
        has_lsass_markers = any(
            tok in evidence_blob
            for tok in ("lsass", "mimikatz", "sekurlsa", "procdump", "comsvcs", "dumpert", "minidump")
        )
        if not has_lsass_markers:
            techniques.discard("T1003.001")

    return {
        "techniques": techniques,
        "has_explicit_siem_mitre": has_explicit_siem_mitre,
        "behavior_parts": behavior_parts,
        "raw_behavior_query": raw_behavior_query,
        "behavior_query": behavior_query,
        "rag_mitre_context": rag_mitre_context,
        "rag_techniques_added": rag_techniques_added,
    }


__all__ = [
    "is_trivial_benign_event",
    "match_behavioral_mitre_ids",
    "rag_hit_matches_query",
    "extract_concise_behavior_parts",
    "map_deterministic_and_rag_mitre",
]
