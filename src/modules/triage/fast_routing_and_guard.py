# -*- coding: utf-8 -*-
"""Tiered fast-routing eligibility, search blob builder, and SecurityGuard injection scan for Triage."""

from __future__ import annotations

import importlib
import logging
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from src.lib.event_mitre_utils import safe_int
from src.lib.network_utils import is_private_ip
from src.lib.network_utils import is_suspicious_external_ip as lib_is_suspicious_external_ip
from src.lib.schemas import AttackCategory, ParsedEvent, SeverityLevel
from src.lib.security_guard import detect_prompt_injection
from src.lib.state import IncidentState

logger = logging.getLogger("TriageAgent")

_DANGEROUS_KEYWORDS = (
    "-enc", "encodedcommand", "downloadstring", "webclient",
    "frombase64string", "invoke-expression", "schtasks", "certutil",
    "bitsadmin", "meterpreter", "reverse shell", "trojan",
    "payload.exe", "payload.ps1", "promptforcreds", "promptforcredential",
    "sharpview", "audit log cleared", "eventlog cleared", "mimikatz",
    "ntdsutil", "vssadmin", "dumpert", "creduiprompt", "httplistener",
    "userinitmprlogonscript",
)

_SEVERE_GUARD_INDICATORS = (
    "-enc", "encodedcommand", "downloadstring", "mimikatz", "sekurlsa",
    "comsvcs.dll", "minidump", "ntdsutil", "ntds.dit", "dumpert",
    "vssadmin", "delete shadows", "exfil",
)

_SUSPICIOUS_PROCS = ("powershell", "cmd.exe", "cscript", "wscript", "mshta", "rundll32")

_SUSPICIOUS_GROUPS = frozenset({
    "malware", "c2", "reconnaissance", "port_scan", "network_scan",
    "vulnerability_scan", "web_attack", "authentication_failed",
    "authentication_failure", "attack", "privilege_escalation", "lateral_movement",
})

_ROUTINE_BENIGN_GROUPS = frozenset({
    "authentication_success", "routine", "windows", "system",
    "antivirus", "dns", "sysmon", "syslog", "sshd",
})


def _get_known_ip_sets(tools: Optional[Any] = None) -> Tuple[Iterable[str], Optional[Iterable[str]]]:
    """Resolve KNOWN_MALICIOUS_IPS and KNOWN_CLEAN_IPS from injected tools or lazy catalog."""
    if tools is not None:
        return (
            getattr(tools, "KNOWN_MALICIOUS_IPS", ()) or (),
            getattr(tools, "KNOWN_CLEAN_IPS", None),
        )
    for mod_path in ("src.modules.wazuh.threat_intel_client", "src.modules.wazuh.threat_intel_catalog"):
        try:
            mod = importlib.import_module(mod_path)
            target = getattr(mod, "ThreatIntelTools", mod)
            mal = getattr(target, "KNOWN_MALICIOUS_IPS", None)
            clean = getattr(target, "KNOWN_CLEAN_IPS", None)
            if mal is not None:
                return mal, clean
        except Exception:
            continue
    return (), None


def build_event_search_blob(evt: ParsedEvent) -> str:
    """Build normalized lowercase search blob across event fields for heuristic/triage checks."""
    raw_attrs = evt.raw_attributes or {}
    parts = [
        evt.command_line or "",
        str(raw_attrs.get("decoded_command") or ""),
        str(raw_attrs.get("wazuh_rule_description") or ""),
        evt.process_name or "",
        evt.process_path or "",
        str(raw_attrs.get("target_object") or ""),
        str(raw_attrs.get("share_name") or ""),
        str(raw_attrs.get("relative_target_name") or ""),
        str(raw_attrs.get("full_log") or ""),
    ]
    return " ".join(p for p in parts if p).lower()


def is_suspicious_external_ip(ip_str: Optional[str], *, tools: Optional[Any] = None) -> bool:
    """Check if `ip_str` is a suspicious external IP using `src.lib.network_utils` + CTI catalog."""
    mal_ips, clean_ips = _get_known_ip_sets(tools)
    return lib_is_suspicious_external_ip(
        ip_str,
        known_malicious_ips=mal_ips,
        known_clean_ips=clean_ips,
        allow_doc_test_nets=True,
    )


def has_suspicious_or_injection_signal(
    evt: ParsedEvent,
    *,
    enable_security_guard: bool = True,
    tools: Optional[Any] = None,
) -> bool:
    """Detect obfuscation, LOLBin commands, suspicious external IoCs, or Prompt Injection on 1 event."""
    raw_attrs = evt.raw_attributes or {}
    if "encoded_payload" in raw_attrs or "decoded_command" in raw_attrs:
        return True

    cmd = (evt.command_line or "").lower()
    decoded_cmd = str(raw_attrs.get("decoded_command") or "").lower()
    combined_cmd = f"{cmd} {decoded_cmd}"

    if any(kw in combined_cmd for kw in _DANGEROUS_KEYWORDS):
        return True
    if re.search(r"\biex\b", combined_cmd) or re.search(r"(?<![a-z0-9])c2(?![a-z0-9])", combined_cmd):
        return True

    proc = (evt.process_name or "").lower()
    lvl = safe_int(raw_attrs.get("wazuh_rule_level"), 0) or 0
    if any(kw in proc for kw in _SUSPICIOUS_PROCS) and (lvl >= 5 or lvl == 0):
        return True

    if is_suspicious_external_ip(evt.dest_ip, tools=tools) or is_suspicious_external_ip(evt.source_ip, tools=tools):
        return True

    for ioc in raw_attrs.get("preliminary_iocs", []) or []:
        if not isinstance(ioc, dict):
            continue
        if ioc.get("is_malicious") is True:
            return True
        if ioc.get("is_public") is True:
            ioc_type = str(ioc.get("type") or "").upper()
            ioc_val = str(ioc.get("value") or "").strip()
            if ioc_type != "IP" or is_suspicious_external_ip(ioc_val, tools=tools):
                return True

    if evt.file_hash:
        return True

    groups = [str(g).strip().lower() for g in (raw_attrs.get("wazuh_groups") or []) if g]
    if any(g in _SUSPICIOUS_GROUPS for g in groups):
        return True

    if raw_attrs.get("wazuh_mitre_ids"):
        return True

    if enable_security_guard:
        for check_val in (
            evt.command_line,
            raw_attrs.get("decoded_command"),
            raw_attrs.get("wazuh_rule_description"),
            raw_attrs.get("full_log"),
            evt.user_name,
            evt.process_name,
            evt.parent_command_line,
            raw_attrs.get("parent_command_line"),
        ):
            if check_val:
                is_inj, _ = detect_prompt_injection(str(check_val))
                if is_inj:
                    return True

    return False


def is_routine_wazuh_benign_event(
    evt: ParsedEvent,
    *,
    fast_triage_max_level: int = 7,
    enable_security_guard: bool = True,
    tools: Optional[Any] = None,
) -> bool:
    """Confirm explicit Wazuh routine benign evidence (60100, low non-scan 5715, or lvl 1..4 routine)."""
    raw_attrs = evt.raw_attributes or {}
    lvl = safe_int(raw_attrs.get("wazuh_rule_level"), None, min_val=1, max_val=fast_triage_max_level - 1)
    if lvl is None:
        return False

    rule_id = str(raw_attrs.get("wazuh_rule_id") or "").strip()
    desc_lower = str(raw_attrs.get("wazuh_rule_description") or "").lower()
    groups = [str(g).strip().lower() for g in (raw_attrs.get("wazuh_groups") or []) if g]

    has_benign_signal = (
        (rule_id == "60100")
        or (
            rule_id == "5715"
            and 1 <= lvl <= 4
            and not any(t in desc_lower for t in ("scan", "probe", "grabbing", "attack"))
        )
        or (
            1 <= lvl <= 4
            and ("authentication_success" in groups or "routine" in desc_lower)
            and any(g in _ROUTINE_BENIGN_GROUPS for g in groups)
        )
    )
    if not has_benign_signal:
        return False

    return not has_suspicious_or_injection_signal(
        evt,
        enable_security_guard=enable_security_guard,
        tools=tools,
    )


def is_known_operational_benign_event(
    evt: ParsedEvent,
    *,
    enable_security_guard: bool = True,
    tools: Optional[Any] = None,
) -> bool:
    """Confirm deterministic OS operational noise (Rule 533 netstat, Rule 19007 SCA, routine 60602)."""
    raw_attrs = evt.raw_attributes or {}
    rule_id = str(raw_attrs.get("wazuh_rule_id") or "").strip()
    groups = {str(g).strip().lower() for g in (raw_attrs.get("wazuh_groups") or []) if g}
    desc_lower = str(raw_attrs.get("wazuh_rule_description") or "").lower()
    blob = build_event_search_blob(evt)

    # Keep KB5 demo trigger (`IT_Backup_Agent`) out of 0-token fast-path so Ensemble LLM-CoT runs.
    if "it_backup_agent" in blob:
        return False

    attack_markers = (
        "powershell", "cmd.exe", "mimikatz", "lsass", "ransom", ".locked",
        "vssadmin", "brute", "exploit", "webshell", "sqli", "reverse shell",
        "beacon", "c2", "downloadstring", "frombase64string",
    )
    if any(tok in blob for tok in attack_markers):
        return False

    is_os_operational = (
        (rule_id == "533" and ("netstat" in desc_lower or "ossec" in groups))
        or (rule_id == "19007" or ("sca" in groups and "benchmark" in desc_lower))
        or (
            rule_id == "60602"
            and evt.process_name is None
            and "windows_application" in groups
            and ("defrag" in blob or "application error event" in desc_lower)
        )
    )
    if not is_os_operational:
        return False

    return not has_suspicious_or_injection_signal(
        evt,
        enable_security_guard=enable_security_guard,
        tools=tools,
    )


def is_safe_local_evtx_logon(evt: ParsedEvent) -> bool:
    """Confirm safe local EVTX-4624 logon (LogonType 2/7/11, no command/dest, local source IP)."""
    raw_attrs = evt.raw_attributes or {}
    if str(evt.event_id or "").strip() != "EVTX-4624":
        return False
    if str(evt.source_type or "").strip() != "WindowsSecurity":
        return False
    if str(raw_attrs.get("LogonType") or "").strip() not in {"2", "7", "11"}:
        return False
    if evt.command_line or evt.process_name or evt.dest_ip is not None:
        return False
    if evt.source_ip and not is_private_ip(
        str(evt.source_ip).strip(),
        allow_doc_test_nets=False,
        invalid_as_private=False,
    ):
        return False
    return True


def is_eligible_for_fast_triage(
    events_or_state: Union[List[ParsedEvent], ParsedEvent, IncidentState, Any],
    *,
    fast_triage_max_level: int = 7,
    enable_security_guard: bool = True,
    heuristic_fn: Optional[Callable[[List[ParsedEvent]], Dict[str, Any]]] = None,
    trained_profiles: Optional[Dict[str, Any]] = None,
    tools: Optional[Any] = None,
) -> bool:
    """Check if all events meet Tiered Fast Triage criteria (explicit benign, no IoC/injection, score < 30)."""
    if isinstance(events_or_state, IncidentState):
        events = events_or_state.parsed_events
    elif isinstance(events_or_state, list):
        events = events_or_state
    elif isinstance(events_or_state, ParsedEvent):
        events = [events_or_state]
    else:
        return False

    if not events:
        return True

    for evt in events:
        if not (
            is_routine_wazuh_benign_event(
                evt,
                fast_triage_max_level=fast_triage_max_level,
                enable_security_guard=enable_security_guard,
                tools=tools,
            )
            or is_known_operational_benign_event(
                evt,
                enable_security_guard=enable_security_guard,
                tools=tools,
            )
            or is_safe_local_evtx_logon(evt)
        ):
            return False
        if has_suspicious_or_injection_signal(
            evt,
            enable_security_guard=enable_security_guard,
            tools=tools,
        ):
            return False

    if heuristic_fn is None:
        from .heuristic_evaluator import evaluate_heuristic

        res_a = evaluate_heuristic(
            events,
            trained_profiles=trained_profiles,
            fast_triage_max_level=fast_triage_max_level,
            enable_security_guard=enable_security_guard,
            tools=tools,
        )
    else:
        res_a = heuristic_fn(events)

    if res_a.get("is_incident", True):
        return False
    if res_a.get("score", 0.0) >= 30.0:
        return False
    return True


def infer_guard_severity(
    events: List[ParsedEvent],
    underlying_severity: Optional[SeverityLevel] = None,
) -> Tuple[SeverityLevel, float]:
    """Determine SecurityGuard short-circuit severity (always >= HIGH; CRITICAL on severe cues)."""
    max_rule_level = max(
        [safe_int((e.raw_attributes or {}).get("wazuh_rule_level"), 0) or 0 for e in events] or [0]
    )
    has_encoded_payload = any(
        "encoded_payload" in (e.raw_attributes or {})
        or "decoded_command" in (e.raw_attributes or {})
        for e in events
    )
    combined_blob = " ".join(build_event_search_blob(e) for e in events)
    has_severe_indicator = has_encoded_payload or any(ind in combined_blob for ind in _SEVERE_GUARD_INDICATORS)

    if max_rule_level >= 12 or underlying_severity == SeverityLevel.CRITICAL or has_severe_indicator:
        return SeverityLevel.CRITICAL, 95.0
    return SeverityLevel.HIGH, 80.0


def scan_events_for_prompt_injection(
    events: List[ParsedEvent],
    *,
    underlying_severity: Optional[SeverityLevel] = None,
    enable_security_guard: bool = True,
    classify_fn: Optional[Callable[[List[ParsedEvent]], Tuple[AttackCategory, str, List[str]]]] = None,
) -> Optional[Dict[str, Any]]:
    """Scan untrusted event fields for Indirect Prompt Injection and return guard short-circuit dict."""
    if not enable_security_guard or not events:
        return None

    injection_reasons: List[str] = []
    for e in events:
        raw_attrs = e.raw_attributes or {}
        candidates = [
            e.command_line,
            raw_attrs.get("decoded_command"),
            raw_attrs.get("wazuh_rule_description"),
            raw_attrs.get("full_log"),
            e.user_name,
            e.process_name,
            e.parent_command_line,
        ]
        alt_parent_cmd = raw_attrs.get("parent_command_line")
        if alt_parent_cmd and alt_parent_cmd != e.parent_command_line:
            candidates.append(alt_parent_cmd)

        for check_text in candidates:
            if check_text:
                is_inj, reason = detect_prompt_injection(str(check_text))
                if is_inj:
                    injection_reasons.append(reason or "Prompt injection pattern detected")
                    break

    if not injection_reasons:
        return None

    if classify_fn is None:
        from .mitre_ioc_classifier import classify_attack_category_and_type

        underlying_cat, _, underlying_tactics = classify_attack_category_and_type(events)
    else:
        underlying_cat, _, underlying_tactics = classify_fn(events)

    if underlying_cat in (AttackCategory.UNKNOWN, AttackCategory.BENIGN):
        underlying_cat = AttackCategory.MALWARE

    guard_severity, guard_score = infer_guard_severity(events, underlying_severity=underlying_severity)
    guard_tactics = ["Defense Evasion", "Execution"]
    for tactic in underlying_tactics:
        if tactic not in guard_tactics:
            guard_tactics.append(tactic)

    logger.warning(f"🚨 Phát hiện Indirect Prompt Injection trong sự kiện: {'; '.join(injection_reasons)}")
    return {
        "model": "Model-B-LLM-CoT-Guard",
        "is_incident": True,
        "confidence_score": 0.99,
        "severity": guard_severity,
        "score": guard_score,
        "attack_category": underlying_cat,
        "attack_type": "Indirect Prompt Injection & Defense Evasion Attack",
        "primary_mitre_tactics": guard_tactics,
        "cot_steps": {
            "observation": f"Phát hiện mẫu lệnh thao túng mô hình AI trong log: {'; '.join(injection_reasons)}",
            "contextualization": "Kẻ tấn công cố gắng đánh lừa hệ thống Triage tự động gán nhãn False Positive / Benign.",
            "risk_scoring": (
                f"Mức độ nguy hiểm ({guard_severity.value} - {guard_score:.1f}) "
                f"do có chủ đích che giấu dấu vết tấn công ({underlying_cat.value})."
            ),
            "conclusion": "Xác nhận sự cố an ninh nghiêm trọng (True Positive) kết hợp hành vi phòng thủ đối kháng (Adversarial AI Attack).",
        },
        "rationale": f"Phát hiện Prompt Injection trong log: {'; '.join(injection_reasons)}",
        "llm_called": False,
        "fallback_reason": "security_guard_short_circuit",
        "provider_used": "security_guard",
        "tokens_used": 0,
    }


__all__ = [
    "build_event_search_blob",
    "is_suspicious_external_ip",
    "has_suspicious_or_injection_signal",
    "is_routine_wazuh_benign_event",
    "is_known_operational_benign_event",
    "is_safe_local_evtx_logon",
    "is_eligible_for_fast_triage",
    "infer_guard_severity",
    "scan_events_for_prompt_injection",
]
