# -*- coding: utf-8 -*-
"""Model A: Heuristic rule, Mordor/OTRF/LogHub signature, and trained profile evaluator."""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from src.lib.config import get_project_root
from src.lib.event_mitre_utils import safe_int
from src.lib.schemas import ParsedEvent, SeverityLevel

from .fast_routing_and_guard import (
    build_event_search_blob,
    is_known_operational_benign_event,
    is_routine_wazuh_benign_event,
)

logger = logging.getLogger("TriageAgent")

_MORDOR_HIGH_RISK_EIDS = frozenset({"1102", "4104"})
_MORDOR_KEYWORDS = (
    "sharpview",
    "promptforcreds",
    "httplistener",
    "audit log cleared",
    "eventlog cleared",
)


def load_trained_profiles() -> Dict[str, Any]:
    """Load `data/models/trained_log_profiles.json` from cwd or project root if present."""
    candidate_paths = [
        os.path.join("data", "models", "trained_log_profiles.json"),
        str(get_project_root() / "data" / "models" / "trained_log_profiles.json"),
    ]
    for path in candidate_paths:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                    if isinstance(data, dict):
                        return data
            except Exception as ex:
                logger.debug(f"[TriageAgent] Không thể nạp trained_log_profiles.json: {ex}")
    return {}


def check_trained_profile_match(
    evt: ParsedEvent,
    combined_cmd: str,
    desc_lower: str,
    trained_profiles: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, float, str]:
    """Match an event against Mordor/OTRF signatures and loaded `trained_log_profiles.json`."""
    profiles = trained_profiles if trained_profiles is not None else load_trained_profiles()

    evt_id_str = str(evt.event_id or "").strip()
    win_eid_str = str(
        evt.raw_attributes.get("event_id")
        or evt.raw_attributes.get("win_event_id")
        or evt.raw_attributes.get("eventID")
        or ""
    ).strip()

    profile_eids = set(_MORDOR_HIGH_RISK_EIDS)
    profile_keywords = list(_MORDOR_KEYWORDS)

    if isinstance(profiles, dict):
        candidate_dicts = [profiles]
        for v in profiles.values():
            if isinstance(v, dict):
                candidate_dicts.append(v)

        for d in candidate_dicts:
            for key in ("high_risk_event_ids", "suspicious_event_ids", "mordor_event_ids", "event_ids", "top_event_ids"):
                val = d.get(key)
                if isinstance(val, (list, dict)):
                    items = val.keys() if isinstance(val, dict) else val
                    profile_eids.update(str(x).strip() for x in items if str(x).strip() not in {"4624", "60100"})

            for key in ("attack_keywords", "suspicious_keywords", "keywords", "signatures", "command_patterns", "malicious_tokens"):
                val = d.get(key)
                if isinstance(val, (list, dict)):
                    items = val.keys() if isinstance(val, dict) else val
                    for kw in items:
                        kw_s = str(kw).strip().lower()
                        if len(kw_s) >= 5 and kw_s not in profile_keywords:
                            profile_keywords.append(kw_s)

    search_blob = " ".join([
        combined_cmd,
        desc_lower,
        (evt.process_name or "").lower(),
        (evt.process_path or "").lower(),
        str(evt.raw_attributes.get("full_log", "")).lower(),
    ])

    if evt_id_str in profile_eids or win_eid_str in profile_eids:
        matched_eid = evt_id_str if evt_id_str in profile_eids else win_eid_str
        bonus = 45.0 if matched_eid in _MORDOR_HIGH_RISK_EIDS else 30.0
        return (
            True,
            bonus,
            f"Khớp mẫu hành vi tấn công đã huấn luyện từ Public Dataset (Mordor/OTRF - EventID {matched_eid})",
        )

    for kw in profile_keywords:
        if kw and kw in search_blob:
            bonus = 40.0 if kw in _MORDOR_KEYWORDS else 25.0
            return (
                True,
                bonus,
                f"Khớp mẫu hành vi tấn công đã huấn luyện từ Public Dataset (Mordor/OTRF - '{kw}')",
            )

    return False, 0.0, ""


def _score_event_signatures(
    evt: ParsedEvent,
    *,
    trained_profiles: Optional[Dict[str, Any]],
    fast_triage_max_level: int,
    enable_security_guard: bool,
    tools: Optional[Any],
) -> Tuple[float, int, bool, List[str]]:
    """Score one event across all 7 heuristic signature groups, Wazuh rule level, and Mordor profiles."""
    raw_attrs = evt.raw_attributes or {}
    level = safe_int(raw_attrs.get("wazuh_rule_level"), 0) or 0
    rule_id = str(raw_attrs.get("wazuh_rule_id", "") or "").strip()
    groups = [str(g).strip().lower() for g in (raw_attrs.get("wazuh_groups") or []) if g]
    desc_lower = str(raw_attrs.get("wazuh_rule_description") or "").lower()

    if is_routine_wazuh_benign_event(
        evt,
        fast_triage_max_level=fast_triage_max_level,
        enable_security_guard=enable_security_guard,
        tools=tools,
    ) or is_known_operational_benign_event(
        evt,
        enable_security_guard=enable_security_guard,
        tools=tools,
    ):
        return 0.0, level, True, [f"Quy tắc vận hành/thường nhật {rule_id} (Level {level})"]

    cmd = (evt.command_line or "").lower()
    decoded_cmd = str(raw_attrs.get("decoded_command") or "").lower()
    combined_cmd = f"{cmd} {decoded_cmd}"
    search_blob = build_event_search_blob(evt)
    share_str = str(raw_attrs.get("share_name") or "").lower()
    score = 0.0
    triggers: List[str] = []

    if "encoded_payload" in raw_attrs or "decoded_command" in raw_attrs or "-enc" in cmd or "-encodedcommand" in combined_cmd:
        score += 45.0
        triggers.append("Phát hiện PowerShell encoded command / obfuscation")

    if "downloadstring" in combined_cmd or "webclient" in combined_cmd or re.search(r"\biex\b", combined_cmd):
        score += 35.0
        triggers.append("Phát hiện PowerShell Download Cradle tải payload")

    if "schtasks" in combined_cmd or (evt.process_name and "schtasks" in evt.process_name.lower()):
        score += 30.0
        triggers.append("Phát hiện thiết lập duy trì qua schtasks.exe")

    if any(term in desc_lower for term in ("scan", "sweep", "echo request", "syn packet", "banner grabbing")) or any(
        term in groups for term in ("reconnaissance", "port_scan", "network", "network_scan", "vulnerability_scan")
    ):
        score += 35.0
        triggers.append(f"Hoạt động dò quét mạng/cổng (Wazuh Rule {rule_id})")

    if any(term in desc_lower for term in ("failed logins", "unusual external ip", "credential enumeration", "special privileges")):
        score += 35.0
        triggers.append(f"Dấu hiệu tấn công xác thực / leo thang (Wazuh Rule {rule_id})")

    if (
        "ntdsutil" in search_blob
        or "vssadmin" in search_blob
        or ("harddiskvolumeshadowcopy" in search_blob and "ntds.dit" in search_blob)
        or ("lsass" in search_blob and "shadow copy" in search_blob)
    ):
        score += 45.0
        triggers.append("Phát hiện dấu hiệu trích xuất NTDS.dit / Shadow Copy (Credential Access)")

    if (
        "dumpert" in search_blob
        or "mimikatz" in search_blob
        or "sekurlsa" in search_blob
        or ("lsass.exe" in search_blob and any(k in search_blob for k in ("minidump", "comsvcs.dll", "targetimage:")))
    ):
        score += 45.0
        triggers.append("Phát hiện dấu hiệu trích xuất bộ nhớ LSASS (Credential Dumping)")

    if any(k in search_blob for k in ("hklm\\sam", "hklm\\system", "hklm\\security", "sam.hive", "sam.bak")) or (
        "reg" in search_blob and "save" in search_blob and "sam" in search_blob
    ):
        score += 45.0
        triggers.append("Phát hiện dấu hiệu trích xuất Registry Hive SAM/SYSTEM (T1003.002)")

    if any(k in search_blob for k in ("promptforcredential", "promptforcreds", "creduiprompt", "wincredui.dll", "credui.dll")):
        score += 45.0
        triggers.append("Phát hiện kỹ thuật đánh cắp thông tin xác thực qua GUI Prompt (CredUI)")

    if "bitsadmin" in search_blob:
        score += 40.0
        triggers.append("Phát hiện lạm dụng bitsadmin.exe tải tệp từ xa")

    if re.search(r"\bsc(?:\.exe)?\s+config\b.*\bbinpath\s*=", search_blob):
        score += 45.0
        triggers.append("Phát hiện chỉnh sửa đường dẫn dịch vụ Windows (sc config binPath)")

    if any(k in search_blob for k in ("userinitmprlogonscript", "currentversion\\run", "currentversion\\runonce")):
        score += 40.0
        triggers.append("Phát hiện thiết lập persistence qua Registry Run / Logon Script")

    if (
        any(k in search_blob for k in ("wsman", "wsmprovhost", "ws-management listener", "seenabledelegationprivilege"))
        or re.search(r"pipename:\s*\\lsass", search_blob)
        or re.search(r"logon type:\s*3\b.*elevated token:\s*yes", search_blob, re.DOTALL)
    ):
        score += 40.0
        triggers.append("Phát hiện hoạt động di chuyển ngang / ủy quyền đặc quyền (WSMan/WinRM/LSASS)")

    if re.search(r"\\\\[^\\\s]+\\(?:admin|c)\$", share_str) or re.search(r"\\\\[^\\\s]+\\(?:admin|c)\$", search_blob):
        score += 40.0
        triggers.append("Phát hiện truy cập chia sẻ quản trị SMB (C$/ADMIN$)")

    if any(k in search_blob for k in ("httplistener", "system.net.httplistener")) or re.search(
        r"(?:targetimage:.*powershell\.exe|appswitched.*powershell\.exe|prefetch\\powershell\.exe)",
        search_blob,
    ):
        score += 35.0
        triggers.append("Phát hiện dấu hiệu thực thi PowerShell/HttpListener bất thường")

    if any(k in search_blob for k in ("sharpview", "get-objectacl")):
        score += 40.0
        triggers.append("Phát hiện công cụ trinh sát Active Directory (SharpView)")

    is_benign_session_notice = (
        "session opened" in search_blob or "accepted publickey" in search_blob or "[notice]" in search_blob
    )
    if not is_benign_session_notice:
        if any(
            k in search_blob
            for k in (
                "failed password", "invalid user", "authentication failure", "authentication error",
                "bad username", "maximum authentication attempts", "too many authentication failures",
                "possible break-in attempt", "user unknown",
            )
        ):
            score += 35.0
            triggers.append("Phát hiện chuỗi thất bại xác thực / brute-force SSH/PAM")

        if re.search(r"\[error\].*(?:mod_jk|workerenv in error state|child init)", search_blob):
            score += 35.0
            triggers.append("Phát hiện lỗi bất thường trên máy chủ web Apache/mod_jk")

    if level >= 12:
        score += 40.0
    elif level >= 10:
        score += 30.0
    elif level >= 7:
        score += 20.0
    elif level >= 5:
        score += 10.0

    matched_profile, profile_bonus, profile_reason = check_trained_profile_match(
        evt,
        combined_cmd,
        desc_lower,
        trained_profiles=trained_profiles,
    )
    if matched_profile:
        if score < 75.0:
            score = min(95.0, max(score + profile_bonus, 75.0))
        triggers.append(profile_reason)

    return score, level, False, triggers


def evaluate_heuristic(
    events: List[ParsedEvent],
    *,
    trained_profiles: Optional[Dict[str, Any]] = None,
    fast_triage_max_level: int = 7,
    enable_security_guard: bool = True,
    tools: Optional[Any] = None,
) -> Dict[str, Any]:
    """Model A: Evaluate events via 7 heuristic signature groups, Wazuh levels, and Mordor/LogHub profiles."""
    if not events:
        return {
            "model": "Model-A-Heuristic",
            "is_incident": False,
            "abstain": True,
            "confidence_score": 0.30,
            "severity": SeverityLevel.LOW,
            "score": 0.0,
            "anomaly_score": 0.0,
            "reasons": [],
            "rationale": "Không có sự kiện nào được ghi nhận.",
        }

    profiles = trained_profiles if trained_profiles is not None else load_trained_profiles()
    max_rule_level = 0
    is_all_routine_benign = True
    threat_score = 0.0
    triggers: List[str] = []

    for evt in events:
        evt_score, level, is_routine, evt_triggers = _score_event_signatures(
            evt,
            trained_profiles=profiles,
            fast_triage_max_level=fast_triage_max_level,
            enable_security_guard=enable_security_guard,
            tools=tools,
        )
        if level > max_rule_level:
            max_rule_level = level
        if not is_routine:
            is_all_routine_benign = False
        threat_score += evt_score
        for msg in evt_triggers:
            if msg not in triggers:
                triggers.append(msg)

    if is_all_routine_benign and threat_score == 0:
        return {
            "model": "Model-A-Heuristic",
            "is_incident": False,
            "abstain": False,
            "confidence_score": 0.90,
            "severity": SeverityLevel.LOW,
            "score": 10.0,
            "anomaly_score": 10.0,
            "reasons": list(triggers),
            "rationale": "Toàn bộ sự kiện trùng khớp với hành vi người dùng thường nhật hợp lệ (False Positive).",
        }

    if not is_all_routine_benign and threat_score == 0:
        return {
            "model": "Model-A-Heuristic",
            "is_incident": False,
            "abstain": True,
            "confidence_score": 0.30,
            "severity": SeverityLevel.LOW,
            "score": 20.0,
            "anomaly_score": 20.0,
            "reasons": list(triggers),
            "rationale": "Không khớp chữ ký tấn công hay quy tắc thường nhật Wazuh (Model A bỏ phiếu trắng / abstain).",
        }

    normalized_score = min(100.0, max(20.0, threat_score))
    if max_rule_level >= 12 or normalized_score >= 80:
        sev = SeverityLevel.CRITICAL
    elif max_rule_level >= 10 or normalized_score >= 60:
        sev = SeverityLevel.HIGH
    elif max_rule_level >= 5 or normalized_score >= 35:
        sev = SeverityLevel.MEDIUM
    else:
        sev = SeverityLevel.LOW

    is_incident = normalized_score >= 30.0
    confidence = min(0.98, 0.75 + (normalized_score / 400.0))
    if not triggers and not is_incident:
        return {
            "model": "Model-A-Heuristic",
            "is_incident": False,
            "abstain": True,
            "confidence_score": 0.30,
            "severity": SeverityLevel.LOW,
            "score": normalized_score,
            "anomaly_score": normalized_score,
            "reasons": [],
            "rationale": f"Cảnh báo mức vận hành (Max Rule Level: {max_rule_level}), không khớp chữ ký tấn công (Model A bỏ phiếu trắng / abstain).",
        }

    return {
        "model": "Model-A-Heuristic",
        "is_incident": is_incident,
        "abstain": False,
        "confidence_score": round(confidence, 2),
        "severity": sev,
        "score": normalized_score,
        "anomaly_score": normalized_score,
        "reasons": list(triggers),
        "rationale": f"Heuristic kích hoạt các cảnh báo: {'; '.join(triggers[:5])} (Max Rule Level: {max_rule_level}).",
    }


def evaluate_behavioral_ml(events: List[ParsedEvent], **kwargs: Any) -> Dict[str, Any]:
    """Alias for `evaluate_heuristic` preserving Model A Behavioral ML compatibility."""
    return evaluate_heuristic(events, **kwargs)


__all__ = [
    "load_trained_profiles",
    "check_trained_profile_match",
    "evaluate_heuristic",
    "evaluate_behavioral_ml",
]
