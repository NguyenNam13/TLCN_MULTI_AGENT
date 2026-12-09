# -*- coding: utf-8 -*-
"""Grounding entity collection, anti-hallucination text sanitization, and LLM adjustment guardrails."""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.lib.network_utils import is_trivial_hex_or_non_hash
from src.lib.rbac import is_protected_process
from src.lib.schemas import ActionType, RecommendedAction, ResponseLLMStrategy
from src.lib.security_guard import sanitize_prompt_text, wrap_untrusted_with_flags
from src.lib.state import IncidentState
from src.lib.text_utils import (
    FORBIDDEN_MTTA_8_RE,
    HASH_RE,
    IPV4_RE,
    LSASS_RE,
    MITRE_CODE_RE,
    PID_RE,
    PROC_EXT_RE,
    collect_text_blobs_from_value,
    normalize_proc_basename,
)
from src.modules.response.context_classifier import collect_valid_targets

logger = logging.getLogger("ResponseAgent")

GENERIC_PROC_ENTITY_DESCRIPTIONS: Dict[str, str] = {
    "lsass.exe": "critical credential subsystem",
    "powershell.exe": "script interpreter",
    "pwsh.exe": "script interpreter",
    "cmd.exe": "command shell interpreter",
    "vssadmin.exe": "shadow copy utility",
    "wbadmin.exe": "backup utility",
    "bcdedit.exe": "boot configuration utility",
    "schtasks.exe": "scheduled task utility",
    "wevtutil.exe": "event log utility",
    "certutil.exe": "certificate transfer utility",
    "procdump.exe": "memory dump utility",
    "rundll32.exe": "DLL host utility",
    "comsvcs.dll": "COM services library",
    "w3wp.exe": "web worker process",
    "outlook.exe": "email client process",
}

UNVERIFIED_METRIC_PHRASES: Tuple[str, ...] = ("450.000.000", "450 triệu", "3h45m")
MAX_LLM_ADJUSTMENTS = 3


def wrap_response_untrusted(
    text: Optional[str],
    field_name: str,
    max_len: int = 800,
    *,
    enable_security_guard: bool = True,
    include_notice: bool = False,
    security_flags: Optional[List[Dict[str, str]]] = None,
) -> str:
    """Wrap untrusted response prompt context in `<raw_untrusted_log>` tags and track injections."""
    return wrap_untrusted_with_flags(
        text,
        field_name=field_name,
        max_len=max_len,
        enable_security_guard=enable_security_guard,
        include_notice=include_notice,
        security_flags=security_flags,
        empty_placeholder="N/A",
        treat_empty_tokens=False,
    )


def collect_observed_grounding_entities(state: IncidentState) -> Dict[str, Any]:
    """Collect observed IPs, processes, PIDs, MITRE IDs, and hashes from IncidentState."""
    source_texts: List[str] = []
    allowed_ips: Set[str] = set()
    allowed_procs: Set[str] = set()
    allowed_pids: Set[str] = set()
    allowed_mitre_ids: Set[str] = set()
    allowed_hashes: Set[str] = set()

    def _scan_text(txt: Optional[str], include_procs: bool = True) -> None:
        if not txt:
            return
        s = str(txt)
        source_texts.append(s)
        allowed_ips.update(IPV4_RE.findall(s))
        for mid in MITRE_CODE_RE.findall(s):
            up = mid.upper()
            allowed_mitre_ids.add(up)
            if "." in up:
                allowed_mitre_ids.add(up.split(".")[0])
        if include_procs:
            for proc in PROC_EXT_RE.findall(s):
                allowed_procs.add(proc.lower())
        allowed_pids.update(PID_RE.findall(s))
        allowed_pids.update(re.findall(r"\[(\d{2,7})\]", s))
        for h in HASH_RE.findall(s):
            if not is_trivial_hex_or_non_hash(h):
                allowed_hashes.add(h.lower())

    for rlog in state.raw_logs:
        _scan_text(rlog.raw_payload)

    for ev in state.parsed_events:
        if ev.source_ip:
            _scan_text(ev.source_ip, include_procs=False)
        if ev.dest_ip:
            _scan_text(ev.dest_ip, include_procs=False)
        if ev.process_name:
            allowed_procs.add(normalize_proc_basename(ev.process_name))
            source_texts.append(ev.process_name)
        if ev.process_path:
            allowed_procs.add(normalize_proc_basename(ev.process_path))
            _scan_text(ev.process_path)
        if ev.parent_process:
            allowed_procs.add(normalize_proc_basename(ev.parent_process))
            source_texts.append(ev.parent_process)
        _scan_text(ev.command_line)
        _scan_text(ev.parent_command_line)
        if ev.file_hash:
            _scan_text(ev.file_hash, include_procs=False)

        raw_attrs = ev.raw_attributes or {}
        for blob in collect_text_blobs_from_value(raw_attrs):
            _scan_text(blob)
        for pid_key in (
            "process_id",
            "pid",
            "parent_pid",
            "ppid",
            "mordorProcessId",
            "mordorClientProcessId",
        ):
            pval = raw_attrs.get(pid_key)
            if pval is not None and str(pval).strip():
                allowed_pids.add(str(pval).strip())

    if state.threat_intel:
        for ioc in state.threat_intel.extracted_iocs or []:
            _scan_text(ioc.value, include_procs=False)
            for b in collect_text_blobs_from_value(ioc.details):
                allowed_ips.update(IPV4_RE.findall(b))
                for h in HASH_RE.findall(b):
                    if not is_trivial_hex_or_non_hash(h):
                        allowed_hashes.add(h.lower())
        for tid in state.threat_intel.mitre_techniques or []:
            up = str(tid).strip().upper()
            if up:
                allowed_mitre_ids.add(up)
                if "." in up:
                    allowed_mitre_ids.add(up.split(".")[0])
        for ctx in state.threat_intel.rag_mitre_context or []:
            if isinstance(ctx, dict) and ctx.get("technique_id"):
                up = str(ctx["technique_id"]).strip().upper()
                allowed_mitre_ids.add(up)
                if "." in up:
                    allowed_mitre_ids.add(up.split(".")[0])

    if state.rca_result:
        for node in state.rca_result.process_tree or []:
            if node.process_name:
                allowed_procs.add(normalize_proc_basename(node.process_name))
            if node.process_id:
                allowed_pids.add(str(node.process_id).strip())
            if node.parent_id:
                allowed_pids.add(str(node.parent_id).strip())
            _scan_text(node.command_line)
        for hnode in state.rca_result.high_fidelity_tree or []:
            if hnode.process_name:
                allowed_procs.add(normalize_proc_basename(hnode.process_name))
            if hnode.process_id:
                allowed_pids.add(str(hnode.process_id).strip())
            if hnode.parent_id:
                allowed_pids.add(str(hnode.parent_id).strip())
            _scan_text(hnode.command_line)
            for tid in hnode.mitre_techniques or []:
                up = str(tid).strip().upper()
                if up:
                    allowed_mitre_ids.add(up)

    raw_evidence_lower = "\n".join(source_texts).lower()
    has_lsass_evidence = (
        "lsass" in raw_evidence_lower
        or "lsass.exe" in allowed_procs
        or "T1003" in allowed_mitre_ids
        or "T1003.001" in allowed_mitre_ids
    )
    return {
        "raw_evidence_lower": raw_evidence_lower,
        "allowed_ips": allowed_ips,
        "allowed_procs": allowed_procs,
        "allowed_pids": allowed_pids,
        "allowed_mitre_ids": allowed_mitre_ids,
        "allowed_hashes": allowed_hashes,
        "has_lsass_evidence": has_lsass_evidence,
    }


def sanitize_text_grounding(
    text: Optional[str],
    observed: Dict[str, Any],
) -> str:
    """Strip ungrounded processes, IPs, PIDs, MITRE IDs, hashes, and fabricated metrics."""
    if not text:
        return ""
    cleaned = str(text)
    allowed_ips: Set[str] = observed["allowed_ips"]
    allowed_procs: Set[str] = observed["allowed_procs"]
    allowed_pids: Set[str] = observed["allowed_pids"]
    allowed_mitre_ids: Set[str] = observed["allowed_mitre_ids"]
    allowed_hashes: Set[str] = observed["allowed_hashes"]
    has_lsass_evidence: bool = observed["has_lsass_evidence"]
    raw_lower: str = observed["raw_evidence_lower"]

    def _replace_proc(match: re.Match) -> str:
        token = match.group(1)
        low = token.lower()
        if low == "generic_process" or low in allowed_procs:
            return token
        if low in GENERIC_PROC_ENTITY_DESCRIPTIONS:
            return GENERIC_PROC_ENTITY_DESCRIPTIONS[low]
        if low.endswith(".dll"):
            return "system library"
        if low.endswith((".ps1", ".bat", ".cmd", ".vbs")):
            return "system script"
        return "critical system process"

    cleaned = PROC_EXT_RE.sub(_replace_proc, cleaned)

    if not has_lsass_evidence:
        cleaned = LSASS_RE.sub("critical credential subsystem", cleaned)

    def _replace_ip(match: re.Match) -> str:
        ip = match.group(0)
        return ip if ip in allowed_ips else "[external-ip]"

    cleaned = IPV4_RE.sub(_replace_ip, cleaned)

    def _replace_pid(match: re.Match) -> str:
        pid = match.group(1)
        return match.group(0) if pid in allowed_pids else "target process ID"

    cleaned = PID_RE.sub(_replace_pid, cleaned)

    def _replace_mitre(match: re.Match) -> str:
        mid = match.group(1)
        return mid if mid.upper() in allowed_mitre_ids else "related ATT&CK technique"

    cleaned = MITRE_CODE_RE.sub(_replace_mitre, cleaned)

    def _replace_hash(match: re.Match) -> str:
        hval = match.group(1)
        if is_trivial_hex_or_non_hash(hval):
            return hval
        hlow = hval.lower()
        if hlow in allowed_hashes or any(hlow in ah for ah in allowed_hashes):
            return hval
        return "[observed-hash]"

    cleaned = HASH_RE.sub(_replace_hash, cleaned)

    if "192.168.65.161" in cleaned and "192.168.65.161" not in raw_lower:
        cleaned = cleaned.replace("192.168.65.161", "[internal-host]")
    for phrase in UNVERIFIED_METRIC_PHRASES:
        if phrase in cleaned.lower() and phrase not in raw_lower:
            cleaned = re.sub(re.escape(phrase), "[unverified-metric]", cleaned, flags=re.IGNORECASE)
    if "8 phút" not in raw_lower and FORBIDDEN_MTTA_8_RE.search(cleaned):
        cleaned = FORBIDDEN_MTTA_8_RE.sub("MTTA: N/A", cleaned)

    return cleaned


def apply_llm_action_adjustments(
    actions: List[RecommendedAction],
    strategy: Optional[ResponseLLMStrategy],
    state: IncidentState,
    *,
    apply_approval_fn: Callable[[RecommendedAction], RecommendedAction],
    playbooks: Optional[Any] = None,
    enable_security_guard: bool = True,
    valid_targets: Optional[Set[str]] = None,
) -> List[RecommendedAction]:
    """Apply at most 3 safe LLM action adjustments while enforcing strict HITL and safety invariants."""
    working: List[RecommendedAction] = list(actions)
    if strategy is None or not getattr(strategy, "action_adjustments", None):
        for act in working:
            apply_approval_fn(act)
            act.is_approved = None
        return working

    allowed_targets = (
        valid_targets
        if valid_targets is not None
        else collect_valid_targets(state, playbooks=playbooks)
    )
    has_feedback = bool(state.analyst_feedback and str(state.analyst_feedback).strip())
    applied_count = 0

    for adj in strategy.action_adjustments:
        if adj.operation == "KEEP":
            continue
        if applied_count >= MAX_LLM_ADJUSTMENTS:
            break

        target_raw = (adj.target or "").strip()
        target_norm = target_raw.lower()
        if not target_norm or target_norm not in allowed_targets:
            logger.warning(
                f"[ResponseGuardrail] Từ chối điều chỉnh {adj.operation} cho target ngoài ngữ cảnh: '{adj.target}'"
            )
            continue

        pb_checker = getattr(playbooks, "is_critical_system_process", None) if playbooks is not None else None
        if adj.action_type == ActionType.KILL_PROCESS and (
            is_protected_process(target_raw) or (callable(pb_checker) and pb_checker(target_raw))
        ):
            logger.warning(
                f"[ResponseGuardrail] Chặn điều chỉnh KILL_PROCESS nhắm tiến trình hệ thống trọng yếu: '{target_raw}'"
            )
            continue

        if adj.operation == "SUPPRESS_PER_FEEDBACK" and not has_feedback:
            logger.warning(
                f"[ResponseGuardrail] Từ chối SUPPRESS_PER_FEEDBACK cho '{target_raw}' vì không có analyst_feedback."
            )
            continue

        matched_indices: List[int] = []
        if adj.action_id:
            matched_indices = [
                idx
                for idx, act in enumerate(working)
                if act.action_id == adj.action_id
                and act.action_type == adj.action_type
                and act.target.strip().lower() == target_norm
            ]
        if not matched_indices:
            matched_indices = [
                idx
                for idx, act in enumerate(working)
                if act.action_type == adj.action_type
                and act.target.strip().lower() == target_norm
            ]

        if not matched_indices:
            logger.debug(
                f"[ResponseGuardrail] Không tìm thấy hành động hiện có khớp ({adj.action_type.value}, '{target_raw}') để điều chỉnh."
            )
            continue

        if adj.operation == "CUSTOMIZE_RATIONALE":
            raw_custom = (adj.custom_description or adj.reason or "").strip()
            if not raw_custom:
                continue
            safe_custom = (
                sanitize_prompt_text(raw_custom, max_len=400).strip()
                if enable_security_guard
                else raw_custom[:400]
            )
            if not safe_custom:
                continue
            for idx in matched_indices:
                act = working[idx]
                if safe_custom not in (act.description or ""):
                    act.description = f"{(act.description or '').rstrip()} | {safe_custom}".strip(" |")
            applied_count += 1

        elif adj.operation == "REPRIORITIZE":
            if adj.new_priority is None:
                continue
            new_prio = int(adj.new_priority)
            if new_prio < 1 or new_prio > 5:
                continue
            for idx in matched_indices:
                working[idx].priority = new_prio
            applied_count += 1

        elif adj.operation == "SUPPRESS_PER_FEEDBACK":
            idx_set = set(matched_indices)
            working = [act for idx, act in enumerate(working) if idx not in idx_set]
            applied_count += 1

    for act in working:
        apply_approval_fn(act)
        act.is_approved = None

    return working


__all__ = [
    "GENERIC_PROC_ENTITY_DESCRIPTIONS",
    "MAX_LLM_ADJUSTMENTS",
    "UNVERIFIED_METRIC_PHRASES",
    "apply_llm_action_adjustments",
    "collect_observed_grounding_entities",
    "sanitize_text_grounding",
    "wrap_response_untrusted",
]
