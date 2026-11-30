# -*- coding: utf-8 -*-
"""Multi-model consensus voting engine and single-model triage output builder."""

from __future__ import annotations

from typing import Any, Dict, List

from design.modules.triage.consensus_engine import (
    TIERED_FAST_PATH_RATIONALE,
    format_consensus_summary,
    format_single_model_summary,
)
from src.lib.event_mitre_utils import extract_event_mitre_ids, infer_tactics_from_mitre, safe_int
from src.lib.schemas import AttackCategory, ParsedEvent, SeverityLevel, TriageOutput

from .fast_routing_and_guard import infer_guard_severity
from .mitre_ioc_classifier import classify_attack_category_and_type, parse_attack_category


def build_fast_path_model_results(res_a: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Build deterministic Model B and Model C dicts for Tiered Fast-Path short-circuit."""
    res_b = {
        "model": "Model-B-LLM-CoT",
        "is_incident": False,
        "confidence_score": res_a.get("confidence_score", 0.90),
        "severity": SeverityLevel.LOW,
        "score": res_a.get("score", 10.0),
        "cot_steps": {
            "observation": "Tiered Routing: Cảnh báo mức thấp thường nhật, không có dấu hiệu bất thường.",
            "contextualization": "Hoạt động đăng nhập quản trị thông thường trong mạng nội bộ.",
            "risk_scoring": "Điểm rủi ro: 10/100 (LOW).",
            "conclusion": "Kết luận: HOẠT ĐỘNG THƯỜNG NHẬT (False Positive) - Short-circuit qua Tiered Routing (0 Token LLM).",
        },
        "rationale": TIERED_FAST_PATH_RATIONALE,
        "llm_called": False,
        "fallback_reason": "tiered_fast_heuristic",
        "provider_used": "heuristic",
        "tokens_used": 0,
    }
    res_c = {
        "model": "Model-C-MITRE-IoC",
        "is_incident": False,
        "confidence_score": 0.95,
        "severity": SeverityLevel.LOW,
        "score": 5.0,
        "mitre_techniques": [],
        "rationale": "Không phát hiện kỹ thuật MITRE ATT&CK hoặc IoC độc hại nào liên quan.",
    }
    return {"model_b": res_b, "model_c": res_c}


def build_single_model_consensus(res_b: Dict[str, Any], events: List[ParsedEvent]) -> TriageOutput:
    """Construct `TriageOutput` directly from Model B when `enable_parallel_ensemble=False`."""
    is_guard = res_b.get("model") == "Model-B-LLM-CoT-Guard"
    is_incident = True if is_guard else bool(res_b.get("is_incident", False))
    conf = round(max(0.0, min(1.0, float(res_b.get("confidence_score", 0.5)))), 2)
    sev = res_b.get("severity")
    if not isinstance(sev, SeverityLevel):
        try:
            sev = SeverityLevel(str(sev or "MEDIUM").upper())
        except Exception:
            sev = SeverityLevel.MEDIUM if is_incident else SeverityLevel.LOW

    if is_guard:
        inferred_cat, _, inferred_tactics = classify_attack_category_and_type(events)
        guard_cat = parse_attack_category(res_b.get("attack_category"))
        if inferred_cat not in (AttackCategory.UNKNOWN, AttackCategory.BENIGN):
            attack_category = inferred_cat
        elif guard_cat not in (None, AttackCategory.UNKNOWN, AttackCategory.BENIGN):
            attack_category = guard_cat
        else:
            attack_category = AttackCategory.MALWARE

        guard_sev, _ = infer_guard_severity(events, underlying_severity=sev)
        sev = SeverityLevel.CRITICAL if (sev == SeverityLevel.CRITICAL or guard_sev == SeverityLevel.CRITICAL) else SeverityLevel.HIGH
        attack_type = "Indirect Prompt Injection & Defense Evasion Attack"
        primary_mitre_tactics = ["Defense Evasion", "Execution"]
        for t in inferred_tactics:
            if t not in primary_mitre_tactics:
                primary_mitre_tactics.append(t)
    elif not is_incident:
        sev = SeverityLevel.LOW
        attack_category = AttackCategory.BENIGN
        attack_type = res_b.get("attack_type") or "Normal Administrative Activity (Benign)"
        primary_mitre_tactics = []
    else:
        parsed_cat = parse_attack_category(res_b.get("attack_category"))
        llm_called = bool(res_b.get("llm_called", False))
        mitre_techs = set(extract_event_mitre_ids(events, keys=("wazuh_mitre_ids",)))
        if not llm_called and parsed_cat in (None, AttackCategory.BENIGN, AttackCategory.UNKNOWN):
            det_cat, det_type, det_tactics = classify_attack_category_and_type(events, mitre_techs)
            attack_category = det_cat
            attack_type = str(res_b.get("attack_type") or det_type)
            merged_tactics = list(res_b.get("primary_mitre_tactics") or [])
            for t in det_tactics:
                if t not in merged_tactics:
                    merged_tactics.append(t)
        else:
            if parsed_cat in (None, AttackCategory.BENIGN):
                parsed_cat = AttackCategory.UNKNOWN
            attack_category = parsed_cat
            attack_type = str(res_b.get("attack_type") or "LLM Classified Security Incident")
            merged_tactics = list(res_b.get("primary_mitre_tactics") or [])

        for t in infer_tactics_from_mitre(mitre_techs):
            if t not in merged_tactics:
                merged_tactics.append(t)
        primary_mitre_tactics = merged_tactics

    summary = format_single_model_summary(
        is_incident=is_incident,
        severity_label=sev.value,
        confidence_score=conf,
        rationale=str(res_b.get("rationale", "")),
    )
    return TriageOutput(
        is_incident=is_incident,
        confidence_score=conf,
        severity=sev,
        summary=summary,
        rule_or_model=str(res_b.get("model") or "Model-B-LLM-CoT"),
        attack_category=attack_category,
        attack_type=attack_type,
        primary_mitre_tactics=primary_mitre_tactics,
    )


def calculate_consensus(
    res_a: Dict[str, Any],
    res_b: Dict[str, Any],
    res_c: Dict[str, Any],
    events: List[ParsedEvent],
    *,
    weight_heuristic: float = 0.30,
    weight_cot: float = 0.40,
    weight_mitre_ioc: float = 0.30,
) -> TriageOutput:
    """Compute weighted consensus across Model A, B, C skipping abstaining/skipped models."""
    is_guard_short_circuit = res_b.get("model") == "Model-B-LLM-CoT-Guard"

    w_a = 0.0 if res_a.get("skipped") else weight_heuristic
    w_b = 0.0 if res_b.get("skipped") else weight_cot
    w_c = 0.0 if res_c.get("skipped") else weight_mitre_ioc

    active_models = [(r, w) for r, w in ((res_a, w_a), (res_b, w_b), (res_c, w_c)) if w > 0.0]
    non_abstaining_models = [(r, w) for r, w in active_models if not r.get("abstain")]
    voting_models = non_abstaining_models if non_abstaining_models else active_models

    vote_sum = sum(
        (1.0 if r.get("is_incident") else 0.0) * float(r.get("confidence_score", 0.0) or 0.0) * w
        for r, w in voting_models
    )
    total_weight = sum(float(r.get("confidence_score", 0.0) or 0.0) * w for r, w in voting_models)
    prob_incident = vote_sum / total_weight if total_weight > 0 else 0.0

    llm_called = bool(res_b.get("llm_called", False))
    llm_conf = float(res_b.get("confidence_score", 0.0) or 0.0)
    llm_high_conf_tp = (
        not res_b.get("skipped")
        and llm_called
        and bool(res_b.get("is_incident"))
        and llm_conf >= 0.75
    )
    deterministic_silent_a = bool(
        res_a.get("skipped")
        or res_a.get("abstain")
        or (not res_a.get("is_incident") and not res_a.get("reasons") and float(res_a.get("score", 0.0) or 0.0) <= 20.0)
    )
    deterministic_silent_c = bool(
        res_c.get("skipped")
        or res_c.get("abstain")
        or (
            not res_c.get("is_incident")
            and not res_c.get("mitre_techniques")
            and float(res_c.get("score", 0.0) or 0.0) <= 20.0
        )
    )

    if is_guard_short_circuit:
        final_is_incident = True
    elif llm_high_conf_tp and deterministic_silent_a and deterministic_silent_c:
        final_is_incident = True
        prob_incident = max(prob_incident, llm_conf)
    else:
        final_is_incident = prob_incident >= 0.5

    if is_guard_short_circuit:
        final_conf = max(0.95, float(res_b.get("confidence_score", 0.99)))
    elif len(voting_models) == 1 and voting_models[0][0] is res_b and llm_called:
        final_conf = min(0.99, max(0.75, llm_conf))
    elif final_is_incident:
        final_conf = min(0.99, max(0.75, prob_incident))
    else:
        final_conf = min(0.99, max(0.75, 1.0 - prob_incident))

    score_weight_sum = sum(w for _, w in voting_models)
    weighted_score = (
        sum(w * float(r.get("score", 0.0) or 0.0) for r, w in voting_models) / score_weight_sum
        if score_weight_sum > 0
        else 0.0
    )
    max_rule_level = max([safe_int((e.raw_attributes or {}).get("wazuh_rule_level"), 0) or 0 for e in events] or [0])

    if is_guard_short_circuit:
        non_skipped_sevs = [r.get("severity") for r, _ in active_models if not r.get("abstain")]
        guard_sev = res_b.get("severity")
        inferred_guard_sev, _ = infer_guard_severity(
            events,
            underlying_severity=SeverityLevel.CRITICAL if SeverityLevel.CRITICAL in non_skipped_sevs else guard_sev,
        )
        if (
            guard_sev == SeverityLevel.CRITICAL
            or inferred_guard_sev == SeverityLevel.CRITICAL
            or SeverityLevel.CRITICAL in non_skipped_sevs
            or max_rule_level >= 12
        ):
            final_severity = SeverityLevel.CRITICAL
        else:
            final_severity = SeverityLevel.HIGH
    elif not final_is_incident:
        final_severity = SeverityLevel.LOW
    else:
        active_sevs = [r.get("severity") for r, _ in voting_models]
        if SeverityLevel.CRITICAL in active_sevs and (max_rule_level >= 12 or weighted_score >= 80):
            final_severity = SeverityLevel.CRITICAL
        elif max_rule_level >= 10 or weighted_score >= 60.0 or SeverityLevel.HIGH in active_sevs:
            final_severity = SeverityLevel.HIGH
        elif weighted_score >= 35.0 or max_rule_level >= 5:
            final_severity = SeverityLevel.MEDIUM
        else:
            final_severity = SeverityLevel.LOW

    b_cot = res_b.get("cot_steps", {}) if isinstance(res_b.get("cot_steps"), dict) else {}
    b_rationale = str(b_cot.get("conclusion", res_b.get("rationale", "")))
    if final_is_incident:
        summary = format_consensus_summary(
            is_incident=True,
            severity_label=final_severity.value,
            confidence_score=final_conf,
            b_rationale=b_rationale,
            a_rationale=str(res_a.get("rationale", "")),
            c_rationale=str(res_c.get("rationale", "")),
        )
    else:
        summary = format_consensus_summary(
            is_incident=False,
            severity_label=final_severity.value,
            confidence_score=final_conf,
            b_rationale="",
            a_rationale=str(res_a.get("rationale", "")),
            c_rationale="",
        )

    if is_guard_short_circuit:
        mitre_techs = set(res_c.get("mitre_techniques", []))
        mitre_techs.update(extract_event_mitre_ids(events, keys=("wazuh_mitre_ids",)))
        inferred_cat, _, inferred_tactics = classify_attack_category_and_type(events, mitre_techs)
        guard_cat = parse_attack_category(res_b.get("attack_category"))
        if inferred_cat not in (AttackCategory.UNKNOWN, AttackCategory.BENIGN):
            attack_category = inferred_cat
        elif guard_cat not in (None, AttackCategory.UNKNOWN, AttackCategory.BENIGN):
            attack_category = guard_cat
        else:
            attack_category = AttackCategory.MALWARE
        attack_type = "Indirect Prompt Injection & Defense Evasion Attack"
        primary_mitre_tactics = ["Defense Evasion", "Execution"]
        for t in inferred_tactics:
            if t not in primary_mitre_tactics:
                primary_mitre_tactics.append(t)
    elif not final_is_incident:
        attack_category = AttackCategory.BENIGN
        attack_type = "Normal Administrative Activity (Benign)"
        primary_mitre_tactics = []
    else:
        mitre_techs = set(res_c.get("mitre_techniques", []))
        mitre_techs.update(extract_event_mitre_ids(events, keys=("wazuh_mitre_ids",)))
        llm_cat = parse_attack_category(res_b.get("attack_category"))

        if (
            llm_called
            and llm_cat is not None
            and llm_cat not in (AttackCategory.BENIGN, AttackCategory.UNKNOWN)
            and llm_conf >= 0.70
        ):
            attack_category = llm_cat
            attack_type = str(res_b.get("attack_type") or f"{llm_cat.value} Security Incident")
            primary_mitre_tactics = list(res_b.get("primary_mitre_tactics") or [])
            for t in infer_tactics_from_mitre(mitre_techs):
                if t not in primary_mitre_tactics:
                    primary_mitre_tactics.append(t)
            if not primary_mitre_tactics:
                primary_mitre_tactics = ["Execution"]
        else:
            det_cat, det_type, det_tactics = classify_attack_category_and_type(events, mitre_techs)
            if det_cat != AttackCategory.UNKNOWN:
                attack_category, attack_type, primary_mitre_tactics = det_cat, det_type, det_tactics
            elif llm_cat is not None and llm_cat not in (AttackCategory.BENIGN, AttackCategory.UNKNOWN):
                attack_category = llm_cat
                attack_type = str(res_b.get("attack_type") or "Unclassified Security Incident")
                primary_mitre_tactics = list(res_b.get("primary_mitre_tactics") or ["Execution", "Initial Access"])
            else:
                attack_category = AttackCategory.UNKNOWN
                attack_type = "Unclassified Security Incident"
                primary_mitre_tactics = det_tactics

    return TriageOutput(
        is_incident=final_is_incident,
        confidence_score=round(final_conf, 2),
        severity=final_severity,
        summary=summary,
        rule_or_model="Parallel-Ensemble-v1",
        attack_category=attack_category,
        attack_type=attack_type,
        primary_mitre_tactics=primary_mitre_tactics,
    )


__all__ = [
    "build_fast_path_model_results",
    "build_single_model_consensus",
    "calculate_consensus",
]
