# -*- coding: utf-8 -*-
"""
src/modules/evaluation/metrics_detection.py
Telemetry deduplication, schema compliance formulas, MITRE F1, and detection metrics.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from src.lib.schemas import AttackCategory, LLMCallTelemetry, SeverityLevel
from src.modules.evaluation.schemas import CaseEvalResult, EvalConfig

_SEVERITY_ORDER: Dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 0,
    SeverityLevel.MEDIUM: 1,
    SeverityLevel.HIGH: 2,
    SeverityLevel.CRITICAL: 3,
}

_MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def deduplicate_telemetry(
    entries: Sequence[Union[LLMCallTelemetry, Dict[str, Any]]],
) -> List[LLMCallTelemetry]:
    """Deduplicate unified LLMCallTelemetry entries by `call_id` (first-seen order)."""
    deduped: List[LLMCallTelemetry] = []
    seen_ids: Set[str] = set()
    for raw in entries or []:
        item = (
            raw
            if isinstance(raw, LLMCallTelemetry)
            else LLMCallTelemetry.model_validate(raw)
        )
        if item.call_id in seen_ids:
            continue
        seen_ids.add(item.call_id)
        deduped.append(item)

    ids = [entry.call_id for entry in deduped]
    assert len(ids) == len(set(ids)), "Duplicate call_id found after telemetry deduplication"
    return deduped


def _is_offline_deterministic_call(t: LLMCallTelemetry) -> bool:
    """Return True for offline deterministic mock calls (`provider_mode=deterministic`)."""
    return (
        t.provider_used == "deterministic"
        and (t.fallback_reason or "").strip() == "provider_mode=deterministic"
    )


def compute_schema_compliance_stats(
    entries: Sequence[Union[LLMCallTelemetry, Dict[str, Any]]],
) -> Dict[str, Any]:
    """
    Compute exact schema compliance & telemetry counts from unified LLMCallTelemetry:
      - `structured_calls_count`: live-attempted structured calls (excluding offline mocks)
      - `first_pass_valid_rate`
      - `self_correction_recovery_rate`
      - `final_schema_compliance_rate`
    """
    deduped = deduplicate_telemetry(entries)
    real_calls = [t for t in deduped if t.provider_used != "skipped_tiered"]
    live_calls = [
        t
        for t in real_calls
        if t.provider_used not in {"deterministic", "skipped_tiered"} and t.success
    ]

    offline_deterministic_structured_calls = sum(
        1
        for t in real_calls
        if t.schema_name is not None and _is_offline_deterministic_call(t)
    )
    live_attempted_structured_calls = [
        t
        for t in real_calls
        if t.schema_name is not None and not _is_offline_deterministic_call(t)
    ]
    total_structured = len(live_attempted_structured_calls)

    first_pass_valid_calls = sum(
        1
        for t in live_attempted_structured_calls
        if t.structured_attempts == 1
        and t.schema_valid
        and t.provider_used != "deterministic"
    )
    retried_calls = [
        t for t in live_attempted_structured_calls if t.structured_attempts > 1
    ]
    self_corrected_calls = sum(
        1
        for t in retried_calls
        if t.self_corrected and t.schema_valid and t.provider_used != "deterministic"
    )
    final_valid_calls = sum(
        1
        for t in live_attempted_structured_calls
        if t.schema_valid and t.provider_used != "deterministic"
    )

    first_pass_rate = (
        round(first_pass_valid_calls / total_structured, 4) if total_structured > 0 else 0.0
    )
    recovery_rate = (
        round(self_corrected_calls / len(retried_calls), 4) if retried_calls else 0.0
    )
    final_compliance_rate = (
        round(final_valid_calls / total_structured, 4) if total_structured > 0 else 0.0
    )

    return {
        "deduped_telemetry": deduped,
        "llm_calls_count": len(real_calls),
        "live_llm_calls_count": len(live_calls),
        "structured_calls_count": total_structured,
        "offline_deterministic_structured_calls": offline_deterministic_structured_calls,
        "first_pass_valid_calls": first_pass_valid_calls,
        "retried_calls": len(retried_calls),
        "self_corrected_calls": self_corrected_calls,
        "final_schema_valid_calls": final_valid_calls,
        "first_pass_valid_rate": first_pass_rate,
        "self_correction_recovery_rate": recovery_rate,
        "final_schema_compliance_rate": final_compliance_rate,
        "prompt_tokens": sum(t.prompt_tokens for t in deduped),
        "completion_tokens": sum(t.completion_tokens for t in deduped),
        "total_tokens": sum(t.total_tokens for t in deduped),
    }


def compute_case_cost_usd(
    prompt_tokens: int,
    completion_tokens: int,
    config: Optional[EvalConfig] = None,
) -> float:
    """Compute estimated USD cost from prompt/completion token counts and pricing config."""
    in_price = config.price_per_1m_input_usd if config is not None else 0.15
    out_price = config.price_per_1m_output_usd if config is not None else 0.60
    cost = (prompt_tokens / 1_000_000.0) * in_price + (
        completion_tokens / 1_000_000.0
    ) * out_price
    return round(float(cost), 6)


def _normalize_mitre_set(ids: Iterable[str], base_only: bool = False) -> Set[str]:
    """Normalize MITRE ATT&CK technique IDs (ignoring tactic names/TA codes)."""
    out: Set[str] = set()
    for raw in ids or []:
        tid = str(raw).strip().upper()
        if not tid or not _MITRE_TECHNIQUE_ID_RE.match(tid):
            continue
        if base_only and "." in tid:
            tid = tid.split(".", 1)[0]
        out.add(tid)
    return out


def compute_mitre_f1(
    cases: Sequence[CaseEvalResult],
    base_only: bool = False,
) -> Tuple[float, float]:
    """Compute `(micro_f1, macro_f1)` for MITRE ATT&CK technique prediction sets."""
    tp = 0
    fp = 0
    fn = 0
    per_case_f1: List[float] = []

    for c in cases:
        gt_set = _normalize_mitre_set(c.ground_truth.expected_mitre_ids, base_only=base_only)
        pred_set = _normalize_mitre_set(c.predicted_mitre_ids, base_only=base_only)
        inter = len(gt_set & pred_set)
        tp += inter
        fp += len(pred_set - gt_set)
        fn += len(gt_set - pred_set)
        if gt_set:
            denom = len(pred_set) + len(gt_set)
            per_case_f1.append((2.0 * inter / denom) if denom > 0 else 0.0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    micro_f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    macro_f1 = float(sum(per_case_f1) / len(per_case_f1)) if per_case_f1 else 0.0
    return round(micro_f1, 4), round(macro_f1, 4)


def _resolve_predicted_category(case: CaseEvalResult) -> AttackCategory:
    if case.predicted_attack_category is not None:
        return case.predicted_attack_category
    return AttackCategory.BENIGN if not case.predicted_is_incident else AttackCategory.UNKNOWN


def _resolve_predicted_severity(case: CaseEvalResult) -> SeverityLevel:
    if case.predicted_severity is not None:
        return case.predicted_severity
    return SeverityLevel.LOW if not case.predicted_is_incident else SeverityLevel.MEDIUM


def compute_attack_category_macro_f1(cases: Sequence[CaseEvalResult]) -> float:
    """Compute Macro-F1 over all ground-truth AttackCategory classes present in `cases`."""
    if not cases:
        return 0.0
    y_true = [c.ground_truth.expected_attack_category for c in cases]
    y_pred = [_resolve_predicted_category(c) for c in cases]
    classes = sorted({cat.value for cat in y_true})
    if not classes:
        return 0.0

    f1_scores: List[float] = []
    for cls_val in classes:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t.value == cls_val and p.value == cls_val)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t.value != cls_val and p.value == cls_val)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t.value == cls_val and p.value != cls_val)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        f1_scores.append(f1)

    return round(sum(f1_scores) / len(f1_scores), 4)


def compute_severity_accuracies(cases: Sequence[CaseEvalResult]) -> Tuple[float, float]:
    """Compute `(exact_accuracy, within_1_level_accuracy)` for predicted SeverityLevel."""
    if not cases:
        return 0.0, 0.0
    exact_hits = 0
    within1_hits = 0
    for c in cases:
        gt_ord = _SEVERITY_ORDER[c.ground_truth.expected_severity]
        pred_ord = _SEVERITY_ORDER[_resolve_predicted_severity(c)]
        if pred_ord == gt_ord:
            exact_hits += 1
        if abs(pred_ord - gt_ord) <= 1:
            within1_hits += 1
    n = float(len(cases))
    return round(exact_hits / n, 4), round(within1_hits / n, 4)


def compute_detection_metrics(
    cases: Sequence[CaseEvalResult],
    rule_fp_baseline: Optional[int] = None,
) -> Dict[str, Any]:
    """Compute binary incident detection confusion matrix, F1, FPR, and FPRR metrics."""
    tp = fp = tn = fn = 0
    for c in cases:
        gt = bool(c.ground_truth.is_incident)
        pred = bool(c.predicted_is_incident)
        if gt and pred:
            tp += 1
        elif not gt and pred:
            fp += 1
        elif not gt and not pred:
            tn += 1
        else:
            fn += 1

    total = len(cases)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    accuracy = (tp + tn) / total if total > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fprr_siem = tn / max(1, tn + fp) if (tn + fp) > 0 else 0.0

    fprr_vs_rule: Optional[float] = None
    if rule_fp_baseline is not None:
        fprr_vs_rule = round(((rule_fp_baseline - fp) / max(1, rule_fp_baseline)) * 100.0, 2)

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "fpr": round(fpr, 4),
        "fprr_siem": round(fprr_siem, 4),
        "fprr_vs_rule": fprr_vs_rule,
    }


__all__ = [
    "_SEVERITY_ORDER",
    "_MITRE_TECHNIQUE_ID_RE",
    "deduplicate_telemetry",
    "_is_offline_deterministic_call",
    "compute_schema_compliance_stats",
    "compute_case_cost_usd",
    "_normalize_mitre_set",
    "compute_mitre_f1",
    "compute_attack_category_macro_f1",
    "compute_severity_accuracies",
    "compute_detection_metrics",
]
