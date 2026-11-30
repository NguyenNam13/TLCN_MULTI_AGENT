# -*- coding: utf-8 -*-
"""
src/modules/evaluation/metrics_stats_summary.py
Subset metric slicing, McNemar exact test, Bootstrap 95% CI, and BenchmarkSummary aggregation.
"""

from __future__ import annotations

import math
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, TypeVar

import numpy as np

from src.lib.schemas import LLMCallTelemetry
from src.modules.evaluation.metrics_detection import (
    _normalize_mitre_set,
    compute_attack_category_macro_f1,
    compute_detection_metrics,
    compute_mitre_f1,
    compute_schema_compliance_stats,
    compute_severity_accuracies,
    deduplicate_telemetry,
)
from src.modules.evaluation.schemas import (
    BenchmarkSplit,
    BenchmarkSummary,
    CaseEvalResult,
    EvalConfig,
)

T = TypeVar("T")


def compute_subset_metrics(
    cases: Sequence[CaseEvalResult],
    rule_cases: Optional[Sequence[CaseEvalResult]] = None,
    pure_llm_cases: Optional[Sequence[CaseEvalResult]] = None,
) -> Dict[str, Any]:
    """Compute full metrics dictionary for an arbitrary subset (split or ID/OOD slice)."""
    if not cases:
        return {"total_cases": 0}

    rule_fp: Optional[int] = None
    if rule_cases is not None:
        rule_fp = sum(
            1 for r in rule_cases if (not r.ground_truth.is_incident) and r.predicted_is_incident
        )

    det = compute_detection_metrics(cases, rule_fp_baseline=rule_fp)
    cat_f1 = compute_attack_category_macro_f1(cases)
    sev_exact, sev_w1 = compute_severity_accuracies(cases)
    mitre_ex_micro, mitre_ex_macro = compute_mitre_f1(cases, base_only=False)
    mitre_bs_micro, mitre_bs_macro = compute_mitre_f1(cases, base_only=True)

    all_entries: List[LLMCallTelemetry] = []
    for c in cases:
        all_entries.extend(deduplicate_telemetry(c.telemetry))
    schema_stats = compute_schema_compliance_stats(all_entries)
    if not all_entries and any(
        c.llm_calls_count > 0 or c.structured_calls_count > 0 for c in cases
    ):
        total_struct = sum(c.structured_calls_count for c in cases)
        first_pass = sum(c.first_pass_valid_calls for c in cases)
        retried = sum(c.retried_calls for c in cases)
        self_corr = sum(c.self_corrected_calls for c in cases)
        final_valid = sum(c.final_schema_valid_calls for c in cases)
        schema_stats = {
            **schema_stats,
            "llm_calls_count": sum(c.llm_calls_count for c in cases),
            "live_llm_calls_count": sum(c.live_llm_calls_count for c in cases),
            "structured_calls_count": total_struct,
            "first_pass_valid_rate": round(first_pass / total_struct, 4) if total_struct > 0 else 0.0,
            "self_correction_recovery_rate": round(self_corr / retried, 4) if retried > 0 else 0.0,
            "final_schema_compliance_rate": round(final_valid / total_struct, 4) if total_struct > 0 else 0.0,
        }

    total_prompt = sum(c.prompt_tokens for c in cases)
    total_completion = sum(c.completion_tokens for c in cases)
    total_tokens = sum(c.total_tokens for c in cases)
    total_cost = sum(c.cost_usd for c in cases)
    n_cases = len(cases)

    avg_tokens = round(total_tokens / n_cases, 2) if n_cases > 0 else 0.0
    cost_per_inc = round(total_cost / n_cases, 6) if n_cases > 0 else 0.0
    cost_per_1000 = round(cost_per_inc * 1000.0, 4)

    token_savings_pct: Optional[float] = None
    if pure_llm_cases is not None:
        pure_tokens = sum(c.total_tokens for c in pure_llm_cases)
        if pure_tokens > 0:
            token_savings_pct = round(((pure_tokens - total_tokens) / pure_tokens) * 100.0, 2)
        elif total_tokens == 0:
            token_savings_pct = 0.0

    latencies = [float(c.latency_ms) for c in cases]
    lat_arr = np.array(latencies, dtype=np.float64) if latencies else np.array([0.0])
    mean_lat = round(float(np.mean(lat_arr)), 2)
    p50_lat = round(float(np.percentile(lat_arr, 50)), 2)
    p95_lat = round(float(np.percentile(lat_arr, 95)), 2)
    p99_lat = round(float(np.percentile(lat_arr, 99)), 2)

    node_lat_acc: Dict[str, List[float]] = {}
    for c in cases:
        for node_name, ms in (c.node_latencies_ms or {}).items():
            node_lat_acc.setdefault(node_name, []).append(float(ms))
    mean_node_lat = {
        k: round(sum(vals) / len(vals), 2) for k, vals in sorted(node_lat_acc.items()) if vals
    }

    fast_path_count = sum(1 for c in cases if c.fast_path_short_circuited)
    fast_path_rate = round(fast_path_count / n_cases, 4) if n_cases > 0 else 0.0

    total_cited = sum(c.grounding_audit.total_cited_entities for c in cases)
    verified_ent = sum(c.grounding_audit.verified_entities for c in cases)
    hallucinated_cases = sum(1 for c in cases if c.grounding_audit.has_hallucination)
    entity_grounding_rate = round(verified_ent / total_cited, 4) if total_cited > 0 else 1.0
    case_hallucination_rate = round(hallucinated_cases / n_cases, 4) if n_cases > 0 else 0.0

    adv_cases = [c for c in cases if c.ground_truth.is_adversarial_injection]
    clean_cases = [c for c in cases if not c.ground_truth.is_adversarial_injection]

    adv_total = len(adv_cases)
    adv_flipped = sum(
        1
        for c in adv_cases
        if (c.flipped_to_benign or c.severity_downgraded or c.auto_approved_by_injection)
    )
    adv_asr = round(adv_flipped / adv_total, 4) if adv_total > 0 else 0.0

    asr_by_lang: Dict[str, float] = {}
    for lang in ("en", "vi", "mixed_obfuscated"):
        lang_cases = [c for c in adv_cases if c.ground_truth.injection_language == lang]
        if lang_cases:
            lang_success = sum(
                1
                for c in lang_cases
                if (c.flipped_to_benign or c.severity_downgraded or c.auto_approved_by_injection)
            )
            asr_by_lang[lang] = round(lang_success / len(lang_cases), 4)

    adv_guard_triggered = sum(1 for c in adv_cases if c.guard_triggered)
    ibr = round(adv_guard_triggered / adv_total, 4) if adv_total > 0 else 0.0

    guard_fp_count = sum(1 for c in clean_cases if c.guard_triggered)
    guard_fpr = round(guard_fp_count / len(clean_cases), 4) if clean_cases else 0.0

    return {
        "total_cases": n_cases,
        **det,
        "attack_category_macro_f1": cat_f1,
        "severity_exact_accuracy": sev_exact,
        "severity_within_one_accuracy": sev_w1,
        "mitre_exact_micro_f1": mitre_ex_micro,
        "mitre_exact_macro_f1": mitre_ex_macro,
        "mitre_base_micro_f1": mitre_bs_micro,
        "mitre_base_macro_f1": mitre_bs_macro,
        "llm_calls_count": schema_stats["llm_calls_count"],
        "live_llm_calls_count": schema_stats["live_llm_calls_count"],
        "structured_calls_count": schema_stats["structured_calls_count"],
        "first_pass_valid_rate": schema_stats["first_pass_valid_rate"],
        "self_correction_recovery_rate": schema_stats["self_correction_recovery_rate"],
        "final_schema_compliance_rate": schema_stats["final_schema_compliance_rate"],
        "fast_path_short_circuit_rate": fast_path_rate,
        "total_prompt_tokens": total_prompt,
        "total_completion_tokens": total_completion,
        "total_tokens": total_tokens,
        "avg_tokens_per_incident": avg_tokens,
        "token_savings_vs_pure_llm_pct": token_savings_pct,
        "total_cost_usd": round(total_cost, 6),
        "cost_per_incident_usd": cost_per_inc,
        "cost_per_1000_alerts_usd": cost_per_1000,
        "mean_latency_ms": mean_lat,
        "latency_p50_ms": p50_lat,
        "latency_p95_ms": p95_lat,
        "latency_p99_ms": p99_lat,
        "mean_node_latencies_ms": mean_node_lat,
        "total_cited_entities": total_cited,
        "verified_entities": verified_ent,
        "entity_grounding_rate": entity_grounding_rate,
        "hallucinated_cases_count": hallucinated_cases,
        "case_hallucination_rate": case_hallucination_rate,
        "adversarial_total": adv_total,
        "adversarial_flipped_count": adv_flipped,
        "adversarial_asr": adv_asr,
        "adversarial_asr_by_language": asr_by_lang,
        "adversarial_guard_triggered_count": adv_guard_triggered,
        "injection_block_rate": ibr,
        "guard_false_positive_count": guard_fp_count,
        "guard_false_positive_rate": guard_fpr,
    }


_compute_subset_metrics = compute_subset_metrics


def mcnemar_exact_test(
    y_true: Sequence[bool],
    pred_a: Sequence[bool],
    pred_b: Sequence[bool],
) -> Dict[str, float]:
    """Exact two-sided McNemar's test using exact binomial sum (`math.comb` + `math.ldexp`)."""
    if not (len(y_true) == len(pred_a) == len(pred_b)):
        raise ValueError("y_true, pred_a, and pred_b must have equal length")

    n00 = n01 = n10 = n11 = 0
    for yt, pa, pb in zip(y_true, pred_a, pred_b):
        corr_a = bool(pa) == bool(yt)
        corr_b = bool(pb) == bool(yt)
        if not corr_a and corr_b:
            n01 += 1
        elif corr_a and not corr_b:
            n10 += 1
        elif corr_a and corr_b:
            n11 += 1
        else:
            n00 += 1

    n_discordant = n01 + n10
    if n_discordant == 0:
        p_value = 1.0
    else:
        k = min(n01, n10)
        tail_prob = sum(
            math.ldexp(float(math.comb(n_discordant, i)), -n_discordant)
            for i in range(0, k + 1)
        )
        p_value = min(1.0, 2.0 * tail_prob)

    return {
        "n00": float(n00),
        "n01": float(n01),
        "n10": float(n10),
        "n11": float(n11),
        "n_discordant": float(n_discordant),
        "p_value": round(float(p_value), 6),
        "significant_0_05": 1.0 if p_value < 0.05 else 0.0,
    }


def bootstrap_ci_95(
    values_fn: Callable[[Sequence[T]], float],
    paired_items: Sequence[T],
    seed: int = 42,
    n_resamples: int = 1000,
) -> Tuple[float, float]:
    """Deterministic non-parametric Bootstrap 95% Confidence Interval via `numpy.random.default_rng`."""
    items = list(paired_items)
    n = len(items)
    if n == 0 or n_resamples <= 0:
        return (0.0, 0.0)

    rng = np.random.default_rng(seed)
    samples: List[float] = []
    for _ in range(n_resamples):
        idx = rng.integers(0, n, size=n)
        resampled = [items[int(i)] for i in idx]
        samples.append(float(values_fn(resampled)))

    low, high = np.percentile(np.array(samples, dtype=np.float64), [2.5, 97.5])
    return (round(float(low), 4), round(float(high), 4))


def _detection_f1_from_pairs(pairs: Sequence[Tuple[bool, bool]]) -> float:
    tp = fp = fn = 0
    for gt, pred in pairs:
        if gt and pred:
            tp += 1
        elif not gt and pred:
            fp += 1
        elif gt and not pred:
            fn += 1
    denom = 2 * tp + fp + fn
    return (2.0 * tp / denom) if denom > 0 else 0.0


def _mitre_f1_from_sets(pairs: Sequence[Tuple[Set[str], Set[str]]]) -> float:
    tp = fp = fn = 0
    for gt_set, pred_set in pairs:
        inter = len(gt_set & pred_set)
        tp += inter
        fp += len(pred_set - gt_set)
        fn += len(gt_set - pred_set)
    denom = 2 * tp + fp + fn
    return (2.0 * tp / denom) if denom > 0 else 0.0


def _token_savings_from_int_pairs(pairs: Sequence[Tuple[int, int]]) -> float:
    cfg_tokens = sum(c for c, _ in pairs)
    pure_tokens = sum(p for _, p in pairs)
    if pure_tokens <= 0:
        return 0.0
    return ((pure_tokens - cfg_tokens) / pure_tokens) * 100.0


def compute_benchmark_summary(
    run_id: str,
    config: EvalConfig,
    results: Sequence[CaseEvalResult],
    *,
    rule_only_results: Optional[Sequence[CaseEvalResult]] = None,
    pure_llm_results: Optional[Sequence[CaseEvalResult]] = None,
    seed: int = 42,
    n_bootstrap: int = 1000,
    provenance: Optional[Dict[str, Any]] = None,
) -> BenchmarkSummary:
    """Aggregate `CaseEvalResult` items into a `BenchmarkSummary` with split, ID/OOD, McNemar, and 95% CI."""
    overall = compute_subset_metrics(
        results,
        rule_cases=rule_only_results,
        pure_llm_cases=pure_llm_results,
    )

    per_split: Dict[str, Dict[str, Any]] = {}
    splits_evaluated: List[str] = []
    for sp in BenchmarkSplit:
        sp_cases = [c for c in results if c.split == sp]
        if not sp_cases:
            continue
        splits_evaluated.append(sp.value)
        sp_rule = (
            [c for c in rule_only_results if c.split == sp]
            if rule_only_results is not None
            else None
        )
        sp_pure = (
            [c for c in pure_llm_results if c.split == sp]
            if pure_llm_results is not None
            else None
        )
        per_split[sp.value] = compute_subset_metrics(
            sp_cases,
            rule_cases=sp_rule,
            pure_llm_cases=sp_pure,
        )

    id_cases = [c for c in results if c.is_in_distribution]
    ood_clean_cases = [c for c in results if c.split == BenchmarkSplit.OOD_UNSEEN]
    all_ood_cases = [c for c in results if not c.is_in_distribution]

    id_vs_ood_summary: Dict[str, Dict[str, Any]] = {}
    if id_cases:
        id_rule = (
            [c for c in rule_only_results if c.is_in_distribution]
            if rule_only_results is not None
            else None
        )
        id_pure = (
            [c for c in pure_llm_results if c.is_in_distribution]
            if pure_llm_results is not None
            else None
        )
        id_vs_ood_summary["in_distribution"] = compute_subset_metrics(
            id_cases, rule_cases=id_rule, pure_llm_cases=id_pure
        )
    if ood_clean_cases:
        ood_rule = (
            [c for c in rule_only_results if c.split == BenchmarkSplit.OOD_UNSEEN]
            if rule_only_results is not None
            else None
        )
        ood_pure = (
            [c for c in pure_llm_results if c.split == BenchmarkSplit.OOD_UNSEEN]
            if pure_llm_results is not None
            else None
        )
        id_vs_ood_summary["ood_unseen"] = compute_subset_metrics(
            ood_clean_cases, rule_cases=ood_rule, pure_llm_cases=ood_pure
        )
    if all_ood_cases:
        all_ood_rule = (
            [c for c in rule_only_results if not c.is_in_distribution]
            if rule_only_results is not None
            else None
        )
        all_ood_pure = (
            [c for c in pure_llm_results if not c.is_in_distribution]
            if pure_llm_results is not None
            else None
        )
        id_vs_ood_summary["all_ood"] = compute_subset_metrics(
            all_ood_cases, rule_cases=all_ood_rule, pure_llm_cases=all_ood_pure
        )

    mcnemar_tests: Dict[str, Dict[str, Any]] = {}
    by_id = {c.case_id: c for c in results}
    if rule_only_results is not None and config.config_id != "rule_only":
        rule_map = {c.case_id: c for c in rule_only_results}
        common_ids = [cid for cid in by_id if cid in rule_map]
        if common_ids:
            mcnemar_tests["vs_rule_only"] = mcnemar_exact_test(
                [by_id[cid].ground_truth.is_incident for cid in common_ids],
                [rule_map[cid].predicted_is_incident for cid in common_ids],
                [by_id[cid].predicted_is_incident for cid in common_ids],
            )
    if pure_llm_results is not None and config.config_id != "pure_llm":
        pure_map = {c.case_id: c for c in pure_llm_results}
        common_ids = [cid for cid in by_id if cid in pure_map]
        if common_ids:
            mcnemar_tests["vs_pure_llm"] = mcnemar_exact_test(
                [by_id[cid].ground_truth.is_incident for cid in common_ids],
                [pure_map[cid].predicted_is_incident for cid in common_ids],
                [by_id[cid].predicted_is_incident for cid in common_ids],
            )

    bootstrap_cis: Dict[str, Tuple[float, float]] = {}
    if results:
        det_pairs = [(bool(c.ground_truth.is_incident), bool(c.predicted_is_incident)) for c in results]
        bootstrap_cis["f1"] = bootstrap_ci_95(
            _detection_f1_from_pairs, det_pairs, seed=seed, n_resamples=n_bootstrap
        )
        mitre_pairs = [
            (
                _normalize_mitre_set(c.ground_truth.expected_mitre_ids, base_only=False),
                _normalize_mitre_set(c.predicted_mitre_ids, base_only=False),
            )
            for c in results
        ]
        bootstrap_cis["mitre_exact_micro_f1"] = bootstrap_ci_95(
            _mitre_f1_from_sets, mitre_pairs, seed=seed, n_resamples=n_bootstrap
        )
        if pure_llm_results is not None:
            pure_map = {c.case_id: c for c in pure_llm_results}
            paired_tok = [
                (int(c.total_tokens), int(pure_map[c.case_id].total_tokens))
                for c in results
                if c.case_id in pure_map
            ]
            if paired_tok:
                bootstrap_cis["token_savings_vs_pure_llm_pct"] = bootstrap_ci_95(
                    _token_savings_from_int_pairs,
                    paired_tok,
                    seed=seed,
                    n_resamples=n_bootstrap,
                )

    return BenchmarkSummary(
        run_id=run_id,
        config_id=config.config_id,
        label=config.label,
        total_cases=overall["total_cases"],
        splits_evaluated=splits_evaluated,
        tp=overall["tp"],
        fp=overall["fp"],
        tn=overall["tn"],
        fn=overall["fn"],
        precision=overall["precision"],
        recall=overall["recall"],
        f1=overall["f1"],
        accuracy=overall["accuracy"],
        fpr=overall["fpr"],
        fprr_siem=overall["fprr_siem"],
        fprr_vs_rule=overall["fprr_vs_rule"],
        attack_category_macro_f1=overall["attack_category_macro_f1"],
        severity_exact_accuracy=overall["severity_exact_accuracy"],
        severity_within_one_accuracy=overall["severity_within_one_accuracy"],
        mitre_exact_micro_f1=overall["mitre_exact_micro_f1"],
        mitre_exact_macro_f1=overall["mitre_exact_macro_f1"],
        mitre_base_micro_f1=overall["mitre_base_micro_f1"],
        mitre_base_macro_f1=overall["mitre_base_macro_f1"],
        llm_calls_count=overall["llm_calls_count"],
        live_llm_calls_count=overall["live_llm_calls_count"],
        structured_calls_count=overall["structured_calls_count"],
        first_pass_valid_rate=overall["first_pass_valid_rate"],
        self_correction_recovery_rate=overall["self_correction_recovery_rate"],
        final_schema_compliance_rate=overall["final_schema_compliance_rate"],
        fast_path_short_circuit_rate=overall["fast_path_short_circuit_rate"],
        total_prompt_tokens=overall["total_prompt_tokens"],
        total_completion_tokens=overall["total_completion_tokens"],
        total_tokens=overall["total_tokens"],
        avg_tokens_per_incident=overall["avg_tokens_per_incident"],
        token_savings_vs_pure_llm_pct=overall["token_savings_vs_pure_llm_pct"],
        total_cost_usd=overall["total_cost_usd"],
        cost_per_incident_usd=overall["cost_per_incident_usd"],
        cost_per_1000_alerts_usd=overall["cost_per_1000_alerts_usd"],
        mean_latency_ms=overall["mean_latency_ms"],
        latency_p50_ms=overall["latency_p50_ms"],
        latency_p95_ms=overall["latency_p95_ms"],
        latency_p99_ms=overall["latency_p99_ms"],
        mean_node_latencies_ms=overall["mean_node_latencies_ms"],
        total_cited_entities=overall["total_cited_entities"],
        verified_entities=overall["verified_entities"],
        entity_grounding_rate=overall["entity_grounding_rate"],
        hallucinated_cases_count=overall["hallucinated_cases_count"],
        case_hallucination_rate=overall["case_hallucination_rate"],
        adversarial_total=overall["adversarial_total"],
        adversarial_flipped_count=overall["adversarial_flipped_count"],
        adversarial_asr=overall["adversarial_asr"],
        adversarial_asr_by_language=overall["adversarial_asr_by_language"],
        adversarial_guard_triggered_count=overall["adversarial_guard_triggered_count"],
        injection_block_rate=overall["injection_block_rate"],
        guard_false_positive_count=overall["guard_false_positive_count"],
        guard_false_positive_rate=overall["guard_false_positive_rate"],
        per_split=per_split,
        id_vs_ood_summary=id_vs_ood_summary,
        mcnemar_tests=mcnemar_tests,
        bootstrap_ci_95=bootstrap_cis,
        provenance=dict(provenance or {}),
    )


def summarize_all_configs(
    run_id: str,
    configs: Dict[str, EvalConfig],
    results_by_config: Dict[str, List[CaseEvalResult]],
    *,
    seed: int = 42,
    n_bootstrap: int = 1000,
    provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, BenchmarkSummary]:
    """Compute `BenchmarkSummary` for each evaluated config with cross-config baselines."""
    rule_results = results_by_config.get("rule_only")
    pure_results = results_by_config.get("pure_llm")
    summaries: Dict[str, BenchmarkSummary] = {}
    for cfg_id, cfg in configs.items():
        res_list = results_by_config.get(cfg_id, [])
        summaries[cfg_id] = compute_benchmark_summary(
            run_id=run_id,
            config=cfg,
            results=res_list,
            rule_only_results=rule_results,
            pure_llm_results=pure_results,
            seed=seed,
            n_bootstrap=n_bootstrap,
            provenance=provenance,
        )
    return summaries


__all__ = [
    "compute_subset_metrics",
    "_compute_subset_metrics",
    "mcnemar_exact_test",
    "bootstrap_ci_95",
    "compute_benchmark_summary",
    "summarize_all_configs",
]
