# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting evaluation metrics and statistical tests from `src.modules.evaluation`."""

from src.modules.evaluation.metrics_detection import (
    _MITRE_TECHNIQUE_ID_RE,
    _SEVERITY_ORDER,
    _is_offline_deterministic_call,
    _normalize_mitre_set,
    compute_attack_category_macro_f1,
    compute_case_cost_usd,
    compute_detection_metrics,
    compute_mitre_f1,
    compute_schema_compliance_stats,
    compute_severity_accuracies,
    deduplicate_telemetry,
)
from src.modules.evaluation.metrics_stats_summary import (
    _compute_subset_metrics,
    bootstrap_ci_95,
    compute_benchmark_summary,
    compute_subset_metrics,
    mcnemar_exact_test,
    summarize_all_configs,
)

__all__ = [
    "_SEVERITY_ORDER",
    "_MITRE_TECHNIQUE_ID_RE",
    "_is_offline_deterministic_call",
    "_normalize_mitre_set",
    "_compute_subset_metrics",
    "deduplicate_telemetry",
    "compute_schema_compliance_stats",
    "compute_case_cost_usd",
    "compute_mitre_f1",
    "compute_attack_category_macro_f1",
    "compute_severity_accuracies",
    "compute_detection_metrics",
    "compute_subset_metrics",
    "mcnemar_exact_test",
    "bootstrap_ci_95",
    "compute_benchmark_summary",
    "summarize_all_configs",
]
