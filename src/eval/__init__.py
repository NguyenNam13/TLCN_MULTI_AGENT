# -*- coding: utf-8 -*-
"""Compatibility facade package `src.eval` re-exporting SOC evaluation harness symbols."""

from src.eval.dataset_builder import build_benchmark_dataset
from src.eval.exporter import collect_provenance, export_evaluation_results
from src.eval.grounding import audit_case_grounding
from src.eval.metrics import (
    bootstrap_ci_95,
    compute_attack_category_macro_f1,
    compute_benchmark_summary,
    compute_case_cost_usd,
    compute_detection_metrics,
    compute_mitre_f1,
    compute_schema_compliance_stats,
    compute_severity_accuracies,
    compute_subset_metrics,
    deduplicate_telemetry,
    mcnemar_exact_test,
    summarize_all_configs,
)
from src.eval.rag_benchmark import (
    RAGAblationReport,
    RAGMode,
    RAGQueryCase,
    RAGVariantMetrics,
    get_curated_rag_queries,
    run_rag_ablation,
)
from src.eval.schemas import (
    DEFAULT_ABLATION_CONFIGS,
    BenchmarkCase,
    BenchmarkSplit,
    BenchmarkSummary,
    CaseEvalResult,
    EvalConfig,
    GroundTruthLabel,
    GroundingAuditResult,
)

__all__ = [
    "BenchmarkSplit",
    "GroundTruthLabel",
    "BenchmarkCase",
    "EvalConfig",
    "DEFAULT_ABLATION_CONFIGS",
    "GroundingAuditResult",
    "CaseEvalResult",
    "BenchmarkSummary",
    "build_benchmark_dataset",
    "audit_case_grounding",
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
    "RAGMode",
    "RAGQueryCase",
    "RAGVariantMetrics",
    "RAGAblationReport",
    "get_curated_rag_queries",
    "run_rag_ablation",
    "collect_provenance",
    "export_evaluation_results",
]
