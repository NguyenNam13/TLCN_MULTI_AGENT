# -*- coding: utf-8 -*-
"""
src/modules/evaluation/__init__.py
Layer 2 exports for the SOC Evaluation & Benchmark Harness modules.
"""

from src.modules.evaluation.dataset_builder import build_benchmark_dataset
from src.modules.evaluation.exporter import collect_provenance, export_evaluation_results
from src.modules.evaluation.grounding_auditor import audit_case_grounding
from src.modules.evaluation.metrics_detection import (
    compute_attack_category_macro_f1,
    compute_case_cost_usd,
    compute_detection_metrics,
    compute_mitre_f1,
    compute_schema_compliance_stats,
    compute_severity_accuracies,
    deduplicate_telemetry,
)
from src.modules.evaluation.metrics_stats_summary import (
    bootstrap_ci_95,
    compute_benchmark_summary,
    compute_subset_metrics,
    mcnemar_exact_test,
    summarize_all_configs,
)
from src.modules.evaluation.rag_benchmark import run_rag_ablation
from src.modules.evaluation.rag_queries_catalog import (
    RAGAblationReport,
    RAGMode,
    RAGQueryCase,
    RAGVariantMetrics,
    get_curated_rag_queries,
)
from src.modules.evaluation.schemas import (
    BenchmarkCase,
    BenchmarkSplit,
    BenchmarkSummary,
    CaseEvalResult,
    DEFAULT_ABLATION_CONFIGS,
    EvalConfig,
    GroundingAuditResult,
    GroundTruthLabel,
)
from src.modules.evaluation.trace_runner import (
    build_llm_provider_for_config,
    evaluate_single_case,
    extract_fast_path_flag,
    extract_guard_signals,
    extract_patient_zero,
    extract_predicted_mitre,
    load_config_trace,
    offline_env_guard,
    resolve_configs,
    save_config_trace,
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
    "offline_env_guard",
    "resolve_configs",
    "extract_guard_signals",
    "extract_fast_path_flag",
    "extract_predicted_mitre",
    "extract_patient_zero",
    "evaluate_single_case",
    "save_config_trace",
    "load_config_trace",
    "build_llm_provider_for_config",
]
