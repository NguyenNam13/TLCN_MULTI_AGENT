# -*- coding: utf-8 -*-
"""
src/logic/evaluation_flow.py
Tier 1 SOC evaluation & ablation harness over `src.modules.evaluation` and `soc_pipeline_flow`.
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from src.lib import config as soc_config
from src.logic.rag_flow import RAGKnowledgeBaseTool
from src.logic.soc_pipeline_flow import create_full_soc_pipeline
from src.modules.evaluation import (
    DEFAULT_ABLATION_CONFIGS,
    BenchmarkCase,
    BenchmarkSplit,
    BenchmarkSummary,
    CaseEvalResult,
    EvalConfig,
    GroundingAuditResult,
    GroundTruthLabel,
    RAGAblationReport,
    RAGMode,
    RAGQueryCase,
    RAGVariantMetrics,
    audit_case_grounding,
    bootstrap_ci_95,
    build_benchmark_dataset,
    build_llm_provider_for_config,
    collect_provenance,
    compute_attack_category_macro_f1,
    compute_benchmark_summary,
    compute_case_cost_usd,
    compute_detection_metrics,
    compute_mitre_f1,
    compute_schema_compliance_stats,
    compute_severity_accuracies,
    compute_subset_metrics,
    deduplicate_telemetry,
    evaluate_single_case,
    export_evaluation_results,
    extract_fast_path_flag,
    extract_guard_signals,
    extract_patient_zero,
    extract_predicted_mitre,
    get_curated_rag_queries,
    load_config_trace,
    mcnemar_exact_test,
    offline_env_guard,
    resolve_configs,
    run_rag_ablation,
    save_config_trace,
    summarize_all_configs,
)

logger = logging.getLogger("EvaluateLLMSOC")

_offline_env_guard = offline_env_guard
_resolve_configs = resolve_configs
_extract_guard_signals = extract_guard_signals
_extract_fast_path_flag = extract_fast_path_flag
_extract_predicted_mitre = extract_predicted_mitre
_extract_patient_zero = extract_patient_zero
_save_config_trace = save_config_trace
_load_config_trace = load_config_trace
_build_llm_provider_for_config = build_llm_provider_for_config


def _flatten_csv_or_space_list(raw_values: Optional[Sequence[str]]) -> List[str]:
    """Normalize CLI list arguments supporting both space-separated and comma-separated tokens."""
    if not raw_values:
        return []
    tokens: List[str] = []
    for item in raw_values:
        for part in str(item).split(","):
            cleaned = part.strip()
            if cleaned:
                tokens.append(cleaned)
    return tokens


def _build_orchestrator_for_config(cfg: EvalConfig, mode: str) -> tuple[Any, Optional[Any], Optional[Any]]:
    """Build pipeline orchestrator, optional LLM provider, and RAG KB matching `EvalConfig`."""
    llm_provider = build_llm_provider_for_config(cfg, mode)
    rag_kb = RAGKnowledgeBaseTool() if cfg.enable_rag else None
    orchestrator = create_full_soc_pipeline(
        auto_approve=False,
        enable_llm=cfg.llm_enabled,
        enable_rag=cfg.enable_rag,
        enable_tiered_routing=cfg.enable_tiered_routing,
        enable_security_guard=cfg.enable_security_guard,
        llm_provider=llm_provider,
        use_langgraph_engine=True,
    )
    if orchestrator.triage_agent is not None:
        orchestrator.triage_agent.enable_parallel_ensemble = bool(cfg.enable_parallel_ensemble)
    return orchestrator, llm_provider, rag_kb


def _evaluate_config_cases(
    cfg_id: str,
    cfg: EvalConfig,
    dataset: Sequence[BenchmarkCase],
    *,
    mode: str,
    save_traces: bool = False,
    trace_dir: Optional[str] = None,
    shared_rag_kb: Optional[Any] = None,
    allowed_splits: Optional[Set[str]] = None,
    verbose: bool = False,
) -> tuple[List[CaseEvalResult], Optional[Any], Optional[Any]]:
    """Run or replay all benchmark cases for one `EvalConfig`."""
    if mode == "replay":
        if not trace_dir:
            raise ValueError("--trace-dir is required when --mode replay is selected.")
        loaded = load_config_trace(Path(trace_dir), cfg_id, allowed_splits=allowed_splits)
        return loaded, None, shared_rag_kb

    with offline_env_guard(mode == "deterministic"):
        llm_provider = build_llm_provider_for_config(cfg, mode)
        rag_kb = shared_rag_kb if (shared_rag_kb is not None or not cfg.enable_rag) else RAGKnowledgeBaseTool()
        orchestrator = create_full_soc_pipeline(
            auto_approve=False,
            enable_llm=cfg.llm_enabled,
            enable_rag=cfg.enable_rag,
            enable_tiered_routing=cfg.enable_tiered_routing,
            enable_security_guard=cfg.enable_security_guard,
            llm_provider=llm_provider,
            use_langgraph_engine=True,
        )
        if orchestrator.triage_agent is not None:
            orchestrator.triage_agent.enable_parallel_ensemble = bool(cfg.enable_parallel_ensemble)
        if rag_kb is not None:
            for agent in (
                orchestrator.threat_intel_agent,
                orchestrator.rca_agent,
                orchestrator.response_agent,
                orchestrator.reporting_agent,
            ):
                if agent is not None and hasattr(agent, "_rag_kb"):
                    agent._rag_kb = rag_kb

        results: List[CaseEvalResult] = []
        total = len(dataset)
        for idx, case in enumerate(dataset, 1):
            if verbose:
                logger.info("[%s] Evaluating %d/%d: %s", cfg_id, idx, total, case.case_id)
            res = evaluate_single_case(
                case,
                cfg,
                orchestrator,
                rag_kb=rag_kb,
                llm_provider=llm_provider,
            )
            results.append(res)

    if save_traces and trace_dir:
        save_config_trace(Path(trace_dir), cfg_id, results)

    return results, llm_provider, rag_kb


def run_evaluation(
    *,
    mode: str = "deterministic",
    config_ids: Optional[Sequence[str]] = None,
    splits: Optional[Sequence[str]] = None,
    max_cases: Optional[int] = None,
    seed: int = 42,
    run_rag_ablation_flag: bool = True,
    save_traces: bool = False,
    trace_dir: Optional[str] = "docs/eval_results/traces",
    output_dir: str = "docs/eval_results",
    n_bootstrap: int = 1000,
    verbose: bool = False,
) -> Dict[str, Any]:
    """Run end-to-end benchmark dataset build, config ablation, RAG ablation, stats, and export."""
    soc_config.load_project_env()

    normalized_configs = _flatten_csv_or_space_list(config_ids)
    if not normalized_configs or normalized_configs == ["all"]:
        target_config_ids = list(DEFAULT_ABLATION_CONFIGS.keys())
    else:
        target_config_ids = normalized_configs

    normalized_splits = _flatten_csv_or_space_list(splits)
    resolve_mode = "deterministic" if mode == "replay" else mode
    resolved_configs = resolve_configs(target_config_ids, resolve_mode)

    dataset = build_benchmark_dataset(splits=normalized_splits or None, seed=seed, shuffle=True)
    if max_cases is not None and max_cases > 0:
        dataset = dataset[:max_cases]

    allowed_split_set: Optional[Set[str]] = (
        {c.split.value for c in dataset} if normalized_splits else None
    )

    shared_rag_kb: Optional[Any] = None
    if run_rag_ablation_flag or any(cfg.enable_rag for cfg in resolved_configs.values()):
        with offline_env_guard(mode != "live"):
            shared_rag_kb = RAGKnowledgeBaseTool()

    results_by_config: Dict[str, List[CaseEvalResult]] = {}
    models_used: Dict[str, Any] = {}

    for cfg_id, cfg in resolved_configs.items():
        cfg_results, llm_provider, active_kb = _evaluate_config_cases(
            cfg_id,
            cfg,
            dataset,
            mode=mode,
            save_traces=save_traces,
            trace_dir=trace_dir,
            shared_rag_kb=shared_rag_kb,
            allowed_splits=allowed_split_set,
            verbose=verbose,
        )
        results_by_config[cfg_id] = cfg_results
        if shared_rag_kb is None and active_kb is not None:
            shared_rag_kb = active_kb
        models_used[cfg_id] = {
            "provider_mode": cfg.provider_mode,
            "fast_model": getattr(llm_provider, "fast_model", None) or cfg.fast_model,
            "reasoning_model": getattr(llm_provider, "reasoning_model", None) or cfg.reasoning_model,
        }

    rag_ablation_report: Optional[RAGAblationReport] = None
    if run_rag_ablation_flag:
        rag_ablation_report = run_rag_ablation(
            rag_kb=shared_rag_kb,
            offline_only=(mode != "live"),
        )

    rag_backend_info = shared_rag_kb.get_backend_info() if shared_rag_kb is not None else {}
    provenance = collect_provenance(
        mode=mode,
        seed=seed,
        rag_backend_info=rag_backend_info,
        models_used=models_used,
    )

    run_id = datetime.now(timezone.utc).strftime("EVAL-%Y%m%dT%H%M%SZ")
    summaries = summarize_all_configs(
        run_id,
        resolved_configs,
        results_by_config,
        seed=seed,
        n_bootstrap=n_bootstrap,
        provenance=provenance,
    )

    exported_paths = export_evaluation_results(
        output_dir,
        summaries=summaries,
        results_by_config=results_by_config,
        dataset=dataset,
        rag_ablation=rag_ablation_report,
        provenance=provenance,
    )

    return {
        "run_id": run_id,
        "mode": mode,
        "dataset": dataset,
        "configs": resolved_configs,
        "results_by_config": results_by_config,
        "summaries": summaries,
        "rag_ablation": rag_ablation_report,
        "provenance": provenance,
        "exported_paths": exported_paths,
    }


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI options for the SOC evaluation and ablation runner."""
    parser = argparse.ArgumentParser(description="SOC Multi-Agent LLM & RAG Evaluation Harness")
    parser.add_argument(
        "--mode",
        choices=["deterministic", "live", "replay"],
        default="deterministic",
        help="Execution mode: deterministic offline fallback, live LLM, or JSONL trace replay",
    )
    parser.add_argument(
        "--configs",
        nargs="+",
        default=None,
        help="Ablation config IDs (comma or space separated), e.g. rule_only,full_soc",
    )
    parser.add_argument(
        "--splits",
        nargs="+",
        default=None,
        help="Dataset splits to evaluate (wazuh_known, public_mordor, public_loghub, adversarial)",
    )
    parser.add_argument(
        "--rag-ablation",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Run legacy_tfidf vs bm25 vs hybrid_rrf RAG ablation benchmark (default: enabled)",
    )
    parser.add_argument(
        "--save-traces",
        action="store_true",
        help="Persist per-config JSONL traces into --trace-dir",
    )
    parser.add_argument(
        "--trace-dir",
        default="docs/eval_results/traces",
        help="Directory for saving/loading per-config JSONL traces",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed for shuffle and bootstrap CI")
    parser.add_argument(
        "--output-dir",
        default="docs/eval_results",
        help="Output directory for JSON/CSV/Markdown evaluation deliverables",
    )
    parser.add_argument("--max-cases", type=int, default=None, help="Optional cap on evaluated benchmark cases")
    parser.add_argument("--n-bootstrap", type=int, default=1000, help="Bootstrap resample count for 95%% CI")
    parser.add_argument("--verbose", action="store_true", help="Enable detailed per-case progress logs")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for running the SOC evaluation harness and printing concise results."""
    args = _parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    report = run_evaluation(
        mode=args.mode,
        config_ids=args.configs,
        splits=args.splits,
        max_cases=args.max_cases,
        seed=args.seed,
        run_rag_ablation_flag=args.rag_ablation,
        save_traces=args.save_traces,
        trace_dir=args.trace_dir,
        output_dir=args.output_dir,
        n_bootstrap=args.n_bootstrap,
        verbose=args.verbose,
    )

    print(f"Run ID: {report['run_id']} | Mode: {report['mode']} | Cases: {len(report['dataset'])}")
    for cfg_id, summary in report["summaries"].items():
        print(
            f"  [{cfg_id}] Det-F1={summary.f1:.3f} "
            f"MITRE-Micro-F1={summary.mitre_exact_micro_f1:.3f} "
            f"Tokens/Inc={summary.avg_tokens_per_incident:.1f}"
        )
    if report["rag_ablation"] is not None:
        print("RAG Ablation:")
        for vname, vm in report["rag_ablation"].variants.items():
            print(f"  [{vname}] Hit@1={vm.hit_at_1:.3f} Hit@3={vm.hit_at_3:.3f} MRR@5={vm.mrr_at_5:.3f}")
    print("Exported artifacts:")
    for label, path_str in report["exported_paths"].items():
        print(f"  - {label}: {path_str}")
    return 0


__all__ = [
    "BenchmarkSplit",
    "GroundTruthLabel",
    "BenchmarkCase",
    "EvalConfig",
    "DEFAULT_ABLATION_CONFIGS",
    "GroundingAuditResult",
    "CaseEvalResult",
    "BenchmarkSummary",
    "RAGMode",
    "RAGQueryCase",
    "RAGVariantMetrics",
    "RAGAblationReport",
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
    "_offline_env_guard",
    "_resolve_configs",
    "_extract_guard_signals",
    "_extract_fast_path_flag",
    "_extract_predicted_mitre",
    "_extract_patient_zero",
    "_save_config_trace",
    "_load_config_trace",
    "_build_llm_provider_for_config",
    "run_evaluation",
    "_parse_args",
    "main",
]


if __name__ == "__main__":
    sys.exit(main())
