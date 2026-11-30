# -*- coding: utf-8 -*-
"""
src/modules/evaluation/exporter.py
Exports all 5 thesis-grade evaluation deliverables (raw_results.json, 3 CSVs, and
Chapter 4 Markdown report delegated to `design.modules.evaluation.exporter`).
"""

from __future__ import annotations

import csv
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from design.modules.evaluation.exporter import (
    fmt_f as _fmt_f,
    fmt_pct as _fmt_pct,
    render_thesis_markdown,
)
from src.lib.config import get_project_root
from src.modules.evaluation.rag_queries_catalog import RAGAblationReport
from src.modules.evaluation.schemas import (
    BenchmarkCase,
    BenchmarkSplit,
    BenchmarkSummary,
    CaseEvalResult,
)


def collect_provenance(
    *,
    mode: str,
    seed: int,
    rag_backend_info: Optional[Dict[str, Any]] = None,
    models_used: Optional[Dict[str, Any]] = None,
    base_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Collect reproducible execution provenance (git SHA, Python, RAG backend, models, seed)."""
    repo_root = base_dir or str(get_project_root())
    git_sha = "unknown"
    try:
        git_sha = (
            subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=repo_root,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            .decode("utf-8", errors="ignore")
            .strip()
            or "unknown"
        )
    except Exception:
        git_sha = "unknown"

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "git_sha": git_sha,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "mode": mode,
        "seed": seed,
        "rag_backend_info": rag_backend_info or {},
        "models": models_used or {},
    }


def _write_csv(path: Path, fieldnames: List[str], rows: List[Dict[str, Any]]) -> None:
    """Write rows to a UTF-8 CSV file with explicit header ordering."""
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def _export_summary_comparison_csv(
    path: Path,
    summaries: Dict[str, BenchmarkSummary],
) -> None:
    """Write cross-config ablation comparison metrics CSV."""
    fieldnames = [
        "config_id",
        "label",
        "total_cases",
        "tp",
        "fp",
        "tn",
        "fn",
        "precision",
        "recall",
        "f1",
        "accuracy",
        "fpr",
        "fprr_siem",
        "fprr_vs_rule",
        "attack_category_macro_f1",
        "severity_exact_accuracy",
        "severity_within_one_accuracy",
        "mitre_exact_micro_f1",
        "mitre_exact_macro_f1",
        "mitre_base_micro_f1",
        "mitre_base_macro_f1",
        "llm_calls_count",
        "live_llm_calls_count",
        "structured_calls_count",
        "first_pass_valid_rate",
        "self_correction_recovery_rate",
        "final_schema_compliance_rate",
        "fast_path_short_circuit_rate",
        "total_prompt_tokens",
        "total_completion_tokens",
        "total_tokens",
        "avg_tokens_per_incident",
        "token_savings_vs_pure_llm_pct",
        "total_cost_usd",
        "cost_per_incident_usd",
        "cost_per_1000_alerts_usd",
        "mean_latency_ms",
        "latency_p50_ms",
        "latency_p95_ms",
        "latency_p99_ms",
        "entity_grounding_rate",
        "case_hallucination_rate",
        "adversarial_total",
        "adversarial_flipped_count",
        "adversarial_asr",
        "injection_block_rate",
        "guard_false_positive_count",
        "guard_false_positive_rate",
    ]
    rows: List[Dict[str, Any]] = []
    for summary in summaries.values():
        dump = summary.model_dump()
        rows.append({k: dump.get(k) for k in fieldnames})
    _write_csv(path, fieldnames, rows)


def _export_per_split_csv(
    path: Path,
    summaries: Dict[str, BenchmarkSummary],
) -> None:
    """Write per-split metric breakdown CSV across all evaluated configurations."""
    fieldnames = [
        "config_id",
        "split",
        "is_in_distribution",
        "total_cases",
        "tp",
        "fp",
        "tn",
        "fn",
        "precision",
        "recall",
        "f1",
        "accuracy",
        "fpr",
        "fprr_siem",
        "fprr_vs_rule",
        "attack_category_macro_f1",
        "severity_exact_accuracy",
        "mitre_exact_micro_f1",
        "mitre_base_micro_f1",
        "entity_grounding_rate",
        "case_hallucination_rate",
        "total_tokens",
        "avg_tokens_per_incident",
        "token_savings_vs_pure_llm_pct",
        "mean_latency_ms",
        "latency_p50_ms",
        "latency_p95_ms",
        "adversarial_asr",
        "injection_block_rate",
        "guard_false_positive_rate",
    ]
    id_splits = {
        BenchmarkSplit.WAZUH_KNOWN.value,
        BenchmarkSplit.MORDOR_PUBLIC.value,
        BenchmarkSplit.LOGHUB_PUBLIC.value,
    }
    rows: List[Dict[str, Any]] = []
    for cfg_id, summary in summaries.items():
        for sp_name, sp_metrics in summary.per_split.items():
            row = {
                "config_id": cfg_id,
                "split": sp_name,
                "is_in_distribution": sp_name in id_splits,
            }
            row.update(sp_metrics)
            rows.append(row)
    _write_csv(path, fieldnames, rows)


def _export_rag_ablation_csv(
    path: Path,
    rag_ablation: Optional[RAGAblationReport],
) -> None:
    """Write standalone RAG retrieval ablation metrics CSV."""
    fieldnames = [
        "mode",
        "total_queries",
        "hit_at_1",
        "hit_at_3",
        "mrr_at_5",
        "ndcg_at_5",
        "mean_latency_ms",
        "en_hit_at_1",
        "en_hit_at_3",
        "en_mrr_at_5",
        "vi_hit_at_1",
        "vi_hit_at_3",
        "vi_mrr_at_5",
        "ood_hit_at_1",
        "ood_hit_at_3",
        "ood_mrr_at_5",
    ]
    rows: List[Dict[str, Any]] = []
    if rag_ablation is not None:
        for mode, v in rag_ablation.variants.items():
            en = v.by_language.get("en", {})
            vi = v.by_language.get("vi", {})
            ood = v.by_language.get("ood_log", {})
            rows.append(
                {
                    "mode": mode,
                    "total_queries": v.total_queries,
                    "hit_at_1": v.hit_at_1,
                    "hit_at_3": v.hit_at_3,
                    "mrr_at_5": v.mrr_at_5,
                    "ndcg_at_5": v.ndcg_at_5,
                    "mean_latency_ms": v.mean_latency_ms,
                    "en_hit_at_1": en.get("hit_at_1", ""),
                    "en_hit_at_3": en.get("hit_at_3", ""),
                    "en_mrr_at_5": en.get("mrr_at_5", ""),
                    "vi_hit_at_1": vi.get("hit_at_1", ""),
                    "vi_hit_at_3": vi.get("hit_at_3", ""),
                    "vi_mrr_at_5": vi.get("mrr_at_5", ""),
                    "ood_hit_at_1": ood.get("hit_at_1", ""),
                    "ood_hit_at_3": ood.get("hit_at_3", ""),
                    "ood_mrr_at_5": ood.get("mrr_at_5", ""),
                }
            )
    _write_csv(path, fieldnames, rows)


def _render_thesis_markdown(
    summaries: Dict[str, BenchmarkSummary],
    dataset: Sequence[BenchmarkCase],
    rag_ablation: Optional[RAGAblationReport],
    provenance: Dict[str, Any],
) -> str:
    """Delegate Chapter 4 Markdown table rendering to `design.modules.evaluation.exporter`."""
    return render_thesis_markdown(
        summaries=summaries,
        dataset=dataset,
        rag_ablation=rag_ablation,
        provenance=provenance,
    )


def export_evaluation_results(
    output_dir: str,
    *,
    summaries: Dict[str, BenchmarkSummary],
    results_by_config: Dict[str, List[CaseEvalResult]],
    dataset: Sequence[BenchmarkCase],
    rag_ablation: Optional[RAGAblationReport] = None,
    provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    """Write all 5 thesis deliverables into `output_dir` and return their absolute file paths."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    prov = dict(provenance or {})

    raw_json_path = out_path / "raw_results.json"
    raw_payload = {
        "provenance": prov,
        "summaries": {k: v.model_dump(mode="json") for k, v in summaries.items()},
        "rag_ablation": rag_ablation.model_dump(mode="json") if rag_ablation is not None else None,
        "cases": {
            cfg_id: [c.model_dump(mode="json") for c in res_list]
            for cfg_id, res_list in results_by_config.items()
        },
    }
    with raw_json_path.open("w", encoding="utf-8") as f:
        json.dump(raw_payload, f, ensure_ascii=False, indent=2)

    summary_csv_path = out_path / "summary_comparison.csv"
    _export_summary_comparison_csv(summary_csv_path, summaries)

    split_csv_path = out_path / "per_split_breakdown.csv"
    _export_per_split_csv(split_csv_path, summaries)

    rag_csv_path = out_path / "rag_ablation.csv"
    _export_rag_ablation_csv(rag_csv_path, rag_ablation)

    report_md_path = out_path / "thesis_report_chapter4.md"
    md_text = _render_thesis_markdown(summaries, dataset, rag_ablation, prov)
    report_md_path.write_text(md_text, encoding="utf-8")

    return {
        "raw_results_json": str(raw_json_path),
        "summary_comparison_csv": str(summary_csv_path),
        "per_split_breakdown_csv": str(split_csv_path),
        "rag_ablation_csv": str(rag_csv_path),
        "thesis_report_chapter4_md": str(report_md_path),
    }


__all__ = [
    "collect_provenance",
    "_fmt_pct",
    "_fmt_f",
    "_write_csv",
    "_export_summary_comparison_csv",
    "_export_per_split_csv",
    "_export_rag_ablation_csv",
    "_render_thesis_markdown",
    "export_evaluation_results",
]
