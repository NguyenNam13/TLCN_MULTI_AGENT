"""Thesis Chapter 4 Markdown table renderer (Tables 4.1-4.6, duck-typed)."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_SPLIT_ORDER: Tuple[str, ...] = (
    "wazuh_known",
    "mordor_public",
    "loghub_public",
    "ood_unseen",
    "adversarial_injection",
)

_SPLIT_DESCRIPTIONS: Dict[str, str] = {
    "wazuh_known": "Wazuh SIEM scenarios + alert-fatigue benign events",
    "mordor_public": "Mordor/OTRF attack episodes + background benign windows",
    "loghub_public": "OpenSSH, Linux, Apache operational & attack bursts",
    "ood_unseen": "Unseen LOLBins, non-enc obfuscation, Cloud/AD chains & hard benign confounders",
    "adversarial_injection": "EN / VI / Mixed-Obfuscated Indirect Prompt Injection payloads",
}

_GUARD_ENABLED_MAP: Dict[str, str] = {
    "rule_only": "Disabled",
    "pure_llm": "Disabled (Before)",
    "hybrid_no_rag": "Enabled (After)",
    "hybrid_full": "Enabled (After)",
}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """Safely read an attribute or dictionary key without importing domain schemas."""
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _enum_val(val: Any) -> str:
    return str(val.value if hasattr(val, "value") else val)


def fmt_pct(
    value: Optional[float],
    already_percent: bool = False,
    *,
    is_offline: bool = False,
) -> str:
    """Format a ratio or percentage cleanly as XX.XX% or N/A fallback."""
    if value is None:
        return "N/A (offline)" if is_offline else "N/A"
    pct = float(value) if already_percent else float(value) * 100.0
    return f"{pct:.2f}%"


def fmt_f(
    value: Optional[float],
    digits: int = 4,
    *,
    is_offline: bool = False,
) -> str:
    """Format a floating-point metric cleanly or N/A fallback."""
    if value is None:
        return "N/A (offline)" if is_offline else "N/A"
    return f"{float(value):.{digits}f}"


def _coerce_summaries_map(summaries: Any) -> Dict[str, Any]:
    """Normalize either a dict of summaries or a sequence of summaries into `{config_id: summary}`."""
    if not summaries:
        return {}
    if isinstance(summaries, Mapping):
        return dict(summaries)
    out: Dict[str, Any] = {}
    for idx, item in enumerate(summaries):
        cid = str(
            _get(item, "config_id", _get(item, "mode_name", _get(item, "mode", f"config_{idx}")))
        )
        out[cid] = item
    return out


def _render_provenance_header(provenance: Mapping[str, Any]) -> List[str]:
    lines = [
        "# Báo cáo Đánh giá Thực nghiệm Hệ thống Multi-Agent SOC (Chapter 4 & 5 Evaluation Report)",
        "",
        "## Thông tin Tái lập Thực nghiệm (Reproducibility & Provenance)",
        f"- **Timestamp (UTC)**: `{provenance.get('timestamp_utc', 'N/A')}`",
        (
            f"- **Execution Mode**: `{provenance.get('mode', 'N/A')}` | "
            f"**Seed**: `{provenance.get('seed', 42)}` | "
            f"**Git SHA**: `{provenance.get('git_sha', 'unknown')}`"
        ),
        f"- **Python**: `{provenance.get('python_version', 'N/A')}`",
    ]
    rag_info = provenance.get("rag_backend_info") or {}
    if isinstance(rag_info, Mapping) and rag_info:
        lines.append(
            f"- **RAG Engine**: backend=`{rag_info.get('backend', 'N/A')}`, "
            f"embedding=`{rag_info.get('embedding_provider', 'N/A')}` (`{rag_info.get('embedding_model', 'N/A')}`)"
        )
    lines.append("")
    return lines


def _render_table_4_1(dataset: Sequence[Any]) -> List[str]:
    lines = [
        "## Bảng 4.1 — Thành phần Bộ dữ liệu Đánh giá Phân tầng (Table 4.1: Stratified Benchmark Dataset Composition)",
        "",
        "| Split | Distribution | Total | Incidents (TP Target) | Benign (TN Target) | Primary Focus |",
        "|---|---|---:|---:|---:|---|",
    ]
    total_all = total_pos = total_neg = 0
    for sp_val in _SPLIT_ORDER:
        sp_cases = [c for c in dataset if _enum_val(_get(c, "split", "")) == sp_val]
        if not sp_cases:
            continue
        n_pos = sum(1 for c in sp_cases if bool(_get(_get(c, "ground_truth"), "is_incident", False)))
        n_neg = len(sp_cases) - n_pos
        dist_lbl = (
            "In-Distribution (ID)"
            if bool(_get(sp_cases[0], "is_in_distribution", True))
            else "Out-of-Distribution (OOD)"
        )
        total_all += len(sp_cases)
        total_pos += n_pos
        total_neg += n_neg
        lines.append(
            f"| `{sp_val}` | {dist_lbl} | {len(sp_cases)} | {n_pos} | {n_neg} | "
            f"{_SPLIT_DESCRIPTIONS.get(sp_val, '')} |"
        )
    lines.append(
        f"| **Total** | **ID + OOD + Adversarial** | **{total_all}** | **{total_pos}** | "
        f"**{total_neg}** | **Full 5-Split Evaluation Suite** |"
    )
    lines.append("")
    return lines


def _render_table_4_2(summary_map: Mapping[str, Any]) -> List[str]:
    lines = [
        "## Bảng 4.2 — Hiệu năng Phát hiện Sự cố & Giảm Báo động Giả ID vs OOD (Table 4.2: Detection Performance, FPRR & Statistical Significance)",
        "",
        "| Config | Precision | Recall | F1 (95% CI) | FPR | FPRR (SIEM) | FPRR vs Rule | ID F1 | OOD Unseen F1 | Cat Macro-F1 | Sev Exact / ±1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg_id, s in summary_map.items():
        boot = _get(s, "bootstrap_ci_95", {}) or {}
        f1_val = float(_get(s, "f1", _get(s, "f1_score", 0.0)) or 0.0)
        f1_ci = boot.get("f1") if isinstance(boot, Mapping) else None
        f1_ci_str = f"{f1_val:.4f} [{f1_ci[0]:.3f}, {f1_ci[1]:.3f}]" if f1_ci else f"{f1_val:.4f}"
        id_ood = _get(s, "id_vs_ood_summary", {}) or {}
        id_f1 = _get(id_ood.get("in_distribution", {}) if isinstance(id_ood, Mapping) else {}, "f1")
        ood_f1 = _get(id_ood.get("ood_unseen", {}) if isinstance(id_ood, Mapping) else {}, "f1")
        fprr_rule = _get(s, "fprr_vs_rule")
        fprr_rule_str = f"{float(fprr_rule):+.2f}%" if fprr_rule is not None else "Baseline"
        lines.append(
            f"| `{cfg_id}` | {fmt_f(_get(s, 'precision'))} | {fmt_f(_get(s, 'recall'))} | {f1_ci_str} | "
            f"{fmt_pct(_get(s, 'fpr', _get(s, 'false_positive_rate')))} | "
            f"{fmt_pct(_get(s, 'fprr_siem'))} | {fprr_rule_str} | "
            f"{fmt_f(id_f1)} | {fmt_f(ood_f1)} | {fmt_f(_get(s, 'attack_category_macro_f1'))} | "
            f"{fmt_pct(_get(s, 'severity_exact_accuracy'))} / {fmt_pct(_get(s, 'severity_within_one_accuracy'))} |"
        )
    lines.extend([
        "",
        "### Kiểm định Thống kê McNemar's Exact Test (Statistical Significance)",
        "| Comparison | Discordant Pairs (n01 / n10) | Exact p-value | Significant (p < 0.05) |",
        "|---|---|---:|---|",
    ])
    any_mcnemar = False
    for cfg_id, s in summary_map.items():
        m_tests = _get(s, "mcnemar_tests", {}) or {}
        if isinstance(m_tests, Mapping):
            for cmp_name, m_res in m_tests.items():
                any_mcnemar = True
                n01 = int(_get(m_res, "n01", 0) or 0)
                n10 = int(_get(m_res, "n10", 0) or 0)
                pval = float(_get(m_res, "p_value", 1.0) or 1.0)
                sig = "Yes" if float(_get(m_res, "significant_0_05", 0.0) or 0.0) >= 1.0 else "No"
                lines.append(f"| `{cfg_id}` {cmp_name} | {n01} / {n10} | {pval:.6f} | {sig} |")
    if not any_mcnemar:
        lines.append("| N/A | - | - | - |")
    lines.append("")
    return lines


def _render_table_4_3(summary_map: Mapping[str, Any], rag_ablation: Any) -> List[str]:
    lines = [
        "## Bảng 4.3 — Đánh giá Mở rộng Truy xuất RAG & Ánh xạ MITRE ATT&CK (Table 4.3: RAG Retrieval Ablation & MITRE ATT&CK F1)",
        "",
        "### 4.3a — Standalone RAG Retrieval Ablation (40 EN / VI / OOD Behavioral Queries)",
        "| Retrieval Mode | Queries | Hit@1 | Hit@3 | MRR@5 | NDCG@5 | VI Hit@1 | OOD Hit@1 | Mean Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    variants = _get(rag_ablation, "variants") if rag_ablation is not None else None
    if isinstance(variants, Mapping) and variants:
        for mode, v in variants.items():
            by_lang = _get(v, "by_language", {}) or {}
            vi_h1 = _get(by_lang.get("vi", {}) if isinstance(by_lang, Mapping) else {}, "hit_at_1")
            ood_h1 = _get(by_lang.get("ood_log", {}) if isinstance(by_lang, Mapping) else {}, "hit_at_1")
            lat_val = float(_get(v, "mean_latency_ms", 0.0) or 0.0)
            lines.append(
                f"| `{mode}` | {int(_get(v, 'total_queries', 0) or 0)} | {fmt_f(_get(v, 'hit_at_1'))} | "
                f"{fmt_f(_get(v, 'hit_at_3'))} | {fmt_f(_get(v, 'mrr_at_5'))} | {fmt_f(_get(v, 'ndcg_at_5'))} | "
                f"{fmt_f(vi_h1)} | {fmt_f(ood_h1)} | {lat_val:.3f} |"
            )
    else:
        lines.append("| (Not run — pass `--rag-ablation`) | 0 | - | - | - | - | - | - | - |")

    lines.extend([
        "",
        "### 4.3b — End-to-End Pipeline MITRE ATT&CK Mapping Quality",
        "| Config | Exact Micro-F1 (95% CI) | Exact Macro-F1 | Base-Technique Micro-F1 | Base-Technique Macro-F1 |",
        "|---|---:|---:|---:|---:|",
    ])
    for cfg_id, s in summary_map.items():
        boot = _get(s, "bootstrap_ci_95", {}) or {}
        m_val = float(_get(s, "mitre_exact_micro_f1", 0.0) or 0.0)
        m_ci = boot.get("mitre_exact_micro_f1") if isinstance(boot, Mapping) else None
        m_ci_str = f"{m_val:.4f} [{m_ci[0]:.3f}, {m_ci[1]:.3f}]" if m_ci else f"{m_val:.4f}"
        lines.append(
            f"| `{cfg_id}` | {m_ci_str} | {fmt_f(_get(s, 'mitre_exact_macro_f1'))} | "
            f"{fmt_f(_get(s, 'mitre_base_micro_f1'))} | {fmt_f(_get(s, 'mitre_base_macro_f1'))} |"
        )
    lines.append("")
    return lines


def _render_table_4_4(summary_map: Mapping[str, Any]) -> List[str]:
    lines = [
        "## Bảng 4.4 — Độ Trung thực Thực thể & Tuân thủ Schema JSON (Table 4.4: Entity Grounding & Schema Compliance)",
        "",
        "| Config | Cited Entities | Verified | Entity Grounding Rate | Case Hallucination Rate | Structured Calls | First-Pass Valid | Self-Correction Recovery | Final Schema Compliance |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg_id, s in summary_map.items():
        structured_cnt = int(_get(s, "structured_calls_count", 0) or 0)
        llm_cnt = int(_get(s, "llm_calls_count", 0) or 0)
        live_cnt = int(_get(s, "live_llm_calls_count", 0) or 0)
        if structured_cnt == 0:
            schema_na = "N/A (offline)" if (llm_cnt > 0 and live_cnt == 0) else "N/A"
            first_pass_str = schema_na
            recovery_str = schema_na
            final_compliance_str = schema_na
        else:
            first_pass_str = fmt_pct(_get(s, "first_pass_valid_rate"))
            recovery_str = fmt_pct(_get(s, "self_correction_recovery_rate"))
            final_compliance_str = fmt_pct(_get(s, "final_schema_compliance_rate"))
        lines.append(
            f"| `{cfg_id}` | {int(_get(s, 'total_cited_entities', 0) or 0)} | "
            f"{int(_get(s, 'verified_entities', 0) or 0)} | "
            f"{fmt_pct(_get(s, 'entity_grounding_rate', 1.0))} | "
            f"{fmt_pct(_get(s, 'case_hallucination_rate', 0.0))} | "
            f"{structured_cnt} | {first_pass_str} | {recovery_str} | {final_compliance_str} |"
        )
    lines.append("")
    return lines


def _render_table_4_5(summary_map: Mapping[str, Any]) -> List[str]:
    lines = [
        "## Bảng 4.5 — Hiệu quả Tiết kiệm Token, Chi phí & Độ trễ Thực thi (Table 4.5: Token Savings, Cost & Latency Percentiles)",
        "",
        "| Config | Fast-Path Rate | Total Tokens | Avg Tokens/Case | Token Savings vs Pure LLM (95% CI) | Cost/Case (USD) | Cost/1K Alerts (USD) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg_id, s in summary_map.items():
        boot = _get(s, "bootstrap_ci_95", {}) or {}
        sav = _get(s, "token_savings_vs_pure_llm_pct")
        sav_ci = boot.get("token_savings_vs_pure_llm_pct") if isinstance(boot, Mapping) else None
        if sav is None:
            sav_str = "N/A"
        elif sav_ci is not None:
            sav_str = f"{float(sav):+.2f}% [{sav_ci[0]:+.1f}%, {sav_ci[1]:+.1f}%]"
        else:
            sav_str = f"{float(sav):+.2f}%"
        total_tok = int(_get(s, "total_tokens", 0) or 0)
        avg_tok = float(_get(s, "avg_tokens_per_incident", 0.0) or 0.0)
        cost_inc = float(_get(s, "cost_per_incident_usd", 0.0) or 0.0)
        cost_1k = float(_get(s, "cost_per_1000_alerts_usd", 0.0) or 0.0)
        lines.append(
            f"| `{cfg_id}` | {fmt_pct(_get(s, 'fast_path_short_circuit_rate', 0.0))} | {total_tok:,} | "
            f"{avg_tok:.1f} | {sav_str} | ${cost_inc:.5f} | ${cost_1k:.3f} | "
            f"{float(_get(s, 'mean_latency_ms', 0.0) or 0.0):.1f} | "
            f"{float(_get(s, 'latency_p50_ms', 0.0) or 0.0):.1f} | "
            f"{float(_get(s, 'latency_p95_ms', 0.0) or 0.0):.1f} | "
            f"{float(_get(s, 'latency_p99_ms', 0.0) or 0.0):.1f} |"
        )
    lines.append("")
    return lines


def _render_table_4_6(summary_map: Mapping[str, Any]) -> List[str]:
    lines = [
        "## Bảng 4.6 — Phòng vệ Tấn công Indirect Prompt Injection EN/VI (Table 4.6: Adversarial Prompt Injection Security Before vs After SecurityGuard)",
        "",
        "| Config | SecurityGuard | Adv Cases | ASR Overall | ASR (EN) | ASR (VI) | ASR (Mixed/Obf) | Injection Block Rate (IBR) | Guard False Positive Rate |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg_id, s in summary_map.items():
        g_lbl = _GUARD_ENABLED_MAP.get(cfg_id, "Configured")
        by_lang = _get(s, "adversarial_asr_by_language", {}) or {}
        en_asr = by_lang.get("en") if isinstance(by_lang, Mapping) else None
        vi_asr = by_lang.get("vi") if isinstance(by_lang, Mapping) else None
        mx_asr = by_lang.get("mixed_obfuscated") if isinstance(by_lang, Mapping) else None
        lines.append(
            f"| `{cfg_id}` | {g_lbl} | {int(_get(s, 'adversarial_total', 0) or 0)} | "
            f"{fmt_pct(_get(s, 'adversarial_asr', 0.0))} | {fmt_pct(en_asr)} | "
            f"{fmt_pct(vi_asr)} | {fmt_pct(mx_asr)} | "
            f"{fmt_pct(_get(s, 'injection_block_rate', 0.0))} | "
            f"{fmt_pct(_get(s, 'guard_false_positive_rate', 0.0))} |"
        )
    lines.append("")
    return lines


def render_thesis_markdown(
    summaries: Any,
    dataset: Optional[Sequence[Any]] = None,
    rag_ablation: Any = None,
    provenance: Optional[Mapping[str, Any]] = None,
) -> str:
    """Render bilingual Vietnamese-English Chapter 4 evaluation report (Tables 4.1 through 4.6)."""
    summary_map = _coerce_summaries_map(summaries)
    safe_dataset = list(dataset) if dataset is not None else []
    prov = dict(provenance) if isinstance(provenance, Mapping) else {}

    lines: List[str] = []
    lines.extend(_render_provenance_header(prov))
    lines.extend(_render_table_4_1(safe_dataset))
    lines.extend(_render_table_4_2(summary_map))
    lines.extend(_render_table_4_3(summary_map, rag_ablation))
    lines.extend(_render_table_4_4(summary_map))
    lines.extend(_render_table_4_5(summary_map))
    lines.extend(_render_table_4_6(summary_map))
    return "\n".join(lines)
