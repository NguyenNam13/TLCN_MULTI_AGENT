# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting RAG ablation benchmark APIs from `src.modules.evaluation.rag_benchmark`."""

from src.modules.evaluation.rag_benchmark import (
    RAGAblationReport,
    RAGMode,
    RAGQueryCase,
    RAGVariantMetrics,
    _aggregate_query_scores,
    _extract_doc_id,
    _normalize_relevant,
    _score_single_query,
    get_curated_rag_queries,
    run_rag_ablation,
)

__all__ = [
    "RAGMode",
    "RAGQueryCase",
    "RAGVariantMetrics",
    "RAGAblationReport",
    "get_curated_rag_queries",
    "_extract_doc_id",
    "_normalize_relevant",
    "_score_single_query",
    "_aggregate_query_scores",
    "run_rag_ablation",
]
