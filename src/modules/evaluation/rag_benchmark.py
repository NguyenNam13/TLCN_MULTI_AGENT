# -*- coding: utf-8 -*-
"""
src/modules/evaluation/rag_benchmark.py
Isolated RAG retrieval ablation runner (`legacy_tfidf`, `bm25`, `hybrid_rrf`) on 40 curated queries.
"""

from __future__ import annotations

import importlib
import inspect
import math
import time
from typing import Any, Dict, List, Optional, Sequence

from src.modules.evaluation.rag_queries_catalog import (
    RAGAblationReport,
    RAGMode,
    RAGQueryCase,
    RAGVariantMetrics,
    get_curated_rag_queries,
)


def _resolve_default_rag_kb(offline_only: bool = True) -> Any:
    """Lazily resolve LocalCharNgramDenseProvider and RAGKnowledgeBaseTool without src.logic import."""
    dense_cls = None
    for mod_path in ("src.modules.rag.embeddings_provider", "src.modules.rag", "src.tools.rag_embeddings"):
        try:
            mod = importlib.import_module(mod_path)
            dense_cls = getattr(mod, "LocalCharNgramDenseProvider", None)
            if dense_cls is not None:
                break
        except ImportError:
            continue

    kb_cls = None
    for mod_path in ("src.modules.rag", "src.modules.rag.collection_manager", "src.tools.rag_knowledge_base"):
        try:
            mod = importlib.import_module(mod_path)
            kb_cls = getattr(mod, "RAGKnowledgeBaseTool", None) or getattr(
                mod, "RAGKnowledgeBaseService", None
            )
            if kb_cls is not None:
                break
        except ImportError:
            continue

    if kb_cls is None:
        raise ImportError("RAGKnowledgeBaseTool/Service unavailable in src.modules.rag")

    emb = dense_cls() if (offline_only and dense_cls is not None) else None
    try:
        return kb_cls(auto_sync_docs=False, embedding_provider=emb)
    except TypeError:
        return kb_cls(embedding_provider=emb)


def _query_collection_with_mode(
    kb: Any,
    collection: str,
    query: str,
    n_results: int,
    mode: str,
) -> List[Dict[str, Any]]:
    """Invoke `kb.query_collection` handling both `search_mode` and `mode` parameter names."""
    fn = kb.query_collection
    try:
        sig = inspect.signature(fn)
        params = sig.parameters
        if "search_mode" in params:
            return fn(collection, query, n_results=n_results, search_mode=mode) or []
        if "mode" in params:
            return fn(collection, query, n_results=n_results, mode=mode) or []
    except (TypeError, ValueError):
        pass
    try:
        return fn(collection, query, n_results=n_results, search_mode=mode) or []
    except TypeError:
        return fn(collection, query, n_results=n_results) or []


def _extract_doc_id(collection: str, record: Dict[str, Any]) -> str:
    """Extract normalized document identifier from a retrieved RAG record."""
    if collection == "mitre_attack":
        return str(record.get("technique_id") or record.get("id") or "").strip().upper()
    if collection == "wazuh_rules":
        return str(record.get("rule_id") or record.get("id") or "").strip()
    return str(record.get("doc_id") or record.get("id") or "").strip()


def _normalize_relevant(collection: str, ids: Sequence[str]) -> List[str]:
    """Normalize expected ground-truth document IDs for comparison."""
    if collection == "mitre_attack":
        return [str(x).strip().upper() for x in ids if str(x).strip()]
    return [str(x).strip() for x in ids if str(x).strip()]


def _score_single_query(
    retrieved_ids: Sequence[str],
    relevant_ids: Sequence[str],
) -> Dict[str, float]:
    """Compute Hit@1, Hit@3, MRR@5, and NDCG@5 for a single retrieval query."""
    rel_set = set(relevant_ids)
    top1 = 1.0 if (retrieved_ids and retrieved_ids[0] in rel_set) else 0.0
    top3 = 1.0 if any(d in rel_set for d in retrieved_ids[:3]) else 0.0

    mrr5 = 0.0
    for rank, doc_id in enumerate(retrieved_ids[:5], start=1):
        if doc_id in rel_set:
            mrr5 = 1.0 / rank
            break

    dcg5 = 0.0
    seen_rel: set[str] = set()
    for idx, doc_id in enumerate(retrieved_ids[:5]):
        if doc_id in rel_set and doc_id not in seen_rel:
            seen_rel.add(doc_id)
            dcg5 += 1.0 / math.log2(idx + 2)

    ideal_count = min(5, len(rel_set))
    idcg5 = sum(1.0 / math.log2(idx + 2) for idx in range(ideal_count))
    ndcg5 = (dcg5 / idcg5) if idcg5 > 0.0 else 0.0

    return {
        "hit_at_1": top1,
        "hit_at_3": top3,
        "mrr_at_5": mrr5,
        "ndcg_at_5": ndcg5,
    }


def _aggregate_query_scores(rows: Sequence[Dict[str, Any]]) -> Dict[str, float]:
    """Aggregate Hit@k, MRR@5, NDCG@5, and latency across a query subset."""
    n = len(rows)
    if n == 0:
        return {
            "total_queries": 0.0,
            "hit_at_1": 0.0,
            "hit_at_3": 0.0,
            "mrr_at_5": 0.0,
            "ndcg_at_5": 0.0,
            "mean_latency_ms": 0.0,
        }
    return {
        "total_queries": float(n),
        "hit_at_1": round(sum(r["hit_at_1"] for r in rows) / n, 4),
        "hit_at_3": round(sum(r["hit_at_3"] for r in rows) / n, 4),
        "mrr_at_5": round(sum(r["mrr_at_5"] for r in rows) / n, 4),
        "ndcg_at_5": round(sum(r["ndcg_at_5"] for r in rows) / n, 4),
        "mean_latency_ms": round(sum(r["latency_ms"] for r in rows) / n, 3),
    }


def run_rag_ablation(
    rag_kb: Optional[Any] = None,
    queries: Optional[Sequence[RAGQueryCase]] = None,
    modes: Sequence[str] = ("legacy_tfidf", "bm25", "hybrid_rrf"),
    offline_only: bool = True,
) -> RAGAblationReport:
    """
    Benchmark `legacy_tfidf`, `bm25`, and `hybrid_rrf` retrieval modes on the curated
    40-query EN/VI/OOD benchmark without mutating persisted RAG data.
    """
    kb = rag_kb if rag_kb is not None else _resolve_default_rag_kb(offline_only=offline_only)
    query_list = list(queries) if queries is not None else get_curated_rag_queries()
    backend_info = kb.get_backend_info() if hasattr(kb, "get_backend_info") else {}

    variants: Dict[str, RAGVariantMetrics] = {}
    per_query_details: List[Dict[str, Any]] = []

    for mode in modes:
        mode_rows: List[Dict[str, Any]] = []
        for q in query_list:
            t0 = time.perf_counter()
            if mode in ("legacy_tfidf", "bm25"):
                try:
                    hits = kb.query_lexical_only(
                        q.collection,
                        q.query,
                        n_results=5,
                        mode=mode,
                    )
                except TypeError:
                    hits = kb.query_lexical_only(q.collection, q.query, n_results=5)
            else:
                hits = _query_collection_with_mode(kb, q.collection, q.query, n_results=5, mode=mode)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            retrieved_ids = [_extract_doc_id(q.collection, h) for h in (hits or [])]
            rel_ids = _normalize_relevant(q.collection, q.relevant_doc_ids)
            ir = _score_single_query(retrieved_ids, rel_ids)

            row = {
                "mode": mode,
                "query_id": q.query_id,
                "language": q.language,
                "collection": q.collection,
                "retrieved_ids": retrieved_ids,
                "relevant_ids": rel_ids,
                "latency_ms": round(elapsed_ms, 3),
                **ir,
            }
            mode_rows.append(row)
            per_query_details.append(row)

        overall = _aggregate_query_scores(mode_rows)
        by_lang: Dict[str, Dict[str, float]] = {}
        for lang in ("en", "vi", "ood_log"):
            lang_rows = [r for r in mode_rows if r["language"] == lang]
            if lang_rows:
                by_lang[lang] = _aggregate_query_scores(lang_rows)

        variants[mode] = RAGVariantMetrics(
            mode=mode,
            total_queries=len(mode_rows),
            hit_at_1=overall["hit_at_1"],
            hit_at_3=overall["hit_at_3"],
            mrr_at_5=overall["mrr_at_5"],
            ndcg_at_5=overall["ndcg_at_5"],
            mean_latency_ms=overall["mean_latency_ms"],
            by_language=by_lang,
        )

    return RAGAblationReport(
        total_queries=len(query_list),
        backend=str(backend_info.get("backend", "unknown")),
        embedding_provider=str(backend_info.get("embedding_provider", "unknown")),
        embedding_model=str(backend_info.get("embedding_model", "unknown")),
        variants=variants,
        per_query_details=per_query_details,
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
