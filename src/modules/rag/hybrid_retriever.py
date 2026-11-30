# -*- coding: utf-8 -*-
"""Hybrid RRF + BM25 + legacy TF-IDF retrieval engine and incident knowledge aggregator."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

from src.modules.rag.fallback_bm25_store import ALL_COLLECTION_NAMES
from src.modules.rag.vector_backends import VectorBackendManager

RRF_K = 60.0
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_DOC_ID_RE = re.compile(r"\bSD(?:WIN|LIN|AWS)-\d+\b", re.IGNORECASE)
_RULE_ID_RE = re.compile(r"\b\d{4,6}\b")


class HybridRetriever:
    """Stateless retrieval engine operating over a `VectorBackendManager` instance."""

    RRF_K = RRF_K

    def __init__(self, backend_manager: VectorBackendManager):
        self.backend_manager = backend_manager

    @property
    def store(self):
        return self.backend_manager.fallback_store

    def _enrich_record(self, collection_name: str, doc_id: str, score: float, extra: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        rec = self.store.get(collection_name, doc_id)
        if not rec:
            return None
        meta = dict(rec.get("metadata") or {})
        out: Dict[str, Any] = {
            **meta,
            "id": rec.get("id", doc_id),
            "document": rec.get("document", ""),
            "metadata": meta,
            "score": round(float(score), 4),
            "source_collection": collection_name,
            "collection": collection_name,
        }
        if extra:
            out.update(extra)
        return out

    def query_lexical_only(
        self,
        collection_name: str,
        query_text: str,
        n_results: int = 5,
        mode: str = "bm25",
    ) -> List[Dict[str, Any]]:
        """Query using pure lexical scoring (`bm25` or `legacy_tfidf`). Supports `collection_name='all'`."""
        if not query_text or not str(query_text).strip():
            return []
        target_col = str(collection_name or "").strip().lower()
        k = max(1, int(n_results))
        is_legacy = str(mode).strip().lower() in ("legacy_tfidf", "tfidf", "legacy")

        if target_col == "all":
            combined: List[Dict[str, Any]] = []
            for col in ALL_COLLECTION_NAMES:
                combined.extend(
                    self.store.query(
                        col,
                        query_text,
                        n_results=k,
                        mode="legacy_tfidf" if is_legacy else "bm25",
                        use_bm25=not is_legacy,
                        expand_bilingual=not is_legacy,
                    )
                )
            combined.sort(key=lambda r: float(r.get("score") or 0.0), reverse=True)
            return combined[:k]

        return self.store.query(
            target_col,
            query_text,
            n_results=k,
            mode="legacy_tfidf" if is_legacy else "bm25",
            use_bm25=not is_legacy,
            expand_bilingual=not is_legacy,
        )

    def _dense_query_scores(self, collection_name: str, query_text: str, top_k: int) -> List[Dict[str, Any]]:
        scores_map = self.backend_manager.query_dense_backend(collection_name, query_text, top_k=top_k)
        ranked = sorted(scores_map.items(), key=lambda pair: (-pair[1], pair[0]))
        results: List[Dict[str, Any]] = []
        for did, sim in ranked[:top_k]:
            # Rescale cosine similarity into [0, 1] while filtering near-zero unrelated vectors
            norm_sim = max(0.0, float(sim))
            enriched = self._enrich_record(collection_name, did, norm_sim, {"dense_score": round(float(sim), 4)})
            if enriched:
                results.append(enriched)
        return results

    def _exact_id_boosts(self, collection_name: str, query_text: str) -> Dict[str, float]:
        boosts: Dict[str, float] = {}
        q = str(query_text or "")
        if collection_name == "mitre_attack":
            for tid in _MITRE_RE.findall(q):
                norm = tid.upper()
                if self.store.get("mitre_attack", norm):
                    boosts[norm] = 1.0
        elif collection_name == "wazuh_rules":
            for rid in _RULE_ID_RE.findall(q):
                if self.store.get("wazuh_rules", rid):
                    boosts[rid] = 1.0
        elif collection_name == "knowledge_docs":
            for did in _DOC_ID_RE.findall(q):
                norm = did.upper()
                if self.store.get("knowledge_docs", norm):
                    boosts[norm] = 1.0
        return boosts

    def _hybrid_query(
        self,
        collection_name: str,
        query_text: str,
        n_results: int = 5,
    ) -> List[Dict[str, Any]]:
        """Combine BM25 + bilingual dense cosine similarity via weighted Reciprocal Rank Fusion (RRF, k=60)."""
        if not query_text or not str(query_text).strip():
            return []
        k = max(1, int(n_results))
        candidate_k = max(12, k * 4)

        bm25_hits = self.store.query(
            collection_name,
            query_text,
            n_results=candidate_k,
            mode="bm25",
            use_bm25=True,
            expand_bilingual=True,
        )
        id_field_map = {
            "mitre_attack": "technique_id",
            "wazuh_rules": "rule_id",
            "threat_feed": "doc_id",
            "knowledge_docs": "doc_id",
        }
        id_field = id_field_map.get(collection_name, "id")

        lex_ranks: Dict[str, int] = {}
        lex_scores: Dict[str, float] = {}
        for rank_idx, hit in enumerate(bm25_hits, start=1):
            raw_id = hit.get(id_field) or hit.get("id")
            if not raw_id:
                continue
            norm_id = self.store._normalize_doc_id(collection_name, str(raw_id))
            lex_ranks[norm_id] = rank_idx
            lex_scores[norm_id] = float(hit.get("score") or 0.0)

        dense_scores_map = self.backend_manager.query_dense_backend(collection_name, query_text, top_k=candidate_k)
        dense_pairs = sorted(dense_scores_map.items(), key=lambda pair: pair[1], reverse=True)[:candidate_k]
        dense_ranks: Dict[str, int] = {}
        dense_scores: Dict[str, float] = {}
        for rank_idx, (did, d_score) in enumerate(dense_pairs, start=1):
            if d_score < 0.04:
                continue
            dense_ranks[did] = rank_idx
            dense_scores[did] = float(d_score)

        all_candidate_ids = list(dict.fromkeys(list(lex_ranks.keys()) + list(dense_ranks.keys())))
        if not all_candidate_ids:
            return []

        if self.backend_manager.embedding_provider.provider_name in ("openai", "ollama"):
            w_lex, w_dense = 0.45, 0.55
        else:
            w_lex, w_dense = 0.65, 0.35

        q_text_lower = query_text.lower()
        q_tokens_set = set(self.store.tokenize(query_text))
        rrf_k = self.RRF_K

        fused_results: List[tuple[float, Dict[str, Any]]] = []
        for did in all_candidate_ids:
            r_lex = lex_ranks.get(did)
            r_dense = dense_ranks.get(did)
            s_lex = lex_scores.get(did, 0.0)
            s_dense = dense_scores.get(did, 0.0)

            rrf_lex = (w_lex / (rrf_k + r_lex)) if r_lex is not None else 0.0
            rrf_dense = (w_dense / (rrf_k + r_dense)) if r_dense is not None else 0.0
            rrf_raw = rrf_lex + rrf_dense

            rec = self.store.get(collection_name, did)
            if not rec:
                continue
            meta = dict(rec.get("metadata") or {})

            exact_boost = 0.0
            doc_id_lower = did.lower()
            if doc_id_lower in q_text_lower or doc_id_lower in q_tokens_set:
                exact_boost += 1.0
            name_val = str(meta.get("name") or meta.get("title") or "").lower()
            if name_val and name_val in q_text_lower:
                exact_boost += 0.35

            rrf_norm = rrf_raw * (rrf_k + 1.0)
            sim_blend = w_lex * min(1.0, s_lex) + w_dense * min(1.0, s_dense)
            final_score = 0.50 * rrf_norm + 0.50 * sim_blend + exact_boost

            if final_score > 0.0:
                enriched = self._enrich_record(
                    collection_name,
                    did,
                    final_score,
                    {
                        "rrf_score": round(float(rrf_raw + exact_boost), 6),
                        "bm25_score": round(s_lex, 4),
                        "dense_score": round(s_dense, 4),
                    },
                )
                if enriched:
                    fused_results.append((final_score, enriched))

        fused_results.sort(key=lambda x: x[0], reverse=True)
        return [item[1] for item in fused_results[:k]]

    def execute_collection_query(
        self,
        collection_name: str,
        query_text: str,
        n_results: int = 5,
        search_mode: str = "hybrid_rrf",
    ) -> List[Dict[str, Any]]:
        if not query_text or not str(query_text).strip():
            return []
        mode_norm = (search_mode or "hybrid_rrf").strip().lower()
        k = max(1, int(n_results))

        if mode_norm in ("legacy_tfidf", "tfidf", "legacy"):
            return self.query_lexical_only(collection_name, query_text, n_results=k, mode="legacy_tfidf")
        if mode_norm in ("bm25", "lexical"):
            return self.query_lexical_only(collection_name, query_text, n_results=k, mode="bm25")
        if mode_norm in ("dense", "dense_only"):
            return self._dense_query_scores(collection_name, query_text, top_k=k)
        return self._hybrid_query(collection_name, query_text, n_results=k)

    def dispatch_collection_query(
        self,
        collection_name: str = "all",
        query_text: str = "",
        n_results: int = 5,
        search_mode: str = "hybrid_rrf",
        mode: Optional[str] = None,
        *,
        collection: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        effective_mode = mode if mode is not None else search_mode
        alias_map = {
            "mitre": "mitre_attack",
            "mitre_attack": "mitre_attack",
            "wazuh": "wazuh_rules",
            "wazuh_rules": "wazuh_rules",
            "rules": "wazuh_rules",
            "threat": "threat_feed",
            "threat_feed": "threat_feed",
            "ioc": "threat_feed",
            "docs": "knowledge_docs",
            "knowledge_docs": "knowledge_docs",
            "otrf": "knowledge_docs",
            "all": "all",
        }
        raw_target = str((collection if collection is not None else collection_name) or "all").strip().lower()
        target = alias_map.get(raw_target, raw_target)
        k = max(1, int(n_results))

        if target == "all":
            all_hits: List[Dict[str, Any]] = []
            for col in ALL_COLLECTION_NAMES:
                for hit in self.execute_collection_query(col, query_text, n_results=k, search_mode=effective_mode):
                    hit.setdefault("collection", col)
                    hit.setdefault("source_collection", col)
                    all_hits.append(hit)
            all_hits.sort(key=lambda item: (-float(item.get("score") or 0.0), str(item.get("id") or "")))
            return all_hits[:k]

        if target not in ALL_COLLECTION_NAMES:
            return []
        hits = self.execute_collection_query(target, query_text, n_results=k, search_mode=effective_mode)
        for hit in hits:
            hit.setdefault("collection", target)
            hit.setdefault("source_collection", target)
        return hits

    def retrieve_incident_knowledge(
        self,
        query_text: str = "",
        mitre_ids: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        keywords: Optional[Sequence[str]] = None,
        n_results: int = 3,
        include_knowledge_docs: bool = True,
    ) -> Dict[str, Any]:
        """Aggregate MITRE techniques, Wazuh rules, OTRF docs, threat feed, and NIST remediations."""
        matched_techniques: List[Dict[str, Any]] = []
        seen_mitre: set[str] = set()
        for tid in (mitre_ids or []):
            norm = str(tid or "").strip().upper()
            if not norm or norm in seen_mitre:
                continue
            rec = self.store.get("mitre_attack", norm)
            if rec:
                seen_mitre.add(norm)
                matched_techniques.append({**rec.get("metadata", {}), "id": norm, "document": rec.get("document", ""), "score": 1.0})

        matched_rules: List[Dict[str, Any]] = []
        seen_rules: set[str] = set()
        for rid in (rule_ids or []):
            r_str = str(rid or "").strip()
            if not r_str or r_str in seen_rules:
                continue
            rec = self.store.get("wazuh_rules", r_str)
            if rec:
                seen_rules.add(r_str)
                meta = rec.get("metadata", {})
                matched_rules.append({**meta, "id": r_str, "document": rec.get("document", ""), "score": 1.0})
                for m_id in (meta.get("mitre_ids") or []):
                    m_norm = str(m_id or "").strip().upper()
                    if m_norm and m_norm not in seen_mitre:
                        m_rec = self.store.get("mitre_attack", m_norm)
                        if m_rec:
                            seen_mitre.add(m_norm)
                            matched_techniques.append(
                                {**m_rec.get("metadata", {}), "id": m_norm, "document": m_rec.get("document", ""), "score": 0.95}
                            )

        combined_query = " ".join(
            p for p in [str(query_text or "").strip(), " ".join(str(k) for k in (keywords or []) if k)] if p
        ).strip()

        if combined_query:
            for item in self.execute_collection_query("mitre_attack", combined_query, n_results=n_results):
                tid = str(item.get("technique_id") or item.get("id") or "").upper()
                if tid and tid not in seen_mitre:
                    seen_mitre.add(tid)
                    matched_techniques.append(item)
            for item in self.execute_collection_query("wazuh_rules", combined_query, n_results=n_results):
                rid = str(item.get("rule_id") or item.get("id") or "")
                if rid and rid not in seen_rules:
                    seen_rules.add(rid)
                    matched_rules.append(item)

        knowledge_docs: List[Dict[str, Any]] = []
        if include_knowledge_docs:
            if combined_query:
                knowledge_docs = self.execute_collection_query("knowledge_docs", combined_query, n_results=n_results)
            if not knowledge_docs and seen_mitre:
                mitre_q = " ".join(sorted(seen_mitre))
                knowledge_docs = self.execute_collection_query("knowledge_docs", mitre_q, n_results=n_results)

        threat_feed = (
            self.execute_collection_query("threat_feed", combined_query, n_results=n_results)
            if combined_query
            else []
        )

        mitigations: List[str] = []
        for t in matched_techniques:
            m = str(t.get("mitigations") or "").strip()
            if m and m not in mitigations:
                mitigations.append(m)

        remediations: List[str] = []
        for r in matched_rules:
            rem = str(r.get("remediation") or "").strip()
            if rem and rem not in remediations:
                remediations.append(rem)

        return {
            "matched_techniques": matched_techniques,
            "mitre_techniques": matched_techniques,
            "ttp_matches": matched_techniques,
            "matched_rules": matched_rules,
            "wazuh_rules": matched_rules,
            "rule_matches": matched_rules,
            "knowledge_docs": knowledge_docs,
            "matched_knowledge_docs": knowledge_docs,
            "threat_feed": threat_feed,
            "nist_mitigations": mitigations,
            "mitigations": mitigations,
            "nist_remediations": remediations,
            "remediations": remediations,
        }


__all__ = ["RRF_K", "HybridRetriever"]
