# -*- coding: utf-8 -*-
"""Fallback thread-safe JSON + BM25 / legacy TF-IDF lexical vector store for offline RAG."""

from __future__ import annotations

from collections import Counter
import json
import logging
import math
import os
import re
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from src.modules.rag.bilingual_cache import expand_bilingual_tokens

logger = logging.getLogger(__name__)

ALL_COLLECTION_NAMES: Tuple[str, ...] = (
    "mitre_attack",
    "wazuh_rules",
    "threat_feed",
    "knowledge_docs",
)


class FallbackVectorStore:
    """
    Lightweight thread-safe lexical store supporting BM25 (Okapi + VI<->EN expansion)
    and legacy TF-IDF scoring, persisted atomically as `fallback_rag_db.json`.
    """

    BM25_K1 = 1.5
    BM25_B = 0.75

    def __init__(self, persist_dir: Optional[str] = None, storage_file: Optional[str] = None):
        if storage_file:
            self._persist_path: Optional[str] = str(storage_file)
            self.persist_dir: Optional[str] = os.path.dirname(self._persist_path) or "."
        elif persist_dir and (
            str(persist_dir).lower().endswith(".json")
            or (os.path.exists(persist_dir) and os.path.isfile(persist_dir))
        ):
            self._persist_path = str(persist_dir)
            self.persist_dir = os.path.dirname(self._persist_path) or "."
        else:
            self.persist_dir = persist_dir
            self._persist_path = (
                os.path.join(persist_dir, "fallback_rag_db.json") if persist_dir else None
            )
        self.storage_file: Optional[str] = self._persist_path
        self._lock = threading.RLock()
        self._collections: Dict[str, Dict[str, Dict[str, Any]]] = {
            name: {} for name in ALL_COLLECTION_NAMES
        }
        # Inverted index caches: col -> {doc_tokens, df, doc_len, avg_dl, doc_count}
        self._bm25_cache: Dict[str, Dict[str, Any]] = {}
        self._index_dirty: Dict[str, bool] = {name: True for name in ALL_COLLECTION_NAMES}
        self._dirty: bool = False

    @property
    def collections(self) -> Dict[str, Dict[str, Dict[str, Any]]]:
        """Backward-compatible alias exposing internal collection map."""
        return self._collections
        self._load()

    @staticmethod
    def _normalize_doc_id(collection_name: str, doc_id: str) -> str:
        cleaned = str(doc_id or "").strip()
        if collection_name == "mitre_attack":
            return cleaned.upper()
        return cleaned

    def _load(self) -> None:
        if not self._persist_path or not os.path.exists(self._persist_path):
            return
        try:
            with open(self._persist_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                return
            for col_name, col_docs in raw.items():
                if not isinstance(col_docs, dict):
                    continue
                bucket = self._collections.setdefault(col_name, {})
                for raw_id, record in col_docs.items():
                    if not isinstance(record, dict):
                        continue
                    norm_id = self._normalize_doc_id(col_name, record.get("id") or raw_id)
                    if not norm_id:
                        continue
                    rec_copy = dict(record)
                    rec_copy["id"] = norm_id
                    if col_name == "mitre_attack" and isinstance(rec_copy.get("metadata"), dict):
                        rec_copy["metadata"] = {**rec_copy["metadata"], "technique_id": norm_id}
                    bucket[norm_id] = rec_copy
                self._index_dirty[col_name] = True
        except Exception as exc:
            logger.debug("Không thể nạp FallbackVectorStore từ %s: %s", self._persist_path, exc)

    def _save(self) -> None:
        if not self._persist_path:
            return
        parent = os.path.dirname(self._persist_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = f"{self._persist_path}.{os.getpid()}_{int(time.time() * 1000)}.tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self._collections, f, ensure_ascii=False, indent=2)
            os.replace(tmp_path, self._persist_path)
            self._dirty = False
        except Exception as exc:
            logger.debug("Không thể ghi FallbackVectorStore xuống %s: %s", self._persist_path, exc)
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def flush(self) -> None:
        with self._lock:
            if self._dirty:
                self._save()

    @staticmethod
    def tokenize(text: str) -> List[str]:
        if not text:
            return []
        return re.findall(r"[\w\.\-]+", text.lower(), re.UNICODE)

    @classmethod
    def _expand_bilingual_tokens(cls, tokens: List[str], raw_text: str = "") -> List[str]:
        return expand_bilingual_tokens(tokens, raw_text=raw_text)

    def _ensure_collection(self, collection_name: str) -> Dict[str, Dict[str, Any]]:
        if collection_name not in self._collections:
            self._collections[collection_name] = {}
        self._index_dirty.setdefault(collection_name, True)
        return self._collections[collection_name]

    def _rebuild_index(self, collection_name: str) -> Dict[str, Any]:
        docs = self._collections.get(collection_name, {})
        doc_items = list(docs.values())
        N = len(doc_items)
        if N == 0:
            idx_empty = {
                "N": 0,
                "doc_ids": [],
                "doc_tfs": {},
                "doc_lens": {},
                "avgdl": 1.0,
                "idfs": {},
                "tfidf_idfs": {},
                "doc_tfidf_vecs": {},
                "doc_norms": {},
            }
            self._bm25_cache[collection_name] = idx_empty
            self._index_dirty[collection_name] = False
            return idx_empty

        doc_ids: List[str] = []
        doc_tfs: Dict[str, Counter] = {}
        doc_lens: Dict[str, int] = {}
        dfs: Counter = Counter()

        for rec in doc_items:
            doc_id = rec["id"]
            meta = rec.get("metadata") or {}
            meta_str = " ".join(
                " ".join(str(x) for x in v) if isinstance(v, list) else str(v)
                for v in meta.values()
            )
            full_text = f"{rec.get('document', '')} {meta_str}"
            tokens = self.tokenize(full_text)
            tf_counter = Counter(tokens)
            doc_ids.append(doc_id)
            doc_tfs[doc_id] = tf_counter
            doc_lens[doc_id] = max(1, len(tokens))
            dfs.update(tf_counter.keys())

        avgdl = sum(doc_lens.values()) / float(N) if N > 0 else 1.0

        bm25_idfs: Dict[str, float] = {}
        tfidf_idfs: Dict[str, float] = {}
        for term, df in dfs.items():
            bm25_idfs[term] = math.log(1.0 + (N - df + 0.5) / (df + 0.5))
            tfidf_idfs[term] = math.log((1.0 + N) / (1.0 + df)) + 1.0

        doc_tfidf_vecs: Dict[str, Dict[str, float]] = {}
        doc_norms: Dict[str, float] = {}
        for doc_id in doc_ids:
            d_tf = doc_tfs[doc_id]
            d_vec = {t: count * tfidf_idfs.get(t, 1.0) for t, count in d_tf.items()}
            d_norm = math.sqrt(sum(w * w for w in d_vec.values()))
            doc_tfidf_vecs[doc_id] = d_vec
            doc_norms[doc_id] = d_norm

        idx_obj = {
            "N": N,
            "doc_ids": doc_ids,
            "doc_tfs": doc_tfs,
            "doc_lens": doc_lens,
            "avgdl": avgdl,
            "idfs": bm25_idfs,
            "tfidf_idfs": tfidf_idfs,
            "doc_tfidf_vecs": doc_tfidf_vecs,
            "doc_norms": doc_norms,
        }
        self._bm25_cache[collection_name] = idx_obj
        self._index_dirty[collection_name] = False
        return idx_obj

    def upsert(
        self,
        collection_name: str,
        doc_id: str,
        document: str,
        metadata: Optional[Dict[str, Any]] = None,
        persist: Optional[bool] = None,
        defer_save: Optional[bool] = None,
    ) -> None:
        should_persist = (not defer_save) if defer_save is not None else (True if persist is None else bool(persist))
        with self._lock:
            col = self._ensure_collection(collection_name)
            norm_id = self._normalize_doc_id(collection_name, doc_id)
            meta = dict(metadata or {})
            if collection_name == "mitre_attack":
                meta["technique_id"] = norm_id
            col[norm_id] = {
                "id": norm_id,
                "document": str(document or ""),
                "metadata": meta,
            }
            self._bm25_cache.pop(collection_name, None)
            self._index_dirty[collection_name] = True
            self._dirty = True
            if should_persist:
                self._save()

    def upsert_batch(
        self,
        collection_name: str,
        items: Iterable[Union[Tuple[str, str, Dict[str, Any]], Dict[str, Any]]],
        persist: Optional[bool] = None,
        defer_save: Optional[bool] = None,
    ) -> int:
        should_persist = (not defer_save) if defer_save is not None else (True if persist is None else bool(persist))
        with self._lock:
            col = self._ensure_collection(collection_name)
            count = 0
            for item in items:
                if isinstance(item, dict):
                    doc_id = str(item.get("id") or "")
                    document = str(item.get("document") or "")
                    metadata = item.get("metadata") or {
                        k: v for k, v in item.items() if k not in ("id", "document", "metadata")
                    }
                else:
                    doc_id, document, metadata = item
                norm_id = self._normalize_doc_id(collection_name, doc_id)
                if not norm_id:
                    continue
                meta = dict(metadata or {})
                if collection_name == "mitre_attack":
                    meta["technique_id"] = norm_id
                col[norm_id] = {
                    "id": norm_id,
                    "document": str(document or ""),
                    "metadata": meta,
                }
                count += 1
            if count > 0:
                self._bm25_cache.pop(collection_name, None)
                self._index_dirty[collection_name] = True
                self._dirty = True
                if should_persist:
                    self._save()
            return count

    def get(self, collection_name: str, doc_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            col = self._collections.get(collection_name, {})
            norm_id = self._normalize_doc_id(collection_name, doc_id)
            rec = col.get(norm_id)
            if rec is None and norm_id:
                upper_target = norm_id.upper()
                for cand_id, cand_rec in col.items():
                    if str(cand_id).upper() == upper_target:
                        rec = cand_rec
                        norm_id = str(cand_id)
                        break
            if rec is None:
                return None
            meta = dict(rec.get("metadata") or {})
            return {
                **meta,
                "id": rec.get("id", norm_id),
                "document": rec.get("document", ""),
                "metadata": meta,
            }

    def get_all(self, collection_name: str) -> List[Dict[str, Any]]:
        with self._lock:
            col = self._collections.get(collection_name, {})
            return [dict(v) for v in col.values()]

    def count(self, collection_name: str) -> int:
        with self._lock:
            return len(self._collections.get(collection_name, {}))

    def clear(self, collection_name: Optional[str] = None) -> None:
        with self._lock:
            if collection_name:
                self._collections[collection_name] = {}
                self._bm25_cache.pop(collection_name, None)
                self._index_dirty[collection_name] = True
            else:
                for k in list(self._collections.keys()):
                    self._collections[k] = {}
                    self._index_dirty[k] = True
                self._bm25_cache.clear()
            self._dirty = True
            self._save()

    def query(
        self,
        collection_name: str,
        query_text: str,
        n_results: int = 5,
        mode: str = "bm25",
        *,
        use_bm25: Optional[bool] = None,
        expand_bilingual: Optional[bool] = None,
    ) -> List[Dict[str, Any]]:
        """Score documents using Cached Okapi BM25 (`bm25`) or Legacy TF-IDF Cosine (`legacy_tfidf`)."""
        with self._lock:
            col = self._collections.get(collection_name, {})
            if not col or not query_text or not str(query_text).strip():
                return []

            base_tokens = self.tokenize(query_text)
            if not base_tokens:
                return []

            idx_data = self._bm25_cache.get(collection_name)
            if idx_data is None or self._index_dirty.get(collection_name, False):
                idx_data = self._rebuild_index(collection_name)
            if not idx_data or idx_data.get("N", 0) == 0:
                return []

            if use_bm25 is not None:
                eff_use_bm25 = bool(use_bm25)
            else:
                eff_use_bm25 = (mode or "bm25").strip().lower() not in ("legacy_tfidf", "tfidf", "legacy")
            should_expand = eff_use_bm25 if expand_bilingual is None else bool(expand_bilingual)
            expanded_tokens = (
                self._expand_bilingual_tokens(base_tokens, raw_text=query_text)
                if should_expand
                else list(base_tokens)
            )

            base_token_set = set(base_tokens)
            doc_ids: List[str] = idx_data["doc_ids"]
            doc_tfs: Dict[str, Counter] = idx_data["doc_tfs"]
            doc_lens: Dict[str, int] = idx_data["doc_lens"]
            avgdl: float = idx_data["avgdl"]
            bm25_idfs: Dict[str, float] = idx_data["idfs"]
            tfidf_idfs: Dict[str, float] = idx_data["tfidf_idfs"]
            doc_tfidf_vecs: Dict[str, Dict[str, float]] = idx_data["doc_tfidf_vecs"]
            doc_norms: Dict[str, float] = idx_data["doc_norms"]

            q_tf = Counter(expanded_tokens)
            q_tfidf_vec: Dict[str, float] = {}
            for t, count in q_tf.items():
                weight_mult = 1.0 if t in base_token_set else 0.55
                q_tfidf_vec[t] = count * weight_mult * tfidf_idfs.get(t, 1.0)
            q_norm = math.sqrt(sum(w * w for w in q_tfidf_vec.values()))
            if q_norm == 0.0:
                return []

            q_text_lower = query_text.lower()
            scored_results: List[Tuple[float, Dict[str, Any]]] = []
            k1 = self.BM25_K1
            b = self.BM25_B

            for doc_id in doc_ids:
                item = col.get(doc_id)
                if not item:
                    continue
                d_tf = doc_tfs[doc_id]
                d_vec = doc_tfidf_vecs[doc_id]
                d_norm = doc_norms[doc_id]

                if d_norm == 0.0:
                    tfidf_sim = 0.0
                else:
                    dot = sum(q_w * d_vec.get(t, 0.0) for t, q_w in q_tfidf_vec.items() if t in d_vec)
                    tfidf_sim = dot / (q_norm * d_norm)

                if eff_use_bm25:
                    dl = doc_lens[doc_id]
                    norm_factor = k1 * (1.0 - b + b * (dl / avgdl))
                    raw_bm25 = 0.0
                    for t in q_tf:
                        tf_val = d_tf.get(t, 0)
                        if tf_val <= 0:
                            continue
                        idf_val = bm25_idfs.get(t, 0.0)
                        if idf_val <= 0.0:
                            continue
                        term_weight = 1.0 if t in base_token_set else 0.55
                        tf_sat = (tf_val * (k1 + 1.0)) / (tf_val + norm_factor)
                        raw_bm25 += term_weight * idf_val * tf_sat

                    bm25_norm = raw_bm25 / (raw_bm25 + 2.5) if raw_bm25 > 0.0 else 0.0
                    sim = 0.72 * bm25_norm + 0.28 * tfidf_sim
                else:
                    sim = tfidf_sim

                doc_id_lower = doc_id.lower()
                if doc_id_lower in q_text_lower or doc_id_lower in base_token_set:
                    sim += 1.5

                meta = dict(item.get("metadata") or {})
                name_val = str(meta.get("name") or meta.get("title") or "").lower()
                if name_val and name_val in q_text_lower:
                    sim += 0.5

                if sim > 0.0:
                    record = {
                        **meta,
                        "id": doc_id,
                        "document": item.get("document", ""),
                        "metadata": meta,
                        "score": round(float(sim), 4),
                        "source_collection": collection_name,
                        "collection": collection_name,
                    }
                    scored_results.append((sim, record))

            scored_results.sort(key=lambda x: x[0], reverse=True)
            return [item[1] for item in scored_results[: max(1, int(n_results))]]


__all__ = ["ALL_COLLECTION_NAMES", "FallbackVectorStore"]
