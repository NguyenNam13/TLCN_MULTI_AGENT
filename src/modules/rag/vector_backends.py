# -*- coding: utf-8 -*-
"""Vector storage backend orchestration (ChromaDB, Qdrant, Numpy dense `.npz`, and BM25 fallback)."""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from src.lib.config import (
    get_rag_backend,
    get_rag_db_path,
    get_rag_embedding_dim,
    get_rag_qdrant_path,
    get_rag_qdrant_url,
)
from src.modules.rag.bilingual_cache import normalize_l2
from src.modules.rag.embeddings_provider import BaseEmbeddingProvider, EmbeddingProviderFactory
from src.modules.rag.fallback_bm25_store import ALL_COLLECTION_NAMES, FallbackVectorStore

try:
    import chromadb  # type: ignore[import-not-found]

    CHROMADB_AVAILABLE = True
except Exception:
    chromadb = None  # type: ignore[assignment]
    CHROMADB_AVAILABLE = False

try:
    import qdrant_client  # type: ignore[import-not-found]
    from qdrant_client.models import Distance, PointStruct, VectorParams  # type: ignore[import-not-found]

    QDRANT_AVAILABLE = True
except Exception:
    qdrant_client = None  # type: ignore[assignment]
    Distance = PointStruct = VectorParams = None  # type: ignore[assignment]
    QDRANT_AVAILABLE = False

logger = logging.getLogger(__name__)


def compose_rich_text(doc_id: str, document: str, metadata: Optional[Dict[str, Any]] = None) -> str:
    """Build enriched embedding text combining document text and all metadata values."""
    meta = metadata or {}
    meta_parts: List[str] = []
    for k, v in meta.items():
        if k in ("document", "score", "rrf_score"):
            continue
        if isinstance(v, list):
            meta_parts.append(" ".join(str(x) for x in v))
        elif v is not None:
            meta_parts.append(str(v))
    return f"{document or ''}\n{' '.join(meta_parts)}"


def _point_uuid(collection_name: str, doc_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{collection_name}:{doc_id}"))


class VectorBackendManager:
    """Manages ChromaDB/Qdrant/Fallback stores and per-collection numpy dense `.npz` indices."""

    def __init__(
        self,
        persist_dir: Optional[str] = None,
        embedding_provider: Optional[BaseEmbeddingProvider] = None,
        backend: Optional[str] = None,
        force_fallback: bool = False,
    ):
        self.persist_dir = str(persist_dir or get_rag_db_path())
        self.persist_directory = self.persist_dir
        self.force_fallback = bool(force_fallback)
        os.makedirs(self.persist_dir, exist_ok=True)
        self._lock = threading.RLock()

        default_dim = get_rag_embedding_dim(512)
        self.embedding_provider: BaseEmbeddingProvider = (
            embedding_provider
            if embedding_provider is not None
            else EmbeddingProviderFactory.create(cache_dir=self.persist_dir, dim=default_dim)
        )
        self.fallback_store = FallbackVectorStore(persist_dir=self.persist_dir)

        self._chroma_client: Any = None
        self._chroma_collections: Dict[str, Any] = {}
        self._qdrant_client: Any = None
        self._dense_indices: Dict[str, Tuple[List[str], np.ndarray]] = {}
        self.backend: str = self._init_backend(backend)

    def _init_backend(self, requested_backend: Optional[str] = None) -> str:
        if self.force_fallback:
            return "fallback"
        mode = (requested_backend or get_rag_backend("auto")).strip().lower()
        if mode == "fallback":
            return "fallback"
        if mode in ("numpy_dense", "dense", "local_dense"):
            return "numpy_dense"
        if mode == "chromadb":
            return "chromadb" if self._try_init_chromadb() else "fallback"
        if mode in ("qdrant", "qdrant_memory"):
            return "qdrant" if self._try_init_qdrant(in_memory=(mode == "qdrant_memory")) else "fallback"

        # Auto mode: prefer ChromaDB when compatible (<3.14), then explicitly configured Qdrant, else fallback+numpy_dense
        if self._try_init_chromadb():
            return "chromadb"
        if (get_rag_qdrant_url("") or get_rag_qdrant_path()) and self._try_init_qdrant():
            return "qdrant"
        return "fallback"

    def _try_init_chromadb(self) -> bool:
        if not CHROMADB_AVAILABLE or chromadb is None:
            return False
        try:
            self._chroma_client = chromadb.PersistentClient(path=self.persist_dir)
            for col in ALL_COLLECTION_NAMES:
                self._chroma_collections[col] = self._chroma_client.get_or_create_collection(name=col)
            return True
        except Exception as exc:
            logger.debug("ChromaDB unavailable (%s); falling back to local store.", exc)
            self._chroma_client = None
            self._chroma_collections.clear()
            return False

    def _try_init_qdrant(self, in_memory: bool = False) -> bool:
        if not QDRANT_AVAILABLE or qdrant_client is None or VectorParams is None or Distance is None:
            return False
        try:
            url = get_rag_qdrant_url("")
            q_path = get_rag_qdrant_path()
            if in_memory or url == ":memory:":
                self._qdrant_client = qdrant_client.QdrantClient(":memory:")
            elif url:
                self._qdrant_client = qdrant_client.QdrantClient(url=url)
            else:
                target_path = q_path or os.path.join(self.persist_dir, "qdrant_db")
                os.makedirs(target_path, exist_ok=True)
                self._qdrant_client = qdrant_client.QdrantClient(path=target_path)

            dim = self.embedding_provider.dim
            existing = {c.name for c in self._qdrant_client.get_collections().collections}
            for col in ALL_COLLECTION_NAMES:
                if col not in existing:
                    self._qdrant_client.create_collection(
                        collection_name=col,
                        vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
                    )
            return True
        except Exception as exc:
            logger.debug("Qdrant unavailable (%s); falling back to local store.", exc)
            self._qdrant_client = None
            return False

    def dense_npz_path(self, collection_name: str) -> str:
        safe_col = "".join(ch if (ch.isalnum() or ch in ("_", "-")) else "_" for ch in collection_name)
        return os.path.join(self.persist_dir, f"dense_{safe_col}.npz")

    def _load_dense_index(self, collection_name: str) -> Optional[Tuple[List[str], np.ndarray]]:
        if collection_name in self._dense_indices:
            return self._dense_indices[collection_name]

        npz_path = self.dense_npz_path(collection_name)
        if not os.path.exists(npz_path):
            return None
        try:
            with np.load(npz_path, allow_pickle=False) as data:
                if "doc_ids" not in data or "matrix" not in data:
                    return None
                doc_ids = [str(x) for x in data["doc_ids"].tolist()]
                matrix = np.asarray(data["matrix"], dtype=np.float32)
            if matrix.ndim != 2 or matrix.shape[0] != len(doc_ids) or matrix.shape[1] != self.embedding_provider.dim:
                return None

            # Verify persisted dense index matches the current fallback store document keys
            records = self.fallback_store.get_all(collection_name)
            store_ids = {str(r["id"]) for r in records}
            if len(doc_ids) != len(store_ids) or set(doc_ids) != store_ids:
                return None

            pair = (doc_ids, normalize_l2(matrix))
            self._dense_indices[collection_name] = pair
            return pair
        except Exception as exc:
            logger.debug("Could not load dense index %s: %s", npz_path, exc)
            return None

    def _sync_qdrant_points(
        self,
        collection_name: str,
        records: Sequence[Dict[str, Any]],
        matrix: np.ndarray,
        force: bool = False,
    ) -> None:
        if self.backend != "qdrant" or self._qdrant_client is None or PointStruct is None or not records:
            return
        try:
            if not force:
                q_count = int(self._qdrant_client.count(collection_name=collection_name).count)
                if q_count >= len(records):
                    return
            points = [
                PointStruct(
                    id=_point_uuid(collection_name, str(rec["id"])),
                    vector=matrix[idx].tolist(),
                    payload={
                        "doc_id": str(rec["id"]),
                        "document": str(rec.get("document") or ""),
                        "metadata": dict(rec.get("metadata") or {}),
                    },
                )
                for idx, rec in enumerate(records)
            ]
            for start in range(0, len(points), 128):
                self._qdrant_client.upsert(collection_name=collection_name, points=points[start : start + 128])
        except Exception as exc:
            logger.debug("Qdrant sync error on %s: %s", collection_name, exc)

    def sync_dense_collection(self, collection_name: str, force: bool = False) -> int:
        """Build or refresh `dense_<collection>.npz` for `collection_name`; returns indexed doc count."""
        with self._lock:
            records = self.fallback_store.get_all(collection_name)
            if not records:
                empty = ([], np.zeros((0, self.embedding_provider.dim), dtype=np.float32))
                self._dense_indices[collection_name] = empty
                return 0

            if not force:
                existing = self._load_dense_index(collection_name)
                if existing is not None:
                    self._sync_qdrant_points(collection_name, records, existing[1], force=False)
                    return len(existing[0])

            doc_ids = [str(r["id"]) for r in records]
            texts = [
                compose_rich_text(str(r["id"]), str(r.get("document") or ""), r.get("metadata") or {})
                for r in records
            ]
            matrix = self.embedding_provider.embed_texts(texts)
            self._dense_indices[collection_name] = (doc_ids, matrix)
            self._sync_qdrant_points(collection_name, records, matrix, force=True)

            npz_path = self.dense_npz_path(collection_name)
            tmp_path = f"{npz_path}.{os.getpid()}_{int(time.time() * 1000)}.tmp"
            try:
                with open(tmp_path, "wb") as f:
                    np.savez(f, doc_ids=np.asarray(doc_ids), matrix=matrix)
                os.replace(tmp_path, npz_path)
            except Exception as exc:
                logger.debug("Failed writing %s: %s", npz_path, exc)
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass
            return len(doc_ids)

    def ensure_dense_index(self, collection_name: str) -> Tuple[List[str], np.ndarray]:
        with self._lock:
            loaded = self._load_dense_index(collection_name)
            if loaded is not None:
                return loaded
            self.sync_dense_collection(collection_name, force=True)
            return self._dense_indices.get(
                collection_name,
                ([], np.zeros((0, self.embedding_provider.dim), dtype=np.float32)),
            )

    def rebuild_all_dense_indices(self, collections: Sequence[str] = ALL_COLLECTION_NAMES) -> Dict[str, int]:
        return {col: self.sync_dense_collection(col, force=True) for col in collections}

    def upsert_item(
        self,
        collection_name: str,
        doc_id: str,
        document: str,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        persist: bool = True,
        defer_save: Optional[bool] = None,
        rebuild_dense: bool = True,
    ) -> None:
        meta = dict(metadata or {})
        self.fallback_store.upsert(
            collection_name, doc_id, document, meta, persist=persist, defer_save=defer_save
        )

        norm_id = self.fallback_store._normalize_doc_id(collection_name, doc_id)
        if self.backend == "chromadb" and collection_name in self._chroma_collections:
            try:
                vec = self.embedding_provider.embed_query(compose_rich_text(norm_id, document, meta))
                flat_meta = {
                    k: (", ".join(str(x) for x in v) if isinstance(v, list) else v)
                    for k, v in meta.items()
                    if isinstance(v, (str, int, float, bool, list))
                }
                self._chroma_collections[collection_name].upsert(
                    ids=[norm_id],
                    documents=[document],
                    metadatas=[flat_meta],
                    embeddings=[vec.tolist()],
                )
            except Exception as exc:
                logger.debug("ChromaDB upsert error on %s/%s: %s", collection_name, norm_id, exc)

        if self.backend == "qdrant" and self._qdrant_client is not None and PointStruct is not None:
            try:
                vec = self.embedding_provider.embed_query(compose_rich_text(norm_id, document, meta))
                self._qdrant_client.upsert(
                    collection_name=collection_name,
                    points=[
                        PointStruct(
                            id=_point_uuid(collection_name, norm_id),
                            vector=vec.tolist(),
                            payload={"doc_id": norm_id, "document": document, "metadata": meta},
                        )
                    ],
                )
            except Exception as exc:
                logger.debug("Qdrant upsert error on %s/%s: %s", collection_name, norm_id, exc)

        self._dense_indices.pop(collection_name, None)
        if rebuild_dense:
            self.sync_dense_collection(collection_name, force=True)

    def upsert_batch(
        self,
        collection_name: str,
        items: Sequence[Any],
        *,
        persist: bool = True,
        defer_save: Optional[bool] = None,
        rebuild_dense: bool = True,
    ) -> None:
        if not items:
            return
        normalized: List[Tuple[str, str, Dict[str, Any]]] = []
        for item in items:
            if isinstance(item, dict):
                did = str(item.get("id") or "")
                doc = str(item.get("document") or "")
                meta = item.get("metadata") or {
                    k: v for k, v in item.items() if k not in ("id", "document", "metadata")
                }
                normalized.append((did, doc, dict(meta)))
            else:
                normalized.append((str(item[0]), str(item[1]), dict(item[2] or {})))
        self.fallback_store.upsert_batch(collection_name, normalized, persist=persist, defer_save=defer_save)
        self._dense_indices.pop(collection_name, None)

        if self.backend == "qdrant" and self._qdrant_client is not None and PointStruct is not None:
            try:
                texts = [compose_rich_text(did, doc, meta) for did, doc, meta in normalized]
                vecs = self.embedding_provider.embed_texts(texts)
                points = [
                    PointStruct(
                        id=_point_uuid(collection_name, self.fallback_store._normalize_doc_id(collection_name, did)),
                        vector=vecs[i].tolist(),
                        payload={
                            "doc_id": self.fallback_store._normalize_doc_id(collection_name, did),
                            "document": doc,
                            "metadata": meta,
                        },
                    )
                    for i, (did, doc, meta) in enumerate(normalized)
                ]
                self._qdrant_client.upsert(collection_name=collection_name, points=points)
            except Exception as exc:
                logger.debug("Qdrant batch upsert error on %s: %s", collection_name, exc)

        if rebuild_dense:
            self.sync_dense_collection(collection_name, force=True)

    def query_dense_backend(self, collection_name: str, query_text: str, top_k: int) -> Dict[str, float]:
        """Compute cosine similarity scores against Qdrant/ChromaDB or numpy `.npz` dense matrix."""
        if not query_text or not query_text.strip():
            return {}

        q_vec = self.embedding_provider.embed_query(query_text)

        if self.backend == "qdrant" and self._qdrant_client is not None:
            try:
                if hasattr(self._qdrant_client, "query_points"):
                    res = self._qdrant_client.query_points(
                        collection_name=collection_name,
                        query=q_vec.tolist(),
                        limit=top_k,
                    )
                    pts = getattr(res, "points", []) or []
                else:
                    pts = self._qdrant_client.search(
                        collection_name=collection_name,
                        query_vector=q_vec.tolist(),
                        limit=top_k,
                    )
                scores: Dict[str, float] = {}
                for pt in pts:
                    payload = getattr(pt, "payload", None) or {}
                    did = str(payload.get("doc_id") or "")
                    sc = float(getattr(pt, "score", 0.0) or 0.0)
                    if did and sc > 0.0:
                        scores[did] = sc
                if scores:
                    return scores
            except Exception as exc:
                logger.debug("Qdrant query fallback to numpy dense on %s: %s", collection_name, exc)

        doc_ids, matrix = self.ensure_dense_index(collection_name)
        if not doc_ids or matrix.shape[0] == 0:
            return {}
        sims = matrix @ q_vec
        return {doc_ids[i]: float(sims[i]) for i in range(len(doc_ids)) if float(sims[i]) > 0.0}

    def get_backend_info(self) -> Dict[str, Any]:
        counts = {col: self.fallback_store.count(col) for col in ALL_COLLECTION_NAMES}
        return {
            "backend": self.backend,
            "dense_backend": "qdrant" if self.backend == "qdrant" else "numpy_dense",
            "persist_dir": self.persist_dir,
            "persist_directory": self.persist_dir,
            "force_fallback": self.force_fallback,
            "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "chromadb_available": CHROMADB_AVAILABLE,
            "qdrant_available": QDRANT_AVAILABLE,
            "embedding_provider": self.embedding_provider.provider_name,
            "embedding_model": self.embedding_provider.model_name,
            "embedding_dim": self.embedding_provider.dim,
            "hybrid_rrf": True,
            "counts": counts,
            "collections": counts,
            "cache_stats": self.embedding_provider.cache.get_stats()
            if self.embedding_provider.cache is not None
            else {},
        }


__all__ = [
    "CHROMADB_AVAILABLE",
    "QDRANT_AVAILABLE",
    "VectorBackendManager",
    "compose_rich_text",
]
