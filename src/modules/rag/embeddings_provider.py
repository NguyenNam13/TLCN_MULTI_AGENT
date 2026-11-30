# -*- coding: utf-8 -*-
"""Pluggable dense embedding providers (OpenAI-compatible, Ollama, and offline char n-gram sketch)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import hashlib
import logging
import re
import socket
import time
from typing import List, Optional, Tuple
from urllib.parse import urlparse

import numpy as np

from src.lib.config import (
    get_rag_embedding_api_key,
    get_rag_embedding_dim,
    get_rag_embedding_model,
    get_rag_embedding_provider,
    get_rag_embedding_url,
    get_rag_ollama_url,
)
from src.modules.rag.bilingual_cache import (
    DUMMY_API_KEYS,
    PersistentEmbeddingCache,
    expand_bilingual_query,
    normalize_l2,
    resolve_ollama_embed_urls,
    resolve_openai_embeddings_url,
)

try:
    import httpx

    HTTPX_AVAILABLE = True
except ImportError:
    httpx = None  # type: ignore[assignment]
    HTTPX_AVAILABLE = False

logger = logging.getLogger(__name__)


class BaseEmbeddingProvider(ABC):
    """Abstract base for RAG embedding providers producing L2-normalised float32 vectors."""

    def __init__(
        self,
        provider_name: str,
        model_name: str,
        dim: int,
        cache_dir: Optional[str] = None,
    ):
        self.provider_name = provider_name
        self.model_name = model_name
        self.dim = int(dim)
        self.cache: Optional[PersistentEmbeddingCache] = (
            PersistentEmbeddingCache(cache_dir, provider_name, model_name, self.dim)
            if cache_dir
            else None
        )

    @abstractmethod
    def _compute_embeddings(self, texts: List[str]) -> np.ndarray:
        """Compute embedding matrix of shape `(len(texts), self.dim)` for uncached texts."""
        raise NotImplementedError

    def embed_texts(self, texts: List[str]) -> np.ndarray:
        """Return L2-normalised float32 embeddings of shape `(len(texts), self.dim)`, using disk cache."""
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)

        clean_texts = [str(t or "") for t in texts]
        if self.cache is None:
            return normalize_l2(self._compute_embeddings(clean_texts))

        results: List[Optional[np.ndarray]] = [None] * len(clean_texts)
        missing_indices: List[int] = []
        missing_texts: List[str] = []

        for idx, text in enumerate(clean_texts):
            cached_vec = self.cache.get(text)
            if cached_vec is not None:
                results[idx] = cached_vec
            else:
                missing_indices.append(idx)
                missing_texts.append(text)

        if missing_texts:
            computed = normalize_l2(self._compute_embeddings(missing_texts))
            self.cache.put_many(missing_texts, computed, flush=True)
            for local_i, orig_idx in enumerate(missing_indices):
                results[orig_idx] = computed[local_i]

        stacked = np.vstack(
            [r if r is not None else np.zeros((self.dim,), dtype=np.float32) for r in results]
        )
        return stacked.astype(np.float32, copy=False)

    def embed_query(self, text: str) -> np.ndarray:
        """Return a 1D L2-normalised float32 query embedding of shape `(self.dim,)`."""
        mat = self.embed_texts([str(text or "")])
        if mat.shape[0] == 0:
            return np.zeros((self.dim,), dtype=np.float32)
        return mat[0]


class LocalCharNgramDenseProvider(BaseEmbeddingProvider):
    """Offline bilingual dense vectorizer (VI<->EN synonyms, word unigrams/bigrams, char 3-5-grams, CountSketch k=4)."""

    _STOPWORDS = {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "have", "has", "had", "not", "but", "can", "may", "will", "into", "over",
        "such", "truy", "vấn", "liên", "quan", "đến", "các", "của", "trong", "cho",
        "được", "hoặc", "nhằm", "bằng", "trên", "một", "những", "khi", "với", "từ",
    }

    def __init__(self, dim: int = 512, cache_dir: Optional[str] = None):
        super().__init__(
            provider_name="local_hash",
            model_name="bilingual-soc-char-ngram-v2",
            dim=dim,
            cache_dir=cache_dir,
        )

    @classmethod
    def _extract_weighted_features(cls, text: str) -> List[Tuple[str, float]]:
        if not text or not text.strip():
            return []

        expanded = expand_bilingual_query(text)
        raw_tokens = re.findall(r"[\w\.\-]+", expanded.lower(), re.UNICODE)
        tokens = [t.strip(".-_") for t in raw_tokens if len(t.strip(".-_")) >= 2]
        filtered_tokens = [t for t in tokens if t not in cls._STOPWORDS] or tokens

        features: List[Tuple[str, float]] = []
        for tok in filtered_tokens:
            if re.match(r"^(?:t\d{4}(?:\.\d{3})?|ta\d{4}|sd(?:win|lin|aws)-\d+|\d{4,6})$", tok):
                features.append((f"id:{tok}", 4.5))
                if "." in tok and tok.startswith("t"):
                    features.append((f"base_id:{tok.split('.')[0]}", 2.0))
            else:
                features.append((f"w:{tok}", 2.2))

            if len(tok) >= 4:
                padded = f"<{tok}>"
                max_len = min(len(padded), 24)
                for n in (3, 4, 5):
                    for i in range(max_len - n + 1):
                        features.append((f"c{n}:{padded[i:i + n]}", 0.55))

        for i in range(min(len(filtered_tokens) - 1, 120)):
            features.append((f"bg:{filtered_tokens[i]}_{filtered_tokens[i + 1]}", 1.6))
        return features

    def _embed_single(self, text: str) -> np.ndarray:
        vec = np.zeros((self.dim,), dtype=np.float32)
        features = self._extract_weighted_features(text)
        if not features:
            return vec

        dim = self.dim
        for feat_str, weight in features:
            digest = hashlib.blake2b(feat_str.encode("utf-8", errors="ignore"), digest_size=16).digest()
            # 4 signed CountSketch projections derived from a single 16-byte blake2b digest
            for offset in (0, 4, 8, 12):
                h = int.from_bytes(digest[offset : offset + 4], "little")
                idx = (h >> 1) % dim
                sign = 1.0 if (h & 1) == 0 else -1.0
                vec[idx] += sign * weight
        return normalize_l2(vec)

    def _compute_embeddings(self, texts: List[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        return np.vstack([self._embed_single(t) for t in texts]).astype(np.float32, copy=False)


class OpenAICompatibleEmbeddingProvider(BaseEmbeddingProvider):
    """OpenAI / OmniRoute / OpenRouter `/v1/embeddings` provider with safe local-hash fallback."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model_name: Optional[str] = None,
        dim: int = 1536,
        timeout: float = 10.0,
        cache_dir: Optional[str] = None,
    ):
        resolved_model = model_name or get_rag_embedding_model("text-embedding-3-small")
        resolved_dim = get_rag_embedding_dim(default=dim)
        super().__init__(
            provider_name="openai",
            model_name=resolved_model,
            dim=resolved_dim,
            cache_dir=cache_dir,
        )
        raw_key = api_key or get_rag_embedding_api_key("", include_llm_fallbacks=True)
        self.api_key = str(raw_key or "").strip()
        self.endpoint_url = resolve_openai_embeddings_url(base_url)
        self.timeout = float(timeout)
        self._fallback = LocalCharNgramDenseProvider(dim=self.dim, cache_dir=None)

    def has_valid_api_key(self) -> bool:
        return bool(self.api_key) and self.api_key.lower() not in DUMMY_API_KEYS

    def _fit_dim(self, mat: np.ndarray) -> np.ndarray:
        if mat.shape[1] == self.dim:
            return mat
        if mat.shape[1] > self.dim:
            return mat[:, : self.dim]
        pad = np.zeros((mat.shape[0], self.dim - mat.shape[1]), dtype=np.float32)
        return np.hstack([mat, pad])

    def _compute_embeddings(self, texts: List[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        if not self.has_valid_api_key() or not HTTPX_AVAILABLE or httpx is None:
            return self._fallback._compute_embeddings(texts)

        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        payload = {"model": self.model_name, "input": texts}

        last_err: Optional[Exception] = None
        for attempt in range(2):
            try:
                with httpx.Client(timeout=self.timeout) as client:
                    resp = client.post(self.endpoint_url, headers=headers, json=payload)
                if resp.status_code in (429, 503) and attempt == 0:
                    time.sleep(0.5)
                    continue
                resp.raise_for_status()
                data_list = resp.json().get("data", [])
                if not isinstance(data_list, list) or len(data_list) != len(texts):
                    raise ValueError("Invalid embeddings response format")
                data_sorted = sorted(
                    data_list,
                    key=lambda item: int(item.get("index", 0)) if isinstance(item, dict) else 0,
                )
                vecs = [np.asarray(item["embedding"], dtype=np.float32) for item in data_sorted]
                mat = np.vstack(vecs).astype(np.float32)
                return normalize_l2(self._fit_dim(mat))
            except Exception as exc:
                last_err = exc
                if attempt == 0:
                    continue

        logger.warning(
            "OpenAICompatibleEmbeddingProvider (%s) gặp lỗi (%s), chuyển sang LocalCharNgramDenseProvider.",
            self.endpoint_url,
            last_err,
        )
        return self._fallback._compute_embeddings(texts)


class OllamaEmbeddingProvider(BaseEmbeddingProvider):
    """Local Ollama embeddings provider (`/api/embed`, fallback `/api/embeddings`) with offline fallback."""

    def __init__(
        self,
        ollama_url: Optional[str] = None,
        model_name: Optional[str] = None,
        dim: int = 512,
        timeout: float = 10.0,
        cache_dir: Optional[str] = None,
    ):
        resolved_model = model_name or get_rag_embedding_model("bge-m3")
        super().__init__(
            provider_name="ollama",
            model_name=resolved_model,
            dim=dim,
            cache_dir=cache_dir,
        )
        self.embed_url, self.legacy_embeddings_url, self.tags_url = resolve_ollama_embed_urls(ollama_url)
        self.timeout = float(timeout)
        self._fallback = LocalCharNgramDenseProvider(dim=self.dim, cache_dir=None)

    def is_server_reachable(self, timeout: float = 0.5) -> bool:
        if not HTTPX_AVAILABLE or httpx is None:
            return False
        try:
            with httpx.Client(timeout=timeout) as client:
                return client.get(self.tags_url).status_code == 200
        except Exception:
            return False

    def _fit_dim(self, mat: np.ndarray) -> np.ndarray:
        if mat.shape[1] == self.dim:
            return mat
        if mat.shape[1] > self.dim:
            return mat[:, : self.dim]
        pad = np.zeros((mat.shape[0], self.dim - mat.shape[1]), dtype=np.float32)
        return np.hstack([mat, pad])

    def _compute_embeddings(self, texts: List[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        if not HTTPX_AVAILABLE or httpx is None:
            return self._fallback._compute_embeddings(texts)

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(
                    self.embed_url,
                    json={"model": self.model_name, "input": texts},
                )
                if resp.status_code == 200:
                    embeddings = resp.json().get("embeddings")
                    if isinstance(embeddings, list) and len(embeddings) == len(texts):
                        mat = np.asarray(embeddings, dtype=np.float32)
                        return normalize_l2(self._fit_dim(mat))

                # Legacy Ollama endpoint accepts one prompt per request
                vecs: List[np.ndarray] = []
                for t in texts:
                    r_legacy = client.post(
                        self.legacy_embeddings_url,
                        json={"model": self.model_name, "prompt": t},
                    )
                    r_legacy.raise_for_status()
                    emb = r_legacy.json().get("embedding")
                    if not emb:
                        raise ValueError("Missing embedding field from /api/embeddings")
                    vecs.append(np.asarray(emb, dtype=np.float32))
                return normalize_l2(self._fit_dim(np.vstack(vecs).astype(np.float32)))
        except Exception as exc:
            logger.warning(
                "OllamaEmbeddingProvider (%s) không khả dụng (%s), dùng LocalCharNgramDenseProvider.",
                self.embed_url,
                exc,
            )
            return self._fallback._compute_embeddings(texts)


class EmbeddingProviderFactory:
    """Factory selecting `auto | openai | ollama | local_hash` without network hangs in offline mode."""

    @staticmethod
    def _fast_port_open(url: str, timeout: float = 0.25) -> bool:
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            if not host:
                return False
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except Exception:
            return False

    @classmethod
    def create(
        cls,
        mode: Optional[str] = None,
        cache_dir: Optional[str] = None,
        dim: int = 512,
    ) -> BaseEmbeddingProvider:
        resolved_mode = (mode or get_rag_embedding_provider("auto")).strip().lower()

        if resolved_mode in ("local_hash", "local", "hash", "offline"):
            return LocalCharNgramDenseProvider(dim=dim, cache_dir=cache_dir)
        if resolved_mode == "openai":
            return OpenAICompatibleEmbeddingProvider(dim=dim, cache_dir=cache_dir)
        if resolved_mode == "ollama":
            return OllamaEmbeddingProvider(dim=dim, cache_dir=cache_dir)

        # In auto mode, only probe remote endpoints when explicitly configured with non-dummy credentials
        explicit_emb_key = get_rag_embedding_api_key("", include_llm_fallbacks=True).strip()
        explicit_emb_url = get_rag_embedding_url("", include_llm_fallbacks=False).strip()
        if explicit_emb_key and explicit_emb_key.lower() not in DUMMY_API_KEYS and explicit_emb_url:
            target_url = resolve_openai_embeddings_url(explicit_emb_url)
            if cls._fast_port_open(target_url):
                return OpenAICompatibleEmbeddingProvider(
                    api_key=explicit_emb_key,
                    base_url=explicit_emb_url,
                    dim=dim,
                    cache_dir=cache_dir,
                )

        explicit_ollama = get_rag_ollama_url("", include_ollama_fallback=False).strip()
        if explicit_ollama and cls._fast_port_open(explicit_ollama):
            provider = OllamaEmbeddingProvider(ollama_url=explicit_ollama, dim=dim, cache_dir=cache_dir)
            if provider.is_server_reachable(timeout=0.35):
                return provider

        return LocalCharNgramDenseProvider(dim=dim, cache_dir=cache_dir)


__all__ = [
    "HTTPX_AVAILABLE",
    "BaseEmbeddingProvider",
    "LocalCharNgramDenseProvider",
    "OpenAICompatibleEmbeddingProvider",
    "OllamaEmbeddingProvider",
    "EmbeddingProviderFactory",
]
