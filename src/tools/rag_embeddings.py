# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting RAG embedding providers and bilingual cache from `src.modules.rag`."""

from src.modules.rag import (
    BILINGUAL_SOC_SYNONYMS,
    DUMMY_API_KEYS,
    HTTPX_AVAILABLE,
    BaseEmbeddingProvider,
    EmbeddingProviderFactory,
    LocalCharNgramDenseProvider,
    OllamaEmbeddingProvider,
    OpenAICompatibleEmbeddingProvider,
    PersistentEmbeddingCache,
    expand_bilingual_query,
    expand_bilingual_tokens,
    normalize_l2,
    resolve_ollama_embed_urls,
    resolve_openai_embeddings_url,
)

_resolve_ollama_embed_urls = resolve_ollama_embed_urls
_resolve_openai_embeddings_url = resolve_openai_embeddings_url

__all__ = [
    "DUMMY_API_KEYS",
    "BILINGUAL_SOC_SYNONYMS",
    "HTTPX_AVAILABLE",
    "PersistentEmbeddingCache",
    "expand_bilingual_query",
    "expand_bilingual_tokens",
    "normalize_l2",
    "resolve_ollama_embed_urls",
    "resolve_openai_embeddings_url",
    "BaseEmbeddingProvider",
    "LocalCharNgramDenseProvider",
    "OpenAICompatibleEmbeddingProvider",
    "OllamaEmbeddingProvider",
    "EmbeddingProviderFactory",
]
