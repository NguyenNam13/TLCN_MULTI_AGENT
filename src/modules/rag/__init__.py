# -*- coding: utf-8 -*-
"""Tier 2 RAG knowledge base, bilingual embeddings, hybrid RRF retriever, and OTRF ingestion package."""

from src.modules.rag.bilingual_cache import (
    BILINGUAL_SOC_SYNONYMS,
    DUMMY_API_KEYS,
    PersistentEmbeddingCache,
    expand_bilingual_query,
    expand_bilingual_tokens,
    normalize_l2,
    resolve_ollama_embed_urls,
    resolve_openai_embeddings_url,
)
from src.modules.rag.collection_manager import (
    RAGKnowledgeBaseService,
    RAGKnowledgeBaseTool,
    format_mitre_document,
    format_wazuh_document,
)
from src.modules.rag.embeddings_provider import (
    HTTPX_AVAILABLE,
    BaseEmbeddingProvider,
    EmbeddingProviderFactory,
    LocalCharNgramDenseProvider,
    OllamaEmbeddingProvider,
    OpenAICompatibleEmbeddingProvider,
)
from src.modules.rag.fallback_bm25_store import ALL_COLLECTION_NAMES, FallbackVectorStore
from src.modules.rag.hybrid_retriever import RRF_K, HybridRetriever
from src.modules.rag.otrf_yaml_parser import (
    YAML_AVAILABLE,
    build_otrf_document_text,
    parse_otrf_knowledge_doc,
)
from src.modules.rag.seed_mitre_catalog import (
    CORE_PROTECTED_MITRE_IDS,
    MITRE_SEED_CATALOG,
    seed_mitre_techniques,
)
from src.modules.rag.seed_wazuh_catalog import (
    CORE_PROTECTED_WAZUH_RULE_IDS,
    WAZUH_SEED_CATALOG,
    seed_wazuh_rules,
)
from src.modules.rag.vector_backends import (
    CHROMADB_AVAILABLE,
    QDRANT_AVAILABLE,
    VectorBackendManager,
    compose_rich_text,
)

__all__ = [
    "ALL_COLLECTION_NAMES",
    "BILINGUAL_SOC_SYNONYMS",
    "CHROMADB_AVAILABLE",
    "CORE_PROTECTED_MITRE_IDS",
    "CORE_PROTECTED_WAZUH_RULE_IDS",
    "DUMMY_API_KEYS",
    "HTTPX_AVAILABLE",
    "MITRE_SEED_CATALOG",
    "QDRANT_AVAILABLE",
    "RRF_K",
    "WAZUH_SEED_CATALOG",
    "YAML_AVAILABLE",
    "BaseEmbeddingProvider",
    "EmbeddingProviderFactory",
    "FallbackVectorStore",
    "HybridRetriever",
    "LocalCharNgramDenseProvider",
    "OllamaEmbeddingProvider",
    "OpenAICompatibleEmbeddingProvider",
    "PersistentEmbeddingCache",
    "RAGKnowledgeBaseService",
    "RAGKnowledgeBaseTool",
    "VectorBackendManager",
    "build_otrf_document_text",
    "compose_rich_text",
    "expand_bilingual_query",
    "expand_bilingual_tokens",
    "format_mitre_document",
    "format_wazuh_document",
    "normalize_l2",
    "parse_otrf_knowledge_doc",
    "resolve_ollama_embed_urls",
    "resolve_openai_embeddings_url",
    "seed_mitre_techniques",
    "seed_wazuh_rules",
]
