# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `RAGKnowledgeBaseTool` and RAG CLI from `src.modules.rag` & `src.logic.rag_flow`."""

import sys

from src.logic.rag_flow import _run_cli, create_rag_knowledge_base
from src.modules.rag import (
    ALL_COLLECTION_NAMES, BILINGUAL_SOC_SYNONYMS, CHROMADB_AVAILABLE,
    CORE_PROTECTED_MITRE_IDS, CORE_PROTECTED_WAZUH_RULE_IDS, DUMMY_API_KEYS,
    HTTPX_AVAILABLE, MITRE_SEED_CATALOG, QDRANT_AVAILABLE, RRF_K,
    WAZUH_SEED_CATALOG, YAML_AVAILABLE, BaseEmbeddingProvider,
    EmbeddingProviderFactory, FallbackVectorStore, HybridRetriever,
    LocalCharNgramDenseProvider, OllamaEmbeddingProvider,
    OpenAICompatibleEmbeddingProvider, PersistentEmbeddingCache,
    RAGKnowledgeBaseService, RAGKnowledgeBaseTool, VectorBackendManager,
    build_otrf_document_text, compose_rich_text, expand_bilingual_query,
    expand_bilingual_tokens, format_mitre_document, format_wazuh_document,
    normalize_l2, parse_otrf_knowledge_doc, resolve_ollama_embed_urls,
    resolve_openai_embeddings_url, seed_mitre_techniques, seed_wazuh_rules,
)

__all__ = [
    "ALL_COLLECTION_NAMES", "BILINGUAL_SOC_SYNONYMS", "CHROMADB_AVAILABLE",
    "CORE_PROTECTED_MITRE_IDS", "CORE_PROTECTED_WAZUH_RULE_IDS", "DUMMY_API_KEYS",
    "HTTPX_AVAILABLE", "MITRE_SEED_CATALOG", "QDRANT_AVAILABLE", "RRF_K",
    "WAZUH_SEED_CATALOG", "YAML_AVAILABLE", "BaseEmbeddingProvider",
    "EmbeddingProviderFactory", "FallbackVectorStore", "HybridRetriever",
    "LocalCharNgramDenseProvider", "OllamaEmbeddingProvider",
    "OpenAICompatibleEmbeddingProvider", "PersistentEmbeddingCache",
    "RAGKnowledgeBaseService", "RAGKnowledgeBaseTool", "VectorBackendManager",
    "build_otrf_document_text", "compose_rich_text", "expand_bilingual_query",
    "expand_bilingual_tokens", "format_mitre_document", "format_wazuh_document",
    "normalize_l2", "parse_otrf_knowledge_doc", "resolve_ollama_embed_urls",
    "resolve_openai_embeddings_url", "seed_mitre_techniques", "seed_wazuh_rules",
    "create_rag_knowledge_base", "_run_cli",
]

if __name__ == "__main__":
    sys.exit(_run_cli())
