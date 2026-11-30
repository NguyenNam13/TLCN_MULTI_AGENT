# -*- coding: utf-8 -*-
"""
src/logic/rag_flow.py
Tier 1 RAG knowledge base flow preserving `RAGKnowledgeBaseTool` and CLI over `src.modules.rag`.
"""

import argparse
import json
import sys
from typing import Any, Dict, Optional, Sequence

from src.lib import config as soc_config
from src.lib.mitre_catalog import MITRE_TACTIC_ID_MAP
from src.modules.rag import (
    ALL_COLLECTION_NAMES,
    BILINGUAL_SOC_SYNONYMS,
    CHROMADB_AVAILABLE,
    CORE_PROTECTED_MITRE_IDS,
    CORE_PROTECTED_WAZUH_RULE_IDS,
    DUMMY_API_KEYS,
    HTTPX_AVAILABLE,
    MITRE_SEED_CATALOG,
    QDRANT_AVAILABLE,
    RRF_K,
    WAZUH_SEED_CATALOG,
    YAML_AVAILABLE,
    BaseEmbeddingProvider,
    EmbeddingProviderFactory,
    FallbackVectorStore,
    HybridRetriever,
    LocalCharNgramDenseProvider,
    OllamaEmbeddingProvider,
    OpenAICompatibleEmbeddingProvider,
    PersistentEmbeddingCache,
    RAGKnowledgeBaseService,
    RAGKnowledgeBaseTool,
    VectorBackendManager,
    build_otrf_document_text,
    compose_rich_text,
    expand_bilingual_query,
    expand_bilingual_tokens,
    format_mitre_document,
    format_wazuh_document,
    parse_otrf_knowledge_doc,
    seed_mitre_techniques,
    seed_wazuh_rules,
)


def create_rag_knowledge_base(
    persist_dir: Optional[str] = None,
    auto_sync_docs: bool = True,
    embedding_provider: Optional[BaseEmbeddingProvider] = None,
    backend: Optional[str] = None,
    db_path: Optional[str] = None,
    force_fallback: bool = False,
    persist_directory: Optional[str] = None,
) -> RAGKnowledgeBaseTool:
    """Create and seed an initialized `RAGKnowledgeBaseTool` instance."""
    soc_config.load_project_env()
    return RAGKnowledgeBaseTool(
        persist_dir=persist_dir,
        auto_sync_docs=auto_sync_docs,
        embedding_provider=embedding_provider,
        backend=backend,
        db_path=db_path,
        force_fallback=force_fallback,
        persist_directory=persist_directory,
    )


def _run_cli(argv: Optional[Sequence[str]] = None) -> int:
    """Run CLI diagnostics, index rebuild, OTRF sync, or semantic/lexical queries."""
    soc_config.load_project_env()
    parser = argparse.ArgumentParser(description="SOC RAG Knowledge Base Utility CLI")
    parser.add_argument("--persist-dir", default=None, help="Directory for RAG persistence")
    parser.add_argument("--backend", default=None, help="Backend mode (qdrant/chromadb/bm25)")
    parser.add_argument("--info", action="store_true", help="Print RAG backend and collection counts")
    parser.add_argument("--rebuild-index", action="store_true", help="Rebuild dense vector indices")
    parser.add_argument("--sync-docs", action="store_true", help="Sync OTRF knowledge_docs YAML files")
    parser.add_argument("--query", default=None, help="Run a query string against collection")
    parser.add_argument(
        "--collection",
        default="mitre_attack",
        choices=list(ALL_COLLECTION_NAMES),
        help="Target collection for --query",
    )
    parser.add_argument("--top-k", type=int, default=3, help="Number of results to return")
    parser.add_argument("--lexical-only", action="store_true", help="Use lexical BM25 retrieval only")
    args = parser.parse_args(argv)

    kb = create_rag_knowledge_base(persist_dir=args.persist_dir, backend=args.backend)

    if args.sync_docs:
        synced = kb.sync_knowledge_docs()
        print(f"Synced knowledge docs: {synced}")

    if args.rebuild_index:
        rebuilt: Dict[str, Any] = kb.rebuild_all_dense_indices()
        print(json.dumps(rebuilt, ensure_ascii=False, indent=2))

    if args.info or (not args.query and not args.rebuild_index and not args.sync_docs):
        info = {
            "backend": kb.get_backend_info(),
            "counts": {
                "mitre_attack": kb.count_mitre_techniques(),
                "wazuh_rules": kb.count_wazuh_rules(),
                "threat_feed": kb.count_threat_feed(),
                "knowledge_docs": kb.count_knowledge_docs(),
            },
        }
        print(json.dumps(info, ensure_ascii=False, indent=2))

    if args.query:
        if args.lexical_only:
            results = kb.query_lexical_only(args.collection, args.query, n_results=args.top_k)
        else:
            results = kb.query_collection(args.collection, args.query, n_results=args.top_k)
        print(json.dumps(results, ensure_ascii=False, indent=2, default=str))

    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entrypoint alias for `_run_cli`."""
    return _run_cli(argv)


__all__ = [
    "ALL_COLLECTION_NAMES",
    "BILINGUAL_SOC_SYNONYMS",
    "CHROMADB_AVAILABLE",
    "CORE_PROTECTED_MITRE_IDS",
    "CORE_PROTECTED_WAZUH_RULE_IDS",
    "DUMMY_API_KEYS",
    "HTTPX_AVAILABLE",
    "MITRE_SEED_CATALOG",
    "MITRE_TACTIC_ID_MAP",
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
    "create_rag_knowledge_base",
    "expand_bilingual_query",
    "expand_bilingual_tokens",
    "format_mitre_document",
    "format_wazuh_document",
    "parse_otrf_knowledge_doc",
    "seed_mitre_techniques",
    "seed_wazuh_rules",
    "_run_cli",
    "main",
]


if __name__ == "__main__":
    sys.exit(main())
