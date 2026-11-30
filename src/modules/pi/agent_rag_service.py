# -*- coding: utf-8 -*-
"""
src/modules/pi/agent_rag_service.py
Per-agent isolated RAG vector/BM25 knowledge service with scoped shared-KB proxy.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from src.lib.config import get_project_root, get_rag_db_path
from src.modules.pi.pi_loader import AGENT_ORDER
from src.modules.rag.hybrid_retriever import HybridRetriever
from src.modules.rag.vector_backends import VectorBackendManager

logger = logging.getLogger("AgentScopedRAG")


def _default_short_name(agent_id: str) -> str:
    return agent_id.split("_", 1)[1] if "_" in agent_id else agent_id


def _format_local_json_item(item: Dict[str, Any], source_file: str, idx: int) -> Tuple[str, str, Dict[str, Any]]:
    doc_id = str(item.get("id") or f"{Path(source_file).stem}_{idx}").strip()
    title = str(item.get("title") or doc_id).strip()
    category = str(item.get("category") or "general").strip()
    tags = [str(t).strip() for t in (item.get("tags") or []) if str(t).strip()]
    mitre_ids = [str(m).strip().upper() for m in (item.get("mitre_ids") or []) if str(m).strip()]
    rules = [str(r).strip() for r in (item.get("rules") or []) if str(r).strip()]
    content = str(item.get("content") or item.get("description") or "").strip()

    doc_text = "\n".join(
        part
        for part in (
            f"Title: {title}",
            f"Category: {category}",
            f"Tags: {', '.join(tags)}" if tags else "",
            f"MITRE IDs: {', '.join(mitre_ids)}" if mitre_ids else "",
            f"Rules: {', '.join(rules)}" if rules else "",
            content,
        )
        if part
    )
    meta = {
        "id": doc_id,
        "title": title,
        "category": category,
        "tags": tags,
        "mitre_ids": mitre_ids,
        "rules": rules,
        "source_file": source_file,
    }
    return doc_id, doc_text, meta


class AgentScopedRAGService:
    """Isolated per-agent RAG store (`data/chromadb/pi_agents/<agent_id>`) plus shared KB proxy."""

    def __init__(
        self,
        agent_id: str,
        shared_rag_kb: Optional[Any] = None,
        pi_root: Optional[Union[str, Path]] = None,
        persist_root: Optional[Union[str, Path]] = None,
    ):
        self.agent_id = str(agent_id).strip()
        self.shared_rag_kb = shared_rag_kb
        self.pi_root = Path(pi_root) if pi_root is not None else (get_project_root() / ".pi")
        base_persist = Path(persist_root) if persist_root is not None else Path(get_rag_db_path())
        self.persist_dir = str(base_persist / "pi_agents" / self.agent_id)
        self.persist_directory = self.persist_dir

        self.agent_dir = self.pi_root / "agents" / self.agent_id
        self.rag_dir = self.agent_dir / "rag"
        self.rag_config = self._load_rag_config()

        short = _default_short_name(self.agent_id)
        self.collection_name: str = str(self.rag_config.get("collection_name") or f"pi_{short}")
        self.shared_collections: List[str] = [
            str(c).strip() for c in (self.rag_config.get("shared_collections") or []) if str(c).strip()
        ]
        self.top_k: int = max(1, int(self.rag_config.get("top_k") or 4))
        self.local_weight: float = float(self.rag_config.get("local_weight") or 0.65)
        self.shared_weight: float = float(self.rag_config.get("shared_weight") or 0.35)
        self.knowledge_dir: Path = self.rag_dir / str(self.rag_config.get("knowledge_dir") or "knowledge")

        # Dedicated isolated backend: zero writes to shared data/chromadb/fallback_rag_db.json
        self.backend_manager = VectorBackendManager(persist_dir=self.persist_dir, force_fallback=True)
        # Ensure persisted local store is loaded if already present on disk
        if self.backend_manager.fallback_store.count(self.collection_name) == 0:
            self.backend_manager.fallback_store._load()
        self.retriever = HybridRetriever(self.backend_manager)

        self.sync_local_knowledge()

    @property
    def backend(self) -> str:
        return self.backend_manager.backend

    def _load_rag_config(self) -> Dict[str, Any]:
        cfg_path = self.rag_dir / "rag_config.json"
        if cfg_path.is_file():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    return data
            except Exception as exc:
                logger.warning("Failed reading %s: %s", cfg_path, exc)
        return {}

    def sync_local_knowledge(self) -> int:
        """Sync `.json` and `.md` files from `.pi/agents/<agent_id>/rag/knowledge/` into `pi_<short_name>`."""
        if not self.knowledge_dir.is_dir():
            return 0

        batch: List[Tuple[str, str, Dict[str, Any]]] = []
        for fpath in sorted(self.knowledge_dir.iterdir()):
            if not fpath.is_file():
                continue
            suffix = fpath.suffix.lower()
            if suffix == ".json":
                try:
                    raw = json.loads(fpath.read_text(encoding="utf-8-sig"))
                except Exception as exc:
                    logger.warning("Skipping invalid JSON knowledge file %s: %s", fpath, exc)
                    continue
                if isinstance(raw, dict) and isinstance(raw.get("items"), list):
                    entries = raw["items"]
                elif isinstance(raw, list):
                    entries = raw
                elif isinstance(raw, dict):
                    entries = [raw]
                else:
                    entries = []
                for idx, entry in enumerate(entries):
                    if isinstance(entry, dict):
                        batch.append(_format_local_json_item(entry, fpath.name, idx))
            elif suffix == ".md":
                try:
                    text = fpath.read_text(encoding="utf-8-sig").strip()
                except OSError:
                    continue
                if not text:
                    continue
                first_line = next((ln.lstrip("# ").strip() for ln in text.splitlines() if ln.strip()), fpath.stem)
                doc_id = f"md:{fpath.stem}"
                meta = {
                    "id": doc_id,
                    "title": first_line,
                    "category": "markdown_knowledge",
                    "tags": [self.agent_id, fpath.stem],
                    "source_file": fpath.name,
                }
                batch.append((doc_id, text, meta))

        if not batch:
            return 0

        self.backend_manager.upsert_batch(self.collection_name, batch, persist=True, rebuild_dense=True)
        return len(batch)

    def count_local_docs(self) -> int:
        return self.backend_manager.fallback_store.count(self.collection_name)

    def query_agent_knowledge(
        self,
        query_text: str,
        n_results: Optional[int] = None,
        include_shared: bool = True,
    ) -> List[Dict[str, Any]]:
        """Query isolated agent-local collection (weighted) and allowed shared collections (weighted)."""
        if not query_text or not str(query_text).strip():
            return []

        k = max(1, int(n_results or self.top_k))
        results: List[Dict[str, Any]] = []
        seen: set[Tuple[str, str, str]] = set()

        local_hits = self.retriever.execute_collection_query(
            self.collection_name,
            query_text,
            n_results=k,
            search_mode="hybrid_rrf",
        )
        for hit in local_hits:
            raw_score = float(hit.get("score") or 0.0)
            weighted = round(raw_score * self.local_weight, 4)
            rec = dict(hit)
            rec["raw_score"] = round(raw_score, 4)
            rec["score"] = weighted
            rec["rag_scope"] = "agent_local"
            rec["agent_id"] = self.agent_id
            rec["collection"] = self.collection_name
            rec["source_collection"] = self.collection_name
            key = ("agent_local", self.collection_name, str(rec.get("id") or ""))
            if key not in seen:
                seen.add(key)
                results.append(rec)

        if include_shared and self.shared_rag_kb is not None and self.shared_collections:
            for col in self.shared_collections:
                try:
                    shared_hits = self.shared_rag_kb.query_collection(col, query_text, n_results=k) or []
                except Exception as exc:
                    logger.debug("Shared collection %s query failed: %s", col, exc)
                    shared_hits = []
                for hit in shared_hits:
                    raw_score = float(hit.get("score") or 0.0)
                    weighted = round(raw_score * self.shared_weight, 4)
                    rec = dict(hit)
                    rec["raw_score"] = round(raw_score, 4)
                    rec["score"] = weighted
                    rec["rag_scope"] = "shared"
                    rec["agent_id"] = self.agent_id
                    rec.setdefault("collection", col)
                    rec.setdefault("source_collection", col)
                    key = ("shared", str(rec["collection"]), str(rec.get("id") or ""))
                    if key not in seen:
                        seen.add(key)
                        results.append(rec)

        results.sort(key=lambda item: (-float(item.get("score") or 0.0), str(item.get("id") or "")))
        return results[:k]

    # ------------------------------------------------------------------
    # Proxy methods matching RAGKnowledgeBaseService
    # ------------------------------------------------------------------
    def query_mitre_technique(
        self, query_text: str, n_results: int = 5, search_mode: str = "hybrid_rrf", mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if self.shared_rag_kb is None:
            return []
        return self.shared_rag_kb.query_mitre_technique(query_text, n_results=n_results, search_mode=search_mode, mode=mode)

    query_mitre = query_mitre_technique

    def query_wazuh_rule(
        self, query_text: str, n_results: int = 5, search_mode: str = "hybrid_rrf", mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if self.shared_rag_kb is None:
            return []
        return self.shared_rag_kb.query_wazuh_rule(query_text, n_results=n_results, search_mode=search_mode, mode=mode)

    query_wazuh_rules = query_wazuh_rule

    def query_knowledge_docs(
        self,
        query_text: str,
        n_results: int = 5,
        platform: Optional[str] = None,
        search_mode: str = "hybrid_rrf",
        mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if self.shared_rag_kb is None:
            return []
        return self.shared_rag_kb.query_knowledge_docs(
            query_text, n_results=n_results, platform=platform, search_mode=search_mode, mode=mode
        )

    def query_threat_feed(
        self, query_text: str, n_results: int = 5, search_mode: str = "hybrid_rrf", mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if self.shared_rag_kb is None:
            return []
        return self.shared_rag_kb.query_threat_feed(query_text, n_results=n_results, search_mode=search_mode, mode=mode)

    def query_collection(
        self,
        collection: str = "all",
        query_text: str = "",
        n_results: int = 5,
        search_mode: str = "hybrid_rrf",
        mode: Optional[str] = None,
        *,
        collection_name: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        target = collection_name if collection_name is not None else collection
        if target == self.collection_name:
            return self.retriever.execute_collection_query(target, query_text, n_results=n_results, search_mode=search_mode)
        if self.shared_rag_kb is None:
            return []
        return self.shared_rag_kb.query_collection(
            collection, query_text, n_results=n_results, search_mode=search_mode, mode=mode, collection_name=collection_name
        )

    def retrieve_incident_knowledge(
        self,
        query_text: str = "",
        mitre_ids: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        keywords: Optional[Sequence[str]] = None,
        n_results: int = 3,
        include_knowledge_docs: bool = True,
    ) -> Dict[str, Any]:
        if self.shared_rag_kb is not None:
            base = dict(
                self.shared_rag_kb.retrieve_incident_knowledge(
                    query_text=query_text,
                    mitre_ids=mitre_ids,
                    rule_ids=rule_ids,
                    keywords=keywords,
                    n_results=n_results,
                    include_knowledge_docs=include_knowledge_docs,
                )
            )
        else:
            base = {
                "matched_techniques": [],
                "mitre_techniques": [],
                "ttp_matches": [],
                "matched_rules": [],
                "wazuh_rules": [],
                "rule_matches": [],
                "knowledge_docs": [],
                "matched_knowledge_docs": [],
                "threat_feed": [],
                "nist_mitigations": [],
                "mitigations": [],
                "nist_remediations": [],
                "remediations": [],
            }
        combined_q = " ".join(
            p for p in [str(query_text or "").strip(), " ".join(str(k) for k in (keywords or []) if k)] if p
        ).strip()
        base["agent_local_docs"] = (
            self.query_agent_knowledge(combined_q, n_results=n_results, include_shared=False) if combined_q else []
        )
        return base

    def get_mitre_technique(self, technique_id: str) -> Optional[Dict[str, Any]]:
        return self.shared_rag_kb.get_mitre_technique(technique_id) if self.shared_rag_kb is not None else None

    def get_wazuh_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        return self.shared_rag_kb.get_wazuh_rule(rule_id) if self.shared_rag_kb is not None else None

    def get_knowledge_doc(self, doc_id: str) -> Optional[Dict[str, Any]]:
        return self.shared_rag_kb.get_knowledge_doc(doc_id) if self.shared_rag_kb is not None else None

    def get_threat_feed_item(self, item_id: str) -> Optional[Dict[str, Any]]:
        return self.shared_rag_kb.get_threat_feed_item(item_id) if self.shared_rag_kb is not None else None

    def get_backend_info(self) -> Dict[str, Any]:
        info = self.backend_manager.get_backend_info()
        info["agent_id"] = self.agent_id
        info["collection_name"] = self.collection_name
        info["local_docs_count"] = self.count_local_docs()
        info["shared_collections"] = list(self.shared_collections)
        info["shared_backend_connected"] = self.shared_rag_kb is not None
        if self.shared_rag_kb is not None and hasattr(self.shared_rag_kb, "get_backend_info"):
            info["shared_backend_info"] = self.shared_rag_kb.get_backend_info()
        return info

    def count_mitre_techniques(self) -> int:
        return int(self.shared_rag_kb.count_mitre_techniques()) if self.shared_rag_kb is not None else 0

    def count_wazuh_rules(self) -> int:
        return int(self.shared_rag_kb.count_wazuh_rules()) if self.shared_rag_kb is not None else 0

    def count_knowledge_docs(self) -> int:
        return int(self.shared_rag_kb.count_knowledge_docs()) if self.shared_rag_kb is not None else 0

    def count_threat_feed(self) -> int:
        return int(self.shared_rag_kb.count_threat_feed()) if self.shared_rag_kb is not None else 0


def build_all_agent_rag_services(
    shared_rag_kb: Optional[Any] = None,
    persist_root: Optional[Union[str, Path]] = None,
    pi_root: Optional[Union[str, Path]] = None,
) -> Dict[str, AgentScopedRAGService]:
    """Instantiate isolated `AgentScopedRAGService` instances for all 6 PI sub-agents."""
    return {
        agent_id: AgentScopedRAGService(
            agent_id=agent_id,
            shared_rag_kb=shared_rag_kb,
            pi_root=pi_root,
            persist_root=persist_root,
        )
        for agent_id in AGENT_ORDER
    }


__all__ = [
    "AgentScopedRAGService",
    "build_all_agent_rag_services",
]
