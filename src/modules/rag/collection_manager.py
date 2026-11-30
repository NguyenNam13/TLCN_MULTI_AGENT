# -*- coding: utf-8 -*-
"""RAG collection CRUD, OTRF YAML directory sync, dynamic threat feed updates, and `RAGKnowledgeBaseService`."""

from __future__ import annotations

import glob
import hashlib
import logging
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from src.lib.config import get_project_root
from src.lib.mitre_catalog import CORE_PROTECTED_MITRE_IDS, CORE_PROTECTED_WAZUH_RULE_IDS
from src.modules.rag.embeddings_provider import BaseEmbeddingProvider
from src.modules.rag.fallback_bm25_store import ALL_COLLECTION_NAMES
from src.modules.rag.hybrid_retriever import HybridRetriever
from src.modules.rag.otrf_yaml_parser import build_otrf_document_text, parse_otrf_knowledge_doc
from src.modules.rag.seed_mitre_catalog import MITRE_SEED_CATALOG
from src.modules.rag.seed_wazuh_catalog import WAZUH_SEED_CATALOG
from src.modules.rag.vector_backends import VectorBackendManager

logger = logging.getLogger(__name__)


def format_mitre_document(tech: Dict[str, Any]) -> str:
    """Format canonical MITRE technique text matching persisted store layout."""
    return (
        f"Technique ID: {tech['technique_id']}\n"
        f"Name: {tech['name']}\n"
        f"Tactic: {tech['tactic']}\n"
        f"Description: {tech['description']}\n"
        f"Detection: {tech.get('detection', '')}\n"
        f"Mitigations: {tech.get('mitigations', '')}"
    )


def format_wazuh_document(rule: Dict[str, Any]) -> str:
    """Format canonical Wazuh rule text matching persisted store layout."""
    mitre_str = ", ".join(str(x) for x in (rule.get("mitre_ids") or []))
    return (
        f"Wazuh Rule ID: {rule['rule_id']}\n"
        f"Severity Level: {rule['level']}\n"
        f"Description: {rule['description']}\n"
        f"MITRE ATT&CK IDs: {mitre_str}\n"
        f"Remediation: {rule['remediation']}"
    )


class RAGKnowledgeBaseService:
    """Unified RAG Knowledge Base managing MITRE ATT&CK, Wazuh rules, CTI threat feed, and OTRF docs."""

    RRF_K = HybridRetriever.RRF_K

    def __init__(
        self,
        persist_dir: Optional[str] = None,
        auto_sync_docs: bool = True,
        embedding_provider: Optional[BaseEmbeddingProvider] = None,
        backend: Optional[str] = None,
        db_path: Optional[str] = None,
        force_fallback: bool = False,
        persist_directory: Optional[str] = None,
    ):
        resolved_dir = persist_dir or persist_directory or db_path
        self.force_fallback = bool(force_fallback)
        self.backend_manager = VectorBackendManager(
            persist_dir=resolved_dir,
            embedding_provider=embedding_provider,
            backend=backend,
            force_fallback=self.force_fallback,
        )
        self.retriever = HybridRetriever(self.backend_manager)
        self.persist_dir = self.backend_manager.persist_dir
        self.persist_directory = self.persist_dir
        self.fallback_store = self.backend_manager.fallback_store
        self.embedding_provider = self.backend_manager.embedding_provider

        self._ensure_expanded_seed()
        if auto_sync_docs:
            self.sync_knowledge_docs()
        if self.backend == "qdrant":
            for col in ALL_COLLECTION_NAMES:
                self.backend_manager.sync_dense_collection(col, force=False)

    @property
    def backend(self) -> str:
        return self.backend_manager.backend

    def get_backend_info(self) -> Dict[str, Any]:
        return self.backend_manager.get_backend_info()

    def rebuild_all_dense_indices(self) -> Dict[str, int]:
        return self.backend_manager.rebuild_all_dense_indices(ALL_COLLECTION_NAMES)

    # ------------------------------------------------------------------
    # CRUD: MITRE ATT&CK
    # ------------------------------------------------------------------
    def add_mitre_technique(
        self,
        technique_id: str,
        name: str,
        tactic: str,
        description: str,
        mitigations: str,
        detection: str = "",
        *,
        persist: bool = True,
        defer_save: Optional[bool] = None,
        rebuild_dense: bool = True,
        protect_core: bool = False,
    ) -> None:
        tid = str(technique_id or "").strip().upper()
        if not tid:
            return
        if protect_core and tid in CORE_PROTECTED_MITRE_IDS and self.get_mitre_technique(tid) is not None:
            return
        meta = {
            "technique_id": tid,
            "name": str(name or "").strip(),
            "tactic": str(tactic or "").strip(),
            "description": str(description or "").strip(),
            "mitigations": str(mitigations or "").strip(),
            "detection": str(detection or "").strip(),
        }
        doc = format_mitre_document(meta)
        self.backend_manager.upsert_item(
            "mitre_attack",
            tid,
            doc,
            meta,
            persist=persist,
            defer_save=defer_save,
            rebuild_dense=rebuild_dense,
        )

    def get_mitre_technique(self, technique_id: str) -> Optional[Dict[str, Any]]:
        tid = str(technique_id or "").strip().upper()
        rec = self.fallback_store.get("mitre_attack", tid)
        if not rec:
            return None
        meta = dict(rec.get("metadata") or {})
        return {**meta, "id": rec.get("id", tid), "document": rec.get("document", ""), "metadata": meta}

    def count_mitre_techniques(self) -> int:
        return self.fallback_store.count("mitre_attack")

    # ------------------------------------------------------------------
    # CRUD: Wazuh Rules
    # ------------------------------------------------------------------
    def add_wazuh_rule(
        self,
        rule_id: str,
        level: int,
        description: str,
        mitre_ids: Optional[Union[Sequence[str], str]] = None,
        remediation: str = "",
        *,
        persist: bool = True,
        defer_save: Optional[bool] = None,
        rebuild_dense: bool = True,
        protect_core: bool = False,
    ) -> None:
        rid = str(rule_id or "").strip()
        if not rid:
            return
        if protect_core and rid in CORE_PROTECTED_WAZUH_RULE_IDS and self.get_wazuh_rule(rid) is not None:
            return
        if isinstance(mitre_ids, str):
            mitre_list = [x.strip().upper() for x in mitre_ids.split(",") if x.strip()]
        else:
            mitre_list = [str(x).strip().upper() for x in (mitre_ids or []) if str(x).strip()]
        meta = {
            "rule_id": rid,
            "level": int(level),
            "description": str(description or "").strip(),
            "mitre_ids": mitre_list,
            "remediation": str(remediation or "").strip(),
        }
        doc = format_wazuh_document(meta)
        self.backend_manager.upsert_item(
            "wazuh_rules",
            rid,
            doc,
            meta,
            persist=persist,
            defer_save=defer_save,
            rebuild_dense=rebuild_dense,
        )

    def get_wazuh_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        rid = str(rule_id or "").strip()
        rec = self.fallback_store.get("wazuh_rules", rid)
        if not rec:
            return None
        meta = dict(rec.get("metadata") or {})
        return {**meta, "id": rec.get("id", rid), "document": rec.get("document", ""), "metadata": meta}

    def count_wazuh_rules(self) -> int:
        return self.fallback_store.count("wazuh_rules")

    # ------------------------------------------------------------------
    # CRUD: OTRF Knowledge Docs
    # ------------------------------------------------------------------
    def add_knowledge_doc(
        self,
        doc_id: Any,
        title: str = "",
        platform: Union[Sequence[str], str] = "Unknown",
        tags: Optional[Sequence[str]] = None,
        mitre_ids: Optional[Sequence[str]] = None,
        tactics: Optional[Sequence[str]] = None,
        description: str = "",
        adversary_commands: str = "",
        tools: Optional[Sequence[str]] = None,
        notebooks: Optional[Sequence[str]] = None,
        source_file: str = "",
        content_hash: str = "",
        *,
        persist: bool = True,
        defer_save: Optional[bool] = None,
        rebuild_dense: bool = True,
    ) -> None:
        if isinstance(doc_id, dict):
            meta = dict(doc_id)
            did = str(meta.get("doc_id") or meta.get("id") or "").strip()
            doc_text = str(meta.pop("document", "") or build_otrf_document_text(meta))
        else:
            did = str(doc_id or "").strip()
            if isinstance(platform, (list, tuple, set)):
                plat_list = [str(p).strip() for p in platform if str(p).strip()]
            else:
                plat_list = [p.strip() for p in str(platform or "").split(",") if p.strip()]
            plat_str = ", ".join(plat_list) if plat_list else "Unknown"
            meta = {
                "doc_id": did,
                "id": did,
                "title": str(title or did).strip(),
                "platform": plat_str,
                "platforms": plat_list or ["Unknown"],
                "tags": list(tags or []),
                "mitre_ids": [str(x).strip().upper() for x in (mitre_ids or []) if str(x).strip()],
                "tactics": list(tactics or []),
                "description": str(description or "").strip(),
                "adversary_commands": str(adversary_commands or "").strip(),
                "tools": list(tools or []),
                "notebooks": list(notebooks or []),
                "source_file": str(source_file or "").strip(),
                "content_hash": str(content_hash or "").strip(),
            }
            doc_text = build_otrf_document_text(meta)
        if not did:
            return
        self.backend_manager.upsert_item(
            "knowledge_docs",
            did,
            doc_text,
            meta,
            persist=persist,
            defer_save=defer_save,
            rebuild_dense=rebuild_dense,
        )

    def get_knowledge_doc(self, doc_id: str) -> Optional[Dict[str, Any]]:
        did = str(doc_id or "").strip()
        rec = self.fallback_store.get("knowledge_docs", did)
        if not rec:
            return None
        meta = dict(rec.get("metadata") or {})
        return {**meta, "id": rec.get("id", did), "document": rec.get("document", ""), "metadata": meta}

    def count_knowledge_docs(self) -> int:
        return self.fallback_store.count("knowledge_docs")

    # ------------------------------------------------------------------
    # CRUD & Sync: Threat Feed
    # ------------------------------------------------------------------
    def add_threat_feed_item(
        self,
        indicator: Optional[str] = None,
        ioc_type: str = "IP",
        threat_actor: str = "",
        severity: str = "HIGH",
        description: str = "",
        mitre_ids: Optional[Sequence[str]] = None,
        confidence: int = 90,
        source: str = "dynamic_cti_feed",
        *,
        item_id: Optional[str] = None,
        persist: bool = True,
        rebuild_dense: bool = True,
    ) -> str:
        val = str(indicator or item_id or "").strip()
        if not val:
            return ""
        feed_id = str(item_id or f"{ioc_type}:{val}").strip()
        mitre_list = [str(x).strip().upper() for x in (mitre_ids or []) if str(x).strip()]
        meta = {
            "id": feed_id,
            "indicator": val,
            "ioc_type": str(ioc_type or "IP").upper(),
            "threat_actor": str(threat_actor or "").strip(),
            "severity": str(severity or "HIGH").upper(),
            "description": str(description or "").strip(),
            "mitre_ids": mitre_list,
            "confidence": int(confidence),
            "source": str(source or "dynamic_cti_feed"),
        }
        doc = (
            f"Threat Indicator: {val} ({meta['ioc_type']})\n"
            f"Threat Actor: {meta['threat_actor']}\n"
            f"Severity: {meta['severity']} | Confidence: {meta['confidence']}\n"
            f"MITRE ATT&CK IDs: {', '.join(mitre_list)}\n"
            f"Source: {meta['source']}\n"
            f"Description: {meta['description']}"
        )
        self.backend_manager.upsert_item(
            "threat_feed", feed_id, doc, meta, persist=persist, rebuild_dense=rebuild_dense
        )
        return feed_id

    def get_threat_feed_item(self, item_id: str) -> Optional[Dict[str, Any]]:
        rec = self.fallback_store.get("threat_feed", str(item_id or "").strip())
        if not rec:
            return None
        meta = dict(rec.get("metadata") or {})
        return {**meta, "id": rec.get("id", item_id), "document": rec.get("document", ""), "metadata": meta}

    def count_threat_feed(self) -> int:
        return self.fallback_store.count("threat_feed")

    def update_dynamic_threat_feed(
        self,
        items: Optional[Any] = None,
        *,
        sync_to_threat_intel: bool = True,
        **single_kwargs: Any,
    ) -> int:
        """Ingest one or more CTI feed entries into `threat_feed` and optionally sync ThreatIntelTools."""
        entries: List[Dict[str, Any]] = []
        if isinstance(items, dict):
            entries.append(items)
        elif isinstance(items, (list, tuple)):
            entries.extend(x for x in items if isinstance(x, dict))
        if single_kwargs and not entries:
            entries.append(single_kwargs)

        added = 0
        for entry in entries:
            val = str(entry.get("indicator") or entry.get("value") or entry.get("ioc_value") or "").strip()
            if not val:
                continue
            ioc_type = str(entry.get("ioc_type") or entry.get("type") or "IP").upper()
            actor = str(entry.get("threat_actor") or entry.get("actor") or "Dynamic Threat Feed")
            score = int(entry.get("confidence") or entry.get("risk_score") or 90)
            self.add_threat_feed_item(
                indicator=val,
                ioc_type=ioc_type,
                threat_actor=actor,
                severity=str(entry.get("severity") or "HIGH"),
                description=str(entry.get("description") or entry.get("details") or ""),
                mitre_ids=entry.get("mitre_ids"),
                confidence=score,
                source=str(entry.get("source") or "dynamic_cti_feed"),
                persist=False,
                rebuild_dense=False,
            )
            if sync_to_threat_intel:
                self._sync_entry_to_threat_intel(val, ioc_type, actor, score, str(entry.get("category") or "Dynamic CTI"))
            added += 1

        if added > 0:
            self.fallback_store.flush()
            self.backend_manager.sync_dense_collection("threat_feed", force=True)
        return added

    @staticmethod
    def _sync_entry_to_threat_intel(
        indicator: str, ioc_type: str, threat_actor: str, score: int, category: str
    ) -> None:
        try:
            from src.modules.wazuh.threat_intel_client import ThreatIntelTools

            payload = {
                "reputation_score": int(score),
                "threat_actor": threat_actor,
                "categories": [category] if category else ["Dynamic CTI"],
                "country": "N/A",
                "isp": "Dynamic Feed",
                "tags": ["dynamic_cti"],
            }
            if ioc_type == "IP":
                ThreatIntelTools.KNOWN_MALICIOUS_IPS[indicator] = payload
            elif ioc_type == "DOMAIN":
                ThreatIntelTools.KNOWN_MALICIOUS_DOMAINS[indicator.lower()] = payload
            elif ioc_type == "URL":
                ThreatIntelTools.KNOWN_MALICIOUS_URLS[indicator] = payload
            elif ioc_type == "HASH":
                ThreatIntelTools.KNOWN_MALICIOUS_HASHES[indicator.lower()] = payload
        except Exception as exc:
            logger.debug("Optional ThreatIntelTools sync skipped: %s", exc)

    # ------------------------------------------------------------------
    # Seeding & OTRF YAML Directory Sync
    # ------------------------------------------------------------------
    def _ensure_expanded_seed(self) -> None:
        missing_mitre: List[Tuple[str, str, Dict[str, Any]]] = []
        for tech in MITRE_SEED_CATALOG:
            tid = tech["technique_id"]
            if not self.fallback_store.get("mitre_attack", tid):
                meta = dict(tech)
                missing_mitre.append((tid, format_mitre_document(meta), meta))

        missing_wazuh: List[Tuple[str, str, Dict[str, Any]]] = []
        for rule in WAZUH_SEED_CATALOG:
            rid = rule["rule_id"]
            if not self.fallback_store.get("wazuh_rules", rid):
                meta = dict(rule)
                missing_wazuh.append((rid, format_wazuh_document(meta), meta))

        if missing_mitre:
            self.backend_manager.upsert_batch("mitre_attack", missing_mitre, persist=True, rebuild_dense=True)
        if missing_wazuh:
            self.backend_manager.upsert_batch("wazuh_rules", missing_wazuh, persist=True, rebuild_dense=True)

    def seed_expanded_knowledge(self, force_overwrite: bool = False) -> Dict[str, int]:
        """Populate canonical MITRE (23) and Wazuh (19) seeds and rebuild dense indices."""
        mitre_items: List[Tuple[str, str, Dict[str, Any]]] = []
        for tech in MITRE_SEED_CATALOG:
            tid = tech["technique_id"]
            if force_overwrite or not self.fallback_store.get("mitre_attack", tid):
                meta = dict(tech)
                mitre_items.append((tid, format_mitre_document(meta), meta))

        wazuh_items: List[Tuple[str, str, Dict[str, Any]]] = []
        for rule in WAZUH_SEED_CATALOG:
            rid = rule["rule_id"]
            if force_overwrite or not self.fallback_store.get("wazuh_rules", rid):
                meta = dict(rule)
                wazuh_items.append((rid, format_wazuh_document(meta), meta))

        if mitre_items:
            self.backend_manager.upsert_batch("mitre_attack", mitre_items, persist=True, rebuild_dense=True)
        if wazuh_items:
            self.backend_manager.upsert_batch("wazuh_rules", wazuh_items, persist=True, rebuild_dense=True)
        return {"mitre_seeded": len(mitre_items), "wazuh_seeded": len(wazuh_items)}

    def sync_knowledge_docs(
        self, docs_dir: Optional[str] = None, force_resync: bool = False
    ) -> Dict[str, Any]:
        """Ingest OTRF YAML files into `knowledge_docs` and enrich missing MITRE entries safely."""
        target_dir = docs_dir or str(get_project_root() / "data" / "knowledge_docs")
        if not os.path.isdir(target_dir):
            return {"docs_synced": 0, "mitre_enriched": 0, "skipped": 0, "docs_dir": target_dir}

        yaml_files = sorted(glob.glob(os.path.join(target_dir, "*.y*ml")))
        doc_batch: List[Tuple[str, str, Dict[str, Any]]] = []
        mitre_batch: List[Tuple[str, str, Dict[str, Any]]] = []
        skipped = 0

        for fpath in yaml_files:
            try:
                with open(fpath, "r", encoding="utf-8-sig") as f:
                    raw_text = f.read()
            except OSError:
                continue

            parsed = parse_otrf_knowledge_doc(raw_text, filename=os.path.basename(fpath))
            if not parsed:
                continue

            did = parsed["doc_id"]
            existing = self.fallback_store.get("knowledge_docs", did)
            existing_plat = str((existing or {}).get("platform") or "").strip()
            needs_plat_repair = existing is not None and existing_plat in ("", "Unknown") and parsed.get("platform") not in ("", "Unknown", None)
            if existing and not force_resync and not needs_plat_repair:
                skipped += 1
            else:
                doc_text = parsed.pop("document", "") or build_otrf_document_text(parsed)
                if not parsed.get("content_hash"):
                    parsed["content_hash"] = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:16] if force_resync else ""
                doc_batch.append((did, doc_text, parsed))

            # Enrich unseeded MITRE IDs from OTRF YAML without touching CORE_PROTECTED_MITRE_IDS or rich seeds
            for tid in parsed.get("mitre_ids") or []:
                norm_tid = str(tid or "").strip().upper()
                if not norm_tid or norm_tid in CORE_PROTECTED_MITRE_IDS:
                    continue
                if self.fallback_store.get("mitre_attack", norm_tid):
                    continue
                if any(item[0] == norm_tid for item in mitre_batch):
                    continue
                title = parsed.get("title") or norm_tid
                tactics_str = ", ".join(parsed.get("tactics") or []) or "Execution"
                desc = parsed.get("description") or title
                meta = {
                    "technique_id": norm_tid,
                    "name": f"{title} ({did})",
                    "tactic": tactics_str,
                    "description": desc,
                    "mitigations": (
                        f"Apply least-privilege access controls, audit security telemetry and enforce "
                        f"endpoint/cloud hardening for {norm_tid} ({title})."
                    ),
                    "detection": f"Monitor OTRF Security Dataset indicators ({did}) and SIEM telemetry for {title}.",
                }
                mitre_batch.append((norm_tid, format_mitre_document(meta), meta))

        if doc_batch:
            self.backend_manager.upsert_batch("knowledge_docs", doc_batch, persist=True, rebuild_dense=True)
        if mitre_batch:
            self.backend_manager.upsert_batch("mitre_attack", mitre_batch, persist=True, rebuild_dense=True)

        return {
            "docs_synced": len(doc_batch),
            "mitre_enriched": len(mitre_batch),
            "skipped": skipped,
            "docs_dir": target_dir,
        }

    # ------------------------------------------------------------------
    # Retrieval Facade
    # ------------------------------------------------------------------
    def query_lexical_only(
        self,
        collection_name: str,
        query_text: str,
        n_results: int = 5,
        mode: str = "bm25",
    ) -> List[Dict[str, Any]]:
        return self.retriever.query_lexical_only(collection_name, query_text, n_results=n_results, mode=mode)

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
        return self.retriever.dispatch_collection_query(
            target, query_text, n_results=n_results, search_mode=search_mode, mode=mode
        )

    def query_mitre_technique(
        self, query_text: str, n_results: int = 5, search_mode: str = "hybrid_rrf", mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        return self.query_collection("mitre_attack", query_text, n_results=n_results, search_mode=search_mode, mode=mode)

    query_mitre = query_mitre_technique

    def query_wazuh_rule(
        self, query_text: str, n_results: int = 5, search_mode: str = "hybrid_rrf", mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        return self.query_collection("wazuh_rules", query_text, n_results=n_results, search_mode=search_mode, mode=mode)

    query_wazuh_rules = query_wazuh_rule

    def query_knowledge_docs(
        self,
        query_text: str,
        n_results: int = 5,
        platform: Optional[str] = None,
        search_mode: str = "hybrid_rrf",
        mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        fetch_k = max(n_results * 3 if platform else n_results, n_results)
        results = self.query_collection(
            "knowledge_docs", query_text, n_results=fetch_k, search_mode=search_mode, mode=mode
        )
        if platform:
            plat_low = str(platform).strip().lower()
            filtered = [
                r
                for r in results
                if plat_low in str(r.get("platform", "")).lower()
                or any(plat_low == str(p).lower() for p in (r.get("platforms") or []))
            ]
            return filtered[: max(1, int(n_results))]
        return results[: max(1, int(n_results))]

    def query_threat_feed(
        self, query_text: str, n_results: int = 5, search_mode: str = "hybrid_rrf", mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        return self.query_collection("threat_feed", query_text, n_results=n_results, search_mode=search_mode, mode=mode)

    def retrieve_incident_knowledge(
        self,
        query_text: str = "",
        mitre_ids: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        keywords: Optional[Sequence[str]] = None,
        n_results: int = 3,
        include_knowledge_docs: bool = True,
    ) -> Dict[str, Any]:
        return self.retriever.retrieve_incident_knowledge(
            query_text=query_text,
            mitre_ids=mitre_ids,
            rule_ids=rule_ids,
            keywords=keywords,
            n_results=n_results,
            include_knowledge_docs=include_knowledge_docs,
        )


RAGKnowledgeBaseTool = RAGKnowledgeBaseService

__all__ = [
    "RAGKnowledgeBaseService",
    "RAGKnowledgeBaseTool",
    "format_mitre_document",
    "format_wazuh_document",
]
