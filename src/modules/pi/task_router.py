# -*- coding: utf-8 -*-
"""
src/modules/pi/task_router.py
PITaskRouter loading `.pi/routing.yaml` and `.pi/AGENT.md` for Passive & Active delegation.
"""

from __future__ import annotations

import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from src.lib.schemas import IncidentStatus
from src.lib.state import IncidentState
from src.modules.pi.pi_loader import AGENT_ORDER, PILoader, PIRegistry


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text or "")
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d").replace("Đ", "D")


_DEFAULT_STAGE_MAP: Dict[str, str] = {
    "ingestion": "01_ingestion",
    "ingest": "01_ingestion",
    "01_ingestion": "01_ingestion",
    "triage": "02_triage",
    "detection": "02_triage",
    "02_triage": "02_triage",
    "enrichment": "03_threat_intel",
    "threat_intel": "03_threat_intel",
    "cti": "03_threat_intel",
    "03_threat_intel": "03_threat_intel",
    "rca": "04_rca",
    "correlation": "04_rca",
    "root_cause": "04_rca",
    "04_rca": "04_rca",
    "response": "05_response",
    "containment": "05_response",
    "soar": "05_response",
    "05_response": "05_response",
    "reporting": "06_reporting",
    "report": "06_reporting",
    "06_reporting": "06_reporting",
}


class PITaskRouter:
    """Routes pipeline stages and bilingual Active-Mode analyst requests to PI sub-agents."""

    def __init__(self, pi_root: Optional[Union[str, Path]] = None):
        self._loader = PILoader(pi_root=pi_root)
        self.registry: PIRegistry = self._loader.load_registry()

    def reload(self) -> None:
        self.registry = self._loader.load_registry(force_reload=True)

    @property
    def routing_config(self) -> Dict[str, Any]:
        return self.registry.routing or {}

    def route_stage(self, stage_name: str) -> Dict[str, Any]:
        """Resolve a pipeline stage or alias to its configured PI sub-agent spec."""
        raw = str(stage_name or "").strip().lower()
        agent_id = _DEFAULT_STAGE_MAP.get(raw)
        spec = self.registry.get_agent(agent_id or raw)
        if spec is None and agent_id is None:
            for entry in self.routing_config.get("agents") or []:
                if not isinstance(entry, dict):
                    continue
                aliases = [str(a).lower() for a in (entry.get("aliases") or [])]
                if raw in aliases or raw == str(entry.get("stage", "")).lower():
                    spec = self.registry.get_agent(str(entry.get("agent_id") or ""))
                    break

        if spec is None:
            raise ValueError(f"Unknown PI stage or agent: '{stage_name}'")

        meta = dict(spec.routing_meta)
        return {
            "agent_id": spec.agent_id,
            "short_name": spec.short_name,
            "stage": spec.stage,
            "folder": str(spec.folder),
            "primary_skill": str(meta.get("primary_skill") or next(iter(spec.skill_scripts.keys()), "")),
            "rag_collection": str(meta.get("rag_collection") or spec.rag_config.get("collection_name") or f"pi_{spec.short_name}"),
            "shared_collections": list(meta.get("shared_collections") or spec.rag_config.get("shared_collections") or []),
            "role": str(meta.get("role") or ""),
        }

    def route_user_request(
        self,
        user_request: str,
        state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        """Classify a Vietnamese/English user request and select sub-agents for Pass-2 analysis."""
        req_raw = str(user_request or "").strip()
        req_low = req_raw.lower()
        req_ascii = _strip_accents(req_low)

        rules = list(self.routing_config.get("active_intent_rules") or [])
        scored_matches: List[tuple[int, Dict[str, Any], List[str]]] = []

        for rule in rules:
            if not isinstance(rule, dict):
                continue
            keywords = list(rule.get("keywords_vi") or []) + list(rule.get("keywords_en") or [])
            hits: List[str] = []
            for kw in keywords:
                kw_low = str(kw or "").strip().lower()
                if not kw_low:
                    continue
                kw_ascii = _strip_accents(kw_low)
                if kw_low in req_low or kw_ascii in req_ascii:
                    hits.append(kw_low)
            if hits:
                # Longer phrases and more keyword hits score higher
                score = len(hits) * 10 + max(len(h) for h in hits)
                scored_matches.append((score, rule, hits))

        scored_matches.sort(key=lambda item: item[0], reverse=True)

        delegated_agents: List[str] = []
        matched_rules: List[Dict[str, Any]] = []
        requires_clean_logs = True

        if scored_matches:
            top_rule = scored_matches[0][1]
            primary_intent = str(top_rule.get("intent") or "full_investigation")
            requires_clean_logs = bool(top_rule.get("requires_clean_logs", True))
            for _, rule, hits in scored_matches:
                matched_rules.append({"intent": rule.get("intent"), "keywords": hits})
                for aid in rule.get("agents") or []:
                    if aid not in delegated_agents:
                        delegated_agents.append(aid)
        else:
            primary_intent = "fallback_investigation"
            fallback = list(self.routing_config.get("fallback_sequence") or ["02_triage", "03_threat_intel", "04_rca", "06_reporting"])
            delegated_agents = [str(a) for a in fallback]

        # Ensure 06_reporting runs at the end when correlation/report synthesis is needed and not already queued
        if "06_reporting" not in delegated_agents and any(
            aid in delegated_agents for aid in ("03_threat_intel", "04_rca", "05_response")
        ):
            delegated_agents.append("06_reporting")

        # Keep canonical pipeline ordering for Pass-2 execution
        order_index = {aid: idx for idx, aid in enumerate(AGENT_ORDER)}
        delegated_agents.sort(key=lambda aid: order_index.get(aid, 99))

        if state is not None and state.status == IncidentStatus.CLOSED_FALSE_POSITIVE and primary_intent == "response":
            # Still allow 02_triage reassessment before response if previously closed as FP
            if "02_triage" not in delegated_agents:
                delegated_agents.insert(0, "02_triage")

        skills = [self.route_stage(aid)["primary_skill"] for aid in delegated_agents]
        primary_agent = delegated_agents[0] if delegated_agents else "04_rca"

        return {
            "intent": primary_intent,
            "matched_rules": matched_rules,
            "delegated_agents": delegated_agents,
            "primary_agent": primary_agent,
            "skills": skills,
            "requires_clean_logs": requires_clean_logs,
            "pass_number": 2,
            "rationale": (
                f"Matched intent '{primary_intent}' -> delegated {delegated_agents}"
                if matched_rules
                else f"No exact keyword match; using fallback sequence {delegated_agents}"
            ),
        }

    def plan_delegation(
        self,
        state: Optional[IncidentState],
        mode: str = "passive",
        user_request: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Plan passive or active sub-agent delegation for `state`."""
        mode_norm = str(mode or "passive").strip().lower()
        if mode_norm == "active":
            plan = self.route_user_request(user_request or "", state=state)
            plan["mode"] = "active"
            plan["has_state"] = state is not None
            plan["has_clean_events"] = bool(state and state.parsed_events)
            return plan

        passive_cfg = self.routing_config.get("passive_pipeline") or {}
        ordered = list(passive_cfg.get("order") or AGENT_ORDER)

        if state is None or not state.parsed_events:
            next_agents = ["01_ingestion"]
            branch = "ingest"
        elif state.triage_result is None:
            next_agents = ["02_triage", "03_threat_intel", "04_rca", "05_response", "06_reporting"]
            branch = "triage_pending"
        elif not state.triage_result.is_incident:
            next_agents = []
            branch = "false_positive"
        else:
            next_agents = ["03_threat_intel", "04_rca", "05_response", "06_reporting"]
            branch = "incident"

        return {
            "mode": "passive",
            "pass_number": 1,
            "branch": branch,
            "pipeline_order": ordered,
            "delegated_agents": next_agents,
            "skills": [self.route_stage(aid)["primary_skill"] for aid in next_agents],
        }


__all__ = ["PITaskRouter"]
