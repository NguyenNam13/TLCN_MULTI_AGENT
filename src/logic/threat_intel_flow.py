# -*- coding: utf-8 -*-
"""
src/logic/threat_intel_flow.py
Tier 1 Threat Intelligence Agent flow preserving `ThreatIntelAgent` API over `src.modules.threat_intel`.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from src.lib.prompts import THREAT_INTEL_AGENT_SYSTEM_PROMPT, get_pi_system_prompt
from src.lib.schemas import IncidentStatus, IoCItem, ParsedEvent, ThreatIntelEnrichment
from src.lib.state import IncidentState
from src.modules.threat_intel import (
    analyze_cti_with_llm,
    build_cti_enrichment_summary,
    compute_threat_score,
    extract_iocs,
    format_cti_transition_message,
    is_private_ip,
    lookup_iocs_parallel,
    map_deterministic_and_rag_mitre,
    match_behavioral_mitre_ids,
    resolve_threat_intel_tools,
)


class ThreatIntelAgent:
    """Enriches incident IoCs and behavioral signals with CTI feeds, RAG MITRE lookup, and LLM synthesis."""

    pi_agent_id: str = "03_threat_intel"

    def __init__(
        self,
        tools: Optional[Any] = None,
        llm_provider: Optional[Any] = None,
        enable_llm: bool = False,
        enable_rag: bool = True,
        enable_rag_matching: Optional[bool] = None,
        rag_kb: Optional[Any] = None,
        enable_security_guard: bool = True,
        max_workers: int = 4,
        rag_mitre_threshold: float = 0.28,
        system_prompt: Optional[str] = None,
        llm_enabled: Optional[bool] = None,
        use_pi_prompt: bool = False,
    ):
        self.pi_agent_id = self.__class__.pi_agent_id
        self.tools = resolve_threat_intel_tools(tools)
        self.llm_provider = llm_provider
        self.enable_llm = bool(enable_llm) if llm_enabled is None else bool(llm_enabled)
        effective_rag = bool(enable_rag) if enable_rag_matching is None else (bool(enable_rag) and bool(enable_rag_matching))
        self.enable_rag = effective_rag
        self.enable_rag_matching = effective_rag
        self._rag_kb = rag_kb
        self.pi_rag_service: Optional[Any] = None
        self.enable_security_guard = bool(enable_security_guard)
        self.max_workers = int(max_workers)
        self.rag_mitre_threshold = float(rag_mitre_threshold)
        self.use_pi_prompt = bool(use_pi_prompt)
        self.pi_system_prompt = get_pi_system_prompt(self.pi_agent_id)
        if system_prompt is not None:
            self.system_prompt = system_prompt
        elif self.use_pi_prompt:
            self.system_prompt = self.pi_system_prompt
        else:
            self.system_prompt = THREAT_INTEL_AGENT_SYSTEM_PROMPT

    def get_pi_spec(self) -> Optional[Any]:
        """Load this agent's `.pi/agents/03_threat_intel` specification with graceful fallback."""
        try:
            from src.modules.pi.pi_loader import load_pi_registry

            return load_pi_registry().get_agent(self.pi_agent_id)
        except Exception:
            return None

    def get_effective_system_prompt(self) -> str:
        """Return PI-composed prompt when `use_pi_prompt=True`, else `self.system_prompt`."""
        return self.pi_system_prompt if self.use_pi_prompt else self.system_prompt

    def run_pi_skill(
        self,
        context_or_state: Any = None,
        *,
        skill_name: Optional[str] = None,
        **extra_context: Any,
    ) -> Dict[str, Any]:
        """Execute this agent's `.pi/agents/03_threat_intel/skills/*.py` skill."""
        ctx: Dict[str, Any] = dict(context_or_state) if isinstance(context_or_state, dict) else (
            {"state": context_or_state} if context_or_state is not None else {}
        )
        ctx.setdefault("agent", self)
        ctx.setdefault("llm_provider", self.llm_provider)
        ctx.setdefault("system_prompt", self.pi_system_prompt)
        ctx.setdefault("rag_service", self.pi_rag_service or self._rag_kb)
        if extra_context:
            ctx.update(extra_context)
        try:
            from src.modules.pi.skill_executor import SkillExecutor

            return SkillExecutor().execute_skill(self.pi_agent_id, skill_name=skill_name, context=ctx)
        except Exception as exc:
            return {
                "status": "error",
                "agent_id": self.pi_agent_id,
                "skill": skill_name or "unknown",
                "state": ctx.get("state"),
                "data": {"error": str(exc)},
                "findings": [f"PI skill execution error ({self.pi_agent_id}): {exc}"],
                "rag_citations": [],
            }

    @property
    def llm_enabled(self) -> bool:
        return self.enable_llm

    @llm_enabled.setter
    def llm_enabled(self, value: bool) -> None:
        self.enable_llm = bool(value)

    @property
    def rag_kb(self) -> Optional[Any]:
        return self._rag_kb

    @rag_kb.setter
    def rag_kb(self, value: Optional[Any]) -> None:
        self._rag_kb = value

    def set_llm_provider(self, provider: Any) -> None:
        """Attach or replace the LLM provider used for CTI interpretation."""
        self.llm_provider = provider

    def _get_rag_kb(self) -> Optional[Any]:
        """Lazily initialize the MITRE RAG knowledge base on first retrieval."""
        if not self.enable_rag:
            return None
        if self._rag_kb is None:
            try:
                from src.logic.rag_flow import RAGKnowledgeBaseTool

                self._rag_kb = RAGKnowledgeBaseTool()
            except Exception:
                self._rag_kb = None
        return self._rag_kb

    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """Return True if `ip` belongs to private, loopback, or reserved ranges."""
        return is_private_ip(ip)

    def extract_iocs(self, events: List[ParsedEvent]) -> Dict[str, List[str]]:
        """Extract categorized IoCs (`ips`, `domains`, `urls`, `hashes`) from events."""
        return extract_iocs(events, tools=self.tools)

    def lookup_iocs_parallel(self, iocs: Dict[str, List[str]]) -> List[IoCItem]:
        """Query threat intelligence feeds and RAG threat feeds concurrently."""
        return lookup_iocs_parallel(
            iocs,
            tools=self.tools,
            max_workers=self.max_workers,
            enable_rag=self.enable_rag,
            rag_kb_getter=self._get_rag_kb,
        )

    @staticmethod
    def compute_threat_score(ioc_items: List[IoCItem]) -> Tuple[int, bool]:
        """Compute composite `[0, 100]` threat score and malicious verdict from IoC items."""
        return compute_threat_score(ioc_items)

    @staticmethod
    def _match_behavioral_mitre_ids(evt: ParsedEvent) -> Set[str]:
        return match_behavioral_mitre_ids(evt)

    def _analyze_cti_with_llm(
        self,
        events: List[ParsedEvent],
        ioc_items: List[IoCItem],
        deterministic_mitre: List[str],
        behavior_query: str,
        rag_mitre_context: List[Dict[str, Any]],
        incident_state: Optional[IncidentState] = None,
    ) -> Tuple[Optional[Any], bool, List[Dict[str, str]]]:
        return analyze_cti_with_llm(
            events,
            ioc_items,
            deterministic_mitre,
            behavior_query,
            rag_mitre_context,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm,
            system_prompt=self.system_prompt,
            enable_security_guard=self.enable_security_guard,
            incident_state=incident_state,
        )

    def _refine_mitre_with_llm(
        self,
        behavior_query: str,
        existing_techniques: Optional[List[str]] = None,
        rag_mitre_context: Optional[List[Dict[str, Any]]] = None,
        events: Optional[List[ParsedEvent]] = None,
        ioc_items: Optional[List[IoCItem]] = None,
        incident_state: Optional[IncidentState] = None,
    ) -> List[str]:
        analysis, used_llm, _ = self._analyze_cti_with_llm(
            events or [],
            ioc_items or [],
            existing_techniques or [],
            behavior_query,
            rag_mitre_context or [],
            incident_state=incident_state,
        )
        if not used_llm or analysis is None:
            return []
        return list(getattr(analysis, "mitre_techniques", []) or [])

    def _extract_mitre_with_rag(
        self,
        events: List[ParsedEvent],
        ioc_items: Optional[List[IoCItem]] = None,
    ) -> Dict[str, Any]:
        return map_deterministic_and_rag_mitre(
            events,
            ioc_items or [],
            tools=self.tools,
            rag_kb_getter=self._get_rag_kb,
            enable_rag=self.enable_rag,
            rag_mitre_threshold=self.rag_mitre_threshold,
            enable_security_guard=self.enable_security_guard,
        )

    def extract_mitre_techniques(
        self,
        events: List[ParsedEvent],
        ioc_items: Optional[List[IoCItem]] = None,
    ) -> List[str]:
        """Extract sorted MITRE ATT&CK technique IDs from rules, behavior, IoCs, and RAG."""
        mapped = self._extract_mitre_with_rag(events, ioc_items=ioc_items)
        return sorted(mapped.get("techniques") or [])

    def _enrich_events_with_meta(
        self,
        events: List[ParsedEvent],
        incident_state: Optional[IncidentState] = None,
    ) -> Tuple[ThreatIntelEnrichment, Dict[str, Any]]:
        """Execute enrichment pipeline and collect transition telemetry metadata."""
        raw_iocs = self.extract_iocs(events)
        ioc_items = self.lookup_iocs_parallel(raw_iocs)
        threat_score, is_incident_malicious = self.compute_threat_score(ioc_items)

        mapped = self._extract_mitre_with_rag(events, ioc_items=ioc_items)
        techniques: Set[str] = set(mapped.get("techniques") or [])
        rag_mitre_context: List[Dict[str, Any]] = list(mapped.get("rag_mitre_context") or [])
        raw_behavior_query: str = str(mapped.get("raw_behavior_query") or mapped.get("behavior_query") or "")
        behavior_parts: List[str] = list(mapped.get("behavior_parts") or [])
        has_explicit_siem_mitre: bool = bool(mapped.get("has_explicit_siem_mitre", False))
        rag_techniques_added: int = int(mapped.get("rag_techniques_added", 0) or 0)

        threat_actors: List[str] = sorted(
            {
                str(ioc.threat_actor).strip()
                for ioc in ioc_items
                if ioc.is_malicious and ioc.threat_actor and str(ioc.threat_actor).strip()
            }
        )

        prov_mode = str(getattr(self.llm_provider, "provider_mode", "") or "").lower()
        should_run_llm = (
            self.enable_llm
            and self.llm_provider is not None
            and prov_mode != "deterministic"
            and bool(behavior_parts)
            and (not techniques or (not has_explicit_siem_mitre and len(techniques) < 2))
        )

        llm_assessment: Optional[str] = None
        llm_cti_executed = False
        security_flags: List[Dict[str, str]] = []
        if should_run_llm:
            analysis, used_llm, security_flags = self._analyze_cti_with_llm(
                events,
                ioc_items,
                sorted(techniques),
                raw_behavior_query,
                rag_mitre_context,
                incident_state=incident_state,
            )
            if used_llm and analysis is not None:
                llm_cti_executed = True
                llm_assessment = getattr(analysis, "threat_assessment_summary", None) or None
                for tid in getattr(analysis, "mitre_techniques", []) or []:
                    tid_clean = str(tid).strip().upper()
                    if tid_clean.startswith("T"):
                        techniques.add(tid_clean)

        sorted_mitre = sorted(techniques)
        malicious_count = sum(1 for item in ioc_items if item.is_malicious)
        triage_is_incident = (
            bool(incident_state.triage_result.is_incident)
            if incident_state is not None and incident_state.triage_result is not None
            else False
        )
        effective_malicious = is_incident_malicious or triage_is_incident

        summary = build_cti_enrichment_summary(
            is_incident_malicious=effective_malicious,
            malicious_count=malicious_count,
            total_iocs=len(ioc_items),
            threat_score=threat_score,
            threat_actors=threat_actors,
            mitre_count=len(sorted_mitre),
            llm_assessment=llm_assessment,
        )

        enrichment = ThreatIntelEnrichment(
            extracted_iocs=ioc_items,
            indicators=ioc_items,
            related_threat_actors=threat_actors,
            mitre_techniques=sorted_mitre,
            enrichment_summary=summary,
            rag_mitre_context=rag_mitre_context,
        )
        rag_backend = getattr(self._rag_kb, "backend", None) if self.enable_rag else "disabled"
        meta = {
            "total_iocs": len(ioc_items),
            "malicious_iocs": malicious_count,
            "is_malicious": effective_malicious,
            "mitre_count": len(sorted_mitre),
            "threat_score": threat_score,
            "threat_actors": list(threat_actors),
            "rag_techniques_added": rag_techniques_added,
            "rag_backend": rag_backend,
            "llm_cti_executed": llm_cti_executed,
            "security_guard_flags": security_flags,
        }
        return enrichment, meta

    def enrich_events(
        self,
        events: List[ParsedEvent],
        incident_state: Optional[IncidentState] = None,
    ) -> ThreatIntelEnrichment:
        """Run full IoC extraction, parallel CTI lookup, MITRE mapping, and optional LLM refinement."""
        enrichment, _ = self._enrich_events_with_meta(events, incident_state=incident_state)
        return enrichment

    def enrich_state(self, state: IncidentState) -> IncidentState:
        """Enrich `state` with `ThreatIntelEnrichment` and record workflow transition."""
        events = state.parsed_events or []
        enrichment, meta = self._enrich_events_with_meta(events, incident_state=state)
        state.threat_intel = enrichment
        state.updated_at = datetime.now(timezone.utc)

        if state.status not in (IncidentStatus.CLOSED_FALSE_POSITIVE, IncidentStatus.AWAITING_APPROVAL):
            state.status = IncidentStatus.INVESTIGATING

        state.record_transition(
            node="ThreatIntelAgent",
            to_status=state.status,
            message=format_cti_transition_message(
                meta["total_iocs"],
                meta["malicious_iocs"],
                meta["threat_score"],
            ),
            metadata=meta,
        )
        return state

    def process_state(self, state: IncidentState) -> IncidentState:
        """Pipeline alias for `enrich_state(state)`."""
        return self.enrich_state(state)

    def process(self, state: IncidentState) -> IncidentState:
        """Agent interface alias for `enrich_state(state)`."""
        return self.enrich_state(state)


__all__ = ["ThreatIntelAgent"]
