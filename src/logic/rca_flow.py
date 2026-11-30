# -*- coding: utf-8 -*-
"""
src/logic/rca_flow.py
Tier 1 Root Cause Analysis Agent flow preserving `RCAAgent` API over `src.modules.rca`.
"""

from typing import Any, Dict, List, Optional

from src.lib.mitre_catalog import MITRE_TACTIC_ORDER
from src.lib.prompts import RCA_AGENT_SYSTEM_PROMPT, get_pi_system_prompt
from src.lib.schemas import ProcessNode, ParsedEvent, RootCauseAnalysis, ThreatIntelEnrichment
from src.lib.state import IncidentState
from src.modules.rca import (
    BENIGN_SYSTEM_PARENTS,
    BROWSER_AND_VIEWER_APPS,
    LOLBINS,
    OFFICE_APPLICATIONS,
    WEB_SERVER_APPS,
    analyze_rca_events,
    analyze_rca_state,
    build_attack_timeline,
    build_process_tree,
    correlate_rca_with_threat_intel,
    generate_llm_root_cause_narrative,
    generate_root_cause_summary,
    identify_initial_access_vector,
    infer_mitre_tactics,
)


class RCAAgent:
    """Reconstructs process trees, initial access vectors, MITRE tactics, and root cause narratives."""

    pi_agent_id: str = "04_rca"

    def __init__(
        self,
        llm_provider: Optional[Any] = None,
        enable_llm: bool = True,
        enable_rag: bool = True,
        rag_kb: Optional[Any] = None,
        enable_security_guard: bool = True,
        system_prompt: Optional[str] = None,
        llm_enabled: Optional[bool] = None,
        use_pi_prompt: bool = False,
    ):
        self.pi_agent_id = self.__class__.pi_agent_id
        self.llm_provider = llm_provider
        self.enable_llm = bool(enable_llm) if llm_enabled is None else bool(llm_enabled)
        self.enable_rag = bool(enable_rag)
        self._rag_kb = rag_kb
        self.pi_rag_service: Optional[Any] = None
        self.enable_security_guard = bool(enable_security_guard)
        self.use_pi_prompt = bool(use_pi_prompt)
        self.pi_system_prompt = get_pi_system_prompt(self.pi_agent_id)
        if system_prompt is not None:
            self.system_prompt = system_prompt
        elif self.use_pi_prompt:
            self.system_prompt = self.pi_system_prompt
        else:
            self.system_prompt = RCA_AGENT_SYSTEM_PROMPT

    def get_pi_spec(self) -> Optional[Any]:
        """Load this agent's `.pi/agents/04_rca` specification with graceful fallback."""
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
        """Execute this agent's `.pi/agents/04_rca/skills/*.py` skill."""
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
        """Attach or replace the LLM provider used for root cause narrative synthesis."""
        self.llm_provider = provider

    def attach_llm_provider(self, provider: Any) -> None:
        """Backward-compatible alias for `set_llm_provider(provider)`."""
        self.set_llm_provider(provider)

    def _get_rag_kb(self) -> Optional[Any]:
        if not self.enable_rag:
            return None
        if self._rag_kb is None:
            try:
                from src.logic.rag_flow import RAGKnowledgeBaseTool

                self._rag_kb = RAGKnowledgeBaseTool()
            except Exception:
                self._rag_kb = None
        return self._rag_kb

    def _build_process_tree(self, events: List[ParsedEvent]) -> List[ProcessNode]:
        return build_process_tree(events)

    def _identify_initial_access_vector(
        self,
        events: List[ParsedEvent],
        process_tree: List[ProcessNode],
    ) -> str:
        return identify_initial_access_vector(events, process_tree)

    def _build_attack_timeline(self, events: List[ParsedEvent]) -> List[str]:
        return build_attack_timeline(events)

    def _infer_mitre_tactics(
        self,
        events: List[ParsedEvent],
        initial_vector: str,
        threat_intel: Optional[ThreatIntelEnrichment] = None,
    ) -> List[str]:
        return infer_mitre_tactics(
            events,
            initial_vector,
            threat_intel=threat_intel,
            rag_kb=self._get_rag_kb(),
            enable_rag=self.enable_rag,
        )

    def _generate_root_cause_summary(
        self,
        initial_vector: str,
        patient_zero: Optional[ProcessNode],
        process_tree: List[ProcessNode],
        tactics: List[str],
        timeline: List[str],
        threat_intel: Optional[ThreatIntelEnrichment] = None,
    ) -> str:
        return generate_root_cause_summary(
            initial_vector,
            patient_zero,
            process_tree,
            tactics,
            timeline,
            threat_intel=threat_intel,
        )

    def _generate_llm_root_cause_narrative(
        self,
        state: IncidentState,
        process_tree: List[ProcessNode],
        initial_vector: str,
    ) -> Optional[str]:
        return generate_llm_root_cause_narrative(
            state,
            process_tree,
            initial_vector,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm,
            system_prompt=self.system_prompt,
            rag_kb=self._get_rag_kb(),
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
        )

    def analyze_events(
        self,
        events: List[ParsedEvent],
        threat_intel: Optional[ThreatIntelEnrichment] = None,
    ) -> RootCauseAnalysis:
        """Perform deterministic process-tree, initial-vector, and tactic RCA over events."""
        return analyze_rca_events(
            events,
            threat_intel=threat_intel,
            rag_kb=self._get_rag_kb(),
            enable_rag=self.enable_rag,
        )

    def analyze_state(self, state: IncidentState, run_llm: bool = True) -> IncidentState:
        """Analyze `state` to populate `state.rca_result` and optionally synthesize LLM RCA."""
        updated_state, _ = analyze_rca_state(
            state,
            run_llm=run_llm,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm,
            system_prompt=self.system_prompt,
            rag_kb=self._get_rag_kb(),
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
        )
        return updated_state

    def correlate_with_threat_intel(
        self,
        state: IncidentState,
        run_llm: bool = True,
    ) -> IncidentState:
        """Reconcile existing RCA findings with Threat Intel enrichment on `state`."""
        updated_state, _ = correlate_rca_with_threat_intel(
            state,
            run_llm=run_llm,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm,
            system_prompt=self.system_prompt,
            rag_kb=self._get_rag_kb(),
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
        )
        return updated_state

    def evaluate(self, state: IncidentState, run_llm: bool = True) -> IncidentState:
        """Evaluation alias for `analyze_state(state, run_llm=run_llm)`."""
        return self.analyze_state(state, run_llm=run_llm)

    def process_state(self, state: IncidentState, run_llm: bool = True) -> IncidentState:
        """Pipeline alias for `analyze_state(state, run_llm=run_llm)`."""
        return self.analyze_state(state, run_llm=run_llm)


__all__ = [
    "OFFICE_APPLICATIONS",
    "BROWSER_AND_VIEWER_APPS",
    "WEB_SERVER_APPS",
    "BENIGN_SYSTEM_PARENTS",
    "MITRE_TACTIC_ORDER",
    "LOLBINS",
    "RCAAgent",
]
