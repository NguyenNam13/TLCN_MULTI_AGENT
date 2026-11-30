# -*- coding: utf-8 -*-
"""
src/logic/triage_flow.py
Tier 1 Triage Agent flow preserving `TriageAgent` API over `src.modules.triage`.
"""

import contextvars
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.lib.prompts import TRIAGE_AGENT_SYSTEM_PROMPT, get_pi_system_prompt
from src.lib.schemas import AttackCategory, IncidentStatus, ParsedEvent, SeverityLevel, TriageOutput
from src.lib.state import IncidentState
from src.modules.triage import (
    build_fast_path_model_results,
    build_single_model_consensus,
    calculate_consensus,
    classify_attack_category_and_type,
    evaluate_behavioral_ml,
    evaluate_heuristic,
    evaluate_llm_cot,
    evaluate_mitre_ioc,
    has_suspicious_or_injection_signal,
    is_eligible_for_fast_triage,
    load_trained_profiles,
    resolve_threat_intel_tools,
    scan_events_for_prompt_injection,
)


class TriageAgent:
    """Multi-model triage agent combining heuristic, LLM CoT, and MITRE/IoC consensus."""

    pi_agent_id: str = "02_triage"

    def __init__(
        self,
        llm_provider: Optional[Any] = None,
        enable_llm: bool = True,
        enable_tiered_routing: bool = True,
        fast_triage_max_level: int = 7,
        enable_security_guard: bool = True,
        skip_llm_on_clear_patterns: Optional[bool] = None,
        enable_parallel_ensemble: bool = True,
        weight_heuristic: float = 0.30,
        weight_cot: float = 0.40,
        weight_mitre_ioc: float = 0.30,
        tools: Optional[Any] = None,
        system_prompt: Optional[str] = None,
        llm_enabled: Optional[bool] = None,
        rag_kb: Optional[Any] = None,
        enable_rag: bool = True,
        use_pi_prompt: bool = False,
    ):
        self.pi_agent_id = self.__class__.pi_agent_id
        self.llm_provider = llm_provider
        self.enable_llm = bool(enable_llm) if llm_enabled is None else bool(llm_enabled)
        self.enable_tiered_routing = bool(enable_tiered_routing)
        self.fast_triage_max_level = int(fast_triage_max_level)
        self.enable_security_guard = bool(enable_security_guard)
        self._skip_llm_explicit = skip_llm_on_clear_patterns is not None
        self.skip_llm_on_clear_patterns = (
            bool(skip_llm_on_clear_patterns) if self._skip_llm_explicit else (llm_provider is None)
        )
        self.enable_parallel_ensemble = bool(enable_parallel_ensemble)
        self.weight_heuristic = float(weight_heuristic)
        self.weight_cot = float(weight_cot)
        self.weight_mitre_ioc = float(weight_mitre_ioc)
        self.tools = resolve_threat_intel_tools(tools)
        self._rag_kb = rag_kb
        self.enable_rag = bool(enable_rag)
        self.pi_rag_service: Optional[Any] = None
        self.use_pi_prompt = bool(use_pi_prompt)
        self.pi_system_prompt = get_pi_system_prompt(self.pi_agent_id)
        if system_prompt is not None:
            self.system_prompt = system_prompt
        elif self.use_pi_prompt:
            self.system_prompt = self.pi_system_prompt
        else:
            self.system_prompt = TRIAGE_AGENT_SYSTEM_PROMPT
        self.trained_profiles = load_trained_profiles()

    @property
    def rag_kb(self) -> Optional[Any]:
        return self._rag_kb

    @rag_kb.setter
    def rag_kb(self, value: Optional[Any]) -> None:
        self._rag_kb = value

    def get_pi_spec(self) -> Optional[Any]:
        """Load this agent's `.pi/agents/02_triage` specification with graceful fallback."""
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
        """Execute this agent's `.pi/agents/02_triage/skills/*.py` skill."""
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

    def set_llm_provider(self, provider: Any) -> None:
        """Attach or replace the LLM provider used for CoT triage reasoning."""
        self.llm_provider = provider
        if not self._skip_llm_explicit:
            self.skip_llm_on_clear_patterns = provider is None

    def _has_suspicious_or_injection_signal(self, evt: ParsedEvent) -> bool:
        """Check whether an event has suspicious IoC, payload, or prompt-injection signals."""
        return has_suspicious_or_injection_signal(
            evt,
            enable_security_guard=self.enable_security_guard,
            tools=self.tools,
        )

    def is_eligible_for_fast_triage(self, events_or_state: Any) -> bool:
        """Determine whether events qualify for zero-token tiered fast-path routing."""
        return is_eligible_for_fast_triage(
            events_or_state,
            fast_triage_max_level=self.fast_triage_max_level,
            enable_security_guard=self.enable_security_guard,
            heuristic_fn=self._evaluate_heuristic,
            trained_profiles=self.trained_profiles,
            tools=self.tools,
        )

    def _evaluate_heuristic(self, events: List[ParsedEvent]) -> Dict[str, Any]:
        return evaluate_heuristic(
            events,
            trained_profiles=self.trained_profiles,
            fast_triage_max_level=self.fast_triage_max_level,
            enable_security_guard=self.enable_security_guard,
            tools=self.tools,
        )

    def _evaluate_behavioral_ml(self, events: List[ParsedEvent]) -> Dict[str, Any]:
        return evaluate_behavioral_ml(events)

    def _evaluate_llm_cot(
        self,
        events: List[ParsedEvent],
        incident_state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        return evaluate_llm_cot(
            events,
            incident_state=incident_state,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm,
            system_prompt=self.system_prompt,
            enable_tiered_routing=self.enable_tiered_routing,
            fast_triage_max_level=self.fast_triage_max_level,
            enable_security_guard=self.enable_security_guard,
            skip_llm_on_clear_patterns=self.skip_llm_on_clear_patterns,
            skip_llm_explicit=self._skip_llm_explicit,
            trained_profiles=self.trained_profiles,
            tools=self.tools,
        )

    def _evaluate_mitre_ioc(self, events: List[ParsedEvent]) -> Dict[str, Any]:
        return evaluate_mitre_ioc(events, tools=self.tools)

    def _build_disabled_model_b(
        self,
        events: List[ParsedEvent],
        *,
        underlying_severity: Optional[SeverityLevel] = None,
    ) -> Dict[str, Any]:
        """Build deterministic Model B placeholder without invoking `_evaluate_llm_cot`."""
        guard_hit = scan_events_for_prompt_injection(
            events,
            underlying_severity=underlying_severity,
            enable_security_guard=self.enable_security_guard,
            classify_fn=classify_attack_category_and_type,
        )
        if guard_hit is not None:
            return guard_hit
        return {
            "model": "Model-B-LLM-CoT",
            "skipped": True,
            "abstain": True,
            "is_incident": False,
            "confidence_score": 0.0,
            "severity": SeverityLevel.LOW,
            "score": 0.0,
            "llm_called": False,
            "fallback_reason": "llm_disabled",
            "provider_used": "deterministic",
            "tokens_used": 0,
            "rationale": "Model B LLM CoT skipped (llm_enabled=False).",
        }

    def evaluate_models_parallel(
        self,
        events: List[ParsedEvent],
        incident_state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        """Run Heuristic, LLM CoT, and MITRE/IoC evaluators and return consensus plus routing info."""
        if self.enable_tiered_routing and self.is_eligible_for_fast_triage(events):
            res_a = self._evaluate_heuristic(events)
            guard_hit = scan_events_for_prompt_injection(
                events,
                underlying_severity=res_a.get("severity"),
                enable_security_guard=self.enable_security_guard,
                classify_fn=classify_attack_category_and_type,
            )
            if guard_hit is not None:
                res_b = guard_hit
                res_c = self._evaluate_mitre_ioc(events)
                consensus = self._calculate_consensus(res_a, res_b, res_c, events)
                return {
                    "model_a": res_a,
                    "model_b": res_b,
                    "model_c": res_c,
                    "consensus": consensus,
                    "tiered_routing": {
                        "applied": False,
                        "tier": "full_ensemble_deterministic",
                        "reason": "security_guard_short_circuit",
                        "llm_called": False,
                        "provider_used": "security_guard",
                        "tokens_used": 0,
                    },
                }

            fast_pair = build_fast_path_model_results(res_a)
            res_b = fast_pair["model_b"]
            res_c = fast_pair["model_c"]
            consensus = self._calculate_consensus(res_a, res_b, res_c, events)
            return {
                "model_a": res_a,
                "model_b": res_b,
                "model_c": res_c,
                "consensus": consensus,
                "tiered_routing": {
                    "applied": True,
                    "tier": "fast_heuristic",
                    "reason": res_b.get("fallback_reason") or "tiered_fast_heuristic",
                    "llm_called": False,
                    "provider_used": str(res_b.get("provider_used", "heuristic") or "heuristic"),
                    "tokens_used": 0,
                },
            }

        if not self.enable_parallel_ensemble:
            if not self.llm_enabled:
                res_a = self._evaluate_heuristic(events)
                res_c = self._evaluate_mitre_ioc(events)
                res_b = self._build_disabled_model_b(events, underlying_severity=res_a.get("severity"))
                consensus = self._calculate_consensus(res_a, res_b, res_c, events)
                provider_used = str(res_b.get("provider_used", "deterministic") or "deterministic")
                return {
                    "model_a": res_a,
                    "model_b": res_b,
                    "model_c": res_c,
                    "consensus": consensus,
                    "tiered_routing": {
                        "applied": False,
                        "tier": "rule_only_guard" if provider_used == "security_guard" else "rule_only",
                        "reason": res_b.get("fallback_reason") or "llm_disabled",
                        "llm_called": False,
                        "provider_used": provider_used,
                        "tokens_used": 0,
                    },
                }

            res_a = {
                "model": "Model-A-Heuristic",
                "skipped": True,
                "abstain": True,
                "reasons": [],
                "rationale": "Skipped in single-model mode (enable_parallel_ensemble=False).",
            }
            res_c = {
                "model": "Model-C-MITRE-IoC",
                "skipped": True,
                "abstain": True,
                "mitre_techniques": [],
                "rationale": "Skipped in single-model mode (enable_parallel_ensemble=False).",
            }
            res_b = self._evaluate_llm_cot(events, incident_state=incident_state)
            consensus = build_single_model_consensus(res_b, events)
            llm_called = bool(res_b.get("llm_called", False))
            provider_used = str(res_b.get("provider_used", "deterministic") or "deterministic")
            tokens_used = int(res_b.get("tokens_used", 0) or 0)
            tier = (
                "single_model_guard"
                if provider_used == "security_guard"
                else ("single_model_llm" if llm_called else "single_model_deterministic")
            )
            return {
                "model_a": res_a,
                "model_b": res_b,
                "model_c": res_c,
                "consensus": consensus,
                "tiered_routing": {
                    "applied": False,
                    "tier": tier,
                    "reason": res_b.get("fallback_reason"),
                    "llm_called": llm_called,
                    "provider_used": provider_used,
                    "tokens_used": tokens_used,
                },
            }

        if not self.llm_enabled:
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut_a = pool.submit(contextvars.copy_context().run, self._evaluate_heuristic, events)
                fut_c = pool.submit(contextvars.copy_context().run, self._evaluate_mitre_ioc, events)
                res_a, res_c = fut_a.result(), fut_c.result()
            res_b = self._build_disabled_model_b(events, underlying_severity=res_a.get("severity"))
        else:
            with ThreadPoolExecutor(max_workers=3) as pool:
                fut_a = pool.submit(contextvars.copy_context().run, self._evaluate_heuristic, events)
                fut_b = pool.submit(
                    contextvars.copy_context().run, self._evaluate_llm_cot, events, incident_state
                )
                fut_c = pool.submit(contextvars.copy_context().run, self._evaluate_mitre_ioc, events)
                res_a, res_b, res_c = fut_a.result(), fut_b.result(), fut_c.result()

        consensus = self._calculate_consensus(res_a, res_b, res_c, events)
        llm_called = bool(res_b.get("llm_called", False))
        provider_used = str(res_b.get("provider_used", "deterministic") or "deterministic")
        tokens_used = int(res_b.get("tokens_used", 0) or 0)
        tier = "full_ensemble_llm" if llm_called else "full_ensemble_deterministic"
        return {
            "model_a": res_a,
            "model_b": res_b,
            "model_c": res_c,
            "consensus": consensus,
            "tiered_routing": {
                "applied": False,
                "tier": tier,
                "reason": res_b.get("fallback_reason"),
                "llm_called": llm_called,
                "provider_used": provider_used,
                "tokens_used": tokens_used,
            },
        }

    def _calculate_consensus(
        self,
        res_a: Dict[str, Any],
        res_b: Dict[str, Any],
        res_c: Dict[str, Any],
        events: List[ParsedEvent],
    ) -> TriageOutput:
        return calculate_consensus(
            res_a,
            res_b,
            res_c,
            events,
            weight_heuristic=self.weight_heuristic,
            weight_cot=self.weight_cot,
            weight_mitre_ioc=self.weight_mitre_ioc,
        )

    def _finalize_triage_state(
        self,
        state: IncidentState,
        triage_out: TriageOutput,
        *,
        tiered_routing: Any = "full_ensemble_deterministic",
        llm_called: bool = False,
        provider_used: str = "deterministic",
        tokens_used: int = 0,
        routing_reason: Optional[str] = None,
    ) -> IncidentState:
        """Apply TriageOutput and status/timing metadata to `IncidentState`."""
        state.triage_result = triage_out
        if triage_out.attack_type:
            state.attack_type = triage_out.attack_type

        target_status = IncidentStatus.TRIAGED if triage_out.is_incident else IncidentStatus.CLOSED_FALSE_POSITIVE
        state.status = target_status
        state.updated_at = datetime.now(timezone.utc)
        state.execution_metrics.setdefault("timing", {})["triaged_at"] = state.updated_at.isoformat()

        if isinstance(tiered_routing, bool):
            tier_value = "fast_heuristic" if tiered_routing else "full_ensemble_deterministic"
        else:
            tier_value = str(tiered_routing or "full_ensemble_deterministic")

        meta: Dict[str, Any] = {
            "is_incident": triage_out.is_incident,
            "severity": triage_out.severity.value if hasattr(triage_out.severity, "value") else str(triage_out.severity),
            "confidence_score": triage_out.confidence_score,
            "rule_or_model": triage_out.rule_or_model,
            "tiered_routing": tier_value,
            "llm_called": bool(llm_called),
            "provider_used": str(provider_used or "deterministic"),
            "tokens_used": int(tokens_used or 0),
        }
        if routing_reason:
            meta["routing_reason"] = routing_reason

        state.record_transition(
            node="triage",
            to_status=target_status,
            message=triage_out.summary,
            metadata=meta,
        )
        return state

    def fast_triage(self, state: IncidentState) -> IncidentState:
        """Execute deterministic zero-token fast triage on eligible benign alerts."""
        events = state.parsed_events or []
        res_a = self._evaluate_heuristic(events)
        guard_hit = scan_events_for_prompt_injection(
            events,
            underlying_severity=res_a.get("severity"),
            enable_security_guard=self.enable_security_guard,
            classify_fn=classify_attack_category_and_type,
        )
        if guard_hit is not None:
            res_c = self._evaluate_mitre_ioc(events)
            triage_out = self._calculate_consensus(res_a, guard_hit, res_c, events)
            return self._finalize_triage_state(
                state,
                triage_out,
                tiered_routing="full_ensemble_deterministic",
                llm_called=False,
                provider_used="security_guard",
                tokens_used=0,
                routing_reason="security_guard_short_circuit",
            )

        fast_pair = build_fast_path_model_results(res_a)
        res_b = fast_pair["model_b"]
        triage_out = self._calculate_consensus(res_a, res_b, fast_pair["model_c"], events)
        return self._finalize_triage_state(
            state,
            triage_out,
            tiered_routing="fast_heuristic",
            llm_called=False,
            provider_used=str(res_b.get("provider_used", "heuristic") or "heuristic"),
            tokens_used=0,
            routing_reason="tiered_fast_heuristic",
        )

    def triage(self, state: IncidentState) -> IncidentState:
        """Perform tiered + consensus triage over `state.parsed_events`."""
        events = state.parsed_events or []
        if not events:
            empty_out = TriageOutput(
                is_incident=False,
                confidence_score=0.95,
                severity=SeverityLevel.LOW,
                summary="Không có sự kiện nào để phân loại (Empty event stream -> Benign).",
                rule_or_model="Heuristic-Empty",
                attack_category=AttackCategory.BENIGN,
                attack_type="Empty Event Stream",
                primary_mitre_tactics=[],
            )
            return self._finalize_triage_state(
                state,
                empty_out,
                tiered_routing="empty_events",
                llm_called=False,
                provider_used="deterministic",
                tokens_used=0,
                routing_reason="empty_events",
            )

        results = self.evaluate_models_parallel(events, incident_state=state)
        triage_out = results["consensus"]
        tiered_info = results["tiered_routing"]
        return self._finalize_triage_state(
            state,
            triage_out,
            tiered_routing=tiered_info.get("tier", "full_ensemble_deterministic"),
            llm_called=bool(tiered_info.get("llm_called", False)),
            provider_used=str(tiered_info.get("provider_used", "deterministic") or "deterministic"),
            tokens_used=int(tiered_info.get("tokens_used", 0) or 0),
            routing_reason=tiered_info.get("reason"),
        )

    def process(self, state: IncidentState) -> IncidentState:
        """Pipeline alias for `triage(state)`."""
        return self.triage(state)

    def evaluate(self, state: IncidentState) -> IncidentState:
        """Evaluation alias for `triage(state)`."""
        return self.triage(state)


__all__ = ["TriageAgent"]
