# -*- coding: utf-8 -*-
"""
src/logic/response_flow.py
Tier 1 Response Recommendation Agent flow preserving `ResponseAgent` & `ResponseRecommendationAgent`.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from src.lib.prompts import RESPONSE_AGENT_SYSTEM_PROMPT, get_pi_system_prompt
from src.lib.schemas import ActionType, IncidentStatus, RecommendedAction
from src.lib.state import IncidentState
from src.modules.response import (
    HIGH_RISK_ACTIONS,
    LOW_RISK_ACTIONS,
    SYSTEM_ACCOUNTS,
    apply_approval_policy,
    apply_feedback_no_isolate_fallback,
    apply_llm_action_adjustments,
    attach_strategy_guidance_to_actions,
    build_scenario_candidate_actions,
    classify_attack_scenario,
    collect_valid_targets,
    create_wazuh_active_response,
    deduplicate_and_sort_actions,
    determine_approval_requirement,
    extract_response_context,
    generate_malware_response,
    generate_phishing_response,
    is_host_isolate_action,
    is_private_response_ip,
    lookup_rag_remediation,
    resolve_playbooks,
    resolve_wazuh_client,
    synthesize_rag_response_strategy,
)


class ResponseAgent:
    """Recommends NIST SP 800-61 containment actions guarded by playbooks, RAG, and HITL policies."""

    pi_agent_id: str = "05_response"
    HIGH_RISK_ACTIONS = HIGH_RISK_ACTIONS
    LOW_RISK_ACTIONS = LOW_RISK_ACTIONS
    SYSTEM_ACCOUNTS = SYSTEM_ACCOUNTS

    def __init__(
        self,
        require_approval_by_default: bool = True,
        auto_approve_low_risk: bool = False,
        enable_wazuh_active_response: bool = True,
        wazuh_client: Optional[Any] = None,
        playbooks: Optional[Any] = None,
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
        self.require_approval_by_default = bool(require_approval_by_default)
        self.auto_approve_low_risk = bool(auto_approve_low_risk)
        self.enable_wazuh_active_response = bool(enable_wazuh_active_response)
        self.wazuh_client = resolve_wazuh_client(wazuh_client)
        self.playbooks = resolve_playbooks(playbooks)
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
            self.system_prompt = RESPONSE_AGENT_SYSTEM_PROMPT
        self._last_rag_info: Dict[str, Any] = {}
        self._last_strategy_summary: Optional[str] = None
        self._last_llm_strategy: Optional[Any] = None
        self._last_security_flags: List[Dict[str, str]] = []

    def get_pi_spec(self) -> Optional[Any]:
        """Load this agent's `.pi/agents/05_response` specification with graceful fallback."""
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
        """Execute this agent's `.pi/agents/05_response/skills/*.py` skill."""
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
        """Attach or replace the LLM provider used for response strategy synthesis."""
        self.llm_provider = provider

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

    def determine_approval_requirement(self, action_type: ActionType) -> bool:
        """Evaluate whether `action_type` requires explicit HITL analyst approval."""
        return determine_approval_requirement(
            action_type,
            require_approval_by_default=self.require_approval_by_default,
            auto_approve_low_risk=self.auto_approve_low_risk,
        )

    def apply_approval_policy(self, action: RecommendedAction) -> RecommendedAction:
        """Apply risk-based HITL approval policy onto a `RecommendedAction`."""
        return apply_approval_policy(
            action,
            require_approval_by_default=self.require_approval_by_default,
            auto_approve_low_risk=self.auto_approve_low_risk,
        )

    @staticmethod
    def is_private_ip(ip_str: Optional[str]) -> bool:
        """Return True if `ip_str` is empty or lies in private/reserved IP space."""
        return is_private_response_ip(ip_str)

    @staticmethod
    def _is_host_isolate_action(action: RecommendedAction) -> bool:
        """Return True if `action` isolates a host directly or via Wazuh active response."""
        return is_host_isolate_action(action)

    def lookup_rag_remediation(self, state: IncidentState) -> Dict[str, Any]:
        """Retrieve relevant containment and MITRE mitigation guidance from RAG KB."""
        info = lookup_rag_remediation(self._get_rag_kb(), state)
        self._last_rag_info = info
        return info

    def synthesize_rag_response_strategy(
        self,
        state: IncidentState,
        rag_info: Optional[Dict[str, Any]] = None,
        proposed_actions: Optional[List[RecommendedAction]] = None,
        *,
        run_llm: bool = True,
    ) -> str:
        """Synthesize RAG-grounded containment strategy and cache LLM adjustments/flags."""
        res = synthesize_rag_response_strategy(
            state,
            rag_kb=self._get_rag_kb(),
            rag_info=rag_info,
            proposed_actions=proposed_actions,
            llm_provider=self.llm_provider,
            llm_enabled=(self.enable_llm and bool(run_llm)),
            enable_security_guard=self.enable_security_guard,
            system_prompt=self.system_prompt,
            playbooks=self.playbooks,
        )
        self._last_rag_info = dict(res.get("rag_info") or {})
        self._last_llm_strategy = res.get("llm_strategy")
        self._last_security_flags = list(res.get("security_flags") or [])
        strategy_summary = str(res.get("strategy_summary") or "")
        self._last_strategy_summary = strategy_summary
        if res.get("llm_provider") is not None and self.llm_provider is None and self.enable_llm and run_llm:
            self.llm_provider = res["llm_provider"]
        return strategy_summary

    def _apply_llm_action_adjustments(
        self,
        actions: List[RecommendedAction],
        strategy: Any,
        state: IncidentState,
        valid_targets: Optional[Dict[str, Set[str]]] = None,
    ) -> List[RecommendedAction]:
        """Validate and apply grounded LLM strategy adjustments onto candidate actions."""
        return apply_llm_action_adjustments(
            actions,
            strategy,
            state,
            apply_approval_fn=self.apply_approval_policy,
            playbooks=self.playbooks,
            enable_security_guard=self.enable_security_guard,
            valid_targets=valid_targets,
        )

    def generate_malware_response(
        self,
        host_name: str,
        malicious_ip: str,
        process_name: str,
    ) -> List[RecommendedAction]:
        """Generate standard malware containment playbook actions."""
        return generate_malware_response(
            host_name,
            malicious_ip,
            process_name,
            playbooks=self.playbooks,
            approval_fn=self.apply_approval_policy,
        )

    def generate_phishing_response(
        self,
        compromised_user: str,
        phishing_ip: str,
    ) -> List[RecommendedAction]:
        """Generate standard phishing / credential compromise containment actions."""
        return generate_phishing_response(
            compromised_user,
            phishing_ip,
            playbooks=self.playbooks,
            approval_fn=self.apply_approval_policy,
        )

    def create_wazuh_active_response(
        self,
        agent_id: str,
        command: str,
        target_ip: Optional[str] = None,
        use_wazuh_action_type: bool = False,
    ) -> RecommendedAction:
        """Build a Wazuh Active Response action bound to `agent_id`."""
        return create_wazuh_active_response(
            agent_id,
            command,
            target_ip=target_ip,
            use_wazuh_action_type=use_wazuh_action_type,
            playbooks=self.playbooks,
            wazuh_client=self.wazuh_client,
            approval_fn=self.apply_approval_policy,
        )

    def deduplicate_and_sort_actions(self, actions: List[RecommendedAction]) -> List[RecommendedAction]:
        """Deduplicate candidate actions by `(action_type, target)` and order by priority."""
        return deduplicate_and_sort_actions(actions)

    def recommend_actions(self, state: IncidentState, run_llm: bool = True) -> List[RecommendedAction]:
        """Build validated, prioritized containment actions grounded in observed incident targets."""
        if (
            (state.triage_result is not None and not state.triage_result.is_incident)
            or state.status == IncidentStatus.CLOSED_FALSE_POSITIVE
        ):
            self._last_rag_info = {}
            self._last_strategy_summary = None
            self._last_llm_strategy = None
            self._last_security_flags = []
            return []

        context = extract_response_context(state, playbooks=self.playbooks)
        scenario = classify_attack_scenario(state, context)

        actions = build_scenario_candidate_actions(
            state,
            context,
            scenario,
            playbooks=self.playbooks,
            wazuh_client=self.wazuh_client,
            enable_wazuh_active_response=self.enable_wazuh_active_response,
            approval_fn=self.apply_approval_policy,
            create_wazuh_ar_fn=self.create_wazuh_active_response,
            malware_fn=self.generate_malware_response,
            phishing_fn=self.generate_phishing_response,
        )
        actions = self.deduplicate_and_sort_actions(actions)

        self._last_rag_info = {}
        self._last_strategy_summary = None
        self._last_llm_strategy = None
        self._last_security_flags = []

        rag_info = self.lookup_rag_remediation(state) if self.enable_rag else {"remediations": [], "mitigations": []}
        strategy_summary: Optional[str] = None
        if (run_llm and self.enable_llm) or self.enable_rag:
            strategy_summary = self.synthesize_rag_response_strategy(
                state,
                rag_info=rag_info,
                proposed_actions=actions,
                run_llm=run_llm,
            )

        if self._last_llm_strategy is not None:
            valid_targets = collect_valid_targets(state, context, playbooks=self.playbooks)
            actions = self._apply_llm_action_adjustments(
                actions,
                self._last_llm_strategy,
                state,
                valid_targets=valid_targets,
            )

        actions = apply_feedback_no_isolate_fallback(
            actions,
            state,
            context.get("processes", []),
            playbooks=self.playbooks,
            approval_fn=self.apply_approval_policy,
        )
        actions = self.deduplicate_and_sort_actions(actions)
        for act in actions:
            self.apply_approval_policy(act)
            act.is_approved = None

        return attach_strategy_guidance_to_actions(actions, strategy_summary)

    def process_state(self, state: IncidentState, run_llm: bool = True) -> IncidentState:
        """Populate `state.recommended_actions` and update workflow transition metadata."""
        if (
            state.status == IncidentStatus.CLOSED_FALSE_POSITIVE
            or (state.triage_result is not None and not state.triage_result.is_incident)
        ):
            state.recommended_actions = []
            state.updated_at = datetime.now(timezone.utc)
            state.record_transition(
                node="response",
                to_status=IncidentStatus.CLOSED_FALSE_POSITIVE,
                message="Bỏ qua đề xuất ứng phó vì sự kiện đã đóng ở trạng thái False Positive.",
            )
            return state

        actions = self.recommend_actions(state, run_llm=run_llm)
        state.recommended_actions = actions
        now_utc = datetime.now(timezone.utc)
        state.updated_at = now_utc
        state.execution_metrics.setdefault("timing", {})["response_proposed_at"] = now_utc.isoformat()

        requires_hitl = any(a.require_human_approval and a.is_approved is None for a in actions)
        state.status = IncidentStatus.INVESTIGATING

        meta: Dict[str, Any] = {
            "action_count": len(actions),
            "actions": [a.action_type.value for a in actions],
            "high_priority_count": sum(1 for a in actions if a.priority <= 2),
            "requires_hitl": requires_hitl,
            "response_strategy_summary": state.response_strategy_summary,
        }
        if self._last_security_flags:
            meta["security_guard_flags"] = list(self._last_security_flags)

        state.record_transition(
            node="response",
            to_status=IncidentStatus.INVESTIGATING,
            message=f"Đề xuất {len(actions)} hành động ứng phó (chờ phê duyệt HITL: {sum(1 for a in actions if a.require_human_approval)}).",
            metadata=meta,
        )
        return state

    def analyze_state(self, state: IncidentState, run_llm: bool = True) -> IncidentState:
        """Alias for `process_state(state, run_llm=run_llm)`."""
        return self.process_state(state, run_llm=run_llm)

    def evaluate(self, state: IncidentState, run_llm: bool = True) -> IncidentState:
        """Evaluation alias for `process_state(state, run_llm=run_llm)`."""
        return self.process_state(state, run_llm=run_llm)


ResponseRecommendationAgent = ResponseAgent

__all__ = [
    "HIGH_RISK_ACTIONS",
    "LOW_RISK_ACTIONS",
    "SYSTEM_ACCOUNTS",
    "ResponseAgent",
    "ResponseRecommendationAgent",
]
