# -*- coding: utf-8 -*-
"""
src/logic/soc_pipeline_flow.py
Tier 1 SOC pipeline orchestration facade preserving `StateGraphOrchestrator` and HITL graph APIs.
"""

import json
import threading
import uuid
from typing import Any, Callable, Dict, Generator, List, Optional, Tuple, Union

from src.lib import config as soc_config
from src.lib.pipeline_utils import (
    build_default_llm_provider,
    build_default_rag_kb,
    coerce_incident_state,
    instantiate_agent_safe,
)
from src.lib.schemas import IncidentStatus, RawLogInput
from src.lib.state import IncidentState, StateTransition
from src.modules.hitl import hitl_orchestration
from src.modules.hitl.hitl_manager import HITLManager
from src.modules.pipeline import langgraph_runner, parallel_investigation, stage_nodes

START = langgraph_runner.START
END = langgraph_runner.END
HAS_LANGGRAPH = langgraph_runner.HAS_LANGGRAPH
LG_START = langgraph_runner.LG_START
LG_END = langgraph_runner.LG_END
LangGraphStateGraph = langgraph_runner.LangGraphStateGraph
MemorySaver = langgraph_runner.MemorySaver
JsonPlusSerializer = langgraph_runner.JsonPlusSerializer
ALLOWED_MSGPACK_MODULES = langgraph_runner.ALLOWED_MSGPACK_MODULES


class StateGraphOrchestrator:
    """StateGraph workflow orchestrator for multi-agent SOC triage, investigation, HITL, and reporting."""

    def __init__(
        self,
        ingestion_agent: Optional[Any] = None,
        triage_agent: Optional[Any] = None,
        threat_intel_agent: Optional[Any] = None,
        rca_agent: Optional[Any] = None,
        response_agent: Optional[Any] = None,
        reporting_agent: Optional[Any] = None,
        hitl_manager: Optional[HITLManager] = None,
        auto_approve: bool = False,
        hitl_hook: Optional[Callable[[IncidentState], Any]] = None,
        checkpointer: Optional[Any] = None,
        llm_provider: Optional[Any] = None,
        rag_kb: Optional[Any] = None,
        use_langgraph_engine: bool = True,
        enable_parallel_investigation: Optional[bool] = False,
        enable_feedback_loop: bool = True,
        max_reanalysis: int = 2,
        pi_rag_services: Optional[Dict[str, Any]] = None,
    ):
        self.ingestion_agent = ingestion_agent
        self.triage_agent = triage_agent
        self.threat_intel_agent = threat_intel_agent
        self.rca_agent = rca_agent
        self.response_agent = response_agent
        self.reporting_agent = reporting_agent
        self.hitl_manager = hitl_manager if hitl_manager is not None else HITLManager()
        self.auto_approve = bool(auto_approve)
        self.hitl_hook = hitl_hook
        self.checkpointer = checkpointer
        self.llm_provider = llm_provider
        self.rag_kb = (
            rag_kb
            or getattr(response_agent, "rag_kb", None)
            or getattr(threat_intel_agent, "rag_kb", None)
            or getattr(rca_agent, "rag_kb", None)
            or getattr(reporting_agent, "rag_kb", None)
        )
        self.pi_rag_services: Dict[str, Any] = dict(pi_rag_services or {})
        self.pi_router = self._init_pi_router()
        self.use_langgraph_engine = bool(use_langgraph_engine)
        self.enable_parallel_investigation = bool(enable_parallel_investigation)
        self.enable_feedback_loop = bool(enable_feedback_loop)
        self.max_reanalysis = int(max_reanalysis)

        self.nodes: Dict[str, Callable[[IncidentState], IncidentState]] = {}
        self.edges: Dict[str, str] = {}
        self.conditional_edges: Dict[str, Tuple[Callable[[IncidentState], str], Dict[str, str]]] = {}
        self.entry_point: Optional[str] = None

        # LangGraph compiled apps and thread locks kept on orchestrator for Tier 2 runners.
        self._memory_saver = checkpointer
        if self._memory_saver is None and self.use_langgraph_engine:
            self._memory_saver = langgraph_runner.create_memory_saver()
        self._lg_builder: Optional[Any] = None
        self._compiled_app: Optional[Any] = None
        self._compiled_interrupt_app: Optional[Any] = None
        self._active_threads: Dict[str, str] = {}
        self._thread_lock = threading.Lock()
        self._checkpoint_lock = threading.Lock()

        if llm_provider is not None:
            self.set_llm_provider(llm_provider, preserve_dedicated=True)

        self._build_default_graph()

    def _invalidate_compiled(self) -> None:
        self._lg_builder = None
        self._compiled_app = None
        self._compiled_interrupt_app = None

    def _build_default_graph(self) -> None:
        """Register the default SOC DAG (sequential or parallel CTI+RCA investigation)."""
        self.add_node("ingestion", self.ingestion_node)
        self.add_node("triage", self.triage_node)
        self.add_node("closed_fp", self.closed_false_positive_node)

        if self.enable_parallel_investigation:
            self.add_node("parallel_investigation", self.parallel_investigation_node)
        else:
            self.add_node("enrichment", self.enrichment_node)
            self.add_node("rca", self.rca_node)

        self.add_node("response", self.response_node)
        self.add_node("hitl_approval", self.hitl_approval_node)
        self.add_node("reporting", self.reporting_node)

        self.set_entry_point("ingestion")
        self.add_edge("ingestion", "triage")

        investigation_entry = "parallel_investigation" if self.enable_parallel_investigation else "enrichment"
        reanalyze_target = "parallel_investigation" if self.enable_parallel_investigation else "rca"

        self.add_conditional_edges(
            "triage",
            self._route_triage_decision,
            {"false_positive": "closed_fp", "investigate": investigation_entry},
        )
        self.add_edge("closed_fp", END)

        if self.enable_parallel_investigation:
            self.add_edge("parallel_investigation", "response")
        else:
            self.add_edge("enrichment", "rca")
            self.add_edge("rca", "response")

        self.add_edge("response", "hitl_approval")
        self.add_conditional_edges(
            "hitl_approval",
            self._route_hitl_decision,
            {
                "proceed_reporting": "reporting",
                "retry_rca": reanalyze_target,
                "retry_response": "response",
                "awaiting_approval": END,
            },
        )
        self.add_edge("reporting", END)

    def add_node(self, name: str, fn: Callable[[IncidentState], IncidentState]) -> None:
        self.nodes[name] = fn
        self._invalidate_compiled()

    def add_edge(self, source: str, target: str) -> None:
        self.edges[source] = target
        self._invalidate_compiled()

    def add_conditional_edges(
        self,
        source: str,
        condition_fn: Callable[[IncidentState], str],
        path_map: Dict[str, str],
    ) -> None:
        self.conditional_edges[source] = (condition_fn, dict(path_map))
        self._invalidate_compiled()

    def set_entry_point(self, node_name: str) -> None:
        self.entry_point = node_name
        self._invalidate_compiled()

    def _run_node_with_metrics(
        self,
        node_name: str,
        fn: Callable[[IncidentState], Any],
        state: IncidentState,
        engine_mode: Optional[str] = None,
    ) -> IncidentState:
        return langgraph_runner.run_node_with_metrics(self, node_name, fn, state, engine_mode=engine_mode)

    def _wrap_node_for_langgraph(self, node_name: str, func: Callable[[IncidentState], Any]) -> Callable[[Any], IncidentState]:
        return langgraph_runner.wrap_node_for_langgraph(self, node_name, func)

    def _init_langgraph_builder(self) -> Any:
        return langgraph_runner.build_langgraph_builder(self)

    def compile(
        self,
        checkpointer: Optional[Any] = None,
        interrupt_before: Optional[List[str]] = None,
        interrupt_after: Optional[List[str]] = None,
    ) -> Any:
        return langgraph_runner.compile_graph(
            self,
            checkpointer=checkpointer,
            interrupt_before=interrupt_before,
            interrupt_after=interrupt_after,
        )

    def get_langgraph_app(self) -> Any:
        return langgraph_runner.get_langgraph_app(self)

    def get_langgraph_interrupt_app(self) -> Any:
        return langgraph_runner.get_langgraph_interrupt_app(self)

    def set_llm_provider(self, llm_provider: Any, *, preserve_dedicated: bool = False) -> None:
        """Attach or propagate an LLM provider across the orchestrator and SOC agents."""
        self.llm_provider = llm_provider
        agents = (
            self.ingestion_agent,
            self.triage_agent,
            self.threat_intel_agent,
            self.rca_agent,
            self.response_agent,
            self.reporting_agent,
        )
        for agent in agents:
            if agent is None:
                continue
            if preserve_dedicated and getattr(agent, "llm_provider", None) is not None:
                continue
            setter = getattr(agent, "set_llm_provider", None)
            if callable(setter):
                setter(llm_provider)
                continue
            legacy_setter = getattr(agent, "attach_llm_provider", None)
            if callable(legacy_setter):
                legacy_setter(llm_provider)
            elif hasattr(agent, "llm_provider"):
                setattr(agent, "llm_provider", llm_provider)

    def _allocate_thread_id(self, incident_id: str) -> str:
        return langgraph_runner.allocate_thread_id(self, incident_id)

    def _hitl_predecessor(self) -> Optional[str]:
        return langgraph_runner.hitl_predecessor(self)

    def _get_next_node(self, current_node: str, state: IncidentState) -> str:
        return langgraph_runner.get_next_node(self, current_node, state)

    def _checkpoint(self, state: IncidentState, node_name: str) -> Dict[str, Any]:
        return langgraph_runner.checkpoint_state(self, state, node_name)

    def get_checkpoint(self, state: IncidentState, node_name: str) -> Optional[Dict[str, Any]]:
        return langgraph_runner.get_checkpoint(state, node_name)

    def get_transition_history(self, state: IncidentState) -> List[StateTransition]:
        return langgraph_runner.get_transition_history(state)

    def ingestion_node(self, state: IncidentState) -> IncidentState:
        return stage_nodes.ingestion_node(self, state)

    def triage_node(self, state: IncidentState) -> IncidentState:
        return stage_nodes.triage_node(self, state)

    def route_triage_decision(self, state: IncidentState) -> str:
        """Public wrapper returning next pipeline branch after Triage without mutating state."""
        return stage_nodes.route_triage_decision(state)

    def _route_triage_decision(self, state: IncidentState) -> str:
        return self.route_triage_decision(state)

    @staticmethod
    def _init_pi_router() -> Optional[Any]:
        """Lazily initialize PITaskRouter with graceful fallback when `.pi/` is absent."""
        try:
            from src.modules.pi.task_router import PITaskRouter

            return PITaskRouter()
        except Exception:
            return None

    def get_pi_delegation_plan(
        self,
        state: Optional[IncidentState] = None,
        mode: str = "passive",
        user_request: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute PI sub-agent delegation plan for passive or active mode."""
        if self.pi_router is None:
            self.pi_router = self._init_pi_router()
        if self.pi_router is not None:
            return self.pi_router.plan_delegation(state, mode=mode, user_request=user_request)
        return {
            "mode": str(mode or "passive").lower(),
            "pass_number": 2 if str(mode or "").lower() == "active" else 1,
            "delegated_agents": [
                "01_ingestion",
                "02_triage",
                "03_threat_intel",
                "04_rca",
                "05_response",
                "06_reporting",
            ],
            "skills": [],
        }

    def dispatch_pi_task(
        self,
        user_request: str,
        state: Optional[IncidentState] = None,
        incident_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Dispatch an Active Mode user request through PIController (Pass-2 analysis)."""
        from src.logic.pi_flow import PIController

        controller = PIController(
            shared_rag_kb=self.rag_kb,
            llm_provider=self.llm_provider,
            enable_llm=self.llm_provider is not None,
            enable_rag=bool(self.rag_kb is not None or self.pi_rag_services),
            auto_approve=self.auto_approve,
        )
        return controller.handle_active_request(
            user_request,
            incident_id=incident_id,
            state=state,
        )

    @staticmethod
    def _derive_delegated_pi_agents(state: IncidentState) -> List[str]:
        node_to_pi = {
            "ingestion": "01_ingestion",
            "triage": "02_triage",
            "enrichment": "03_threat_intel",
            "threatintelagent": "03_threat_intel",
            "rca": "04_rca",
            "response": "05_response",
            "reporting": "06_reporting",
        }
        delegated: List[str] = []
        for tr in getattr(state, "history", None) or []:
            aid = node_to_pi.get(str(getattr(tr, "node", "") or "").lower())
            if aid and aid not in delegated:
                delegated.append(aid)
        return delegated

    def _attach_correlation_trace(self, state: IncidentState) -> IncidentState:
        """Populate `state.workflow_telemetry['correlation_trace']` using lazy PI trace builder."""
        try:
            from src.modules.pi.correlation_trace import build_correlation_trace

            delegated = self._derive_delegated_pi_agents(state)
            trace = build_correlation_trace(
                state,
                mode="passive",
                pass_number=1,
                delegated_agents=delegated,
            )
            state.workflow_telemetry["correlation_trace"] = trace
        except Exception:
            pass
        return state

    def closed_false_positive_node(self, state: IncidentState) -> IncidentState:
        out = stage_nodes.closed_false_positive_node(self, state)
        return self._attach_correlation_trace(out)

    def enrichment_node(self, state: IncidentState) -> IncidentState:
        return stage_nodes.enrichment_node(self, state)

    def rca_node(self, state: IncidentState) -> IncidentState:
        return stage_nodes.rca_node(self, state)

    def _run_rca_phase1(self, state: IncidentState) -> Any:
        return parallel_investigation.run_rca_phase1(self, state, checkpoint_fn=self._checkpoint)

    def _reconcile_cti_and_rca(self, state: IncidentState) -> Any:
        return parallel_investigation.reconcile_cti_and_rca(state)

    def parallel_investigation_node(self, state: IncidentState) -> IncidentState:
        return parallel_investigation.parallel_investigation_node(
            self,
            state,
            enrichment_fn=self.enrichment_node,
            rca_fn=self.rca_node,
            run_node_fn=self._run_node_with_metrics,
            checkpoint_fn=self._checkpoint,
        )

    def response_node(self, state: IncidentState) -> IncidentState:
        return stage_nodes.response_node(self, state)

    def hitl_approval_node(self, state: IncidentState) -> IncidentState:
        return hitl_orchestration.hitl_approval_node(self, state)

    def route_hitl_decision(self, state: IncidentState) -> str:
        """Pure HITL decision router returning next node without mutating state."""
        return hitl_orchestration.route_hitl_decision(self, state)

    def _route_hitl_decision(self, state: IncidentState) -> str:
        return self.route_hitl_decision(state)

    def reporting_node(self, state: IncidentState) -> IncidentState:
        out = stage_nodes.reporting_node(self, state)
        return self._attach_correlation_trace(out)

    def invoke(self, state: IncidentState, max_steps: int = 25) -> IncidentState:
        out = langgraph_runner.invoke_graph(self, state, max_steps=max_steps)
        return self._attach_correlation_trace(out)

    def stream(self, state: IncidentState, max_steps: int = 25) -> Generator[Tuple[str, IncidentState], None, None]:
        return langgraph_runner.stream_graph(self, state, max_steps=max_steps)

    def step(self, current_node: str, state: IncidentState) -> Tuple[Optional[str], IncidentState]:
        return langgraph_runner.step_graph(self, current_node, state)

    def execute_until_interrupt(
        self,
        state: IncidentState,
        max_steps: int = 25,
        start_node: Optional[str] = None,
    ) -> Tuple[bool, IncidentState]:
        is_paused, out = langgraph_runner.execute_until_interrupt(self, state, max_steps=max_steps, start_node=start_node)
        return is_paused, self._attach_correlation_trace(out)

    def resume_after_hitl(
        self,
        state: IncidentState,
        analyst_approved: bool,
        analyst_feedback: Optional[str] = None,
        allow_feedback_loop: Optional[bool] = None,
    ) -> IncidentState:
        out = hitl_orchestration.resume_after_hitl(
            self,
            state,
            analyst_approved,
            analyst_feedback=analyst_feedback,
            allow_feedback_loop=allow_feedback_loop,
        )
        return self._attach_correlation_trace(out)

    def resume_from_interrupt(
        self,
        state: IncidentState,
        decisions: Optional[List[Any]] = None,
        max_steps: int = 25,
        allow_feedback_loop: Optional[bool] = None,
    ) -> IncidentState:
        out = hitl_orchestration.resume_from_interrupt(
            self,
            state,
            decisions=decisions,
            max_steps=max_steps,
            allow_feedback_loop=allow_feedback_loop,
        )
        return self._attach_correlation_trace(out)

    def to_mermaid(
        self,
        include_theme_init: bool = False,
        use_langgraph_engine: Optional[bool] = None,
    ) -> str:
        use_lg = self.use_langgraph_engine if use_langgraph_engine is None else bool(use_langgraph_engine)
        return langgraph_runner.to_mermaid(self, use_lg, include_theme_init=include_theme_init)


def create_full_soc_pipeline(
    auto_approve: bool = False,
    enable_llm: bool = True,
    enable_rag: bool = True,
    enable_tiered_routing: bool = True,
    enable_security_guard: bool = True,
    hitl_hook: Optional[Callable[[IncidentState], Any]] = None,
    llm_provider: Optional[Any] = None,
    use_langgraph_engine: bool = True,
    enable_parallel_investigation: bool = False,
    ingestion_agent: Optional[Any] = None,
    triage_agent: Optional[Any] = None,
    threat_intel_agent: Optional[Any] = None,
    rca_agent: Optional[Any] = None,
    response_agent: Optional[Any] = None,
    reporting_agent: Optional[Any] = None,
    hitl_manager: Optional[HITLManager] = None,
    checkpointer: Optional[Any] = None,
    rag_kb: Optional[Any] = None,
    llm_enabled: Optional[bool] = None,
    enable_parallel_ensemble: bool = True,
    enable_feedback_loop: bool = True,
    max_reanalysis: int = 2,
    auto_instantiate_missing: bool = True,
) -> StateGraphOrchestrator:
    """Create a complete multi-agent SOC pipeline connected to all 6 Agents, RAG KB, and HITL."""
    soc_config.load_project_env()

    from src.logic.ingestion_flow import IngestionAgent
    from src.logic.rag_flow import RAGKnowledgeBaseTool
    from src.logic.rca_flow import RCAAgent
    from src.logic.reporting_flow import ReportingAgent
    from src.logic.response_flow import ResponseAgent
    from src.logic.threat_intel_flow import ThreatIntelAgent
    from src.logic.triage_flow import TriageAgent

    effective_llm = bool(enable_llm) if llm_enabled is None else bool(llm_enabled)
    resolved_provider = llm_provider
    if resolved_provider is None and effective_llm:
        resolved_provider = build_default_llm_provider()

    resolved_rag_kb = rag_kb
    if resolved_rag_kb is None and enable_rag:
        resolved_rag_kb = build_default_rag_kb(RAGKnowledgeBaseTool)

    scoped_rag_services: Dict[str, Any] = {}
    if enable_rag:
        try:
            from src.modules.pi.agent_rag_service import build_all_agent_rag_services

            scoped_rag_services = build_all_agent_rag_services(shared_rag_kb=resolved_rag_kb)
        except Exception:
            scoped_rag_services = {}

    def _maybe_build(existing: Optional[Any], cls: Any, **kwargs: Any) -> Optional[Any]:
        if existing is not None:
            return existing
        if not auto_instantiate_missing:
            return None
        return instantiate_agent_safe(cls, **kwargs)

    def _agent_provider(agent_id: str) -> Optional[Any]:
        if not effective_llm and resolved_provider is None:
            return None
        try:
            from src.lib.pipeline_utils import build_agent_llm_provider

            return build_agent_llm_provider(agent_id, fallback_provider=resolved_provider)
        except Exception:
            return resolved_provider

    resolved_ingestion = _maybe_build(
        ingestion_agent,
        IngestionAgent,
        llm_provider=_agent_provider("01_ingestion"),
        enable_llm_fallback=effective_llm,
        enable_security_guard=enable_security_guard,
        rag_kb=resolved_rag_kb,
        enable_rag=enable_rag,
    )
    resolved_triage = _maybe_build(
        triage_agent,
        TriageAgent,
        llm_provider=_agent_provider("02_triage"),
        enable_llm=effective_llm,
        enable_tiered_routing=enable_tiered_routing,
        enable_parallel_ensemble=enable_parallel_ensemble,
        enable_security_guard=enable_security_guard,
        rag_kb=resolved_rag_kb,
        enable_rag=enable_rag,
    )
    resolved_threat_intel = _maybe_build(
        threat_intel_agent,
        ThreatIntelAgent,
        llm_provider=_agent_provider("03_threat_intel"),
        enable_llm=effective_llm,
        enable_rag=enable_rag,
        rag_kb=resolved_rag_kb,
        enable_security_guard=enable_security_guard,
    )
    resolved_rca = _maybe_build(
        rca_agent,
        RCAAgent,
        llm_provider=_agent_provider("04_rca"),
        enable_llm=effective_llm,
        enable_rag=enable_rag,
        rag_kb=resolved_rag_kb,
        enable_security_guard=enable_security_guard,
    )
    resolved_response = _maybe_build(
        response_agent,
        ResponseAgent,
        llm_provider=_agent_provider("05_response"),
        enable_llm=effective_llm,
        enable_rag=enable_rag,
        rag_kb=resolved_rag_kb,
        enable_security_guard=enable_security_guard,
        require_approval_by_default=not auto_approve,
    )
    resolved_reporting = _maybe_build(
        reporting_agent,
        ReportingAgent,
        llm_provider=_agent_provider("06_reporting"),
        enable_llm=effective_llm,
        enable_rag=enable_rag,
        rag_kb=resolved_rag_kb,
        enable_security_guard=enable_security_guard,
    )

    if enable_rag and scoped_rag_services:
        for resolved_agent, default_aid in (
            (resolved_ingestion, "01_ingestion"),
            (resolved_triage, "02_triage"),
            (resolved_threat_intel, "03_threat_intel"),
            (resolved_rca, "04_rca"),
            (resolved_response, "05_response"),
            (resolved_reporting, "06_reporting"),
        ):
            if resolved_agent is None:
                continue
            aid = getattr(resolved_agent, "pi_agent_id", default_aid)
            if aid in scoped_rag_services and getattr(resolved_agent, "pi_rag_service", None) is None:
                try:
                    setattr(resolved_agent, "pi_rag_service", scoped_rag_services[aid])
                except Exception:
                    pass

    return StateGraphOrchestrator(
        ingestion_agent=resolved_ingestion,
        triage_agent=resolved_triage,
        threat_intel_agent=resolved_threat_intel,
        rca_agent=resolved_rca,
        response_agent=resolved_response,
        reporting_agent=resolved_reporting,
        hitl_manager=hitl_manager if hitl_manager is not None else HITLManager(),
        auto_approve=auto_approve,
        hitl_hook=hitl_hook,
        checkpointer=checkpointer,
        llm_provider=resolved_provider,
        rag_kb=resolved_rag_kb,
        use_langgraph_engine=use_langgraph_engine,
        enable_parallel_investigation=bool(enable_parallel_investigation),
        enable_feedback_loop=enable_feedback_loop,
        max_reanalysis=max_reanalysis,
        pi_rag_services=scoped_rag_services,
    )


create_soc_pipeline = create_full_soc_pipeline


def run_pipeline(
    state_or_raw: Union[IncidentState, Dict[str, Any], str],
    *,
    log_source: str = "manual",
    orchestrator: Optional[StateGraphOrchestrator] = None,
    interrupt_on_hitl: bool = False,
    max_steps: int = 25,
    **pipeline_kwargs: Any,
) -> Union[IncidentState, Tuple[bool, IncidentState]]:
    """Run the SOC pipeline from an IncidentState or raw log payload."""
    orch = orchestrator or create_full_soc_pipeline(**pipeline_kwargs)

    if isinstance(state_or_raw, IncidentState):
        state = state_or_raw
    elif isinstance(state_or_raw, dict) and (
        "incident_id" in state_or_raw or "raw_logs" in state_or_raw or "parsed_events" in state_or_raw
    ):
        state = coerce_incident_state(state_or_raw)
    elif isinstance(state_or_raw, dict) and "rule" in state_or_raw and "agent" in state_or_raw and (
        orch.ingestion_agent is not None and hasattr(orch.ingestion_agent, "create_incident_state")
    ):
        state = orch.ingestion_agent.create_incident_state([state_or_raw])
    else:
        raw_payload = (
            json.dumps(state_or_raw, ensure_ascii=False)
            if isinstance(state_or_raw, dict)
            else str(state_or_raw)
        )
        raw_log = RawLogInput(log_source=log_source, raw_payload=raw_payload)
        state = IncidentState(
            incident_id=f"INC-RAW-{uuid.uuid4().hex[:8].upper()}",
            raw_logs=[raw_log],
            status=IncidentStatus.NEW,
        )

    if interrupt_on_hitl:
        return orch.execute_until_interrupt(state, max_steps=max_steps)
    return orch.invoke(state, max_steps=max_steps)


def execute_until_interrupt(
    orchestrator: StateGraphOrchestrator,
    state: IncidentState,
    max_steps: int = 25,
    start_node: Optional[str] = None,
) -> Tuple[bool, IncidentState]:
    """Execute pipeline until HITL interrupt or completion."""
    return langgraph_runner.execute_until_interrupt(
        orchestrator,
        state,
        max_steps=max_steps,
        start_node=start_node,
    )


def resume_from_interrupt(
    orchestrator: StateGraphOrchestrator,
    state: IncidentState,
    decisions: Optional[List[Any]] = None,
    max_steps: int = 25,
    allow_feedback_loop: Optional[bool] = None,
) -> IncidentState:
    """Resume pipeline from HITL interrupt after analyst decisions."""
    return hitl_orchestration.resume_from_interrupt(
        orchestrator,
        state,
        decisions=decisions,
        max_steps=max_steps,
        allow_feedback_loop=allow_feedback_loop,
    )


def to_mermaid(orchestrator: StateGraphOrchestrator, include_theme_init: bool = False) -> str:
    """Render the pipeline DAG in Mermaid flowchart format."""
    return langgraph_runner.to_mermaid(
        orchestrator,
        getattr(orchestrator, "use_langgraph_engine", False),
        include_theme_init=include_theme_init,
    )


__all__ = [
    "START",
    "END",
    "HAS_LANGGRAPH",
    "LG_START",
    "LG_END",
    "LangGraphStateGraph",
    "MemorySaver",
    "JsonPlusSerializer",
    "ALLOWED_MSGPACK_MODULES",
    "StateGraphOrchestrator",
    "create_full_soc_pipeline",
    "create_soc_pipeline",
    "run_pipeline",
    "execute_until_interrupt",
    "resume_from_interrupt",
    "to_mermaid",
]
