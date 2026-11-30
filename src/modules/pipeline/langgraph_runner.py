# -*- coding: utf-8 -*-
"""
src/modules/pipeline/langgraph_runner.py
LangGraph StateGraph compilation, MemorySaver msgpack registration, fallback DAG execution,
step/stream/interrupt runners, thread-safe checkpointing, and Mermaid diagram delegation.
"""

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Generator, List, Optional, Tuple, Union

from design.modules.pipeline.langgraph_runner import render_mermaid_flowchart
from src.lib.pipeline_utils import (
    NODE_TO_AGENT_NAME,
    coerce_incident_state,
    resolve_node_provider,
    sync_timing_telemetry,
)
from src.lib.schemas import (
    ActionAdjustment,
    ActionScriptBundle,
    ActionType,
    AttackCategory,
    CAPAItem,
    CIADimension,
    DeepRCABreakdown,
    DiscordDeliveryResult,
    EmailDeliveryResult,
    HighFidelityProcessNode,
    ImpactAssessment,
    IncidentPhase,
    IncidentReport,
    IncidentStatus,
    IoCItem,
    LLMCallTelemetry,
    LLMCompletionResult,
    LLMHealthStatus,
    MultiDimensionalCTIScore,
    OperationalMetrics,
    ParsedEvent,
    ProcessNode,
    RawLogInput,
    RCALLMAnalysis,
    RecommendedAction,
    ReportingLLMSynthesis,
    ResponseLLMStrategy,
    RootCauseAnalysis,
    SeverityLevel,
    ThreatIntelEnrichment,
    ThreatIntelLLMAnalysis,
    TriageCoTSteps,
    TriageLLMResult,
    TriageOutput,
    VerificationGateItem,
    WazuhAgentInfo,
    WazuhAlert,
    WazuhMitreInfo,
    WazuhRuleInfo,
)
from src.lib.state import IncidentState, StateTransition
from src.modules.hitl.hitl_manager import HITLManager
from src.modules.hitl.hitl_orchestration import pause_before_hitl_state

try:
    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
    from langgraph.graph import END as LG_END
    from langgraph.graph import START as LG_START
    from langgraph.graph import StateGraph as LangGraphStateGraph

    HAS_LANGGRAPH = True
except ImportError:
    HAS_LANGGRAPH = False
    LangGraphStateGraph = None
    MemorySaver = None
    JsonPlusSerializer = None
    LG_START = "__start__"
    LG_END = "__end__"

logger = logging.getLogger("LangGraphRunner")

START = "__start__"
END = "__end__"

# All Pydantic models serialized by LangGraph MemorySaver to prevent unregistered-type warnings.
ALLOWED_MSGPACK_MODULES = [
    SeverityLevel,
    IncidentStatus,
    ActionType,
    IncidentPhase,
    AttackCategory,
    WazuhMitreInfo,
    WazuhRuleInfo,
    WazuhAgentInfo,
    WazuhAlert,
    RawLogInput,
    ParsedEvent,
    TriageOutput,
    TriageCoTSteps,
    TriageLLMResult,
    MultiDimensionalCTIScore,
    IoCItem,
    ThreatIntelEnrichment,
    ThreatIntelLLMAnalysis,
    ProcessNode,
    HighFidelityProcessNode,
    RootCauseAnalysis,
    RCALLMAnalysis,
    ActionScriptBundle,
    RecommendedAction,
    ActionAdjustment,
    ResponseLLMStrategy,
    OperationalMetrics,
    CIADimension,
    ImpactAssessment,
    DeepRCABreakdown,
    VerificationGateItem,
    CAPAItem,
    ReportingLLMSynthesis,
    IncidentReport,
    DiscordDeliveryResult,
    EmailDeliveryResult,
    LLMHealthStatus,
    LLMCallTelemetry,
    LLMCompletionResult,
    StateTransition,
    IncidentState,
]


def create_memory_saver() -> Optional[Any]:
    """Instantiate a LangGraph MemorySaver configured with allowed msgpack schema classes."""
    if not HAS_LANGGRAPH or MemorySaver is None:
        return None
    serde = (
        JsonPlusSerializer(allowed_msgpack_modules=ALLOWED_MSGPACK_MODULES)
        if JsonPlusSerializer is not None
        else None
    )
    return MemorySaver(serde=serde) if serde is not None else MemorySaver()


def run_node_with_metrics(
    orchestrator: Any,
    node_name: str,
    fn: Callable[[IncidentState], IncidentState],
    state: Any,
    engine_mode: Optional[str] = None,
) -> IncidentState:
    """Execute one graph node inside LLM telemetry scope and record latency/tiered metrics."""
    current_state = coerce_incident_state(state)
    use_lg = bool(getattr(orchestrator, "use_langgraph_engine", True)) if orchestrator is not None else False
    resolved_mode = engine_mode or ("langgraph" if (HAS_LANGGRAPH and use_lg) else "fallback_loop")
    provider = resolve_node_provider(orchestrator, node_name)
    agent_name = NODE_TO_AGENT_NAME.get(node_name, node_name)
    history_before = len(current_state.history)

    scope_token = None
    has_scope_api = (
        provider is not None
        and hasattr(provider, "begin_telemetry_scope")
        and hasattr(provider, "end_telemetry_scope")
    )
    if has_scope_api:
        scope_token = provider.begin_telemetry_scope(
            current_state,
            agent_name=agent_name,
            node=node_name,
        )

    t0 = time.perf_counter()
    records: List[Any] = []
    try:
        updated_state = coerce_incident_state(fn(current_state))
    finally:
        if has_scope_api:
            try:
                records = provider.end_telemetry_scope(scope_token) or []
            except Exception as exc:
                logger.debug(f"Không thể đóng telemetry scope cho node '{node_name}': {exc}")
                records = []

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    for rec in records:
        updated_state.record_llm_telemetry(rec)

    if node_name == "triage" and not records:
        new_transitions = updated_state.history[history_before:]
        tiered_meta = next(
            (
                t.metadata
                for t in new_transitions
                if isinstance(t.metadata, dict)
                and t.metadata.get("tiered_routing") in ("fast_heuristic", True)
                and not t.metadata.get("llm_called")
            ),
            None,
        )
        if tiered_meta is not None:
            updated_state.record_llm_telemetry(
                LLMCallTelemetry(
                    agent_name="TriageAgent",
                    node="triage",
                    model_tier="fast",
                    provider_used="skipped_tiered",
                    model="Tiered-Fast-Heuristic",
                    latency_ms=elapsed_ms,
                    prompt_tokens=0,
                    completion_tokens=0,
                    total_tokens=0,
                    success=True,
                    fallback_reason="tiered_fast_heuristic",
                )
            )

    status_val = (
        updated_state.status.value
        if hasattr(updated_state.status, "value")
        else str(updated_state.status)
    )
    updated_state.record_workflow_telemetry(
        node=node_name,
        latency_ms=elapsed_ms,
        engine_mode=resolved_mode,
        status=status_val,
    )
    sync_timing_telemetry(updated_state)
    return updated_state


def wrap_node_for_langgraph(
    orchestrator: Any,
    node_name: str,
    func: Callable[[IncidentState], IncidentState],
) -> Callable[[Any], IncidentState]:
    """Wrap a node handler for LangGraph StateGraph execution with metrics."""
    def _node_adapter(state: Any) -> IncidentState:
        return run_node_with_metrics(
            orchestrator=orchestrator,
            node_name=node_name,
            fn=func,
            state=state,
            engine_mode="langgraph",
        )

    return _node_adapter


def build_langgraph_builder(orchestrator: Any) -> Any:
    """Build a fresh LangGraphStateGraph(IncidentState) from orchestrator facade registry."""
    if not HAS_LANGGRAPH or LangGraphStateGraph is None:
        raise RuntimeError("Thư viện 'langgraph' chưa được cài đặt hoặc không khả dụng.")

    builder = LangGraphStateGraph(IncidentState)
    for name, func in orchestrator.nodes.items():
        builder.add_node(name, wrap_node_for_langgraph(orchestrator, name, func))

    if orchestrator.entry_point and orchestrator.entry_point in orchestrator.nodes and START not in orchestrator.edges:
        builder.add_edge(LG_START, orchestrator.entry_point)

    for from_node, to_node in orchestrator.edges.items():
        src = LG_START if from_node == START else from_node
        dst = LG_END if to_node == END else to_node
        builder.add_edge(src, dst)

    for source_node, (condition_fn, path_map) in orchestrator.conditional_edges.items():
        lg_path_map = {k: (LG_END if v == END else v) for k, v in path_map.items()}

        def _cond_adapter(
            state_in: Any,
            _fn: Callable[[IncidentState], str] = condition_fn,
        ) -> str:
            return _fn(coerce_incident_state(state_in))

        builder.add_conditional_edges(source_node, _cond_adapter, lg_path_map)

    return builder


def compile_graph(
    orchestrator: Any,
    checkpointer: Any = None,
    interrupt_before: Optional[List[str]] = None,
    interrupt_after: Optional[List[str]] = None,
) -> Any:
    """Compile the orchestrator graph into a LangGraph CompiledStateGraph."""
    if not HAS_LANGGRAPH:
        raise RuntimeError("Thư viện 'langgraph' chưa được cài đặt hoặc không khả dụng.")
    builder = build_langgraph_builder(orchestrator)
    orchestrator._lg_builder = builder
    cp = checkpointer if checkpointer is not None else getattr(orchestrator, "_memory_saver", None)
    compile_kwargs: Dict[str, Any] = {"checkpointer": cp}
    if interrupt_before:
        compile_kwargs["interrupt_before"] = list(interrupt_before)
    if interrupt_after:
        compile_kwargs["interrupt_after"] = list(interrupt_after)
    compiled = builder.compile(**compile_kwargs)
    if checkpointer is None and not interrupt_before and not interrupt_after:
        orchestrator._compiled_app = compiled
    return compiled


def get_langgraph_app(orchestrator: Any) -> Any:
    """Return cached compiled LangGraph app or compile on demand."""
    if getattr(orchestrator, "_compiled_app", None) is None:
        return compile_graph(orchestrator)
    return orchestrator._compiled_app


def get_langgraph_interrupt_app(orchestrator: Any) -> Any:
    """Return compiled LangGraph app configured with `interrupt_before=['hitl_approval']`."""
    if getattr(orchestrator, "_compiled_interrupt_app", None) is None:
        ib = ["hitl_approval"] if "hitl_approval" in orchestrator.nodes else None
        orchestrator._compiled_interrupt_app = compile_graph(orchestrator, interrupt_before=ib)
    return orchestrator._compiled_interrupt_app


def allocate_thread_id(orchestrator: Any, incident_id: str) -> str:
    """Allocate and register a unique thread_id for an incident run."""
    tid = f"{incident_id}:{uuid.uuid4().hex[:8]}"
    lock = getattr(orchestrator, "_thread_lock", None)
    if lock is not None:
        with lock:
            orchestrator._active_threads[incident_id] = tid
    else:
        orchestrator._active_threads[incident_id] = tid
    return tid


def hitl_predecessor(orchestrator: Any) -> Optional[str]:
    """Identify the predecessor node leading into `hitl_approval`."""
    if "response" in orchestrator.nodes:
        return "response"
    for src, dst in orchestrator.edges.items():
        if dst == "hitl_approval" and src != START:
            return src
    return None


def get_next_node(orchestrator: Any, current_node: str, state: IncidentState) -> str:
    """Resolve the next node using conditional_edges first, then direct edges."""
    if current_node in orchestrator.conditional_edges:
        condition_fn, path_map = orchestrator.conditional_edges[current_node]
        branch_key = condition_fn(state)
        next_node = path_map.get(branch_key, END)
        logger.debug(f"Conditional Edge [{current_node}] -> '{branch_key}' -> [{next_node}]")
        return next_node
    if current_node in orchestrator.edges:
        return orchestrator.edges[current_node]
    return END


def invoke_fallback_loop(
    orchestrator: Any,
    current_state: IncidentState,
    max_steps: int = 25,
    start_node: Optional[str] = None,
) -> IncidentState:
    """Execute the graph sequentially in pure Python fallback mode."""
    current_node = start_node or orchestrator.entry_point
    step_count = 0

    while current_node != END and step_count < max_steps:
        step_count += 1
        if current_node not in orchestrator.nodes:
            raise ValueError(f"Node không hợp lệ hoặc chưa đăng ký trong đồ thị: '{current_node}'")

        current_state = run_node_with_metrics(
            orchestrator,
            current_node,
            orchestrator.nodes[current_node],
            current_state,
            engine_mode="fallback_loop",
        )

        if current_state.status == IncidentStatus.AWAITING_APPROVAL:
            logger.info(
                f"[{current_state.incident_id}] Pipeline tạm dừng tại Node '{current_node}' "
                "với trạng thái AWAITING_APPROVAL để chờ phê duyệt từ chuyên viên SOC."
            )
            break

        current_node = get_next_node(orchestrator, current_node, current_state)

    if step_count >= max_steps:
        logger.warning(f"Pipeline dừng do đạt giới hạn số bước tối đa ({max_steps})")

    current_state.workflow_telemetry["engine_mode"] = "fallback_loop"
    current_state.execution_metrics["engine_mode"] = "fallback_loop"
    return current_state


def invoke_graph(
    orchestrator: Any,
    state: Union[IncidentState, Dict[str, Any]],
    max_steps: int = 25,
) -> IncidentState:
    """Execute the full SOC pipeline via LangGraph or fallback loop."""
    current_state = coerce_incident_state(state)
    logger.info(f"Khởi động pipeline StateGraph cho sự cố: {current_state.incident_id}")

    if HAS_LANGGRAPH and getattr(orchestrator, "use_langgraph_engine", True):
        app = get_langgraph_app(orchestrator)
        tid = allocate_thread_id(orchestrator, current_state.incident_id)
        cfg = {
            "configurable": {"thread_id": tid},
            "recursion_limit": max(max_steps + 5, 25),
        }
        raw_out = app.invoke(current_state, config=cfg)
        result_state = coerce_incident_state(raw_out)
        result_state.workflow_telemetry["engine_mode"] = "langgraph"
        result_state.execution_metrics["engine_mode"] = "langgraph"
        return result_state

    return invoke_fallback_loop(orchestrator, current_state, max_steps=max_steps)


def stream_graph(
    orchestrator: Any,
    state: Union[IncidentState, Dict[str, Any]],
    max_steps: int = 25,
) -> Generator[Tuple[str, IncidentState], None, None]:
    """Stream `(node_name, updated_state)` updates node by node."""
    current_state = coerce_incident_state(state)

    if HAS_LANGGRAPH and getattr(orchestrator, "use_langgraph_engine", True):
        app = get_langgraph_app(orchestrator)
        tid = allocate_thread_id(orchestrator, current_state.incident_id)
        cfg = {
            "configurable": {"thread_id": tid},
            "recursion_limit": max(max_steps + 5, 25),
        }
        for chunk in app.stream(current_state, config=cfg, stream_mode="updates"):
            if not isinstance(chunk, dict):
                continue
            for node_name, node_output in chunk.items():
                if node_name == "__interrupt__":
                    continue
                coerced = coerce_incident_state(node_output)
                coerced.workflow_telemetry["engine_mode"] = "langgraph"
                coerced.execution_metrics["engine_mode"] = "langgraph"
                yield (node_name, coerced)
                if coerced.status == IncidentStatus.AWAITING_APPROVAL:
                    logger.info(f"[{coerced.incident_id}] Stream dừng tại trạng thái AWAITING_APPROVAL.")
                    return
        return

    current_node = orchestrator.entry_point
    step_count = 0
    while current_node != END and step_count < max_steps:
        step_count += 1
        if current_node not in orchestrator.nodes:
            break

        current_state = run_node_with_metrics(
            orchestrator,
            current_node,
            orchestrator.nodes[current_node],
            current_state,
            engine_mode="fallback_loop",
        )
        yield (current_node, current_state)

        if current_state.status == IncidentStatus.AWAITING_APPROVAL:
            logger.info(f"[{current_state.incident_id}] Stream dừng tại trạng thái AWAITING_APPROVAL.")
            break

        current_node = get_next_node(orchestrator, current_node, current_state)


def step_graph(
    orchestrator: Any,
    current_node: str,
    state: Union[IncidentState, Dict[str, Any]],
) -> Tuple[Optional[str], IncidentState]:
    """Execute a single graph node and return `(next_node, updated_state)`."""
    current_state = coerce_incident_state(state)
    if current_node not in orchestrator.nodes:
        raise ValueError(f"Node không tồn tại: '{current_node}'")

    if current_node == "hitl_approval":
        hitl_mgr = getattr(orchestrator, "hitl_manager", None) or HITLManager()
        pending = hitl_mgr.get_pending_actions(current_state)
        if (
            pending
            and not getattr(orchestrator, "auto_approve", False)
            and current_state.analyst_approved is None
            and getattr(orchestrator, "hitl_hook", None) is None
        ):
            current_state = pause_before_hitl_state(orchestrator, current_state)
            return ("hitl_approval", current_state)

    use_lg = bool(getattr(orchestrator, "use_langgraph_engine", True))
    engine_mode = "langgraph" if (HAS_LANGGRAPH and use_lg) else "fallback_loop"
    current_state = run_node_with_metrics(
        orchestrator,
        current_node,
        orchestrator.nodes[current_node],
        current_state,
        engine_mode=engine_mode,
    )

    if current_state.status == IncidentStatus.AWAITING_APPROVAL:
        return ("hitl_approval", current_state)

    next_node = get_next_node(orchestrator, current_node, current_state)
    if (
        current_node == "triage"
        and next_node == "enrichment"
        and getattr(orchestrator, "enable_parallel_investigation", False)
    ):
        next_node = "parallel_investigation"
    return (next_node if next_node != END else None, current_state)


def execute_until_interrupt_fallback(
    orchestrator: Any,
    current_state: IncidentState,
    max_steps: int = 25,
    start_node: Optional[str] = None,
) -> Tuple[bool, IncidentState]:
    """Fallback loop implementation for `execute_until_interrupt`."""
    current_node = start_node or orchestrator.entry_point
    step_count = 0

    while current_node != END and step_count < max_steps:
        step_count += 1
        if current_node not in orchestrator.nodes:
            raise ValueError(f"Node không hợp lệ hoặc chưa đăng ký trong đồ thị: '{current_node}'")

        if current_node == "hitl_approval":
            hitl_mgr = getattr(orchestrator, "hitl_manager", None) or HITLManager()
            pending = hitl_mgr.get_pending_actions(current_state)
            if (
                pending
                and not getattr(orchestrator, "auto_approve", False)
                and current_state.analyst_approved is None
                and getattr(orchestrator, "hitl_hook", None) is None
            ):
                current_state = pause_before_hitl_state(orchestrator, current_state)
                current_state.workflow_telemetry["engine_mode"] = "fallback_loop"
                current_state.execution_metrics["engine_mode"] = "fallback_loop"
                return (True, current_state)

        current_state = run_node_with_metrics(
            orchestrator,
            current_node,
            orchestrator.nodes[current_node],
            current_state,
            engine_mode="fallback_loop",
        )

        if current_state.status == IncidentStatus.AWAITING_APPROVAL:
            return (True, current_state)

        current_node = get_next_node(orchestrator, current_node, current_state)

    current_state.workflow_telemetry["engine_mode"] = "fallback_loop"
    current_state.execution_metrics["engine_mode"] = "fallback_loop"
    return (False, current_state)


def execute_until_interrupt(
    orchestrator: Any,
    state: Union[IncidentState, Dict[str, Any]],
    max_steps: int = 25,
    start_node: Optional[str] = None,
) -> Tuple[bool, IncidentState]:
    """Execute StateGraph from `start_node` (or entry_point) up to HITL interrupt or END."""
    current_state = coerce_incident_state(state)
    logger.info(f"Khởi động execute_until_interrupt cho sự cố: {current_state.incident_id}")

    if not (HAS_LANGGRAPH and getattr(orchestrator, "use_langgraph_engine", True)):
        return execute_until_interrupt_fallback(
            orchestrator, current_state, max_steps=max_steps, start_node=start_node
        )

    app_int = get_langgraph_interrupt_app(orchestrator)
    tid = allocate_thread_id(orchestrator, current_state.incident_id)
    cfg = {
        "configurable": {"thread_id": tid},
        "recursion_limit": max(max_steps + 5, 25),
    }

    if start_node is not None and start_node != orchestrator.entry_point:
        if start_node not in orchestrator.nodes:
            raise ValueError(f"Node không hợp lệ hoặc chưa đăng ký trong đồ thị: '{start_node}'")
        if start_node == "hitl_approval":
            predecessor = hitl_predecessor(orchestrator)
            if predecessor:
                app_int.update_state(cfg, current_state.model_dump(), as_node=predecessor)
                raw_out: Any = current_state.model_dump()
            else:
                return execute_until_interrupt_fallback(
                    orchestrator, current_state, max_steps=max_steps, start_node=start_node
                )
        else:
            current_state = run_node_with_metrics(
                orchestrator,
                start_node,
                orchestrator.nodes[start_node],
                current_state,
                engine_mode="langgraph",
            )
            if current_state.status == IncidentStatus.AWAITING_APPROVAL:
                return (True, current_state)
            app_int.update_state(cfg, current_state.model_dump(), as_node=start_node)
            snap_mid = app_int.get_state(cfg)
            if snap_mid and snap_mid.next:
                raw_out = app_int.invoke(None, config=cfg)
            else:
                raw_out = current_state
    else:
        raw_out = app_int.invoke(current_state, config=cfg)

    snap = app_int.get_state(cfg)
    coerced = coerce_incident_state(raw_out)
    coerced.workflow_telemetry["engine_mode"] = "langgraph"
    coerced.execution_metrics["engine_mode"] = "langgraph"

    if snap and "hitl_approval" in (snap.next or ()):
        hitl_mgr = getattr(orchestrator, "hitl_manager", None) or HITLManager()
        pending = hitl_mgr.get_pending_actions(coerced)
        if (
            pending
            and not getattr(orchestrator, "auto_approve", False)
            and coerced.analyst_approved is None
            and getattr(orchestrator, "hitl_hook", None) is None
        ):
            coerced = pause_before_hitl_state(orchestrator, coerced)
            predecessor = hitl_predecessor(orchestrator)
            if predecessor:
                app_int.update_state(cfg, coerced.model_dump(), as_node=predecessor)
            logger.info(f"[{coerced.incident_id}] Pipeline tạm dừng (is_paused=True) tại Node hitl_approval.")
            return (True, coerced)

        loop_guard = 0
        while snap and "hitl_approval" in (snap.next or ()) and loop_guard < max_steps:
            loop_guard += 1
            raw_out = app_int.invoke(None, config=cfg)
            coerced = coerce_incident_state(raw_out)
            coerced.workflow_telemetry["engine_mode"] = "langgraph"
            coerced.execution_metrics["engine_mode"] = "langgraph"
            if coerced.status == IncidentStatus.AWAITING_APPROVAL:
                return (True, coerced)
            snap = app_int.get_state(cfg)
        return (False, coerced)

    return (False, coerced)


def checkpoint_state(orchestrator: Any, state: IncidentState, node_name: str) -> Dict[str, Any]:
    """Thread-safely record a node checkpoint snapshot onto state and orchestrator checkpointer."""
    snapshot = {
        "node": node_name,
        "status": state.status.value,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "parsed_events_count": len(state.parsed_events),
        "has_triage": state.triage_result is not None,
        "has_threat_intel": state.threat_intel is not None,
        "has_rca": state.rca_result is not None,
        "has_report": state.final_report is not None,
    }
    state.checkpoints[node_name] = snapshot
    if orchestrator is None:
        return snapshot

    lock = getattr(orchestrator, "_checkpoint_lock", None)
    checkpointer = getattr(orchestrator, "checkpointer", None)
    if checkpointer is not None:
        if lock is not None:
            with lock:
                inc_cps = checkpointer.setdefault(state.incident_id, {})
                inc_cps[node_name] = snapshot
        else:
            if state.incident_id not in checkpointer:
                checkpointer[state.incident_id] = {}
            checkpointer[state.incident_id][node_name] = snapshot
    return snapshot


def get_checkpoint(state: IncidentState, node_name: str) -> Optional[Dict[str, Any]]:
    """Retrieve a stored node checkpoint snapshot from IncidentState."""
    return state.checkpoints.get(node_name)


def get_transition_history(state: IncidentState) -> List[StateTransition]:
    """Return full state transition history list."""
    return state.history


def _normalize_langgraph_mermaid(
    mermaid_text: str,
    *,
    parallel_enabled: bool = False,
    include_theme_init: bool = False,
) -> str:
    """Normalize LangGraph `draw_mermaid()` output to standard `flowchart TD`."""
    text = (mermaid_text or "").strip()
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            text = parts[2].strip()
    lines = text.splitlines()
    if lines:
        first = lines[0].strip()
        if first.startswith("graph TD") or first.startswith("graph LR"):
            direction = "LR" if "LR" in first else "TD"
            lines[0] = f"flowchart {direction}"
        elif not first.startswith("flowchart"):
            lines.insert(0, "flowchart TD")
    normalized = "\n".join(lines).strip()
    if include_theme_init and "%%{init:" not in normalized:
        header_line = render_mermaid_flowchart(
            enable_parallel_investigation=parallel_enabled,
            include_theme_init=True,
        ).splitlines()[0]
        if header_line.startswith("%%{init:"):
            normalized = f"{header_line}\n{normalized}"
    return normalized


def to_mermaid(
    orchestrator: Any,
    use_langgraph_engine: bool = False,
    *,
    include_theme_init: bool = False,
) -> str:
    """Render orchestrator workflow as Mermaid flowchart via `design.modules.pipeline.langgraph_runner`."""
    parallel_enabled = bool(getattr(orchestrator, "enable_parallel_investigation", False))
    if use_langgraph_engine and HAS_LANGGRAPH and orchestrator is not None:
        try:
            app = get_langgraph_app(orchestrator)
            raw_mermaid = app.get_graph().draw_mermaid()
            return _normalize_langgraph_mermaid(
                raw_mermaid,
                parallel_enabled=parallel_enabled,
                include_theme_init=include_theme_init,
            )
        except Exception as exc:
            logger.warning(f"Không thể sinh mermaid từ LangGraph app: {exc}")

    return render_mermaid_flowchart(
        enable_parallel_investigation=parallel_enabled,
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
    "create_memory_saver",
    "run_node_with_metrics",
    "wrap_node_for_langgraph",
    "build_langgraph_builder",
    "compile_graph",
    "get_langgraph_app",
    "get_langgraph_interrupt_app",
    "allocate_thread_id",
    "hitl_predecessor",
    "get_next_node",
    "invoke_fallback_loop",
    "invoke_graph",
    "stream_graph",
    "step_graph",
    "execute_until_interrupt_fallback",
    "execute_until_interrupt",
    "checkpoint_state",
    "get_checkpoint",
    "get_transition_history",
    "to_mermaid",
]
