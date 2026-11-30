# -*- coding: utf-8 -*-
"""
src/modules/pipeline/parallel_investigation.py
Two-phase Fork-Join parallel investigation (Threat Intel CTI || deterministic RCA)
with ContextVar propagation, Self-Correction preservation, and CTI-RCA correlation join.
"""

import concurrent.futures
import contextvars
import logging
import re
from typing import Any, Callable, Optional

from src.lib.event_mitre_utils import infer_tactics_from_mitre
from src.lib.network_utils import is_private_ip
from src.lib.pipeline_utils import (
    call_with_supported_kwargs,
    run_node_with_metrics as lib_run_node_with_metrics,
)
from src.lib.schemas import IncidentStatus, RootCauseAnalysis, ThreatIntelEnrichment
from src.lib.state import IncidentState
from src.modules.pipeline.stage_nodes import enrichment_node as default_enrichment_node
from src.modules.pipeline.stage_nodes import rca_node as default_rca_node

try:
    import langgraph.graph  # noqa: F401

    _HAS_LANGGRAPH = True
except ImportError:
    _HAS_LANGGRAPH = False

logger = logging.getLogger("ParallelInvestigation")


def _emit_checkpoint(
    orchestrator: Any,
    state: IncidentState,
    node_name: str,
    checkpoint_fn: Optional[Callable[[IncidentState, str], None]] = None,
) -> None:
    if callable(checkpoint_fn):
        checkpoint_fn(state, node_name)
        return
    ckpt_method = getattr(orchestrator, "_checkpoint", None) if orchestrator is not None else None
    if callable(ckpt_method):
        ckpt_method(state, node_name)


def run_rca_phase1(
    orchestrator: Any,
    state: IncidentState,
    *,
    fallback_rca_fn: Optional[Callable[[IncidentState], IncidentState]] = None,
    checkpoint_fn: Optional[Callable[[IncidentState, str], None]] = None,
) -> IncidentState:
    """Phase 1 of Fork-Join investigation: deterministic RCA (`run_llm=False` if supported)."""
    rca_agent = getattr(orchestrator, "rca_agent", None) if orchestrator is not None else None
    if rca_agent is not None:
        if hasattr(rca_agent, "analyze_state"):
            state = call_with_supported_kwargs(rca_agent.analyze_state, state, run_llm=False)
        elif hasattr(rca_agent, "analyze_events"):
            state.rca_result = rca_agent.analyze_events(
                state.parsed_events, threat_intel=state.threat_intel
            )
        _emit_checkpoint(orchestrator, state, "rca", checkpoint_fn)
        return state

    if callable(fallback_rca_fn):
        return fallback_rca_fn(state)
    return default_rca_node(orchestrator, state)


def reconcile_cti_and_rca(state: IncidentState) -> IncidentState:
    """Fallback Join correlation merging CTI C2 IPs and MITRE tactics into RCA & CTI."""
    if state.rca_result is None or state.threat_intel is None:
        return state

    rca_res = state.rca_result
    cti = state.threat_intel

    existing_tactics = list(rca_res.mitre_tactics or [])
    for inferred in infer_tactics_from_mitre(cti.mitre_techniques or []):
        if inferred not in existing_tactics:
            existing_tactics.append(inferred)
    rca_res.mitre_tactics = existing_tactics

    iocs = cti.extracted_iocs or cti.indicators or []
    malicious_ext_ips = sorted(
        {
            ioc.value
            for ioc in iocs
            if ioc.is_malicious
            and str(ioc.ioc_type or "").upper() == "IP"
            and ioc.value
            and not is_private_ip(ioc.value, allow_doc_test_nets=True, invalid_as_private=True)
        }
    )
    if malicious_ext_ips:
        current_scope = rca_res.attack_scope or ""
        missing_ips = [ip for ip in malicious_ext_ips if ip not in current_scope]
        if missing_ips:
            extra = f"Kết nối C2 ngoại lai (CTI): {', '.join(missing_ips)}"
            rca_res.attack_scope = f"{current_scope} | {extra}" if current_scope else extra

        actors = [a for a in (cti.related_threat_actors or []) if a and "Unknown" not in a]
        actor_note = f" (Threat Actors: {', '.join(actors)})" if actors else ""
        c2_line = (
            f"5. Bối cảnh CTI & C2: Ghi nhận máy chủ C2 ngoại lai "
            f"{', '.join(malicious_ext_ips)}{actor_note}."
        )
        if "Không ghi nhận máy chủ C2 ngoài mạng" in (rca_res.root_cause_summary or ""):
            rca_res.root_cause_summary = re.sub(
                r"5\.\s*Bối cảnh CTI & C2:\s*Không ghi nhận máy chủ C2 ngoài mạng\.?",
                c2_line,
                rca_res.root_cause_summary,
            )
        elif not any(ip in (rca_res.root_cause_summary or "") for ip in malicious_ext_ips):
            rca_res.root_cause_summary = (
                f"{rca_res.root_cause_summary}\n{c2_line}"
                if rca_res.root_cause_summary
                else c2_line
            )

    existing_techs = list(cti.mitre_techniques or [])
    for node in getattr(rca_res, "high_fidelity_tree", None) or []:
        for tech in getattr(node, "mitre_techniques", None) or []:
            if tech and tech not in existing_techs:
                existing_techs.append(tech)
    cti.mitre_techniques = existing_techs
    return state


def parallel_investigation_node(
    orchestrator: Any,
    state: IncidentState,
    *,
    enrichment_fn: Optional[Callable[[IncidentState], IncidentState]] = None,
    rca_fn: Optional[Callable[[IncidentState], IncidentState]] = None,
    run_node_fn: Optional[Callable[..., IncidentState]] = None,
    checkpoint_fn: Optional[Callable[[IncidentState, str], None]] = None,
) -> IncidentState:
    """Execute Threat Intel CTI || deterministic RCA in parallel, then correlate on join."""
    logger.info(
        f"[{state.incident_id}] Kích hoạt Parallel Investigation Node (Threat Intel CTI || RCA)..."
    )

    base_history_len = len(state.history)
    base_tel_len = len(state.llm_telemetry)
    use_lg = bool(getattr(orchestrator, "use_langgraph_engine", True)) if orchestrator is not None else False
    engine_mode = (
        (state.execution_metrics or {}).get("engine_mode")
        or (state.workflow_telemetry or {}).get("engine_mode")
        or ("langgraph" if (_HAS_LANGGRAPH and use_lg) else "fallback_loop")
    )

    exec_node = (
        run_node_fn
        if callable(run_node_fn)
        else (
            getattr(orchestrator, "_run_node_with_metrics", None)
            if orchestrator is not None and callable(getattr(orchestrator, "_run_node_with_metrics", None))
            else (
                lambda node_name, fn, st, mode=None: lib_run_node_with_metrics(
                    orchestrator, node_name, fn, st, engine_mode=mode
                )
            )
        )
    )

    cti_handler = enrichment_fn or (
        getattr(orchestrator, "enrichment_node", None)
        if orchestrator is not None and callable(getattr(orchestrator, "enrichment_node", None))
        else (lambda s: default_enrichment_node(orchestrator, s))
    )
    rca_phase1_handler = lambda s: run_rca_phase1(
        orchestrator,
        s,
        fallback_rca_fn=rca_fn,
        checkpoint_fn=checkpoint_fn,
    )

    # Fork deep-copied states and propagate ContextVars across ThreadPoolExecutor workers.
    state_cti = state.model_copy(deep=True)
    state_rca = state.model_copy(deep=True)
    ctx_cti = contextvars.copy_context()
    ctx_rca = contextvars.copy_context()

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        future_cti = executor.submit(
            ctx_cti.run,
            exec_node,
            "enrichment",
            cti_handler,
            state_cti,
            engine_mode,
        )
        future_rca = executor.submit(
            ctx_rca.run,
            exec_node,
            "rca",
            rca_phase1_handler,
            state_rca,
            engine_mode,
        )

        try:
            res_cti = future_cti.result()
        except Exception as ex_cti:
            logger.error(
                f"[{state.incident_id}] Lỗi thực thi nhánh Threat Intel song song: {ex_cti}",
                exc_info=True,
            )
            res_cti = state_cti
            res_cti.threat_intel = ThreatIntelEnrichment(enrichment_summary=f"Lỗi tra cứu CTI: {ex_cti}")

        try:
            res_rca = future_rca.result()
        except Exception as ex_rca:
            logger.error(
                f"[{state.incident_id}] Lỗi thực thi nhánh RCA song song: {ex_rca}",
                exc_info=True,
            )
            res_rca = state_rca
            res_rca.rca_result = RootCauseAnalysis(
                initial_access_vector="Unknown (Analysis Failed)",
                root_cause_summary=f"Phân tích RCA gặp sự cố ngoại lệ: {ex_rca}",
            )

    state.threat_intel = res_cti.threat_intel
    state.rca_result = res_rca.rca_result
    if res_rca.attack_type:
        state.attack_type = res_rca.attack_type

    if getattr(res_cti, "checkpoints", None):
        state.checkpoints.update(res_cti.checkpoints)
    if getattr(res_rca, "checkpoints", None):
        state.checkpoints.update(res_rca.checkpoints)

    if res_cti.triage_result and state.triage_result:
        if res_cti.triage_result.severity != state.triage_result.severity:
            state.triage_result.severity = res_cti.triage_result.severity
            state.triage_result.summary = res_cti.triage_result.summary

    # Merge branch histories sorted chronologically without dropping Self-Correction entries.
    new_transitions = list(res_cti.history[base_history_len:]) + list(res_rca.history[base_history_len:])
    new_transitions.sort(key=lambda t: t.timestamp)
    state.history.extend(new_transitions)
    if state.history:
        state.status = state.history[-1].to_status

    for tel_entry in list(res_cti.llm_telemetry[base_tel_len:]) + list(res_rca.llm_telemetry[base_tel_len:]):
        state.record_llm_telemetry(tel_entry)

    for branch_res in (res_cti, res_rca):
        branch_wf_lat = (branch_res.workflow_telemetry or {}).get("node_latencies_ms", {})
        branch_ex_lat = (branch_res.execution_metrics or {}).get("node_latencies_ms", {})
        merged_lat = {**branch_ex_lat, **branch_wf_lat}
        if merged_lat:
            state.workflow_telemetry.setdefault("node_latencies_ms", {}).update(merged_lat)
            state.execution_metrics.setdefault("node_latencies_ms", {}).update(merged_lat)
        branch_steps = (branch_res.workflow_telemetry or {}).get("steps", [])
        if branch_steps:
            existing_steps = state.workflow_telemetry.setdefault("steps", [])
            for st_item in branch_steps:
                if st_item not in existing_steps:
                    existing_steps.append(st_item)

    rca_agent = getattr(orchestrator, "rca_agent", None) if orchestrator is not None else None
    if rca_agent is not None and hasattr(rca_agent, "correlate_with_threat_intel"):
        def _run_corr(s: IncidentState) -> IncidentState:
            return call_with_supported_kwargs(
                rca_agent.correlate_with_threat_intel, s, run_llm=True
            )

        state = exec_node("rca_correlation", _run_corr, state, engine_mode)
    else:
        state = reconcile_cti_and_rca(state)

    state.record_transition(
        node="parallel_investigation",
        to_status=IncidentStatus.INVESTIGATING,
        message="Hoàn tất điều tra song song 2 pha (Threat Intel CTI || RCA + Correlation Join)",
        metadata={
            "parallel_workers": 2,
            "has_threat_intel": state.threat_intel is not None,
            "has_rca": state.rca_result is not None,
            "cti_correlated": True,
        },
    )
    _emit_checkpoint(orchestrator, state, "parallel_investigation", checkpoint_fn)
    return state


__all__ = [
    "run_rca_phase1",
    "reconcile_cti_and_rca",
    "parallel_investigation_node",
]
