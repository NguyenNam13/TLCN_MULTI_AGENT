# -*- coding: utf-8 -*-
"""
src/logic/pi_flow.py
Tier 1 PIController orchestrating Passive Mode (Pass-1) and Active Mode (Pass-2)
across the 6 `.pi/agents/` sub-agents, isolated scoped RAG, FilteredLogStore, and CorrelationTrace.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from src.lib.schemas import IncidentStatus, ParsedEvent, RawLogInput
from src.lib.state import IncidentState
from src.modules.pi.agent_rag_service import AgentScopedRAGService, build_all_agent_rag_services
from src.modules.pi.correlation_trace import (
    FilteredLogStore,
    build_correlation_trace,
    build_web_alert_payload,
    is_meaningful_event,
)
from src.modules.pi.pi_loader import PILoader, compose_agent_system_prompt
from src.modules.pi.skill_executor import SkillExecutor
from src.modules.pi.task_router import PITaskRouter

logger = logging.getLogger("PIController")


class PIController:
    """Central PI orchestrator for Passive log ingestion/alerting and Active Pass-2 analysis."""

    def __init__(
        self,
        *,
        pi_root: Optional[Union[str, Path]] = None,
        persist_root: Optional[Union[str, Path]] = None,
        filtered_logs_dir: Optional[Union[str, Path]] = None,
        incident_store: Optional[Any] = None,
        shared_rag_kb: Optional[Any] = None,
        llm_provider: Optional[Any] = None,
        enable_llm: Optional[bool] = None,
        enable_rag: bool = True,
        auto_approve: bool = False,
    ):
        self.pi_root = pi_root
        self.persist_root = persist_root
        self.shared_rag_kb = shared_rag_kb
        self.enable_llm = bool(llm_provider is not None) if enable_llm is None else bool(enable_llm)
        if llm_provider is None and self.enable_llm:
            try:
                from src.lib.pipeline_utils import build_agent_llm_provider

                llm_provider = build_agent_llm_provider("pi_copilot")
            except Exception:
                llm_provider = None
        self.llm_provider = llm_provider
        self.enable_rag = bool(enable_rag)
        self.auto_approve = bool(auto_approve)

        self.loader = PILoader(pi_root=pi_root)
        self.skill_executor = SkillExecutor(pi_root=pi_root)
        self.router = PITaskRouter(pi_root=pi_root)
        self.filtered_log_store = FilteredLogStore(storage_dir=filtered_logs_dir)

        self._incident_store = incident_store
        self._rag_services: Optional[Dict[str, AgentScopedRAGService]] = None
        self._agents_cache: Dict[str, Any] = {}

    def _get_incident_store(self) -> Any:
        if self._incident_store is None:
            from src.lib.incident_store import IncidentStore

            self._incident_store = IncidentStore()
        return self._incident_store

    def _get_rag_services(self) -> Dict[str, AgentScopedRAGService]:
        if not self.enable_rag:
            return {}
        if self._rag_services is None:
            self._rag_services = build_all_agent_rag_services(
                shared_rag_kb=self.shared_rag_kb,
                persist_root=self.persist_root,
                pi_root=self.pi_root,
            )
        return self._rag_services

    def get_agent_rag_service(self, agent_id: str) -> Optional[AgentScopedRAGService]:
        return self._get_rag_services().get(agent_id)

    def _resolve_agent_llm_provider(self, agent_id: str) -> Optional[Any]:
        if not self.enable_llm and self.llm_provider is None:
            return None
        try:
            from src.lib.pipeline_utils import build_agent_llm_provider

            return build_agent_llm_provider(agent_id, fallback_provider=self.llm_provider)
        except Exception:
            return self.llm_provider

    def _get_agent(self, agent_id: str) -> Optional[Any]:
        if agent_id in self._agents_cache:
            return self._agents_cache[agent_id]

        rag_svc = self.get_agent_rag_service(agent_id)
        agent_llm_provider = self._resolve_agent_llm_provider(agent_id)
        agent_obj: Optional[Any] = None
        try:
            if agent_id == "01_ingestion":
                from src.lib.prompts import INGESTION_AGENT_SYSTEM_PROMPT
                from src.logic.ingestion_flow import IngestionAgent

                prompt = compose_agent_system_prompt(agent_id, INGESTION_AGENT_SYSTEM_PROMPT, pi_root=self.pi_root)
                agent_obj = IngestionAgent(
                    llm_provider=agent_llm_provider,
                    enable_llm_fallback=self.enable_llm,
                    system_prompt=prompt,
                )
            elif agent_id == "02_triage":
                from src.lib.prompts import TRIAGE_AGENT_SYSTEM_PROMPT
                from src.logic.triage_flow import TriageAgent

                prompt = compose_agent_system_prompt(agent_id, TRIAGE_AGENT_SYSTEM_PROMPT, pi_root=self.pi_root)
                agent_obj = TriageAgent(
                    llm_provider=agent_llm_provider,
                    enable_llm=self.enable_llm,
                    system_prompt=prompt,
                )
            elif agent_id == "03_threat_intel":
                from src.lib.prompts import THREAT_INTEL_AGENT_SYSTEM_PROMPT
                from src.logic.threat_intel_flow import ThreatIntelAgent

                prompt = compose_agent_system_prompt(agent_id, THREAT_INTEL_AGENT_SYSTEM_PROMPT, pi_root=self.pi_root)
                agent_obj = ThreatIntelAgent(
                    llm_provider=agent_llm_provider,
                    enable_llm=self.enable_llm,
                    enable_rag=self.enable_rag,
                    rag_kb=rag_svc,
                    system_prompt=prompt,
                )
            elif agent_id == "04_rca":
                from src.lib.prompts import RCA_AGENT_SYSTEM_PROMPT
                from src.logic.rca_flow import RCAAgent

                prompt = compose_agent_system_prompt(agent_id, RCA_AGENT_SYSTEM_PROMPT, pi_root=self.pi_root)
                agent_obj = RCAAgent(
                    llm_provider=agent_llm_provider,
                    enable_llm=self.enable_llm,
                    enable_rag=self.enable_rag,
                    rag_kb=rag_svc,
                    system_prompt=prompt,
                )
            elif agent_id == "05_response":
                from src.lib.prompts import RESPONSE_AGENT_SYSTEM_PROMPT
                from src.logic.response_flow import ResponseAgent

                prompt = compose_agent_system_prompt(agent_id, RESPONSE_AGENT_SYSTEM_PROMPT, pi_root=self.pi_root)
                agent_obj = ResponseAgent(
                    llm_provider=agent_llm_provider,
                    enable_llm=self.enable_llm,
                    enable_rag=self.enable_rag,
                    rag_kb=rag_svc,
                    require_approval_by_default=not self.auto_approve,
                    system_prompt=prompt,
                )
            elif agent_id == "06_reporting":
                from src.lib.config import (
                    get_discord_webhook_url,
                    get_soc_alert_email,
                    is_auto_discord_enabled,
                    is_auto_email_enabled,
                )
                from src.lib.prompts import REPORTING_AGENT_SYSTEM_PROMPT
                from src.logic.reporting_flow import ReportingAgent

                prompt = compose_agent_system_prompt(agent_id, REPORTING_AGENT_SYSTEM_PROMPT, pi_root=self.pi_root)
                agent_obj = ReportingAgent(
                    llm_provider=agent_llm_provider,
                    enable_llm=self.enable_llm,
                    enable_rag=self.enable_rag,
                    rag_kb=rag_svc,
                    auto_email_report=is_auto_email_enabled(default=True),
                    email_recipient=get_soc_alert_email(),
                    auto_discord_report=is_auto_discord_enabled(default=True),
                    discord_webhook_url=get_discord_webhook_url(""),
                    system_prompt=prompt,
                )
        except Exception as exc:
            logger.warning("Could not instantiate agent %s: %s", agent_id, exc)
            agent_obj = None

        if agent_obj is not None:
            self._agents_cache[agent_id] = agent_obj
        return agent_obj

    @staticmethod
    def _coerce_initial_state(
        raw_input: Any,
        *,
        log_source: str = "wazuh",
        incident_id: Optional[str] = None,
    ) -> IncidentState:
        if isinstance(raw_input, IncidentState):
            if incident_id and raw_input.incident_id != incident_id:
                raw_input.incident_id = incident_id
            return raw_input

        inc_id = incident_id or f"INC-PI-{uuid.uuid4().hex[:8].upper()}"

        if isinstance(raw_input, dict) and (
            "incident_id" in raw_input or "raw_logs" in raw_input or "parsed_events" in raw_input
        ):
            from src.lib.pipeline_utils import coerce_incident_state

            st = coerce_incident_state(raw_input)
            if incident_id:
                st.incident_id = incident_id
            return st

        raw_logs: List[RawLogInput] = []
        items = raw_input if isinstance(raw_input, list) else [raw_input]
        for item in items:
            if isinstance(item, RawLogInput):
                raw_logs.append(item)
            elif isinstance(item, ParsedEvent):
                return IncidentState(incident_id=inc_id, parsed_events=[item], status=IncidentStatus.NEW)
            elif isinstance(item, dict):
                raw_logs.append(
                    RawLogInput(
                        log_source=log_source,
                        raw_payload=json.dumps(item, ensure_ascii=False, default=str),
                    )
                )
            elif item is not None:
                raw_logs.append(RawLogInput(log_source=log_source, raw_payload=str(item)))

        return IncidentState(incident_id=inc_id, raw_logs=raw_logs, status=IncidentStatus.NEW)

    def _run_agent_skill(
        self,
        agent_id: str,
        state: IncidentState,
        *,
        mode: str,
        pass_number: int,
        user_request: Optional[str] = None,
        extra_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        rag_svc = self.get_agent_rag_service(agent_id)
        ctx: Dict[str, Any] = {
            "state": state,
            "events": state.parsed_events,
            "agent": self._get_agent(agent_id),
            "rag_service": rag_svc,
            "filtered_log_store": self.filtered_log_store,
            "mode": mode,
            "pass_number": pass_number,
            "user_request": user_request,
        }
        if extra_context:
            ctx.update(extra_context)

        res = self.skill_executor.execute_skill(agent_id, context=ctx)
        if res.get("status") == "skipped":
            res = self._fallback_run_agent(agent_id, state, rag_svc=rag_svc, user_request=user_request)
        return res

    def _fallback_run_agent(
        self,
        agent_id: str,
        state: IncidentState,
        *,
        rag_svc: Optional[AgentScopedRAGService],
        user_request: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Graceful fallback when an agent's `.py` skill file is unavailable."""
        agent = self._get_agent(agent_id)
        if agent is None:
            return {
                "status": "skipped",
                "agent_id": agent_id,
                "skill": "fallback",
                "state": state,
                "data": {},
                "findings": [],
                "rag_citations": [],
            }

        if agent_id == "01_ingestion":
            state = agent.process_state(state)
            kept = [e for e in state.parsed_events if is_meaningful_event(e)]
            dropped = len(state.parsed_events) - len(kept)
            state.parsed_events = kept
            return {
                "status": "ok" if kept else "dropped_empty",
                "agent_id": agent_id,
                "skill": "fallback_ingestion",
                "state": state,
                "data": {"kept_count": len(kept), "dropped_count": dropped, "dropped_reasons": []},
                "findings": [],
                "rag_citations": [],
            }

        if agent_id == "02_triage":
            state = agent.triage(state)
            is_inc = bool(state.triage_result and state.triage_result.is_incident)
            return {
                "status": "ok",
                "agent_id": agent_id,
                "skill": "fallback_triage",
                "state": state,
                "data": {"is_incident": is_inc, "is_error_alert": is_inc},
                "findings": [state.triage_result.summary] if state.triage_result else [],
                "rag_citations": [],
            }

        if user_request and agent_id in ("04_rca", "05_response"):
            state.analyst_feedback = user_request

        if hasattr(agent, "process_state"):
            state = agent.process_state(state)
        elif hasattr(agent, "analyze_state"):
            state = agent.analyze_state(state)

        citations = (
            rag_svc.query_agent_knowledge(user_request or state.attack_type or "soc incident", n_results=3)
            if rag_svc is not None
            else []
        )
        return {
            "status": "ok",
            "agent_id": agent_id,
            "skill": f"fallback_{agent_id}",
            "state": state,
            "data": {},
            "findings": [],
            "rag_citations": citations,
        }

    def handle_passive_log(
        self,
        raw_input: Any,
        *,
        log_source: str = "wazuh",
        incident_id: Optional[str] = None,
        auto_push_web: bool = True,
    ) -> Dict[str, Any]:
        """Passive Mode (Pass-1): ingest -> filter empty -> store clean logs -> triage -> correlate -> report -> web alert."""
        state = self._coerce_initial_state(raw_input, log_source=log_source, incident_id=incident_id)
        skill_results: Dict[str, Any] = {}
        all_citations: List[Any] = []
        all_findings: List[str] = []

        ing_res = self._run_agent_skill(
            "01_ingestion",
            state,
            mode="passive",
            pass_number=1,
            extra_context={"raw_input": raw_input, "log_source": log_source},
        )
        skill_results["01_ingestion"] = ing_res
        if isinstance(ing_res.get("state"), IncidentState):
            state = ing_res["state"]
        all_citations.extend(ing_res.get("rag_citations") or [])
        all_findings.extend(str(f) for f in (ing_res.get("findings") or []))

        ing_data = ing_res.get("data") or {}
        kept_events = [e for e in state.parsed_events if is_meaningful_event(e)]
        state.parsed_events = kept_events
        kept_count = int(ing_data.get("kept_count") if "kept_count" in ing_data else len(kept_events))
        if len(kept_events) == 0:
            kept_count = 0
        dropped_count = int(ing_data.get("dropped_count") or 0)
        dropped_reasons = list(ing_data.get("dropped_reasons") or [])

        if ing_res.get("status") == "dropped_empty" or kept_count == 0:
            return {
                "status": "dropped_empty",
                "mode": "passive",
                "pass_number": 1,
                "incident_id": state.incident_id,
                "kept_count": 0,
                "dropped_count": dropped_count or max(1, len(state.raw_logs)),
                "dropped_reasons": dropped_reasons or ["empty_or_noise_log"],
                "web_alert_pushed": False,
                "web_alert": None,
                "delegated_agents": ["01_ingestion"],
                "skill_results": skill_results,
                "state": state,
            }

        # Persist clean filtered logs and initial state
        self.filtered_log_store.save_filtered_logs(
            state.incident_id,
            kept_events,
            dropped_count=dropped_count,
            dropped_reasons=dropped_reasons,
            log_source=log_source,
        )
        store = self._get_incident_store()
        store.save_incident(state)

        # Stage 2: Triage error/anomaly detection
        tri_res = self._run_agent_skill("02_triage", state, mode="passive", pass_number=1)
        skill_results["02_triage"] = tri_res
        if isinstance(tri_res.get("state"), IncidentState):
            state = tri_res["state"]
        all_citations.extend(tri_res.get("rag_citations") or [])
        all_findings.extend(str(f) for f in (tri_res.get("findings") or []))

        tri_data = tri_res.get("data") or {}
        is_incident = bool(
            tri_data.get("is_incident")
            or tri_data.get("is_error_alert")
            or (state.triage_result and state.triage_result.is_incident)
        )

        delegated = ["01_ingestion", "02_triage"]
        if is_incident:
            for aid in ("03_threat_intel", "04_rca", "05_response", "06_reporting"):
                res = self._run_agent_skill(aid, state, mode="passive", pass_number=1)
                skill_results[aid] = res
                if isinstance(res.get("state"), IncidentState):
                    state = res["state"]
                all_citations.extend(res.get("rag_citations") or [])
                all_findings.extend(str(f) for f in (res.get("findings") or []))
                delegated.append(aid)

        trace = build_correlation_trace(
            state,
            mode="passive",
            pass_number=1,
            delegated_agents=delegated,
            rag_citations=all_citations,
            skill_results=skill_results,
        )
        state.workflow_telemetry["correlation_trace"] = trace

        web_alert: Optional[Dict[str, Any]] = None
        web_alert_pushed = False
        if is_incident and auto_push_web:
            web_alert = build_web_alert_payload(state, trace)
            state.workflow_telemetry["web_alert"] = web_alert
            web_alert_pushed = True

        state.updated_at = datetime.now(timezone.utc)
        store.save_incident(state)

        return {
            "status": "ok",
            "mode": "passive",
            "pass_number": 1,
            "incident_id": state.incident_id,
            "is_incident": is_incident,
            "kept_count": len(kept_events),
            "dropped_count": dropped_count,
            "dropped_reasons": dropped_reasons,
            "web_alert_pushed": web_alert_pushed,
            "web_alert": web_alert,
            "delegated_agents": delegated,
            "correlation_trace": trace,
            "findings": all_findings,
            "rag_citations": all_citations,
            "skill_results": skill_results,
            "state": state,
        }

    def handle_active_request(
        self,
        user_request: str,
        *,
        incident_id: Optional[str] = None,
        state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        """Active Mode (Pass-2): route user request -> load persisted clean logs -> run delegated sub-agents."""
        route_info = self.router.route_user_request(user_request, state=state)
        store = self._get_incident_store()

        resolved_state = state
        resolved_id = incident_id or (state.incident_id if state is not None else None)

        if resolved_state is None and resolved_id:
            resolved_state = store.get_incident(resolved_id)

        if resolved_state is None and not resolved_id:
            filtered_list = self.filtered_log_store.list_incidents(limit=1)
            if filtered_list and filtered_list[0].get("incident_id"):
                resolved_id = str(filtered_list[0]["incident_id"])
                resolved_state = store.get_incident(resolved_id)
            else:
                recent_incidents = store.list_incidents(limit=1)
                if recent_incidents:
                    resolved_state = recent_incidents[0]
                    resolved_id = resolved_state.incident_id

        if resolved_state is None and resolved_id:
            persisted_events = self.filtered_log_store.load_parsed_events(resolved_id)
            if persisted_events:
                resolved_state = IncidentState(
                    incident_id=resolved_id,
                    parsed_events=persisted_events,
                    status=IncidentStatus.TRIAGED,
                )

        if resolved_state is not None and not resolved_state.parsed_events:
            persisted_events = self.filtered_log_store.load_parsed_events(resolved_state.incident_id)
            if persisted_events:
                resolved_state.parsed_events = persisted_events

        if resolved_state is None:
            return {
                "status": "not_found",
                "mode": "active",
                "pass_number": 2,
                "incident_id": resolved_id,
                "user_request": user_request,
                "intent": route_info["intent"],
                "delegated_agents": route_info["delegated_agents"],
                "message": "Không tìm thấy sự cố hoặc log sạch đã lưu để thực hiện phân tích Pass-2.",
                "correlation_trace": None,
                "findings": [],
                "rag_citations": [],
            }

        delegated_agents = list(route_info["delegated_agents"])
        skill_results: Dict[str, Any] = {}
        all_findings: List[str] = []
        all_citations: List[Any] = []

        for aid in delegated_agents:
            res = self._run_agent_skill(
                aid,
                resolved_state,
                mode="active",
                pass_number=2,
                user_request=user_request,
            )
            skill_results[aid] = res
            if isinstance(res.get("state"), IncidentState):
                resolved_state = res["state"]
            all_findings.extend(str(f) for f in (res.get("findings") or []))
            cits = list(res.get("rag_citations") or [])
            if not cits:
                rag_svc = self.get_agent_rag_service(aid)
                if rag_svc is not None and user_request.strip():
                    cits = rag_svc.query_agent_knowledge(user_request, n_results=3)
            all_citations.extend(cits)

        trace = build_correlation_trace(
            resolved_state,
            mode="active",
            pass_number=2,
            user_request=user_request,
            delegated_agents=delegated_agents,
            rag_citations=all_citations,
            skill_results=skill_results,
        )
        resolved_state.workflow_telemetry["correlation_trace"] = trace
        resolved_state.updated_at = datetime.now(timezone.utc)
        store.save_incident(resolved_state)

        return {
            "status": "ok",
            "mode": "active",
            "pass_number": 2,
            "incident_id": resolved_state.incident_id,
            "user_request": user_request,
            "intent": route_info["intent"],
            "delegated_agents": delegated_agents,
            "correlation_trace": trace,
            "findings": all_findings,
            "rag_citations": all_citations,
            "skill_results": skill_results,
            "state": resolved_state,
        }


__all__ = ["PIController"]
