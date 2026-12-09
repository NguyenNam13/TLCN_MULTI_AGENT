# -*- coding: utf-8 -*-
"""
src/lib/state.py
Central IncidentState, StateTransition, and LangGraph IncidentStateDict models.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TypedDict, Union

from pydantic import BaseModel, Field

from src.lib.schemas import (
    DiscordDeliveryResult,
    EmailDeliveryResult,
    IncidentReport,
    IncidentStatus,
    LLMCallTelemetry,
    ParsedEvent,
    RawLogInput,
    RecommendedAction,
    RootCauseAnalysis,
    SeverityLevel,
    ThreatIntelEnrichment,
    TriageOutput,
)
from src.lib.time_utils import ensure_utc, format_duration_vi


class StateTransition(BaseModel):
    """Audit record of a single pipeline state transition."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    node: str = Field(..., description="Tên node thực thi chuyển dịch")
    from_status: IncidentStatus = Field(..., description="Trạng thái trước khi chuyển")
    to_status: IncidentStatus = Field(..., description="Trạng thái sau khi chuyển")
    message: Optional[str] = Field(None, description="Ghi chú hoặc lý do chuyển trạng thái")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Thông tin phụ trợ (scores, rules, alerts)")


class IncidentState(BaseModel):
    """Pydantic central state shared across all SOC multi-agent pipeline nodes."""

    incident_id: str = Field(..., description="ID định danh duy nhất của sự cố")
    status: IncidentStatus = Field(IncidentStatus.NEW, description="Trạng thái hiện tại của sự cố")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # 1. Raw logs and normalized events
    raw_logs: List[RawLogInput] = Field(default_factory=list)
    parsed_events: List[ParsedEvent] = Field(default_factory=list)

    # 2. Triage stage result
    triage_result: Optional[TriageOutput] = None

    # 3. Threat intelligence enrichment result
    threat_intel: Optional[ThreatIntelEnrichment] = None

    # 4. Root cause analysis result
    rca_result: Optional[RootCauseAnalysis] = None

    # 5. Response recommendations and strategy
    recommended_actions: List[RecommendedAction] = Field(default_factory=list)
    response_strategy_summary: Optional[str] = Field(
        default=None,
        description="Bản tóm tắt chiến lược phản ứng tổng hợp từ RAG & LLM (Incident Commander Rationale)",
    )

    # 6. Reporting output and email dispatch status
    final_report: Optional[IncidentReport] = None
    email_delivery: Optional[Union[EmailDeliveryResult, Dict[str, Any]]] = Field(
        default=None,
        description="Trạng thái gửi email báo cáo sự cố tới hộp thư SOC",
    )
    discord_delivery: Optional[Union[DiscordDeliveryResult, Dict[str, Any]]] = Field(
        default=None,
        description="Trạng thái gửi báo cáo sự cố tới kênh Discord Webhook SOC",
    )

    # 7. Confirmed attack classification
    attack_type: Optional[str] = Field(default=None, description="Định danh loại tấn công chính được phát hiện")

    # 8. Human-in-the-loop (HITL) control and errors
    analyst_approved: Optional[bool] = None
    analyst_feedback: Optional[str] = None
    next_node: Optional[str] = None
    error_message: Optional[str] = None

    # 9. Reanalysis / backtracking loop guards
    reanalysis_count: int = Field(
        default=0,
        description="Số lần quay lui phân tích lại khi phát hiện sai lệch hoặc bị từ chối",
    )
    max_reanalysis: int = Field(
        default=2,
        description="Giới hạn số lần quay lui tối đa để tránh lặp vô tận",
    )
    reanalysis_reason: Optional[str] = Field(default=None, description="Lý do kích hoạt quay lui phân tích lại")

    # 10. Transition history and checkpoints
    history: List[StateTransition] = Field(
        default_factory=list,
        description="Lịch sử chuyển dịch trạng thái qua các node",
    )
    checkpoints: Dict[str, Dict[str, Any]] = Field(
        default_factory=dict,
        description="Checkpoints snapshot lưu trữ tại từng node",
    )

    # 11. LLM and workflow telemetry (additive, backward-compatible)
    llm_telemetry: List[LLMCallTelemetry] = Field(
        default_factory=list,
        description="Nhật ký chi tiết từng lượt gọi LLM trong pipeline và Copilot",
    )
    execution_metrics: Dict[str, Any] = Field(
        default_factory=dict,
        description="Chỉ số thực thi tổng hợp của pipeline (engine_mode, node_latencies_ms, tokens, calls)",
    )
    llm_metrics: Dict[str, Any] = Field(
        default_factory=dict,
        description="Tổng hợp metrics LLM (provider/model thực tế, fallback events, latency, token/call count)",
    )
    workflow_telemetry: Dict[str, Any] = Field(
        default_factory=dict,
        description="Telemetry điều phối luồng xử lý StateGraph (node latencies, engine mode, step trace)",
    )

    def record_transition(
        self,
        node: str,
        to_status: IncidentStatus,
        message: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> StateTransition:
        """Append a state transition record and advance `status` and `updated_at`."""
        from_status = self.status
        self.status = to_status
        self.updated_at = datetime.now(timezone.utc)
        record = StateTransition(
            timestamp=self.updated_at,
            node=node,
            from_status=from_status,
            to_status=to_status,
            message=message,
            metadata=metadata or {},
        )
        self.history.append(record)
        return record

    def record_llm_telemetry(
        self,
        entry: Union[LLMCallTelemetry, Dict[str, Any]],
    ) -> LLMCallTelemetry:
        """Record an LLMCallTelemetry entry (deduplicated by call_id) and sync aggregates."""
        item = entry if isinstance(entry, LLMCallTelemetry) else LLMCallTelemetry.model_validate(entry)

        for existing in self.llm_telemetry:
            if existing.call_id == item.call_id:
                return existing

        self.llm_telemetry.append(item)
        self._recompute_llm_aggregates()
        return item

    def _recompute_llm_aggregates(self) -> None:
        """Recompute llm_metrics and LLM fields in execution_metrics from llm_telemetry."""
        real_calls = [t for t in self.llm_telemetry if t.provider_used != "skipped_tiered"]
        live_calls = [
            t
            for t in real_calls
            if t.provider_used not in {"deterministic", "skipped_tiered"} and t.success
        ]
        fallback_calls = [
            t
            for t in real_calls
            if t.fallback_reason is not None or t.provider_used == "deterministic"
        ]
        tiered_saved = [t for t in self.llm_telemetry if t.provider_used == "skipped_tiered"]

        providers_used: List[str] = []
        models_used: List[str] = []
        fallback_events: List[Dict[str, Any]] = []

        for t in self.llm_telemetry:
            if t.provider_used and t.provider_used not in providers_used:
                providers_used.append(t.provider_used)
            if t.model and t.model not in models_used:
                models_used.append(t.model)
            if t.fallback_reason:
                fallback_events.append(
                    {
                        "call_id": t.call_id,
                        "agent_name": t.agent_name,
                        "provider_used": t.provider_used,
                        "fallback_reason": t.fallback_reason,
                    }
                )

        summary = {
            "llm_calls_count": len(real_calls),
            "live_llm_calls_count": len(live_calls),
            "fallback_calls_count": len(fallback_calls),
            "tiered_saved_calls_count": len(tiered_saved),
            "total_prompt_tokens": sum(t.prompt_tokens for t in self.llm_telemetry),
            "total_completion_tokens": sum(t.completion_tokens for t in self.llm_telemetry),
            "total_tokens": sum(t.total_tokens for t in self.llm_telemetry),
            "total_llm_latency_ms": round(sum(t.latency_ms for t in self.llm_telemetry), 2),
            "providers_used": providers_used,
            "models_used": models_used,
            "last_provider_used": self.llm_telemetry[-1].provider_used if self.llm_telemetry else None,
            "last_model_used": self.llm_telemetry[-1].model if self.llm_telemetry else None,
            "fallback_events": fallback_events,
        }
        self.llm_metrics.update(summary)
        self.execution_metrics.update(summary)

    @staticmethod
    def _compute_critical_path_ms(node_latencies: Dict[str, Any]) -> float:
        """Compute critical-path duration (ms) without double-counting parallel CTI+RCA."""
        def _val(key: str) -> float:
            try:
                return max(0.0, float(node_latencies.get(key, 0.0) or 0.0))
            except (TypeError, ValueError):
                return 0.0

        ing = _val("ingestion")
        tri = _val("triage")
        if "parallel_investigation" in node_latencies:
            inv = _val("parallel_investigation")
        else:
            inv = max(_val("enrichment"), _val("rca"))
        resp = _val("response")
        rep = _val("reporting")
        fp = _val("closed_fp")
        known = {
            "ingestion",
            "triage",
            "parallel_investigation",
            "enrichment",
            "rca",
            "response",
            "reporting",
            "closed_fp",
        }
        extra = 0.0
        for k, v in node_latencies.items():
            if k not in known:
                try:
                    extra += max(0.0, float(v or 0.0))
                except (TypeError, ValueError):
                    pass
        return round(ing + tri + inv + resp + rep + fp + extra, 2)

    def record_workflow_telemetry(
        self,
        node: str,
        latency_ms: Optional[float] = None,
        engine_mode: Optional[str] = None,
        status: Optional[str] = None,
        **extra: Any,
    ) -> Dict[str, Any]:
        """Record per-node workflow timing, critical-path milestones, and step trace."""
        now_iso = datetime.now(timezone.utc).isoformat()
        self.workflow_telemetry.setdefault("pipeline_started_at", now_iso)
        self.execution_metrics.setdefault("pipeline_started_at", self.workflow_telemetry["pipeline_started_at"])

        if engine_mode is not None:
            self.workflow_telemetry["engine_mode"] = engine_mode
            self.execution_metrics["engine_mode"] = engine_mode

        node_latencies = self.workflow_telemetry.setdefault("node_latencies_ms", {})
        exec_latencies = self.execution_metrics.setdefault("node_latencies_ms", {})
        if latency_ms is not None:
            rounded_ms = round(float(latency_ms), 2)
            node_latencies[node] = rounded_ms
            exec_latencies[node] = rounded_ms
            total_ms = round(sum(float(v) for v in node_latencies.values()), 2)
            critical_ms = self._compute_critical_path_ms(node_latencies)
            self.workflow_telemetry["total_pipeline_latency_ms"] = total_ms
            self.execution_metrics["total_pipeline_latency_ms"] = total_ms
            self.workflow_telemetry["critical_path_latency_ms"] = critical_ms
            self.execution_metrics["critical_path_latency_ms"] = critical_ms

            milestones = self.workflow_telemetry.setdefault("milestones_ms", {})
            node_l = str(node or "").strip().lower()
            if node_l in {"triage", "closed_fp"}:
                milestones.setdefault("t_triage_ms", critical_ms)
                if node_l == "triage":
                    milestones["t_triage_ms"] = critical_ms
            elif node_l == "response":
                milestones["t_advisory_ms"] = critical_ms
            elif node_l == "reporting":
                milestones["t_report_ms"] = critical_ms
            self.execution_metrics["milestones_ms"] = dict(milestones)

        steps = self.workflow_telemetry.setdefault("steps", [])
        step_entry: Dict[str, Any] = {
            "node": node,
            "timestamp": now_iso,
        }
        if latency_ms is not None:
            step_entry["latency_ms"] = round(float(latency_ms), 2)
        if status is not None:
            step_entry["status"] = status
        if extra:
            step_entry.update(extra)
        steps.append(step_entry)
        return self.workflow_telemetry

    @property
    def severity(self) -> Optional[SeverityLevel]:
        """Convenience accessor returning triage severity if available."""
        return self.triage_result.severity if self.triage_result else None

    def get_timing_summary(self) -> Dict[str, Any]:
        """Compute grounded UTC milestones and response durations (MTTA/MTTC/MTTR)."""
        history_sorted = sorted(
            [h for h in (self.history or []) if ensure_utc(getattr(h, "timestamp", None)) is not None],
            key=lambda h: ensure_utc(h.timestamp),  # type: ignore[arg-type]
        )

        created_utc = ensure_utc(getattr(self, "created_at", None))
        first_hist_utc = ensure_utc(history_sorted[0].timestamp) if history_sorted else None
        base_candidates = [dt for dt in (created_utc, first_hist_utc) if dt is not None]
        received_at = min(base_candidates) if base_candidates else None

        if self.raw_logs:
            raw_collected = ensure_utc(getattr(self.raw_logs[0], "collected_at", None))
            if raw_collected is not None:
                if received_at is None:
                    received_at = raw_collected
                elif created_utc is not None and raw_collected <= created_utc and raw_collected < received_at:
                    # Only adopt earlier raw_logs[0].collected_at within a 24h replay guard window.
                    if (created_utc - raw_collected).total_seconds() <= 86400.0:
                        received_at = raw_collected

        triaged_at: Optional[datetime] = None
        response_proposed_at: Optional[datetime] = None
        responded_at: Optional[datetime] = None
        closed_fp_at: Optional[datetime] = None
        resolved_at: Optional[datetime] = None
        has_auto_transition = False

        for h in history_sorted:
            node_l = str(getattr(h, "node", "") or "").strip().lower()
            to_st_raw = getattr(h, "to_status", "")
            to_st = to_st_raw.value if hasattr(to_st_raw, "value") else str(to_st_raw)
            meta = getattr(h, "metadata", None) or {}
            ts = ensure_utc(getattr(h, "timestamp", None))
            if ts is None:
                continue

            if isinstance(meta, dict) and (
                meta.get("auto_approve") is True
                or str(meta.get("execution_mode", "")).strip().upper()
                in {"AUTO_SOAR", "ADVISORY_AUTO_HANDOFF"}
            ):
                has_auto_transition = True

            if triaged_at is None and (
                node_l in {"triage", "triageagent", "triage_agent", "closed_fp"}
                or to_st
                in {
                    IncidentStatus.TRIAGED.value,
                    IncidentStatus.INVESTIGATING.value,
                    IncidentStatus.AWAITING_APPROVAL.value,
                    IncidentStatus.CLOSED_FALSE_POSITIVE.value,
                }
            ):
                triaged_at = ts

            if response_proposed_at is None and node_l in {"response", "responseagent", "response_agent"}:
                response_proposed_at = ts

            if responded_at is None and (
                to_st == IncidentStatus.CONTAINED.value
                or (node_l == "hitl_approval" and isinstance(meta, dict) and meta.get("approved") is True)
            ):
                responded_at = ts

            if closed_fp_at is None and node_l == "closed_fp":
                closed_fp_at = ts

            if to_st in {IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED_FALSE_POSITIVE.value}:
                resolved_at = ts

        cur_status = self.status.value if hasattr(self.status, "value") else str(self.status)
        if cur_status not in {IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED_FALSE_POSITIVE.value}:
            resolved_at = None

        actions = list(self.recommended_actions or [])
        total_actions_count = len(actions)
        executed_actions_count = 0
        pending_actions_count = 0
        exec_times: List[datetime] = []
        auto_mode_detected = False

        for act in actions:
            params = getattr(act, "parameters", None) or {}
            if getattr(act, "require_human_approval", True) and getattr(act, "is_approved", None) is None:
                pending_actions_count += 1

            if params.get("rollback_executed") or getattr(act, "is_approved", None) is not True:
                continue
            if params.get("advisory_only") is True:
                continue

            exec_status = params.get("execution_status")
            if exec_status is not None:
                is_executed = str(exec_status).strip().upper() == "EXECUTED"
            elif "executed" in params:
                is_executed = bool(params.get("executed"))
            elif params.get("executed_at"):
                is_executed = True
            else:
                is_executed = False

            if is_executed:
                executed_actions_count += 1
                if str(params.get("execution_mode", "")).strip().upper() == "AUTO_SOAR":
                    auto_mode_detected = True
                dt_exec = ensure_utc(params.get("executed_at"))
                if dt_exec is not None:
                    exec_times.append(dt_exec)

        if responded_at is None and exec_times:
            responded_at = min(exec_times)
        if responded_at is None and closed_fp_at is not None:
            responded_at = closed_fp_at

        def _diff_secs(end_dt: Optional[datetime], start_dt: Optional[datetime]) -> Optional[float]:
            if end_dt is None or start_dt is None:
                return None
            return round(max(0.0, (end_dt - start_dt).total_seconds()), 3)

        wf_tel = getattr(self, "workflow_telemetry", None) or {}
        milestones = wf_tel.get("milestones_ms") if isinstance(wf_tel, dict) else {}
        if not isinstance(milestones, dict):
            milestones = {}
        stage_latencies_ms: Dict[str, float] = {}
        raw_lat = wf_tel.get("node_latencies_ms") if isinstance(wf_tel, dict) else {}
        if isinstance(raw_lat, dict):
            for k, v in raw_lat.items():
                try:
                    stage_latencies_ms[str(k)] = round(float(v), 2)
                except (TypeError, ValueError):
                    pass

        hist_mtta_s = _diff_secs(triaged_at, received_at)
        hist_prop_s = _diff_secs(response_proposed_at, received_at)
        hist_rep_s = _diff_secs(resolved_at, received_at)

        def _milestone_secs(key: str, fallback_s: Optional[float]) -> Optional[float]:
            val = milestones.get(key)
            if val is not None:
                try:
                    return round(max(0.0, float(val) / 1000.0), 3)
                except (TypeError, ValueError):
                    pass
            return fallback_s

        triage_latency_seconds = _milestone_secs("t_triage_ms", hist_mtta_s)
        advisory_latency_seconds = _milestone_secs("t_advisory_ms", hist_prop_s)
        if "t_report_ms" in milestones:
            report_latency_seconds = _milestone_secs("t_report_ms", hist_rep_s)
        elif stage_latencies_ms and (cur_status in {IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED_FALSE_POSITIVE.value} or self.final_report is not None):
            report_latency_seconds = round(self._compute_critical_path_ms(stage_latencies_ms) / 1000.0, 3)
        else:
            report_latency_seconds = hist_rep_s

        mtta_seconds = hist_mtta_s if hist_mtta_s is not None else triage_latency_seconds
        response_proposal_seconds = hist_prop_s if hist_prop_s is not None else advisory_latency_seconds

        is_advisory_only = executed_actions_count == 0
        advisory_na_label = "N/A (Hệ thống chỉ đề xuất hướng xử lý — chưa đo thời gian thao tác thủ công)"
        if is_advisory_only:
            mttc_seconds = None
            mttr_seconds = None
            mttc_display = (
                "N/A (Dương tính giả - không cần cô lập)"
                if cur_status == IncidentStatus.CLOSED_FALSE_POSITIVE.value
                else advisory_na_label
            )
            mttr_display = advisory_na_label
        else:
            mttc_seconds = _diff_secs(responded_at, received_at)
            mttr_seconds = hist_rep_s
            mttc_display = format_duration_vi(mttc_seconds)
            mttr_display = format_duration_vi(mttr_seconds)

        llm_metrics_dict = getattr(self, "llm_metrics", None) or {}
        llm_latency_ms = round(float(llm_metrics_dict.get("total_llm_latency_ms", 0.0) or 0.0), 2)
        total_crit_ms = (
            round(report_latency_seconds * 1000.0, 2)
            if report_latency_seconds is not None
            else self._compute_critical_path_ms(stage_latencies_ms)
        )
        local_compute_ms = round(max(0.0, total_crit_ms - llm_latency_ms), 2)
        live_calls_cnt = int(llm_metrics_dict.get("live_llm_calls_count", 0) or 0)
        models_used = [str(m) for m in (llm_metrics_dict.get("models_used") or []) if m]
        execution_mode_label = (
            f"Live LLM ({', '.join(models_used)})"
            if live_calls_cnt > 0 and models_used
            else ("Live LLM" if live_calls_cnt > 0 else "Deterministic / Rule-Fallback")
        )

        feedback_str = str(getattr(self, "analyst_feedback", "") or "")
        auto_responded = bool(
            auto_mode_detected
            or has_auto_transition
            or "Tự động phê duyệt" in feedback_str
            or "Automated Safety Policy" in feedback_str
            or "Safety Guard" in feedback_str
            or "ADVISORY_AUTO_HANDOFF" in feedback_str
        )

        return {
            "received_at": received_at,
            "triaged_at": triaged_at,
            "response_proposed_at": response_proposed_at,
            "responded_at": responded_at if not is_advisory_only else None,
            "resolved_at": resolved_at,
            "mtta_seconds": mtta_seconds,
            "response_proposal_seconds": response_proposal_seconds,
            "mttc_seconds": mttc_seconds,
            "mttr_seconds": mttr_seconds,
            "mtta_display": format_duration_vi(mtta_seconds),
            "response_proposal_display": format_duration_vi(response_proposal_seconds),
            "mttc_display": mttc_display,
            "mttr_display": mttr_display,
            "triage_latency_seconds": triage_latency_seconds,
            "triage_latency_display": format_duration_vi(triage_latency_seconds),
            "advisory_latency_seconds": advisory_latency_seconds,
            "advisory_latency_display": format_duration_vi(advisory_latency_seconds),
            "report_latency_seconds": report_latency_seconds,
            "report_latency_display": format_duration_vi(report_latency_seconds),
            "stage_latencies_ms": stage_latencies_ms,
            "llm_latency_ms": llm_latency_ms,
            "local_compute_ms": local_compute_ms,
            "execution_mode_label": execution_mode_label,
            "is_advisory_only": is_advisory_only,
            "executed_actions_count": executed_actions_count,
            "pending_actions_count": pending_actions_count,
            "total_actions_count": total_actions_count,
            "auto_responded": auto_responded,
        }


class IncidentStateDict(TypedDict, total=False):
    """TypedDict mirror of IncidentState compatible with LangGraph StateGraph."""

    incident_id: str
    status: str
    created_at: str
    updated_at: str
    raw_logs: List[Dict[str, Any]]
    parsed_events: List[Dict[str, Any]]
    triage_result: Optional[Dict[str, Any]]
    threat_intel: Optional[Dict[str, Any]]
    rca_result: Optional[Dict[str, Any]]
    recommended_actions: List[Dict[str, Any]]
    response_strategy_summary: Optional[str]
    final_report: Optional[Dict[str, Any]]
    email_delivery: Optional[Union[EmailDeliveryResult, Dict[str, Any]]]
    discord_delivery: Optional[Union[DiscordDeliveryResult, Dict[str, Any]]]
    attack_type: Optional[str]
    analyst_approved: Optional[bool]
    analyst_feedback: Optional[str]
    next_node: Optional[str]
    error_message: Optional[str]
    reanalysis_count: int
    max_reanalysis: int
    reanalysis_reason: Optional[str]
    history: List[Dict[str, Any]]
    checkpoints: Dict[str, Any]
    llm_telemetry: List[Dict[str, Any]]
    execution_metrics: Dict[str, Any]
    llm_metrics: Dict[str, Any]
    workflow_telemetry: Dict[str, Any]
