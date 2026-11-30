# -*- coding: utf-8 -*-
"""Các hàm chuẩn hóa KPI, telemetry LLM và timing summary thuần Python (0 Streamlit/Design)."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.lib.config import get_soc_alert_email
from src.lib.schemas import IncidentStatus
from src.lib.time_utils import ensure_utc, format_duration_vi


def safe_attr_get(obj: Any, key: str, default: Any = None) -> Any:
    """Truy xuất thuộc tính hoặc khóa dict an toàn, bỏ qua giá trị unittest.mock giả."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        val = obj.get(key, default)
    else:
        val = getattr(obj, key, default)
    if type(val).__module__.startswith("unittest.mock"):
        return default
    return val


def telemetry_attr(item: Any, attr: str, default: Any = None) -> Any:
    """Truy xuất an toàn thuộc tính trên bản ghi LLMCallTelemetry hoặc dict."""
    return safe_attr_get(item, attr, default)


def format_llm_telemetry_rows(state: Optional[Any]) -> List[Dict[str, Any]]:
    """Định dạng danh sách state.llm_telemetry thành các dòng bảng chuẩn."""
    if state is None:
        return []
    records = getattr(state, "llm_telemetry", None) or []
    rows: List[Dict[str, Any]] = []
    for item in records:
        agent = str(
            telemetry_attr(item, "agent_name", None)
            or telemetry_attr(item, "agent", "Unknown")
            or "Unknown"
        )
        node = str(telemetry_attr(item, "node", None) or "—")
        provider = str(
            telemetry_attr(item, "provider_used", None)
            or telemetry_attr(item, "provider", "deterministic")
            or "deterministic"
        )
        model = str(telemetry_attr(item, "model", None) or "N/A")
        latency_ms = round(float(telemetry_attr(item, "latency_ms", 0.0) or 0.0), 2)
        p_tok = int(telemetry_attr(item, "prompt_tokens", 0) or 0)
        c_tok = int(telemetry_attr(item, "completion_tokens", 0) or 0)
        tot_tok = int(telemetry_attr(item, "total_tokens", 0) or (p_tok + c_tok))
        attempts = int(telemetry_attr(item, "structured_attempts", 1) or 1)
        self_corrected = bool(telemetry_attr(item, "self_corrected", False) or attempts > 1)
        fallback_reason = telemetry_attr(item, "fallback_reason", None)

        rows.append(
            {
                "Agent": agent,
                "Node": node,
                "Provider": provider,
                "Model": model,
                "Latency (ms)": latency_ms,
                "Prompt/Completion Tokens": f"{p_tok} / {c_tok} ({tot_tok})",
                "Self-Corrected": "✅ Có" if self_corrected else "Không",
                "Fallback Reason": str(fallback_reason) if fallback_reason else "—",
            }
        )
    return rows


def summarize_llm_telemetry(state: Optional[Any]) -> Dict[str, Any]:
    """Tổng hợp token, số lượt gọi (Live/Fallback/Tiered) và độ trễ điều tra từ IncidentState."""
    exec_metrics = (getattr(state, "execution_metrics", None) or {}) if state is not None else {}
    llm_metrics = (getattr(state, "llm_metrics", None) or {}) if state is not None else {}
    wf_telemetry = (getattr(state, "workflow_telemetry", None) or {}) if state is not None else {}
    telemetry_items = (getattr(state, "llm_telemetry", None) or []) if state is not None else []

    raw_engine_mode = str(
        exec_metrics.get("engine_mode")
        or wf_telemetry.get("engine_mode")
        or "standby"
    )
    mode_lower = raw_engine_mode.lower()
    if "langgraph" in mode_lower:
        engine_label = "LangGraph"
    elif "fallback" in mode_lower:
        engine_label = "Fallback Loop"
    else:
        engine_label = raw_engine_mode

    if telemetry_items:
        total_prompt = 0
        total_completion = 0
        total_tokens = 0
        live_calls = 0
        fallback_calls = 0
        tiered_saved = 0
        real_calls = 0
        sum_llm_ms = 0.0

        for item in telemetry_items:
            prov = str(
                telemetry_attr(item, "provider_used", None)
                or telemetry_attr(item, "provider", "deterministic")
                or "deterministic"
            ).lower()
            success = bool(telemetry_attr(item, "success", True))
            fb_reason = telemetry_attr(item, "fallback_reason", None)
            p_tok = int(telemetry_attr(item, "prompt_tokens", 0) or 0)
            c_tok = int(telemetry_attr(item, "completion_tokens", 0) or 0)
            tot_tok = int(telemetry_attr(item, "total_tokens", 0) or 0)
            if tot_tok == 0 and (p_tok > 0 or c_tok > 0):
                tot_tok = p_tok + c_tok
            lat = float(telemetry_attr(item, "latency_ms", 0.0) or 0.0)

            total_prompt += p_tok
            total_completion += c_tok
            total_tokens += tot_tok
            sum_llm_ms += lat

            if prov == "skipped_tiered":
                tiered_saved += 1
            else:
                real_calls += 1
                if prov not in {"deterministic", "skipped_tiered"} and success:
                    live_calls += 1
                if fb_reason is not None or prov == "deterministic":
                    fallback_calls += 1
    else:
        total_prompt = int(
            exec_metrics.get("total_prompt_tokens", llm_metrics.get("total_prompt_tokens", 0)) or 0
        )
        total_completion = int(
            exec_metrics.get(
                "total_completion_tokens", llm_metrics.get("total_completion_tokens", 0)
            )
            or 0
        )
        total_tokens = int(exec_metrics.get("total_tokens", llm_metrics.get("total_tokens", 0)) or 0)
        real_calls = int(
            exec_metrics.get("llm_calls_count", llm_metrics.get("llm_calls_count", 0)) or 0
        )
        live_calls = int(
            exec_metrics.get("live_llm_calls_count", llm_metrics.get("live_llm_calls_count", 0))
            or 0
        )
        fallback_calls = int(
            exec_metrics.get("fallback_calls_count", llm_metrics.get("fallback_calls_count", 0))
            or 0
        )
        tiered_saved = int(
            exec_metrics.get(
                "tiered_saved_calls_count", llm_metrics.get("tiered_saved_calls_count", 0)
            )
            or 0
        )
        sum_llm_ms = float(
            exec_metrics.get("total_llm_latency_ms", llm_metrics.get("total_llm_latency_ms", 0.0))
            or 0.0
        )

    node_latencies = exec_metrics.get("node_latencies_ms") or wf_telemetry.get("node_latencies_ms") or {}
    total_investigation_ms = exec_metrics.get("total_pipeline_latency_ms") or wf_telemetry.get(
        "total_pipeline_latency_ms"
    )
    if total_investigation_ms is None:
        if isinstance(node_latencies, dict) and node_latencies:
            total_investigation_ms = sum(float(v or 0.0) for v in node_latencies.values())
        else:
            total_investigation_ms = sum_llm_ms
    total_investigation_ms = round(float(total_investigation_ms or 0.0), 2)

    rows = format_llm_telemetry_rows(state)
    return {
        "engine_mode": engine_label,
        "raw_engine_mode": raw_engine_mode,
        "total_tokens": total_tokens,
        "total_prompt_tokens": total_prompt,
        "total_completion_tokens": total_completion,
        "llm_calls_count": real_calls,
        "live_llm_calls_count": live_calls,
        "fallback_calls_count": fallback_calls,
        "tiered_saved_calls_count": tiered_saved,
        "total_llm_latency_ms": round(sum_llm_ms, 2),
        "total_investigation_ms": total_investigation_ms,
        "calls_breakdown": f"{live_calls} / {fallback_calls} / {tiered_saved}",
        "rows": rows,
    }


def get_kpi_metrics_pure(state: Optional[Any]) -> Dict[str, Any]:
    """Trích xuất 16 chỉ số KPI cốt lõi từ IncidentState phục vụ UI và unit test."""
    if state is None:
        return {
            "incident_id": "N/A",
            "status": "N/A",
            "severity": "UNKNOWN",
            "confidence_score": 0.0,
            "raw_logs_count": 0,
            "parsed_events_count": 0,
            "ioc_count": 0,
            "malicious_ioc_count": 0,
            "total_actions": 0,
            "pending_actions": 0,
            "approved_actions": 0,
            "rejected_actions": 0,
            "attack_type": "Chưa xác định",
            "attack_category": "UNKNOWN",
            "total_llm_tokens": 0,
            "llm_calls_count": 0,
        }

    status_str = state.status.value if hasattr(state.status, "value") else str(state.status)
    severity_str = "UNKNOWN"
    confidence = 0.0

    if state.triage_result:
        sev_obj = state.triage_result.severity
        severity_str = sev_obj.value if hasattr(sev_obj, "value") else str(sev_obj)
        confidence = float(state.triage_result.confidence_score)

    ioc_items = state.threat_intel.extracted_iocs if state.threat_intel else []
    ioc_count = len(ioc_items)
    malicious_ioc_count = sum(1 for ioc in ioc_items if ioc.is_malicious)

    actions = state.recommended_actions or []
    total_actions = len(actions)
    pending_actions = sum(1 for a in actions if a.require_human_approval and a.is_approved is None)
    approved_actions = sum(1 for a in actions if a.is_approved is True)
    rejected_actions = sum(1 for a in actions if a.is_approved is False)

    attack_type = "Chưa xác định"
    attack_category = "UNKNOWN"
    if getattr(state, "attack_type", None):
        attack_type = state.attack_type
    elif state.triage_result and getattr(state.triage_result, "attack_type", None):
        attack_type = state.triage_result.attack_type
    elif state.rca_result and getattr(state.rca_result, "confirmed_attack_type", None):
        attack_type = state.rca_result.confirmed_attack_type

    if state.triage_result and getattr(state.triage_result, "attack_category", None):
        cat_val = state.triage_result.attack_category
        attack_category = cat_val.value if hasattr(cat_val, "value") else str(cat_val)

    telemetry_summary = summarize_llm_telemetry(state)
    return {
        "incident_id": state.incident_id,
        "status": status_str,
        "severity": severity_str,
        "confidence_score": confidence,
        "raw_logs_count": len(state.raw_logs),
        "parsed_events_count": len(state.parsed_events),
        "ioc_count": ioc_count,
        "malicious_ioc_count": malicious_ioc_count,
        "total_actions": total_actions,
        "pending_actions": pending_actions,
        "approved_actions": approved_actions,
        "rejected_actions": rejected_actions,
        "attack_type": attack_type,
        "attack_category": attack_category,
        "total_llm_tokens": telemetry_summary["total_tokens"],
        "llm_calls_count": telemetry_summary["llm_calls_count"],
    }


def _compute_fallback_timing_summary(state: Any) -> Dict[str, Any]:
    """Tính toán fallback các mốc thời gian từ history và recommended_actions."""
    history_sorted = sorted(
        getattr(state, "history", None) or [],
        key=lambda h: ensure_utc(getattr(h, "timestamp", None))
        or datetime.min.replace(tzinfo=timezone.utc),
    )
    created_dt = ensure_utc(getattr(state, "created_at", None))
    first_hist_dt = ensure_utc(history_sorted[0].timestamp) if history_sorted else None
    raw_logs = getattr(state, "raw_logs", None) or []
    first_raw_dt = ensure_utc(getattr(raw_logs[0], "collected_at", None)) if raw_logs else None

    received_dt = created_dt
    if first_hist_dt is not None and (received_dt is None or first_hist_dt < received_dt):
        received_dt = first_hist_dt
    if first_raw_dt is not None and created_dt is not None and first_raw_dt <= created_dt:
        if received_dt is None or first_raw_dt < received_dt:
            received_dt = first_raw_dt

    triaged_dt: Optional[datetime] = None
    response_proposed_dt: Optional[datetime] = None
    responded_dt: Optional[datetime] = None
    resolved_dt: Optional[datetime] = None
    auto_responded = False

    for hist in history_sorted:
        node_l = str(getattr(hist, "node", "") or "").lower()
        to_st_obj = getattr(hist, "to_status", None)
        to_st = to_st_obj.value if hasattr(to_st_obj, "value") else str(to_st_obj or "")
        ts = ensure_utc(getattr(hist, "timestamp", None))
        meta = getattr(hist, "metadata", None) or {}
        if ts is None:
            continue

        if triaged_dt is None and (
            node_l in {"triage", "triage_agent", "closed_fp"}
            or to_st
            in {
                IncidentStatus.TRIAGED.value,
                IncidentStatus.INVESTIGATING.value,
                IncidentStatus.AWAITING_APPROVAL.value,
                IncidentStatus.CLOSED_FALSE_POSITIVE.value,
            }
        ):
            triaged_dt = ts

        if response_proposed_dt is None and node_l in {"response", "responseagent"}:
            response_proposed_dt = ts

        if responded_dt is None and (
            to_st == IncidentStatus.CONTAINED.value
            or (node_l == "hitl_approval" and isinstance(meta, dict) and meta.get("approved") is True)
            or node_l == "closed_fp"
        ):
            responded_dt = ts
            if "auto" in str(meta.get("feedback", "") or "").lower() or "auto" in str(
                getattr(hist, "message", "") or ""
            ).lower():
                auto_responded = True

        if to_st in {IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED_FALSE_POSITIVE.value}:
            resolved_dt = ts

    actions = getattr(state, "recommended_actions", None) or []
    executed_cnt = 0
    pending_cnt = 0
    exec_times: List[datetime] = []
    cur_status = getattr(state, "status", None)

    for act in actions:
        params = getattr(act, "parameters", None) or {}
        is_rb = bool(params.get("rollback_executed"))
        if getattr(act, "require_human_approval", True) and getattr(act, "is_approved", None) is None:
            pending_cnt += 1
        if not is_rb and getattr(act, "is_approved", None) is True and params.get("advisory_only") is not True:
            exec_status = str(params.get("execution_status") or "").upper()
            if (
                exec_status == "EXECUTED"
                or params.get("executed") is True
                or params.get("executed_at")
            ):
                executed_cnt += 1
                if str(params.get("execution_mode") or "").upper() == "AUTO_SOAR":
                    auto_responded = True
                dt_ex = ensure_utc(params.get("executed_at"))
                if dt_ex is not None:
                    exec_times.append(dt_ex)

    if responded_dt is None and exec_times:
        responded_dt = min(exec_times)

    if cur_status not in {IncidentStatus.RESOLVED, IncidentStatus.CLOSED_FALSE_POSITIVE}:
        resolved_dt = None

    def _delta_s(end_dt: Optional[datetime], start_dt: Optional[datetime]) -> Optional[float]:
        if end_dt is not None and start_dt is not None:
            return round(max(0.0, (end_dt - start_dt).total_seconds()), 3)
        return None

    wf_tel = getattr(state, "workflow_telemetry", None) or {}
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

    hist_mtta_s = _delta_s(triaged_dt, received_dt)
    hist_prop_s = _delta_s(response_proposed_dt, received_dt)
    hist_rep_s = _delta_s(resolved_dt, received_dt)

    def _ms_to_s(key: str, fb: Optional[float]) -> Optional[float]:
        raw = milestones.get(key)
        if raw is not None:
            try:
                return round(max(0.0, float(raw) / 1000.0), 3)
            except (TypeError, ValueError):
                pass
        return fb

    triage_latency_s = _ms_to_s("t_triage_ms", hist_mtta_s)
    advisory_latency_s = _ms_to_s("t_advisory_ms", hist_prop_s)
    report_latency_s = _ms_to_s("t_report_ms", hist_rep_s)

    mtta_s = hist_mtta_s if hist_mtta_s is not None else triage_latency_s
    prop_s = hist_prop_s if hist_prop_s is not None else advisory_latency_s
    is_advisory_only = executed_cnt == 0
    advisory_na = "N/A (Hệ thống chỉ đề xuất hướng xử lý — chưa đo thời gian thao tác thủ công)"
    if is_advisory_only:
        mttc_s = None
        mttr_s = None
        mttc_disp = (
            "N/A (Dương tính giả - không cần cô lập)"
            if cur_status == IncidentStatus.CLOSED_FALSE_POSITIVE
            else advisory_na
        )
        mttr_disp = advisory_na
    else:
        mttc_s = _delta_s(responded_dt, received_dt)
        mttr_s = hist_rep_s
        mttc_disp = format_duration_vi(mttc_s)
        mttr_disp = format_duration_vi(mttr_s)

    llm_metrics_d = getattr(state, "llm_metrics", None) or {}
    llm_lat_ms = round(float(llm_metrics_d.get("total_llm_latency_ms", 0.0) or 0.0), 2)
    crit_ms = round(float(report_latency_s * 1000.0), 2) if report_latency_s is not None else 0.0
    local_ms = round(max(0.0, crit_ms - llm_lat_ms), 2)
    live_cnt = int(llm_metrics_d.get("live_llm_calls_count", 0) or 0)
    models_u = [str(m) for m in (llm_metrics_d.get("models_used") or []) if m]
    exec_mode_lbl = (
        f"Live LLM ({', '.join(models_u)})"
        if live_cnt > 0 and models_u
        else ("Live LLM" if live_cnt > 0 else "Deterministic / Rule-Fallback")
    )

    return {
        "received_at": received_dt,
        "triaged_at": triaged_dt,
        "response_proposed_at": response_proposed_dt,
        "responded_at": responded_dt if not is_advisory_only else None,
        "resolved_at": resolved_dt,
        "mtta_seconds": mtta_s,
        "response_proposal_seconds": prop_s,
        "mttc_seconds": mttc_s,
        "mttr_seconds": mttr_s,
        "mtta_display": format_duration_vi(mtta_s),
        "response_proposal_display": format_duration_vi(prop_s),
        "mttc_display": mttc_disp,
        "mttr_display": mttr_disp,
        "triage_latency_seconds": triage_latency_s,
        "triage_latency_display": format_duration_vi(triage_latency_s),
        "advisory_latency_seconds": advisory_latency_s,
        "advisory_latency_display": format_duration_vi(advisory_latency_s),
        "report_latency_seconds": report_latency_s,
        "report_latency_display": format_duration_vi(report_latency_s),
        "stage_latencies_ms": stage_latencies_ms,
        "llm_latency_ms": llm_lat_ms,
        "local_compute_ms": local_ms,
        "execution_mode_label": exec_mode_lbl,
        "is_advisory_only": is_advisory_only,
        "executed_actions_count": executed_cnt,
        "pending_actions_count": pending_cnt,
        "total_actions_count": len(actions),
        "auto_responded": auto_responded,
    }


def get_incident_timing_summary_pure(state: Optional[Any]) -> Dict[str, Any]:
    """Tổng hợp thời điểm tiếp nhận, MTTA, MTTC, MTTR, SLA và trạng thái email từ IncidentState."""
    default_email = get_soc_alert_email("king18022005@gmail.com")
    if state is None:
        return {
            "received_at": None,
            "triaged_at": None,
            "response_proposed_at": None,
            "responded_at": None,
            "resolved_at": None,
            "mtta_seconds": None,
            "response_proposal_seconds": None,
            "mttc_seconds": None,
            "mttr_seconds": None,
            "mtta_display": "N/A (Chưa đo)",
            "response_proposal_display": "N/A (Chưa đo)",
            "mttc_display": "N/A (Chưa đo)",
            "mttr_display": "N/A (Chưa đo)",
            "executed_actions_count": 0,
            "pending_actions_count": 0,
            "total_actions_count": 0,
            "auto_responded": False,
            "sla_status": "Đang chờ cảnh báo",
            "email_status": None,
            "email_recipient": default_email,
            "is_standby": True,
        }

    is_standby = bool(
        not getattr(state, "raw_logs", None)
        and getattr(state, "status", None) == IncidentStatus.NEW
        and not getattr(state, "history", None)
        and not getattr(state, "parsed_events", None)
        and safe_attr_get(state, "final_report", None) is None
    )

    summary: Dict[str, Any] = {}
    if hasattr(state, "get_timing_summary") and callable(state.get_timing_summary):
        try:
            raw_sum = state.get_timing_summary()
            if isinstance(raw_sum, dict) and not type(raw_sum).__module__.startswith("unittest.mock"):
                summary = dict(raw_sum)
        except Exception:
            summary = {}

    if not summary:
        summary = _compute_fallback_timing_summary(state)

    report = safe_attr_get(state, "final_report", None)
    op = safe_attr_get(report, "operational_metrics", None)
    sla_status = str(safe_attr_get(op, "sla_status", "") or "").strip() if op is not None else ""
    if op is not None:
        for k in ("received_at", "triaged_at", "response_proposed_at", "responded_at", "resolved_at"):
            if summary.get(k) is None:
                val = safe_attr_get(op, k, None)
                if val is not None:
                    summary[k] = val
        for k in (
            "mtta_seconds",
            "response_proposal_seconds",
            "mttc_seconds",
            "mttr_seconds",
            "triage_latency_seconds",
            "advisory_latency_seconds",
            "report_latency_seconds",
            "siem_ingestion_delay_seconds",
        ):
            if summary.get(k) is None:
                val = safe_attr_get(op, k, None)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    summary[k] = float(val)
        for k in (
            "mtta_display",
            "response_proposal_display",
            "mttc_display",
            "mttr_display",
            "triage_latency_display",
            "advisory_latency_display",
            "report_latency_display",
            "siem_ingestion_delay_display",
            "execution_mode_label",
        ):
            cur_v = str(summary.get(k) or "")
            if not cur_v or cur_v.startswith("N/A") or "Chưa đo" in cur_v:
                val = safe_attr_get(op, k, None)
                if isinstance(val, str) and val.strip():
                    summary[k] = val.strip()
        if not summary.get("stage_latencies_ms"):
            st_lat = safe_attr_get(op, "stage_latencies_ms", None)
            if isinstance(st_lat, dict):
                summary["stage_latencies_ms"] = dict(st_lat)
        for lk in ("llm_latency_ms", "local_compute_ms"):
            if not summary.get(lk):
                val = safe_attr_get(op, lk, None)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    summary[lk] = float(val)
        if "is_advisory_only" not in summary:
            summary["is_advisory_only"] = bool(safe_attr_get(op, "is_advisory_only", True))
        if not summary.get("executed_actions_count"):
            ex_cnt = safe_attr_get(op, "executed_actions_count", None)
            if isinstance(ex_cnt, int) and not isinstance(ex_cnt, bool):
                summary["executed_actions_count"] = ex_cnt

    if not sla_status:
        if summary.get("mttr_seconds") is not None:
            sla_status = (
                "Đạt SLA (≤ 4 giờ)"
                if float(summary["mttr_seconds"]) <= 14400.0
                else "Vượt ngưỡng SLA (> 4 giờ)"
            )
        elif summary.get("mttc_seconds") is not None:
            sla_status = "Hoàn tất đề xuất khuyến nghị • Chờ SOC xử lý"
        elif summary.get("report_latency_seconds") is not None and summary.get("is_advisory_only", True):
            sla_status = "Hoàn tất phân tích & khuyến nghị — Chờ SOC triển khai thủ công"
        elif getattr(state, "status", None) == IncidentStatus.AWAITING_APPROVAL:
            sla_status = "Đang tạm dừng tại HITL Gate"
        elif is_standby:
            sla_status = "Đang chờ cảnh báo"
        else:
            sla_status = "Đang điều tra"

    email_obj = (
        safe_attr_get(state, "email_delivery", None)
        or safe_attr_get(report, "email_delivery", None)
        or (safe_attr_get(state, "workflow_telemetry", {}) or {}).get("email_delivery")
    )
    email_status = safe_attr_get(email_obj, "status", None) if email_obj is not None else None
    email_recipient = (
        str(safe_attr_get(email_obj, "recipient", "") or "").strip()
        if email_obj is not None
        else ""
    ) or default_email

    discord_obj = (
        safe_attr_get(state, "discord_delivery", None)
        or safe_attr_get(report, "discord_delivery", None)
        or (safe_attr_get(state, "workflow_telemetry", {}) or {}).get("discord_delivery")
    )
    discord_status = safe_attr_get(discord_obj, "status", None) if discord_obj is not None else None
    discord_webhook_masked = (
        str(safe_attr_get(discord_obj, "webhook_masked", "") or "").strip()
        if discord_obj is not None
        else ""
    )

    summary.setdefault("executed_actions_count", 0)
    summary.setdefault("pending_actions_count", 0)
    summary.setdefault("total_actions_count", len(getattr(state, "recommended_actions", None) or []))
    summary.setdefault("auto_responded", False)
    summary.setdefault("triage_latency_display", "N/A (Chưa đo)")
    summary.setdefault("advisory_latency_display", "N/A (Chưa đo)")
    summary.setdefault("report_latency_display", "N/A (Chưa đo)")
    summary.setdefault("stage_latencies_ms", {})
    summary.setdefault("llm_latency_ms", 0.0)
    summary.setdefault("local_compute_ms", 0.0)
    summary.setdefault("execution_mode_label", "Deterministic / Rule-Fallback")
    summary.setdefault("is_advisory_only", True)
    summary["sla_status"] = sla_status
    summary["email_status"] = email_status
    summary["email_recipient"] = email_recipient
    summary["discord_status"] = discord_status
    summary["discord_webhook_masked"] = discord_webhook_masked
    summary["is_standby"] = is_standby
    return summary


__all__ = [
    "safe_attr_get",
    "telemetry_attr",
    "format_llm_telemetry_rows",
    "summarize_llm_telemetry",
    "get_kpi_metrics_pure",
    "get_incident_timing_summary_pure",
]
