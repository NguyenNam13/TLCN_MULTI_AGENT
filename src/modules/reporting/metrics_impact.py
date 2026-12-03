# -*- coding: utf-8 -*-
"""Metrics, timing, CIA impact, compliance, and evidence-context helpers for Reporting."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Tuple

from design.modules.reporting.metrics_impact import (
    format_sla_status_text,
    resolve_status_display as design_resolve_status_display,
)
from design.tokens.status_labels import (
    SLA_THRESHOLD_SECONDS,
    UNMEASURED_METRIC_LABEL,
    UNMEASURED_SHORT_LABEL,
)
from src.lib.schemas import (
    AttackCategory,
    IncidentReport,
    IncidentStatus,
    OperationalMetrics,
    RecommendedAction,
    SeverityLevel,
)
from src.lib.state import IncidentState
from src.lib.text_utils import has_positive_match as lib_has_positive_match
from src.lib.time_utils import (
    coerce_datetime_utc,
    ensure_utc as lib_ensure_utc,
    format_duration_vi as lib_format_duration_vi,
)

TITLE_SEVERITY_RE = re.compile(r"\[(CRITICAL|HIGH|MEDIUM|LOW|BENIGN)\]", re.IGNORECASE)
POWERSHELL_RE = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|t1059\.001|encodedcommand|executionpolicy\s+bypass)\b",
    re.IGNORECASE,
)
MACRO_RE = re.compile(
    r"(?:\boffice\s+macro\b|\bmacro\b|\bwinword(?:\.exe)?\b|\bexcel\.exe\b|\bpowerpnt\.exe\b|"
    r"\.(?:docm|xlsm|pptm)\b|\bspearphishing\b|\bt1566(?:\.\d{3})?\b)",
    re.IGNORECASE,
)
PII_EXFIL_RE = re.compile(
    r"\b(?:pii|dữ liệu cá nhân|personal data|cccd|cmnd|hồ sơ khách hàng|customer data|"
    r"medical record|lộ lọt dữ liệu|data breach|data exfiltration|exfiltrat\w*|"
    r"trích xuất dữ liệu|database dump|sql dump)\b",
    re.IGNORECASE,
)

__all__ = [
    "MACRO_RE",
    "PII_EXFIL_RE",
    "POWERSHELL_RE",
    "TITLE_SEVERITY_RE",
    "apply_cia_rationale",
    "build_impact_assessment",
    "build_operational_metrics",
    "build_operational_metrics_obj",
    "coerce_datetime_value",
    "coerce_impact_assessment",
    "coerce_operational_metrics",
    "collect_evidence_text",
    "ensure_utc",
    "format_duration_vi",
    "get_actions",
    "get_rca",
    "get_state_timing_dict",
    "get_triage",
    "has_macro_evidence",
    "has_pii_or_exfil_indicator",
    "has_positive_match",
    "has_powershell_evidence",
    "is_action_executed",
    "is_action_rolled_back",
    "is_benign_context",
    "resolve_received_at",
    "resolve_report_severity",
    "resolve_report_timestamps",
    "resolve_severity",
    "resolve_status_display",
]


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Chuẩn hóa đối tượng datetime về UTC để so sánh mốc thời gian an toàn."""
    return lib_ensure_utc(dt)


def coerce_datetime_value(value: Any) -> Optional[datetime]:
    """Chuyển đổi datetime hoặc chuỗi ISO 8601 về datetime UTC."""
    return coerce_datetime_utc(value)


def get_state_timing_dict(state: Optional[IncidentState]) -> Dict[str, Any]:
    """Đọc an toàn state.get_timing_summary() nếu IncidentState có hỗ trợ."""
    if state is None:
        return {}
    fn = getattr(state, "get_timing_summary", None)
    if callable(fn):
        try:
            res = fn()
            if isinstance(res, dict):
                return res
        except Exception:
            return {}
    return {}


def resolve_received_at(state: Optional[IncidentState]) -> Optional[datetime]:
    """Xác định mốc tiếp nhận sự cố thực tế (UTC) từ timing summary, created_at, history hoặc raw_logs."""
    if state is None:
        return None
    timing = get_state_timing_dict(state)
    from_timing = coerce_datetime_value(timing.get("received_at"))
    if from_timing is not None:
        return from_timing

    candidates: List[datetime] = []
    created_ts = ensure_utc(getattr(state, "created_at", None))
    if created_ts is not None:
        candidates.append(created_ts)

    history = getattr(state, "history", None) or []
    hist_times = [ts for ts in (ensure_utc(getattr(h, "timestamp", None)) for h in history) if ts is not None]
    if hist_times:
        candidates.append(min(hist_times))

    raw_logs = getattr(state, "raw_logs", None) or []
    if raw_logs:
        first_log_ts = ensure_utc(getattr(raw_logs[0], "collected_at", None))
        if first_log_ts is not None and (created_ts is None or first_log_ts <= created_ts):
            candidates.append(first_log_ts)

    return min(candidates) if candidates else None


def build_operational_metrics_obj(
    *,
    mtta_display: str,
    mttc_display: str,
    mttr_display: str,
    mtta_seconds: Optional[float],
    mttc_seconds: Optional[float],
    mttr_seconds: Optional[float],
    sla_status: str,
    received_at: Optional[datetime] = None,
    triaged_at: Optional[datetime] = None,
    response_proposed_at: Optional[datetime] = None,
    responded_at: Optional[datetime] = None,
    resolved_at: Optional[datetime] = None,
    response_proposal_seconds: Optional[float] = None,
    response_proposal_display: str = UNMEASURED_SHORT_LABEL,
    executed_actions_count: int = 0,
    triage_latency_seconds: Optional[float] = None,
    triage_latency_display: str = UNMEASURED_SHORT_LABEL,
    advisory_latency_seconds: Optional[float] = None,
    advisory_latency_display: str = UNMEASURED_SHORT_LABEL,
    report_latency_seconds: Optional[float] = None,
    report_latency_display: str = UNMEASURED_SHORT_LABEL,
    siem_ingestion_delay_seconds: Optional[float] = None,
    siem_ingestion_delay_display: Optional[str] = None,
    stage_latencies_ms: Optional[Dict[str, float]] = None,
    llm_latency_ms: float = 0.0,
    local_compute_ms: float = 0.0,
    execution_mode_label: str = "Deterministic / Rule-Fallback",
    is_advisory_only: bool = True,
) -> OperationalMetrics:
    """Khởi tạo OperationalMetrics tương thích cả schema cũ và schema mở rộng."""
    kwargs: Dict[str, Any] = {
        "mtta_display": mtta_display,
        "mttc_display": mttc_display,
        "mttr_display": mttr_display,
        "mtta_seconds": mtta_seconds,
        "mttc_seconds": mttc_seconds,
        "mttr_seconds": mttr_seconds,
        "sla_status": sla_status,
    }
    optional_fields: Dict[str, Any] = {
        "received_at": received_at,
        "triaged_at": triaged_at,
        "response_proposed_at": response_proposed_at,
        "responded_at": responded_at,
        "resolved_at": resolved_at,
        "response_proposal_seconds": response_proposal_seconds,
        "response_proposal_display": response_proposal_display,
        "executed_actions_count": executed_actions_count,
        "triage_latency_seconds": triage_latency_seconds,
        "triage_latency_display": triage_latency_display,
        "advisory_latency_seconds": advisory_latency_seconds,
        "advisory_latency_display": advisory_latency_display,
        "report_latency_seconds": report_latency_seconds,
        "report_latency_display": report_latency_display,
        "siem_ingestion_delay_seconds": siem_ingestion_delay_seconds,
        "siem_ingestion_delay_display": siem_ingestion_delay_display,
        "stage_latencies_ms": dict(stage_latencies_ms or {}),
        "llm_latency_ms": float(llm_latency_ms or 0.0),
        "local_compute_ms": float(local_compute_ms or 0.0),
        "execution_mode_label": execution_mode_label,
        "is_advisory_only": bool(is_advisory_only),
    }
    model_fields = getattr(OperationalMetrics, "model_fields", {})
    for field_name, field_val in optional_fields.items():
        if field_name in model_fields:
            kwargs[field_name] = field_val
    return OperationalMetrics(**kwargs)


def resolve_report_timestamps(
    report: IncidentReport,
    state: Optional[IncidentState],
    op_metrics: OperationalMetrics,
) -> Tuple[Optional[datetime], Optional[datetime]]:
    """Lấy mốc thời điểm tiếp nhận (received_at) và kích hoạt phản ứng (responded_at) nếu có dữ liệu."""
    received_at_dt = coerce_datetime_value(getattr(op_metrics, "received_at", None))
    responded_at_dt = coerce_datetime_value(getattr(op_metrics, "responded_at", None))

    if state is not None and (received_at_dt is None or responded_at_dt is None):
        rebuilt = build_operational_metrics(report, state)
        if received_at_dt is None:
            received_at_dt = (
                coerce_datetime_value(getattr(rebuilt, "received_at", None))
                or resolve_received_at(state)
            )
        if responded_at_dt is None:
            responded_at_dt = coerce_datetime_value(getattr(rebuilt, "responded_at", None))
        if responded_at_dt is None:
            timing = get_state_timing_dict(state)
            responded_at_dt = coerce_datetime_value(timing.get("responded_at"))

    return received_at_dt, responded_at_dt


def format_duration_vi(seconds: float) -> str:
    """Định dạng khoảng thời gian đo được thành chuỗi tiếng Việt tự nhiên."""
    return lib_format_duration_vi(seconds, compact_seconds=True)


def get_triage(state: Optional[IncidentState]) -> Optional[Any]:
    """Lấy kết quả triage từ IncidentState (hỗ trợ cả alias triage_result/triage)."""
    if state is None:
        return None
    return getattr(state, "triage_result", None) or getattr(state, "triage", None)


def get_rca(state: Optional[IncidentState]) -> Optional[Any]:
    """Lấy kết quả RCA từ IncidentState (hỗ trợ cả alias rca_result/rca)."""
    if state is None:
        return None
    return getattr(state, "rca_result", None) or getattr(state, "rca", None)


def get_actions(
    report: Optional[IncidentReport],
    state: Optional[IncidentState] = None,
) -> List[RecommendedAction]:
    """Trích xuất danh sách hành động phản ứng ưu tiên từ state, fallback sang report."""
    if state is not None:
        state_actions = getattr(state, "recommended_actions", None)
        if state_actions:
            return list(state_actions)
        resp = getattr(state, "response", None)
        if isinstance(resp, list):
            return list(resp)
        if resp is not None and hasattr(resp, "recommended_actions"):
            return list(getattr(resp, "recommended_actions") or [])
    if report is not None and report.action_plan:
        return list(report.action_plan)
    return []


def is_action_rolled_back(action: RecommendedAction) -> bool:
    """Kiểm tra hành động đã bị hoàn tác (rollback) hay chưa."""
    return bool(action.parameters and action.parameters.get("rollback_executed"))


def is_action_executed(
    action: RecommendedAction,
    state: Optional[IncidentState] = None,
    report: Optional[IncidentReport] = None,
) -> bool:
    """Xác định hành động thực sự đã được thực thi (EXECUTED) hay chưa."""
    if is_action_rolled_back(action):
        return False
    if action.is_approved is False or action.is_approved is None:
        return False

    params = action.parameters or {}
    if params.get("advisory_only") is True:
        return False
    if "execution_status" in params and params["execution_status"] is not None:
        return str(params["execution_status"]).strip().upper() == "EXECUTED"
    if "executed" in params:
        return bool(params["executed"])
    if params.get("executed_at"):
        return True

    explicit_attr_status = getattr(action, "execution_status", None)
    if explicit_attr_status is not None:
        return str(explicit_attr_status).strip().upper() == "EXECUTED"

    return False


def is_benign_context(
    report: Optional[IncidentReport],
    state: Optional[IncidentState] = None,
) -> bool:
    """Kiểm tra ngữ cảnh sự kiện là Benign / False Positive hay sự cố thực tế."""
    triage = get_triage(state)
    if triage is not None:
        if getattr(triage, "is_incident", True) is False:
            return True
        t_cat = getattr(triage, "attack_category", None)
        t_cat_val = t_cat.value if hasattr(t_cat, "value") else (str(t_cat) if t_cat else "")
        if t_cat_val.upper() == AttackCategory.BENIGN.value:
            return True

    if state is not None:
        st_val = state.status.value if hasattr(state.status, "value") else str(state.status)
        if st_val == IncidentStatus.CLOSED_FALSE_POSITIVE.value:
            return True
        if state.attack_type and any(
            k in state.attack_type.lower() for k in ("benign", "normal administrative", "false positive")
        ):
            return True

    if report is not None:
        if report.is_incident is False:
            return True
        if report.incident_status and str(report.incident_status).upper() == IncidentStatus.CLOSED_FALSE_POSITIVE.value:
            return True
        if report.attack_category and str(report.attack_category).upper() == AttackCategory.BENIGN.value:
            return True
        if report.attack_type and any(
            k in report.attack_type.lower() for k in ("benign", "normal administrative", "false positive")
        ):
            return True

    return False


def resolve_report_severity(
    report: Optional[IncidentReport],
    state: Optional[IncidentState] = None,
) -> str:
    """Trích xuất mức độ nghiêm trọng thực tế từ Triage / Report / Attack Category."""
    triage = get_triage(state)
    if triage is not None:
        if getattr(triage, "is_incident", True) is False:
            t_cat = getattr(triage, "attack_category", None)
            t_cat_val = t_cat.value if hasattr(t_cat, "value") else (str(t_cat) if t_cat else "")
            if t_cat_val.upper() == AttackCategory.BENIGN.value or (
                state is not None and state.status == IncidentStatus.CLOSED_FALSE_POSITIVE
            ):
                return "BENIGN"
        sev = getattr(triage, "severity", None)
        if sev is not None:
            return sev.value if hasattr(sev, "value") else str(sev).upper()

    if report is not None and report.severity:
        return str(report.severity).strip().upper()

    if is_benign_context(report, state):
        return "BENIGN"

    if report is not None and report.incident_title:
        match = TITLE_SEVERITY_RE.search(report.incident_title)
        if match:
            return match.group(1).upper()

    if report is not None and report.attack_category:
        cat_up = str(report.attack_category).upper()
        if cat_up == AttackCategory.BENIGN.value:
            return "BENIGN"
        if cat_up == AttackCategory.RECONNAISSANCE.value:
            return SeverityLevel.MEDIUM.value

    return "Chưa xác định"


def resolve_severity(state: IncidentState) -> str:
    """Xác định mức độ nghiêm trọng từ Triage hoặc fallback an toàn khi thiếu Triage."""
    triage = get_triage(state)
    if triage is not None:
        if getattr(triage, "is_incident", True) is False:
            t_cat = getattr(triage, "attack_category", None)
            t_cat_val = t_cat.value if hasattr(t_cat, "value") else (str(t_cat) if t_cat else "")
            if t_cat_val.upper() == AttackCategory.BENIGN.value or (
                state.status == IncidentStatus.CLOSED_FALSE_POSITIVE
            ):
                return "BENIGN"
        if getattr(triage, "severity", None) is not None:
            sev = triage.severity
            return sev.value if hasattr(sev, "value") else str(sev)
    if state.status == IncidentStatus.CLOSED_FALSE_POSITIVE:
        return "BENIGN"
    return SeverityLevel.HIGH.value


def resolve_status_display(state: IncidentState) -> str:
    """Chuyển đổi enum IncidentStatus thành văn bản hiển thị thân thiện."""
    raw = state.status.value if hasattr(state.status, "value") else str(state.status)
    return design_resolve_status_display(raw)


def collect_evidence_text(
    report: Optional[IncidentReport],
    state: Optional[IncidentState] = None,
) -> str:
    """Gom chuỗi văn bản bằng chứng thực tế từ report và state (chữ thường)."""
    parts: List[str] = []
    if report is not None:
        for val in (
            report.attack_type,
            report.attack_category,
            report.executive_summary,
            report.detailed_findings,
            report.response_strategy_summary,
        ):
            if val:
                parts.append(str(val))
        if report.mitre_attack_matrix_mapping:
            parts.extend(str(m) for m in report.mitre_attack_matrix_mapping)

    if state is not None:
        triage = get_triage(state)
        if triage is not None:
            for attr in ("summary", "attack_type"):
                v = getattr(triage, attr, None)
                if v:
                    parts.append(str(v))
        rca = get_rca(state)
        if rca is not None:
            for attr in ("initial_access_vector", "root_cause_summary", "confirmed_attack_type"):
                v = getattr(rca, attr, None)
                if v:
                    parts.append(str(v))
            for item in getattr(rca, "attack_timeline", None) or []:
                parts.append(str(item))
            for node in getattr(rca, "process_tree", None) or []:
                parts.append(f"{node.process_name} {node.command_line}")
        if state.threat_intel:
            if state.threat_intel.enrichment_summary:
                parts.append(state.threat_intel.enrichment_summary)
            parts.extend(str(m) for m in (state.threat_intel.mitre_techniques or []))
        for ev in state.parsed_events:
            parts.append(
                " ".join(
                    str(v)
                    for v in (
                        ev.event_id,
                        ev.source_type,
                        ev.process_name,
                        ev.process_path,
                        ev.command_line,
                        ev.parent_process,
                        ev.parent_command_line,
                    )
                    if v
                )
            )
            if ev.raw_attributes:
                parts.append(str(ev.raw_attributes))
        for rlog in state.raw_logs:
            if rlog.log_source:
                parts.append(rlog.log_source)
            if rlog.raw_payload:
                parts.append(rlog.raw_payload[:1000])

    return "\n".join(parts).lower()


def has_positive_match(text: str, pattern: re.Pattern[str]) -> bool:
    """Kiểm tra pattern xuất hiện ở ngữ cảnh khẳng định (không bị phủ định ngay trước đó)."""
    return lib_has_positive_match(text, pattern, window=45, same_line=True)


def has_powershell_evidence(
    state: Optional[IncidentState] = None,
    report: Optional[IncidentReport] = None,
) -> bool:
    """Kiểm tra có bằng chứng PowerShell hoặc mã T1059.001 thực sự hay không."""
    return has_positive_match(collect_evidence_text(report, state), POWERSHELL_RE)


def has_macro_evidence(
    state: Optional[IncidentState] = None,
    report: Optional[IncidentReport] = None,
) -> bool:
    """Kiểm tra có bằng chứng Office Macro / Spearphishing tài liệu thực sự hay không."""
    evidence_text = collect_evidence_text(report, state).replace(
        "spearphishing / untrusted execution",
        "untrusted execution",
    )
    return has_positive_match(evidence_text, MACRO_RE)


def has_pii_or_exfil_indicator(
    report: Optional[IncidentReport],
    state: Optional[IncidentState] = None,
) -> bool:
    """Kiểm tra dấu hiệu lộ lọt dữ liệu cá nhân (PII) hoặc trích xuất dữ liệu thực tế."""
    text = collect_evidence_text(report, state)
    mitre_codes = {
        m.upper() for m in ((report.mitre_attack_matrix_mapping if report else None) or [])
    }
    if state and state.threat_intel and state.threat_intel.mitre_techniques:
        mitre_codes.update(m.upper() for m in state.threat_intel.mitre_techniques)

    exfil_mitre = ("T1041", "T1048", "T1567", "T1020", "T1005", "T1530")
    if any(any(code.startswith(prefix) for prefix in exfil_mitre) for code in mitre_codes):
        return True
    return has_positive_match(text, PII_EXFIL_RE)


def _extract_siem_ingestion_delay(
    state: IncidentState,
    received_at: Optional[datetime],
) -> Tuple[Optional[float], Optional[str]]:
    """Measure Wazuh -> Webhook transport delay ONLY for live incidents within 24h."""
    inc_id = str(getattr(state, "incident_id", "") or "")
    if not inc_id.startswith("INC-WAZUH-") or received_at is None:
        return None, None
    raw_logs = getattr(state, "raw_logs", None) or []
    if not raw_logs:
        return None, None
    first_raw = raw_logs[0]
    raw_payload = getattr(first_raw, "raw_payload", "") or ""
    alert_dt: Optional[datetime] = None
    if isinstance(raw_payload, str) and raw_payload.strip().startswith("{"):
        try:
            import json as _json

            parsed = _json.loads(raw_payload)
            if isinstance(parsed, dict):
                raw_ts = parsed.get("@timestamp") or parsed.get("timestamp")
                alert_dt = coerce_datetime_value(raw_ts)
        except Exception:
            alert_dt = None
    if alert_dt is None:
        alert_dt = coerce_datetime_value(getattr(first_raw, "collected_at", None))
    webhook_ts = coerce_datetime_value(getattr(state, "created_at", None)) or received_at
    if alert_dt is None or webhook_ts is None:
        return None, None
    delta = (webhook_ts - alert_dt).total_seconds()
    if 0.0 <= delta <= 86400.0:
        delay_s = round(delta, 3)
        return delay_s, format_duration_vi(delay_s)
    return None, None


def build_operational_metrics(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> OperationalMetrics:
    """Tính MTTA, T_triage, T_advisory, T_report, phân rã 6 Agent và trạng thái MTTC/MTTR trung thực."""
    state_timing = get_state_timing_dict(state)
    executed_actions_count = sum(
        1 for act in get_actions(report, state) if is_action_executed(act, state, report)
    )
    advisory_na_label = "N/A (Hệ thống chỉ đề xuất hướng xử lý — chưa đo thời gian thao tác thủ công)"
    stage_latencies_ms: Dict[str, float] = dict(state_timing.get("stage_latencies_ms") or {})
    llm_latency_ms = float(state_timing.get("llm_latency_ms", 0.0) or 0.0)
    local_compute_ms = float(state_timing.get("local_compute_ms", 0.0) or 0.0)
    exec_mode_label = str(state_timing.get("execution_mode_label") or "Deterministic / Rule-Fallback")

    if state is None or not getattr(state, "history", None):
        return build_operational_metrics_obj(
            mtta_display=UNMEASURED_METRIC_LABEL,
            mttc_display=advisory_na_label if executed_actions_count == 0 else UNMEASURED_METRIC_LABEL,
            mttr_display=advisory_na_label if executed_actions_count == 0 else UNMEASURED_METRIC_LABEL,
            mtta_seconds=None,
            mttc_seconds=None,
            mttr_seconds=None,
            sla_status="Chưa đánh giá (thiếu dữ liệu mốc thời gian)",
            received_at=resolve_received_at(state) if state is not None else None,
            triaged_at=coerce_datetime_value(state_timing.get("triaged_at")),
            response_proposed_at=coerce_datetime_value(state_timing.get("response_proposed_at")),
            responded_at=coerce_datetime_value(state_timing.get("responded_at")),
            resolved_at=coerce_datetime_value(state_timing.get("resolved_at")),
            response_proposal_seconds=None,
            response_proposal_display=UNMEASURED_SHORT_LABEL,
            executed_actions_count=executed_actions_count,
            triage_latency_seconds=state_timing.get("triage_latency_seconds"),
            triage_latency_display=str(state_timing.get("triage_latency_display") or UNMEASURED_SHORT_LABEL),
            advisory_latency_seconds=state_timing.get("advisory_latency_seconds"),
            advisory_latency_display=str(state_timing.get("advisory_latency_display") or UNMEASURED_SHORT_LABEL),
            report_latency_seconds=state_timing.get("report_latency_seconds"),
            report_latency_display=str(state_timing.get("report_latency_display") or UNMEASURED_SHORT_LABEL),
            stage_latencies_ms=stage_latencies_ms,
            llm_latency_ms=llm_latency_ms,
            local_compute_ms=local_compute_ms,
            execution_mode_label=exec_mode_label,
            is_advisory_only=(executed_actions_count == 0),
        )

    history_sorted = sorted(
        state.history,
        key=lambda h: ensure_utc(h.timestamp) or datetime.min.replace(tzinfo=timezone.utc),
    )
    first_hist_ts = ensure_utc(history_sorted[0].timestamp)
    created_ts = ensure_utc(getattr(state, "created_at", None))
    if created_ts is not None and first_hist_ts is not None:
        t_start = created_ts if created_ts <= first_hist_ts else first_hist_ts
    else:
        t_start = created_ts or first_hist_ts

    workflow_nodes = {str(h.node).lower() for h in history_sorted}
    has_prior_milestone = bool(
        workflow_nodes
        & {
            "ingestion",
            "triage",
            "triage_agent",
            "enrichment",
            "threatintelagent",
            "rca",
            "parallel_investigation",
            "response",
            "hitl_approval",
            "closed_fp",
        }
    )
    if t_start is None or not has_prior_milestone:
        return build_operational_metrics_obj(
            mtta_display=UNMEASURED_METRIC_LABEL,
            mttc_display=advisory_na_label if executed_actions_count == 0 else UNMEASURED_METRIC_LABEL,
            mttr_display=advisory_na_label if executed_actions_count == 0 else UNMEASURED_METRIC_LABEL,
            mtta_seconds=None,
            mttc_seconds=None,
            mttr_seconds=None,
            sla_status="Chưa đánh giá (thiếu mốc phân loại/phản ứng trong history)",
            received_at=resolve_received_at(state) or t_start,
            triaged_at=coerce_datetime_value(state_timing.get("triaged_at")),
            response_proposed_at=coerce_datetime_value(state_timing.get("response_proposed_at")),
            responded_at=coerce_datetime_value(state_timing.get("responded_at")),
            resolved_at=coerce_datetime_value(state_timing.get("resolved_at")),
            response_proposal_seconds=None,
            response_proposal_display=UNMEASURED_SHORT_LABEL,
            executed_actions_count=executed_actions_count,
            triage_latency_seconds=state_timing.get("triage_latency_seconds"),
            triage_latency_display=str(state_timing.get("triage_latency_display") or UNMEASURED_SHORT_LABEL),
            advisory_latency_seconds=state_timing.get("advisory_latency_seconds"),
            advisory_latency_display=str(state_timing.get("advisory_latency_display") or UNMEASURED_SHORT_LABEL),
            report_latency_seconds=state_timing.get("report_latency_seconds"),
            report_latency_display=str(state_timing.get("report_latency_display") or UNMEASURED_SHORT_LABEL),
            stage_latencies_ms=stage_latencies_ms,
            llm_latency_ms=llm_latency_ms,
            local_compute_ms=local_compute_ms,
            execution_mode_label=exec_mode_label,
            is_advisory_only=(executed_actions_count == 0),
        )

    t_ack: Optional[datetime] = None
    t_propose: Optional[datetime] = None
    t_contain: Optional[datetime] = None
    t_resolve: Optional[datetime] = None

    for h in history_sorted:
        node_l = str(h.node).lower()
        to_st = h.to_status.value if hasattr(h.to_status, "value") else str(h.to_status)
        ts = ensure_utc(h.timestamp)
        if ts is None:
            continue

        if t_ack is None and (
            node_l in {"triage", "triage_agent", "closed_fp"}
            or to_st
            in {
                IncidentStatus.TRIAGED.value,
                IncidentStatus.INVESTIGATING.value,
                IncidentStatus.AWAITING_APPROVAL.value,
                IncidentStatus.CLOSED_FALSE_POSITIVE.value,
            }
        ):
            t_ack = ts

        if t_propose is None and node_l in {"response", "response_agent"}:
            t_propose = ts

        if t_contain is None and (
            to_st == IncidentStatus.CONTAINED.value
            or (node_l == "hitl_approval" and (h.metadata or {}).get("approved") is True)
        ):
            t_contain = ts

        if to_st in {IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED_FALSE_POSITIVE.value}:
            t_resolve = ts

    if t_contain is None:
        exec_times: List[datetime] = []
        for act in get_actions(report, state):
            if is_action_executed(act, state, report):
                parsed_dt = coerce_datetime_value((act.parameters or {}).get("executed_at"))
                if parsed_dt is not None:
                    exec_times.append(parsed_dt)
        if exec_times:
            t_contain = min(exec_times)

    hist_mtta_seconds: Optional[float] = (
        round(max(0.0, (t_ack - t_start).total_seconds()), 2) if t_ack is not None else None
    )
    hist_propose_seconds: Optional[float] = (
        round(max(0.0, (t_propose - t_start).total_seconds()), 2) if t_propose is not None else None
    )

    cur_status = state.status.value if hasattr(state.status, "value") else str(state.status)
    hist_resolve_seconds: Optional[float] = (
        round(max(0.0, (t_resolve - t_start).total_seconds()), 2)
        if (t_resolve is not None and cur_status in {IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED_FALSE_POSITIVE.value})
        else None
    )

    # Prefer monotonic critical-path telemetry when available; fallback to UTC history deltas.
    triage_latency_seconds = state_timing.get("triage_latency_seconds")
    if triage_latency_seconds is None:
        triage_latency_seconds = hist_mtta_seconds
    advisory_latency_seconds = state_timing.get("advisory_latency_seconds")
    if advisory_latency_seconds is None:
        advisory_latency_seconds = hist_propose_seconds
    report_latency_seconds = state_timing.get("report_latency_seconds")
    if report_latency_seconds is None:
        report_latency_seconds = hist_resolve_seconds

    mtta_seconds = hist_mtta_seconds if hist_mtta_seconds is not None else triage_latency_seconds
    mtta_display = format_duration_vi(mtta_seconds) if mtta_seconds is not None else UNMEASURED_METRIC_LABEL

    response_proposal_seconds = (
        hist_propose_seconds if hist_propose_seconds is not None else advisory_latency_seconds
    )
    response_proposal_display = (
        format_duration_vi(response_proposal_seconds)
        if response_proposal_seconds is not None
        else UNMEASURED_SHORT_LABEL
    )

    triage_latency_display = (
        format_duration_vi(triage_latency_seconds)
        if triage_latency_seconds is not None
        else UNMEASURED_SHORT_LABEL
    )
    advisory_latency_display = (
        format_duration_vi(advisory_latency_seconds)
        if advisory_latency_seconds is not None
        else UNMEASURED_SHORT_LABEL
    )
    report_latency_display = (
        format_duration_vi(report_latency_seconds)
        if report_latency_seconds is not None
        else UNMEASURED_SHORT_LABEL
    )

    is_benign = is_benign_context(report, state)
    is_advisory_only = executed_actions_count == 0

    mttc_seconds: Optional[float] = None
    mttr_seconds: Optional[float] = None
    resolved_at_val: Optional[datetime] = t_resolve if (t_resolve is not None and cur_status in {
        IncidentStatus.RESOLVED.value,
        IncidentStatus.CLOSED_FALSE_POSITIVE.value,
    }) else None

    if is_advisory_only:
        mttc_display = (
            "N/A (Dương tính giả - không cần cô lập)"
            if is_benign and cur_status == IncidentStatus.CLOSED_FALSE_POSITIVE.value
            else advisory_na_label
        )
        mttr_display = advisory_na_label
        sla_status = (
            f"Hoàn tất phân tích & khuyến nghị "
            f"(T_triage: {triage_latency_display} | T_advisory: {advisory_latency_display} | "
            f"T_report: {report_latency_display}) — Chờ SOC triển khai thủ công"
        )
    else:
        if t_contain is not None:
            mttc_seconds = round(max(0.0, (t_contain - t_start).total_seconds()), 2)
            mttc_display = format_duration_vi(mttc_seconds)
        else:
            mttc_display = UNMEASURED_METRIC_LABEL

        if resolved_at_val is not None and hist_resolve_seconds is not None:
            mttr_seconds = hist_resolve_seconds
            mttr_display = format_duration_vi(mttr_seconds)
        else:
            mttr_display = UNMEASURED_METRIC_LABEL

        if mttr_seconds is not None:
            sla_status = format_sla_status_text(
                mttr_seconds <= SLA_THRESHOLD_SECONDS,
                mttr_seconds,
                SLA_THRESHOLD_SECONDS,
                mttr_display=mttr_display,
            )
        elif mttc_seconds is not None:
            sla_status = f"Đã ghi nhận MTTC thực đo ({mttc_display}); chờ đóng sự cố để chốt MTTR"
        elif mtta_seconds is not None:
            sla_status = f"Đã ghi nhận MTTA thực đo ({mtta_display}); chưa hoàn tất cô lập/khắc phục"
        else:
            sla_status = "Chưa đánh giá (thiếu dữ liệu mốc thời gian)"

    received_at_val = coerce_datetime_value(state_timing.get("received_at")) or t_start
    triaged_at_val = t_ack or coerce_datetime_value(state_timing.get("triaged_at"))
    proposed_at_val = t_propose or coerce_datetime_value(state_timing.get("response_proposed_at"))
    responded_at_val = None if is_advisory_only else (t_contain or coerce_datetime_value(state_timing.get("responded_at")))
    if resolved_at_val is None:
        resolved_at_val = coerce_datetime_value(state_timing.get("resolved_at"))

    siem_delay_s, siem_delay_disp = _extract_siem_ingestion_delay(state, received_at_val)
    if local_compute_ms == 0.0 and report_latency_seconds is not None:
        local_compute_ms = round(max(0.0, report_latency_seconds * 1000.0 - llm_latency_ms), 2)

    return build_operational_metrics_obj(
        mtta_display=mtta_display,
        mttc_display=mttc_display,
        mttr_display=mttr_display,
        mtta_seconds=mtta_seconds,
        mttc_seconds=mttc_seconds,
        mttr_seconds=mttr_seconds,
        sla_status=sla_status,
        received_at=received_at_val,
        triaged_at=triaged_at_val,
        response_proposed_at=proposed_at_val,
        responded_at=responded_at_val,
        resolved_at=resolved_at_val,
        response_proposal_seconds=response_proposal_seconds,
        response_proposal_display=response_proposal_display,
        executed_actions_count=executed_actions_count,
        triage_latency_seconds=triage_latency_seconds,
        triage_latency_display=triage_latency_display,
        advisory_latency_seconds=advisory_latency_seconds,
        advisory_latency_display=advisory_latency_display,
        report_latency_seconds=report_latency_seconds,
        report_latency_display=report_latency_display,
        siem_ingestion_delay_seconds=siem_delay_s,
        siem_ingestion_delay_display=siem_delay_disp,
        stage_latencies_ms=stage_latencies_ms,
        llm_latency_ms=llm_latency_ms,
        local_compute_ms=local_compute_ms,
        execution_mode_label=exec_mode_label,
        is_advisory_only=is_advisory_only,
    )


def coerce_operational_metrics(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> OperationalMetrics:
    """Chuẩn hóa OperationalMetrics từ report hoặc tái tính từ state."""
    if report.operational_metrics is not None and state is None:
        if isinstance(report.operational_metrics, OperationalMetrics):
            return report.operational_metrics
        return OperationalMetrics.model_validate(report.operational_metrics)
    if state is None and report.operational_metrics is None:
        return build_operational_metrics(report, None)
    if report.operational_metrics is not None and isinstance(report.operational_metrics, OperationalMetrics):
        return report.operational_metrics
    return build_operational_metrics(report, state)


def __getattr__(name: str) -> Any:
    """Lazy backward-compatible re-export for impact helpers moved to `impact_assessment`."""
    if name in {"apply_cia_rationale", "build_impact_assessment", "coerce_impact_assessment"}:
        from src.modules.reporting import impact_assessment

        return getattr(impact_assessment, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
