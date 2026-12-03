# -*- coding: utf-8 -*-
"""
src/modules/notifications/email_notifier.py
SOC Incident Report email dispatcher over Gmail SMTP (SSL/STARTTLS) and `.eml` outbox,
delegating HTML/plain-text rendering to `design.modules.notifications.email_notifier`.
"""

from __future__ import annotations

import logging
import os
import re
import smtplib
import ssl
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from design.modules.notifications.email_notifier import (
    build_html_summary as design_build_html_summary,
    build_plain_text_summary as design_build_plain_text_summary,
    describe_action_status_label,
    get_severity_palette,
)
from design.tokens.status_labels import DEFAULT_ORGANIZATION_NAME, STATUS_DISPLAY_MAP
from design.tokens.typography import VN_DATETIME_FULL_FORMAT
from src.lib.config import (
    DEFAULT_SMTP_HOST,
    DEFAULT_SMTP_PORT,
    DEFAULT_SMTP_SENDER_NAME,
    DEFAULT_SMTP_TIMEOUT_SECONDS,
    DEFAULT_SOC_ALERT_EMAIL,
    get_project_root,
    get_smtp_app_password,
    get_smtp_host,
    get_smtp_port,
    get_smtp_sender_name,
    get_smtp_timeout,
    get_smtp_user,
    get_soc_alert_email,
    is_smtp_ssl_enabled,
)
from src.lib.mitre_catalog import MITRE_PREFIX_TACTIC_MAP, MITRE_TECHNIQUE_METADATA
from src.lib.schemas import (
    AttackCategory,
    EmailDeliveryResult,
    ImpactAssessment,
    IncidentReport,
    IncidentStatus,
    OperationalMetrics,
)
from src.lib.state import IncidentState
from src.lib.time_utils import ensure_utc, format_vn_time

logger = logging.getLogger("SOCEmailNotifier")

DEFAULT_SOC_RECIPIENT = DEFAULT_SOC_ALERT_EMAIL
DEFAULT_SENDER_FALLBACK_EMAIL = "soc-alert@hcmute.edu.vn"


def _sanitize_header_value(value: Optional[str], fallback: str = "") -> str:
    text = "" if value is None else str(value)
    cleaned = re.sub(r"[\r\n]+", " ", text).strip()
    return cleaned or fallback


def _sanitize_filename_stem(value: Optional[str], fallback: str = "SOC_REPORT") -> str:
    raw = (value or "").strip() or fallback
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._")
    return safe or fallback


def _is_pytest_runtime() -> bool:
    return ("pytest" in sys.modules) or bool(os.getenv("PYTEST_CURRENT_TEST"))


def _import_metrics_impact() -> Optional[Any]:
    try:
        from src.modules.reporting import metrics_impact

        return metrics_impact
    except Exception:
        return None


def _resolve_severity_safe(report: IncidentReport, state: Optional[IncidentState]) -> str:
    mi = _import_metrics_impact()
    if mi is not None and callable(getattr(mi, "resolve_report_severity", None)):
        return str(mi.resolve_report_severity(report, state))
    if state is not None and state.triage_result is not None:
        triage = state.triage_result
        if triage.is_incident is False:
            cat = triage.attack_category.value if triage.attack_category else ""
            if cat.upper() == AttackCategory.BENIGN.value or state.status == IncidentStatus.CLOSED_FALSE_POSITIVE:
                return "BENIGN"
        return triage.severity.value if hasattr(triage.severity, "value") else str(triage.severity)
    if getattr(report, "severity", None):
        return str(report.severity).strip().upper()
    if state is not None and state.status == IncidentStatus.CLOSED_FALSE_POSITIVE:
        return "BENIGN"
    return "HIGH"


def _get_actions_safe(report: IncidentReport, state: Optional[IncidentState]) -> List[Any]:
    mi = _import_metrics_impact()
    if mi is not None and callable(getattr(mi, "get_actions", None)):
        return list(mi.get_actions(report, state))
    if state is not None and getattr(state, "recommended_actions", None):
        return list(state.recommended_actions)
    return list(getattr(report, "action_plan", None) or [])


def _is_action_rolled_back_safe(action: Any) -> bool:
    mi = _import_metrics_impact()
    if mi is not None and callable(getattr(mi, "is_action_rolled_back", None)):
        return bool(mi.is_action_rolled_back(action))
    params = getattr(action, "parameters", None) or {}
    return bool(params.get("rollback_executed"))


def _is_action_executed_safe(
    action: Any,
    state: Optional[IncidentState],
    report: IncidentReport,
) -> bool:
    mi = _import_metrics_impact()
    if mi is not None and callable(getattr(mi, "is_action_executed", None)):
        return bool(mi.is_action_executed(action, state, report))
    if _is_action_rolled_back_safe(action):
        return False
    if getattr(action, "is_approved", None) is not True:
        return False
    params = getattr(action, "parameters", None) or {}
    if params.get("advisory_only") is True:
        return False
    if params.get("execution_status") is not None:
        return str(params["execution_status"]).strip().upper() == "EXECUTED"
    if "executed" in params:
        return bool(params["executed"])
    if params.get("executed_at"):
        return True
    return False


def _coerce_impact_safe(report: IncidentReport, state: Optional[IncidentState]) -> ImpactAssessment:
    mi = _import_metrics_impact()
    if mi is not None and callable(getattr(mi, "coerce_impact_assessment", None)):
        return mi.coerce_impact_assessment(report, state)
    existing = getattr(report, "impact_assessment", None)
    if isinstance(existing, ImpactAssessment):
        return existing
    if isinstance(existing, dict):
        return ImpactAssessment.model_validate(existing)
    return ImpactAssessment(
        compliance_note="Lưu trữ nhật ký điều tra theo Nghị định 13/2023/NĐ-CP."
    )


def _coerce_op_metrics_safe(
    report: IncidentReport,
    state: Optional[IncidentState],
) -> Tuple[OperationalMetrics, Optional[OperationalMetrics]]:
    mi = _import_metrics_impact()
    if mi is not None:
        coerce_fn = getattr(mi, "coerce_operational_metrics", None)
        build_fn = getattr(mi, "build_operational_metrics", None)
        op = coerce_fn(report, state) if callable(coerce_fn) else OperationalMetrics()
        built = build_fn(report, state) if (state is not None and callable(build_fn)) else None
        return op, built

    existing = getattr(report, "operational_metrics", None)
    if isinstance(existing, OperationalMetrics):
        op = existing
    elif isinstance(existing, dict):
        op = OperationalMetrics.model_validate(existing)
    else:
        op = OperationalMetrics()
    return op, None


class SOCEmailNotifier:
    """
    Gmail SMTP (STARTTLS / SSL) and `.eml` outbox notifier for SOC incident reports.
    All HTML and plain-text layouts are delegated to `design.modules.notifications`.
    """

    def __init__(
        self,
        recipient: Optional[str] = None,
        smtp_host: Optional[str] = None,
        smtp_port: Optional[int] = None,
        smtp_user: Optional[str] = None,
        smtp_app_password: Optional[str] = None,
        sender_name: Optional[str] = None,
        use_ssl: Optional[bool] = None,
        timeout: Optional[float] = None,
        outbox_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        explicit_recipient = recipient.strip() if isinstance(recipient, str) else ""
        self.recipient: str = _sanitize_header_value(
            explicit_recipient or get_soc_alert_email(DEFAULT_SOC_RECIPIENT),
            fallback=DEFAULT_SOC_RECIPIENT,
        )

        explicit_host = smtp_host.strip() if isinstance(smtp_host, str) else ""
        self.smtp_host: str = _sanitize_header_value(
            explicit_host or get_smtp_host(DEFAULT_SMTP_HOST),
            fallback=DEFAULT_SMTP_HOST,
        )

        if smtp_port is not None:
            try:
                parsed_port = int(smtp_port)
                self.smtp_port = parsed_port if 1 <= parsed_port <= 65535 else DEFAULT_SMTP_PORT
            except (TypeError, ValueError):
                self.smtp_port = DEFAULT_SMTP_PORT
        else:
            self.smtp_port = get_smtp_port(DEFAULT_SMTP_PORT)

        if smtp_user is not None:
            self.smtp_user: str = _sanitize_header_value(smtp_user, fallback="")
        else:
            self.smtp_user = _sanitize_header_value(get_smtp_user(""), fallback="")

        if smtp_app_password is not None:
            self.smtp_app_password: str = re.sub(r"\s+", "", str(smtp_app_password))
        else:
            self.smtp_app_password = get_smtp_app_password("")

        explicit_sender_name = sender_name.strip() if isinstance(sender_name, str) else ""
        self.sender_name: str = _sanitize_header_value(
            explicit_sender_name or get_smtp_sender_name(DEFAULT_SMTP_SENDER_NAME),
            fallback=DEFAULT_SMTP_SENDER_NAME,
        )

        if use_ssl is not None:
            self.use_ssl: bool = bool(use_ssl)
        elif smtp_port is None:
            self.use_ssl = is_smtp_ssl_enabled(default=(self.smtp_port == 465))
        else:
            raw_ssl = os.getenv("SMTP_USE_SSL", "").strip()
            self.use_ssl = (
                is_smtp_ssl_enabled(default=(self.smtp_port == 465))
                if raw_ssl
                else (self.smtp_port == 465)
            )

        if timeout is not None:
            try:
                self.timeout: float = max(0.5, float(timeout))
            except (TypeError, ValueError):
                self.timeout = DEFAULT_SMTP_TIMEOUT_SECONDS
        else:
            self.timeout = get_smtp_timeout(DEFAULT_SMTP_TIMEOUT_SECONDS)

        self.outbox_dir: Optional[Path] = Path(outbox_dir) if outbox_dir is not None else None

    def is_configured(self) -> bool:
        """Return True when both `smtp_user` and `smtp_app_password` are non-empty."""
        return bool(self.smtp_user and self.smtp_app_password)

    def get_delivery_config(self) -> Dict[str, Any]:
        """Return safe SMTP and outbox configuration details without exposing credentials."""
        resolved_outbox = (
            self.outbox_dir
            if self.outbox_dir is not None
            else (get_project_root() / "data" / "outbox")
        )
        return {
            "configured": self.is_configured(),
            "recipient": self.recipient,
            "smtp_host": self.smtp_host,
            "smtp_port": self.smtp_port,
            "smtp_user": self.smtp_user,
            "sender_name": self.sender_name,
            "use_ssl": self.use_ssl,
            "timeout": self.timeout,
            "outbox_dir": str(resolved_outbox),
            "password_configured": bool(self.smtp_app_password),
        }

    @staticmethod
    def _resolve_incident_id(report: IncidentReport, state: Optional[IncidentState] = None) -> str:
        if state is not None and getattr(state, "incident_id", None):
            return str(state.incident_id).strip()
        rep_id = str(getattr(report, "report_id", "") or "").strip()
        if rep_id.startswith("REP-") and len(rep_id) > 4:
            return rep_id[4:]
        return rep_id or "UNKNOWN-INCIDENT"

    @staticmethod
    def _extract_timing_context(
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        op_metrics, built_metrics = _coerce_op_metrics_safe(report, state)
        state_timing: Dict[str, Any] = {}
        if state is not None and callable(getattr(state, "get_timing_summary", None)):
            try:
                raw_summary = state.get_timing_summary()
                if isinstance(raw_summary, dict):
                    state_timing = raw_summary
            except Exception:
                state_timing = {}

        received_at = (
            ensure_utc(getattr(op_metrics, "received_at", None))
            or (ensure_utc(getattr(built_metrics, "received_at", None)) if built_metrics else None)
            or ensure_utc(state_timing.get("received_at"))
            or (ensure_utc(getattr(state, "created_at", None)) if state is not None else None)
        )
        triaged_at = (
            ensure_utc(getattr(op_metrics, "triaged_at", None))
            or (ensure_utc(getattr(built_metrics, "triaged_at", None)) if built_metrics else None)
            or ensure_utc(state_timing.get("triaged_at"))
        )
        responded_at = (
            ensure_utc(getattr(op_metrics, "responded_at", None))
            or (ensure_utc(getattr(built_metrics, "responded_at", None)) if built_metrics else None)
            or ensure_utc(state_timing.get("responded_at"))
        )
        resolved_at = (
            ensure_utc(getattr(op_metrics, "resolved_at", None))
            or (ensure_utc(getattr(built_metrics, "resolved_at", None)) if built_metrics else None)
            or ensure_utc(state_timing.get("resolved_at"))
        )

        mtta_display = op_metrics.mtta_display
        mttc_display = op_metrics.mttc_display
        mttr_display = op_metrics.mttr_display
        sla_status = op_metrics.sla_status
        if built_metrics is not None and op_metrics.mtta_seconds is None and built_metrics.mtta_seconds is not None:
            mtta_display = built_metrics.mtta_display
            mttc_display = built_metrics.mttc_display
            mttr_display = built_metrics.mttr_display
            sla_status = built_metrics.sla_status
        elif state_timing and op_metrics.mtta_seconds is None and state_timing.get("mtta_seconds") is not None:
            mtta_display = str(state_timing.get("mtta_display") or mtta_display)
            mttc_display = str(state_timing.get("mttc_display") or mttc_display)
            mttr_display = str(state_timing.get("mttr_display") or mttr_display)

        actions = _get_actions_safe(report, state)
        computed_exec_count = sum(1 for act in actions if _is_action_executed_safe(act, state, report))
        raw_exec_count = getattr(op_metrics, "executed_actions_count", None)
        if isinstance(raw_exec_count, int) and raw_exec_count > 0:
            executed_count = raw_exec_count
        elif isinstance(state_timing.get("executed_actions_count"), int):
            executed_count = max(int(state_timing["executed_actions_count"]), computed_exec_count)
        else:
            executed_count = computed_exec_count

        return {
            "received_at": received_at,
            "received_str": (
                format_vn_time(received_at, VN_DATETIME_FULL_FORMAT)
                if received_at is not None
                else "Chưa ghi nhận"
            ),
            "triaged_at": triaged_at,
            "triaged_str": (
                format_vn_time(triaged_at, VN_DATETIME_FULL_FORMAT)
                if triaged_at is not None
                else "Chưa ghi nhận"
            ),
            "responded_at": responded_at,
            "responded_str": (
                format_vn_time(responded_at, VN_DATETIME_FULL_FORMAT)
                if responded_at is not None
                else "Chưa ghi nhận"
            ),
            "resolved_at": resolved_at,
            "resolved_str": (
                format_vn_time(resolved_at, VN_DATETIME_FULL_FORMAT)
                if resolved_at is not None
                else "Chưa xuất báo cáo"
            ),
            "mtta_display": mtta_display,
            "mttc_display": mttc_display,
            "mttr_display": mttr_display,
            "triage_latency_display": str(getattr(op_metrics, "triage_latency_display", "") or mtta_display),
            "advisory_latency_display": str(getattr(op_metrics, "advisory_latency_display", "") or "N/A (Chưa đo)"),
            "report_latency_display": str(getattr(op_metrics, "report_latency_display", "") or "N/A (Chưa đo)"),
            "execution_mode_label": str(getattr(op_metrics, "execution_mode_label", "") or "Deterministic / Rule-Fallback"),
            "sla_status": sla_status,
            "executed_actions_count": executed_count,
            "total_actions_count": len(actions),
        }

    @staticmethod
    def _severity_palette(severity: str) -> Tuple[str, str]:
        return get_severity_palette(severity)

    @staticmethod
    def _describe_action_status(
        action: Any,
        state: Optional[IncidentState],
        report: IncidentReport,
    ) -> str:
        params = getattr(action, "parameters", None) or {}
        if params.get("blocked_by_safety_guard"):
            return "Bị chặn bởi Safety Guard"
        rolled_back = _is_action_rolled_back_safe(action)
        executed = _is_action_executed_safe(action, state, report)
        exec_status = (
            str(params.get("execution_status") or ("EXECUTED" if executed else "ADVISORY_ONLY"))
            .strip()
            .upper()
            or None
        )
        return describe_action_status_label(
            getattr(action, "is_approved", None),
            exec_status,
            rolled_back,
        )

    def _build_summary_payload(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        incident_id = self._resolve_incident_id(report, state)
        severity = _resolve_severity_safe(report, state)
        raw_status = getattr(report, "incident_status", None) or (
            state.status.value
            if state is not None and hasattr(state.status, "value")
            else (str(state.status) if state is not None else "NEW")
        )
        status_norm = str(raw_status).strip().upper()
        if status_norm in STATUS_DISPLAY_MAP:
            status_display = STATUS_DISPLAY_MAP[status_norm]
        elif "RESOLVED" in status_norm or "ĐÃ GIẢI QUYẾT" in status_norm:
            status_display = STATUS_DISPLAY_MAP["RESOLVED"]
        elif "CONTAINED" in status_norm or "ĐÃ NGĂN CHẶN" in status_norm:
            status_display = STATUS_DISPLAY_MAP["CONTAINED"]
        else:
            status_display = str(raw_status)
        organization = getattr(report, "organization_name", None) or DEFAULT_ORGANIZATION_NAME
        created_ict = format_vn_time(getattr(report, "created_at", None), VN_DATETIME_FULL_FORMAT)

        timing = self._extract_timing_context(report, state)
        sla_summary = (
            f"T_triage: {timing['triage_latency_display']} | "
            f"T_advisory: {timing['advisory_latency_display']} | "
            f"T_report: {timing['report_latency_display']} | "
            f"MTTC: {timing['mttc_display']} | {timing['sla_status']}"
        )

        conf_val = getattr(report, "confidence_level", None)
        if conf_val is None and state is not None and state.triage_result is not None:
            conf_val = state.triage_result.confidence_score
        if conf_val is not None:
            conf_f = float(conf_val)
            confidence_pct = f"{round(conf_f * 100)}%" if 0.0 <= conf_f <= 1.0 else f"{conf_f:.0f}%"
        else:
            confidence_pct = "N/A"

        mitre_techniques: List[Dict[str, str]] = []
        for raw_tid in getattr(report, "mitre_attack_matrix_mapping", None) or []:
            tid = str(raw_tid).strip().upper()
            if not tid:
                continue
            meta = MITRE_TECHNIQUE_METADATA.get(tid, {})
            name = meta.get("name") or MITRE_PREFIX_TACTIC_MAP.get(tid.split(".", 1)[0], "")
            mitre_techniques.append({"technique_id": tid, "name": name})

        iocs: List[Dict[str, Any]] = []
        for ioc in getattr(report, "ioc_table", None) or []:
            score = getattr(ioc, "reputation_score", None)
            iocs.append(
                {
                    "ioc_type": getattr(ioc, "ioc_type", "N/A"),
                    "value": getattr(ioc, "value", ""),
                    "risk_score": score if score is not None else "N/A",
                    "is_malicious": bool(getattr(ioc, "is_malicious", False)),
                }
            )

        raw_actions = _get_actions_safe(report, state)
        actions: List[Dict[str, Any]] = []
        action_required_count = 0
        for act in raw_actions:
            act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
            params = getattr(act, "parameters", None) or {}
            approved = getattr(act, "is_approved", None)
            rolled_back = _is_action_rolled_back_safe(act)
            executed = _is_action_executed_safe(act, state, report)
            if getattr(act, "require_human_approval", True) and approved is None and not params.get("advisory_only"):
                action_required_count += 1
            exec_status = (
                str(params.get("execution_status") or ("EXECUTED" if executed else "ADVISORY_ONLY"))
                .strip()
                .upper()
                or None
            )
            status_label = self._describe_action_status(act, state, report)
            actions.append(
                {
                    "action_type": act_type,
                    "target": getattr(act, "target", "N/A"),
                    "approved": approved,
                    "execution_status": exec_status,
                    "is_rolled_back": rolled_back,
                    "status_label": status_label,
                }
            )

        impact = _coerce_impact_safe(report, state)
        from src.modules.reporting.evidence_ioc_mitre import extract_trigger_snapshot

        trigger_evidence = extract_trigger_snapshot(state, report)
        return {
            "incident_id": incident_id,
            "title": str(getattr(report, "incident_title", "") or f"Báo cáo Sự cố {incident_id}"),
            "severity": severity,
            "status_display": status_display,
            "organization": organization,
            "created_ict": created_ict,
            "exec_summary": (getattr(report, "executive_summary", None) or "").strip(),
            "sla_summary": sla_summary,
            "confidence_pct": confidence_pct,
            "mitre_techniques": mitre_techniques,
            "iocs": iocs,
            "actions": actions,
            "compliance_note": getattr(impact, "compliance_note", "") or "",
            "action_required_count": action_required_count,
            "trigger_evidence": trigger_evidence,
        }

    def build_html_summary(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> str:
        """Render Gmail-compatible HTML incident summary via `design.modules.notifications`."""
        return design_build_html_summary(**self._build_summary_payload(report, state))

    def _build_plain_text_summary(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> str:
        """Render plain-text incident summary via `design.modules.notifications`."""
        return design_build_plain_text_summary(**self._build_summary_payload(report, state))

    def _resolve_attachment_bytes(
        self,
        report: IncidentReport,
        state: Optional[IncidentState],
        *,
        attach_docx: bool,
        attach_markdown: bool,
        attach_json: bool,
    ) -> List[Tuple[bytes, str, str, str]]:
        attachments: List[Tuple[bytes, str, str, str]] = []
        safe_stem = _sanitize_filename_stem(getattr(report, "report_id", None), fallback="SOC_REPORT")

        if attach_docx:
            try:
                from src.modules.reporting.docx_exporter import export_docx

                docx_bytes = export_docx(report, state)
                if isinstance(docx_bytes, (bytes, bytearray)) and docx_bytes:
                    attachments.append(
                        (
                            bytes(docx_bytes),
                            "application",
                            "vnd.openxmlformats-officedocument.wordprocessingml.document",
                            f"{safe_stem}.docx",
                        )
                    )
            except (ImportError, ModuleNotFoundError, AttributeError) as exc:
                logger.debug("Skipping .docx attachment (exporter unavailable): %s", exc)

        if attach_markdown:
            try:
                from src.modules.reporting.markdown_exporter import export_markdown

                md_text = export_markdown(report, state)
                if isinstance(md_text, str) and md_text:
                    attachments.append(
                        (md_text.encode("utf-8"), "text", "markdown", f"{safe_stem}.md")
                    )
            except (ImportError, ModuleNotFoundError, AttributeError) as exc:
                logger.debug("Skipping .md attachment (exporter unavailable): %s", exc)

        if attach_json:
            json_text: Optional[str] = None
            try:
                from src.modules.reporting.delivery import export_json

                json_text = export_json(report)
            except (ImportError, ModuleNotFoundError, AttributeError):
                try:
                    import src.modules.reporting as reporting_pkg

                    export_fn = getattr(reporting_pkg, "export_json", None)
                    if callable(export_fn):
                        json_text = export_fn(report)
                except Exception:
                    json_text = None

            if not json_text:
                json_text = report.model_dump_json(indent=2)
            attachments.append(
                (json_text.encode("utf-8"), "application", "json", f"{safe_stem}.json")
            )

        return attachments

    def build_email_message(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
        recipient: Optional[str] = None,
        include_attachments: bool = True,
        attach_markdown: bool = True,
        attach_json: bool = True,
        attach_docx: bool = True,
    ) -> EmailMessage:
        """Build an RFC 5322 multipart EmailMessage with plain-text, HTML, and optional attachments."""
        incident_id = self._resolve_incident_id(report, state)
        severity = _resolve_severity_safe(report, state)
        attack_type = report.attack_type or (state.attack_type if state else None) or "Security Incident"

        clean_inc = _sanitize_header_value(incident_id, fallback="UNKNOWN")
        clean_sev = _sanitize_header_value(severity, fallback="HIGH")
        clean_atk = _sanitize_header_value(attack_type, fallback="Security Incident")
        subject = f"[SOC-IR][{clean_sev}] Báo cáo Sự cố {clean_inc} — {clean_atk}"

        target_to = _sanitize_header_value(recipient or self.recipient, fallback=DEFAULT_SOC_RECIPIENT)
        sender_email = self.smtp_user or DEFAULT_SENDER_FALLBACK_EMAIL

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = formataddr((self.sender_name, sender_email))
        msg["To"] = target_to
        msg["Message-ID"] = make_msgid(domain="hcmute.edu.vn")

        plain_body = self._build_plain_text_summary(report, state=state)
        html_body = self.build_html_summary(report, state=state)
        msg.set_content(plain_body, subtype="plain", charset="utf-8")
        msg.add_alternative(html_body, subtype="html", charset="utf-8")

        if include_attachments:
            for payload_bytes, maintype, subtype, fname in self._resolve_attachment_bytes(
                report,
                state,
                attach_docx=attach_docx,
                attach_markdown=attach_markdown,
                attach_json=attach_json,
            ):
                msg.add_attachment(payload_bytes, maintype=maintype, subtype=subtype, filename=fname)

        return msg

    def export_eml_bytes(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
        recipient: Optional[str] = None,
        include_attachments: bool = True,
        attach_markdown: bool = True,
        attach_json: bool = True,
        attach_docx: bool = True,
    ) -> bytes:
        """Export the complete email message (including attachments) as RFC 5322 `.eml` bytes."""
        msg = self.build_email_message(
            report,
            state=state,
            recipient=recipient,
            include_attachments=include_attachments,
            attach_markdown=attach_markdown,
            attach_json=attach_json,
            attach_docx=attach_docx,
        )
        return msg.as_bytes()

    def _write_outbox_eml(self, report_id: str, eml_bytes: bytes) -> Path:
        target_dir = self.outbox_dir if self.outbox_dir is not None else (get_project_root() / "data" / "outbox")
        target_dir.mkdir(parents=True, exist_ok=True)
        safe_stem = _sanitize_filename_stem(report_id, fallback="SOC_REPORT")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        eml_path = target_dir / f"{safe_stem}_{stamp}.eml"
        eml_path.write_bytes(eml_bytes)
        return eml_path

    def _deliver_smtp(
        self,
        msg: EmailMessage,
        ctx: ssl.SSLContext,
        *,
        port: int,
        use_ssl: bool,
    ) -> None:
        """Deliver EmailMessage over either implicit TLS (SMTP_SSL) or STARTTLS."""
        if use_ssl or port == 465:
            with smtplib.SMTP_SSL(
                self.smtp_host,
                port,
                timeout=self.timeout,
                context=ctx,
            ) as server:
                server.ehlo()
                server.login(self.smtp_user, self.smtp_app_password)
                server.send_message(msg)
            return

        with smtplib.SMTP(self.smtp_host, port, timeout=self.timeout) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            server.login(self.smtp_user, self.smtp_app_password)
            server.send_message(msg)

    def send_incident_report(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
        recipient: Optional[str] = None,
        save_outbox_on_missing_creds: bool = True,
        include_attachments: bool = True,
        attach_markdown: bool = True,
        attach_json: bool = True,
        attach_docx: bool = True,
    ) -> EmailDeliveryResult:
        """Send SOC incident report via Gmail SMTP (587->465 fallback) or queue `.eml` in outbox."""
        msg = self.build_email_message(
            report,
            state=state,
            recipient=recipient,
            include_attachments=include_attachments,
            attach_markdown=attach_markdown,
            attach_json=attach_json,
            attach_docx=attach_docx,
        )
        target_to = str(msg["To"] or recipient or self.recipient or DEFAULT_SOC_RECIPIENT)
        subject = str(msg["Subject"] or "")
        inc_id = self._resolve_incident_id(report, state)
        att_names = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]

        if not self.is_configured():
            if _is_pytest_runtime() and self.outbox_dir is None:
                return EmailDeliveryResult(
                    status="SKIPPED_UNCONFIGURED",
                    recipient=target_to,
                    sender=self.smtp_user or None,
                    subject=subject,
                    report_id=report.report_id,
                    incident_id=inc_id,
                    attachments=att_names,
                    detail="Chưa cấu hình SMTP_USER / SMTP_APP_PASSWORD cho Gmail SMTP.",
                )

            if save_outbox_on_missing_creds:
                try:
                    eml_path = self._write_outbox_eml(report.report_id, msg.as_bytes())
                    return EmailDeliveryResult(
                        status="QUEUED_OUTBOX",
                        recipient=target_to,
                        sender=self.smtp_user or None,
                        subject=subject,
                        report_id=report.report_id,
                        incident_id=inc_id,
                        attachments=att_names,
                        outbox_path=str(eml_path),
                        detail=f"Chưa cấu hình SMTP_USER / SMTP_APP_PASSWORD; đã lưu email (.eml) tại {eml_path}.",
                    )
                except Exception as exc:
                    logger.warning("Không thể lưu email vào outbox: %s", exc)
                    return EmailDeliveryResult(
                        status="SKIPPED_UNCONFIGURED",
                        recipient=target_to,
                        sender=self.smtp_user or None,
                        subject=subject,
                        report_id=report.report_id,
                        incident_id=inc_id,
                        attachments=att_names,
                        error=str(exc),
                        detail="Chưa cấu hình SMTP_USER / SMTP_APP_PASSWORD cho Gmail SMTP.",
                    )

            return EmailDeliveryResult(
                status="SKIPPED_UNCONFIGURED",
                recipient=target_to,
                sender=self.smtp_user or None,
                subject=subject,
                report_id=report.report_id,
                incident_id=inc_id,
                attachments=att_names,
                detail="Chưa cấu hình SMTP_USER / SMTP_APP_PASSWORD cho Gmail SMTP.",
            )

        start_ts = time.perf_counter()
        used_port = self.smtp_port
        used_fallback_ssl = False
        try:
            ctx = ssl.create_default_context()
            try:
                self._deliver_smtp(msg, ctx, port=self.smtp_port, use_ssl=self.use_ssl)
            except (smtplib.SMTPServerDisconnected, ConnectionError, TimeoutError, ssl.SSLError):
                if not self.use_ssl and self.smtp_port == 587:
                    used_port = 465
                    used_fallback_ssl = True
                    self._deliver_smtp(msg, ctx, port=465, use_ssl=True)
                else:
                    raise

            elapsed_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
            fallback_note = " (tự động chuyển sang 465/SSL)" if used_fallback_ssl else ""
            return EmailDeliveryResult(
                status="SENT",
                recipient=target_to,
                sender=self.smtp_user,
                subject=subject,
                report_id=report.report_id,
                incident_id=inc_id,
                sent_at=datetime.now(timezone.utc),
                latency_ms=elapsed_ms,
                attachments=att_names,
                detail=(
                    f"Đã gửi báo cáo SOC tới {target_to} qua {self.smtp_host}:{used_port}"
                    f"{fallback_note} ({len(att_names)} tệp đính kèm)."
                ),
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
            logger.warning("Lỗi gửi Gmail SMTP tới %s: %s", target_to, exc)
            outbox_path_str: Optional[str] = None
            if save_outbox_on_missing_creds and (not _is_pytest_runtime() or self.outbox_dir is not None):
                try:
                    outbox_path_str = str(self._write_outbox_eml(report.report_id, msg.as_bytes()))
                except Exception as out_exc:
                    logger.warning("Không thể lưu fallback outbox .eml: %s", out_exc)

            return EmailDeliveryResult(
                status="FAILED",
                recipient=target_to,
                sender=self.smtp_user,
                subject=subject,
                report_id=report.report_id,
                incident_id=inc_id,
                latency_ms=elapsed_ms,
                attachments=att_names,
                outbox_path=outbox_path_str,
                error=str(exc),
                detail=f"Lỗi gửi Gmail SMTP: {exc}",
            )


def build_html_summary(report: IncidentReport, state: Optional[IncidentState] = None) -> str:
    """Convenience module-level wrapper rendering HTML summary for an IncidentReport."""
    return SOCEmailNotifier().build_html_summary(report, state=state)


__all__ = [
    "DEFAULT_SOC_RECIPIENT",
    "DEFAULT_SENDER_FALLBACK_EMAIL",
    "SOCEmailNotifier",
    "build_html_summary",
]
