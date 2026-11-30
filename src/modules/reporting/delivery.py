# -*- coding: utf-8 -*-
"""JSON export and SOC email notification dispatch for Reporting."""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Any, Dict, Optional

from src.lib.config import (
    DEFAULT_SOC_ALERT_EMAIL,
    get_discord_webhook_url,
    get_soc_alert_email,
    load_project_env,
)
from src.lib.schemas import DiscordDeliveryResult, EmailDeliveryResult, IncidentReport
from src.lib.state import IncidentState
from src.modules.reporting.metrics_impact import is_benign_context

logger = logging.getLogger("ReportingAgent")

__all__ = [
    "dispatch_report_notifications",
    "export_json",
    "resolve_discord_notifier",
    "resolve_email_notifier",
    "send_report_to_discord",
    "send_report_to_soc",
    "serialize_discord_delivery_summary",
    "serialize_email_delivery_summary",
]


def export_json(report: IncidentReport) -> str:
    """Trích xuất báo cáo ra chuỗi JSON định dạng chuẩn hóa, thụt lề 2 spaces."""
    return report.model_dump_json(indent=2)


def serialize_email_delivery_summary(delivery: Any) -> Dict[str, Any]:
    """Chuyển đổi EmailDeliveryResult / dict thành dict tuần tự hóa JSON an toàn."""
    if delivery is None:
        return {}
    if hasattr(delivery, "model_dump"):
        try:
            dumped = delivery.model_dump(mode="json")
            if isinstance(dumped, dict):
                return dumped
        except Exception:
            pass
    if isinstance(delivery, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in delivery.items():
            if isinstance(v, datetime):
                cleaned[str(k)] = v.isoformat()
            elif isinstance(v, (str, int, float, bool, list, dict, type(None))):
                cleaned[str(k)] = v
            else:
                cleaned[str(k)] = str(v)
        return cleaned

    summary: Dict[str, Any] = {}
    for field_name in (
        "status",
        "recipient",
        "sender",
        "subject",
        "report_id",
        "incident_id",
        "sent_at",
        "latency_ms",
        "attachments",
        "outbox_path",
        "detail",
        "error",
    ):
        val = getattr(delivery, field_name, None)
        if isinstance(val, datetime):
            val = val.isoformat()
        elif field_name == "attachments" and val is not None:
            val = [str(x) for x in val] if isinstance(val, (list, tuple, set)) else []
        elif not isinstance(val, (str, int, float, bool, list, dict, type(None))):
            val = str(val)
        summary[field_name] = val
    return summary


def resolve_email_notifier(recipient: Optional[str] = None) -> Any:
    """Lazy-resolve SOCEmailNotifier để tránh phụ thuộc vòng với module notifications."""
    from src.modules.notifications.email_notifier import SOCEmailNotifier

    return SOCEmailNotifier(recipient=recipient)


def send_report_to_soc(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
    recipient: Optional[str] = None,
    notifier: Optional[Any] = None,
    *,
    default_recipient: Optional[str] = None,
) -> Any:
    """
    Gửi báo cáo sự cố tới email SOC qua SOCEmailNotifier và lưu kết quả vào
    report.email_delivery, state.email_delivery và state.workflow_telemetry['email_delivery'].
    """
    load_project_env(override=True)
    target_recipient = (
        (recipient or "").strip()
        or (default_recipient or "").strip()
        or get_soc_alert_email(DEFAULT_SOC_ALERT_EMAIL)
    )
    active_notifier = notifier
    if active_notifier is None:
        try:
            active_notifier = resolve_email_notifier(recipient=target_recipient)
        except Exception as exc:
            logger.warning(f"[{report.report_id}] Không thể khởi tạo SOCEmailNotifier: {exc}")
            delivery = EmailDeliveryResult(
                status="FAILED",
                recipient=target_recipient,
                report_id=report.report_id,
                incident_id=getattr(state, "incident_id", None) if state is not None else None,
                error=str(exc),
                detail=f"Lỗi khởi tạo SOCEmailNotifier: {exc}",
            )
            _attach_delivery_result(report, state, delivery)
            return delivery

    try:
        delivery = active_notifier.send_incident_report(
            report,
            state=state,
            recipient=target_recipient,
        )
    except Exception as exc:
        logger.warning(f"[{report.report_id}] Lỗi gửi báo cáo tới SOC Gmail: {exc}")
        delivery = EmailDeliveryResult(
            status="FAILED",
            recipient=target_recipient,
            report_id=report.report_id,
            incident_id=getattr(state, "incident_id", None) if state is not None else None,
            error=str(exc),
            detail=f"Lỗi gửi Gmail SMTP: {exc}",
        )

    _attach_delivery_result(report, state, delivery)
    return delivery


def _attach_delivery_result(
    report: IncidentReport,
    state: Optional[IncidentState],
    delivery: Any,
) -> None:
    """Ghi kết quả gửi báo cáo vào report, state và workflow_telemetry."""
    if hasattr(report, "email_delivery"):
        try:
            report.email_delivery = delivery
        except Exception:
            report.email_delivery = serialize_email_delivery_summary(delivery)

    if state is not None:
        if hasattr(state, "email_delivery"):
            try:
                state.email_delivery = delivery
            except Exception:
                state.email_delivery = serialize_email_delivery_summary(delivery)
        telemetry = getattr(state, "workflow_telemetry", None)
        if isinstance(telemetry, dict):
            telemetry["email_delivery"] = serialize_email_delivery_summary(delivery)


def serialize_discord_delivery_summary(delivery: Any) -> Dict[str, Any]:
    """Chuyển đổi DiscordDeliveryResult / dict thành dict tuần tự hóa JSON an toàn."""
    return serialize_email_delivery_summary(delivery)


def resolve_discord_notifier(webhook_url: Optional[str] = None) -> Any:
    """Lazy-resolve SOCDiscordNotifier để tránh phụ thuộc vòng với module notifications."""
    from src.modules.notifications.discord_notifier import SOCDiscordNotifier

    return SOCDiscordNotifier(webhook_url=webhook_url)


def send_report_to_discord(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
    webhook_url: Optional[str] = None,
    notifier: Optional[Any] = None,
    *,
    default_webhook_url: Optional[str] = None,
) -> Any:
    """Gửi báo cáo sự cố tới Discord Webhook và lưu kết quả vào report, state & telemetry."""
    load_project_env(override=True)
    target_url = (
        (webhook_url or "").strip()
        or (default_webhook_url or "").strip()
        or get_discord_webhook_url("")
    )
    active_notifier = notifier
    if active_notifier is None:
        try:
            active_notifier = resolve_discord_notifier(webhook_url=target_url)
        except Exception as exc:
            logger.warning(f"[{report.report_id}] Không thể khởi tạo SOCDiscordNotifier: {exc}")
            delivery = DiscordDeliveryResult(
                status="FAILED",
                report_id=report.report_id,
                incident_id=getattr(state, "incident_id", None) if state is not None else None,
                error=str(exc),
                detail=f"Lỗi khởi tạo SOCDiscordNotifier: {exc}",
            )
            _attach_discord_delivery_result(report, state, delivery)
            return delivery

    try:
        delivery = active_notifier.send_incident_report(
            report,
            state=state,
            webhook_url=target_url or None,
        )
    except Exception as exc:
        logger.warning(f"[{report.report_id}] Lỗi gửi báo cáo tới Discord Webhook: {exc}")
        delivery = DiscordDeliveryResult(
            status="FAILED",
            report_id=report.report_id,
            incident_id=getattr(state, "incident_id", None) if state is not None else None,
            error=str(exc),
            detail=f"Lỗi gửi Discord Webhook: {exc}",
        )

    _attach_discord_delivery_result(report, state, delivery)
    return delivery


def _attach_discord_delivery_result(
    report: IncidentReport,
    state: Optional[IncidentState],
    delivery: Any,
) -> None:
    """Ghi kết quả gửi báo cáo Discord vào report, state và workflow_telemetry."""
    if hasattr(report, "discord_delivery"):
        try:
            report.discord_delivery = delivery
        except Exception:
            report.discord_delivery = serialize_discord_delivery_summary(delivery)

    if state is not None:
        if hasattr(state, "discord_delivery"):
            try:
                state.discord_delivery = delivery
            except Exception:
                state.discord_delivery = serialize_discord_delivery_summary(delivery)
        telemetry = getattr(state, "workflow_telemetry", None)
        if isinstance(telemetry, dict):
            telemetry["discord_delivery"] = serialize_discord_delivery_summary(delivery)


def _dispatch_key(report: IncidentReport, state: Optional[IncidentState]) -> str:
    inc_id = getattr(state, "incident_id", None) if state is not None else None
    return f"{inc_id or 'NOINC'}:{getattr(report, 'report_id', None) or 'NOREP'}"


def dispatch_report_notifications(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
    *,
    send_email: bool = True,
    send_discord: bool = True,
    force: bool = False,
    force_email: Optional[bool] = None,
    force_discord: Optional[bool] = None,
    email_recipient: Optional[str] = None,
    default_email_recipient: Optional[str] = None,
    email_notifier: Optional[Any] = None,
    discord_webhook_url: Optional[str] = None,
    default_discord_webhook_url: Optional[str] = None,
    discord_notifier: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Dispatch final report to Gmail and/or Discord independently with False Positive filtering
    and per-incident/report idempotency guards.
    """
    load_project_env(override=True)
    results: Dict[str, Any] = {"email": None, "discord": None}
    telemetry = getattr(state, "workflow_telemetry", None) if state is not None else None
    dispatched_map: Dict[str, Dict[str, bool]] = {}
    if isinstance(telemetry, dict):
        raw_disp = telemetry.setdefault("notifications_dispatched", {})
        if isinstance(raw_disp, dict):
            dispatched_map = raw_disp

    d_key = _dispatch_key(report, state)
    channel_flags = dispatched_map.setdefault(d_key, {}) if isinstance(dispatched_map, dict) else {}
    is_fp = is_benign_context(report, state)
    eff_force_email = bool(force if force_email is None else (force or force_email))
    eff_force_discord = bool(force if force_discord is None else (force or force_discord))

    if send_email:
        if not eff_force_email and is_fp:
            res = EmailDeliveryResult(
                status="SKIPPED_FALSE_POSITIVE",
                recipient=(email_recipient or default_email_recipient or get_soc_alert_email(DEFAULT_SOC_ALERT_EMAIL)),
                report_id=report.report_id,
                incident_id=getattr(state, "incident_id", None) if state is not None else None,
                detail="Bỏ qua tự động gửi Gmail do sự kiện là Benign / False Positive.",
            )
            _attach_delivery_result(report, state, res)
            results["email"] = res
        elif not eff_force_email and channel_flags.get("email") is True:
            existing = getattr(state, "email_delivery", None) or getattr(report, "email_delivery", None)
            results["email"] = existing
        else:
            res = send_report_to_soc(
                report,
                state=state,
                recipient=email_recipient,
                notifier=email_notifier,
                default_recipient=default_email_recipient,
            )
            results["email"] = res
            status_val = str(getattr(res, "status", "") or (res.get("status") if isinstance(res, dict) else "")).upper()
            if status_val in {"SENT", "QUEUED_OUTBOX"} and isinstance(channel_flags, dict):
                channel_flags["email"] = True

    if send_discord:
        if not eff_force_discord and is_fp:
            res = DiscordDeliveryResult(
                status="SKIPPED_FALSE_POSITIVE",
                report_id=report.report_id,
                incident_id=getattr(state, "incident_id", None) if state is not None else None,
                detail="Bỏ qua tự động gửi Discord do sự kiện là Benign / False Positive.",
            )
            _attach_discord_delivery_result(report, state, res)
            results["discord"] = res
        elif not eff_force_discord and channel_flags.get("discord") is True:
            existing = getattr(state, "discord_delivery", None) or getattr(report, "discord_delivery", None)
            results["discord"] = existing
        else:
            res = send_report_to_discord(
                report,
                state=state,
                webhook_url=discord_webhook_url,
                notifier=discord_notifier,
                default_webhook_url=default_discord_webhook_url,
            )
            results["discord"] = res
            status_val = str(getattr(res, "status", "") or (res.get("status") if isinstance(res, dict) else "")).upper()
            if status_val == "SENT" and isinstance(channel_flags, dict):
                channel_flags["discord"] = True

    return results
