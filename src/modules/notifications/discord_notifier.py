# -*- coding: utf-8 -*-
"""
src/modules/notifications/discord_notifier.py
SOC Incident Report dispatcher over Discord Incoming Webhook (with optional .md attachment).
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional

import requests

from src.lib.config import (
    DEFAULT_DISCORD_SENDER_NAME,
    DEFAULT_DISCORD_TIMEOUT_SECONDS,
    get_discord_sender_name,
    get_discord_timeout,
    get_discord_webhook_url,
    is_discord_attach_report_enabled,
)
from src.lib.rbac import extract_action_type_str
from src.lib.schemas import DiscordDeliveryResult, IncidentReport
from src.lib.state import IncidentState
from src.lib.time_utils import format_vn_time

logger = logging.getLogger("SOCDiscordNotifier")

_DISCORD_WEBHOOK_PREFIXES = (
    "https://discord.com/api/webhooks/",
    "https://discordapp.com/api/webhooks/",
    "https://canary.discord.com/api/webhooks/",
    "https://ptb.discord.com/api/webhooks/",
)

_SEVERITY_EMBED_COLORS: Dict[str, int] = {
    "CRITICAL": 0xDC2626,
    "HIGH": 0xEA580C,
    "MEDIUM": 0xD97706,
    "LOW": 0x2563EB,
    "BENIGN": 0x16A34A,
}


def _is_pytest_runtime() -> bool:
    return ("pytest" in sys.modules) or bool(os.getenv("PYTEST_CURRENT_TEST"))


def _sanitize_filename_stem(value: Optional[str], fallback: str = "SOC_REPORT") -> str:
    raw = (value or "").strip() or fallback
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._")
    return safe or fallback


def is_valid_discord_webhook_url(url: Optional[str]) -> bool:
    """Validate that a Discord Webhook URL matches official Discord API webhook HTTPS prefixes."""
    cleaned = str(url or "").strip()
    if not cleaned:
        return False
    lower = cleaned.lower()
    if not any(lower.startswith(prefix) for prefix in _DISCORD_WEBHOOK_PREFIXES):
        return False
    # Expect at least .../webhooks/<id>/<token>
    parts = [p for p in cleaned.split("/") if p]
    return len(parts) >= 6


def mask_discord_webhook_url(url: Optional[str]) -> str:
    """Mask secret token portion of a Discord Webhook URL for safe UI/log display."""
    cleaned = str(url or "").strip()
    if not cleaned:
        return ""
    if not is_valid_discord_webhook_url(cleaned):
        return "invalid-webhook"
    parts = cleaned.rstrip("/").split("/")
    token = parts[-1]
    masked_tok = (token[:4] + "..." + token[-4:]) if len(token) > 10 else "***"
    parts[-1] = masked_tok
    return "/".join(parts)


def _truncate(text: str, limit: int) -> str:
    raw = str(text or "").strip()
    if len(raw) <= limit:
        return raw
    return raw[: max(0, limit - 3)].rstrip() + "..."


class SOCDiscordNotifier:
    """Dispatches summarized SOC incident embeds and full Markdown reports to a Discord Webhook."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        sender_name: Optional[str] = None,
        timeout: Optional[float] = None,
        attach_markdown: Optional[bool] = None,
        http_post_fn: Optional[Callable[..., Any]] = None,
        allow_in_pytest: bool = False,
    ) -> None:
        raw_url = webhook_url if webhook_url is not None else get_discord_webhook_url("")
        self.webhook_url: str = str(raw_url or "").strip()
        self.sender_name: str = str(
            (sender_name.strip() if isinstance(sender_name, str) and sender_name.strip() else None)
            or get_discord_sender_name(DEFAULT_DISCORD_SENDER_NAME)
        )
        if timeout is not None:
            try:
                self.timeout = max(0.5, float(timeout))
            except (TypeError, ValueError):
                self.timeout = DEFAULT_DISCORD_TIMEOUT_SECONDS
        else:
            self.timeout = get_discord_timeout(DEFAULT_DISCORD_TIMEOUT_SECONDS)
        self.attach_markdown: bool = (
            bool(attach_markdown)
            if attach_markdown is not None
            else is_discord_attach_report_enabled(default=True)
        )
        self.http_post_fn = http_post_fn
        self.allow_in_pytest = bool(allow_in_pytest)

    @staticmethod
    def _resolve_incident_id(report: IncidentReport, state: Optional[IncidentState]) -> str:
        if state is not None and getattr(state, "incident_id", None):
            return str(state.incident_id)
        rep_id = str(getattr(report, "report_id", "") or "")
        return rep_id.replace("REP-", "") if rep_id.startswith("REP-") else (rep_id or "UNKNOWN")

    @staticmethod
    def _extract_hosts(report: IncidentReport, state: Optional[IncidentState]) -> str:
        hosts: List[str] = []
        if state is not None:
            for ev in getattr(state, "parsed_events", None) or []:
                h = str(getattr(ev, "host_name", None) or "").strip()
                if h and h.upper() != "UNKNOWN-HOST" and h not in hosts:
                    hosts.append(h)
            rca = getattr(state, "rca_result", None)
            if not hosts and rca is not None:
                for h in getattr(rca, "affected_hosts", None) or []:
                    hs = str(h or "").strip()
                    if hs and hs not in hosts:
                        hosts.append(hs)
        if not hosts and getattr(report, "detailed_findings", None):
            return "Theo báo cáo chi tiết"
        return ", ".join(hosts[:5]) if hosts else "Chưa xác định"

    def build_discord_payload(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> Dict[str, Any]:
        """Build a Discord Webhook JSON payload with severity embed, advisory actions, and measured timings."""
        incident_id = self._resolve_incident_id(report, state)
        sev = str(
            getattr(report, "severity", None)
            or (state.severity.value if state is not None and getattr(state, "severity", None) else "HIGH")
        ).strip().upper()
        color = _SEVERITY_EMBED_COLORS.get(sev, 0x334155)
        attack_type = str(
            getattr(report, "attack_type", None)
            or (getattr(state, "attack_type", None) if state is not None else None)
            or "Cảnh báo an ninh mạng"
        )
        hosts = self._extract_hosts(report, state)
        created_ict = format_vn_time(getattr(report, "created_at", None), "%Y-%m-%d %H:%M:%S (ICT)")

        rca_summary = ""
        if state is not None and getattr(state, "rca_result", None) is not None:
            rca_summary = str(getattr(state.rca_result, "root_cause_summary", "") or "").strip()
        if not rca_summary:
            rca_summary = str(getattr(report, "executive_summary", "") or "Xem tệp báo cáo đính kèm.").strip()

        actions = list(getattr(report, "action_plan", None) or [])
        if not actions and state is not None:
            actions = list(getattr(state, "recommended_actions", None) or [])
        top_actions_lines: List[str] = []
        for idx, act in enumerate(actions[:5], start=1):
            a_type = extract_action_type_str(act)
            a_target = str(getattr(act, "target", "N/A") or "N/A")
            a_prio = getattr(act, "priority", 3)
            top_actions_lines.append(f"{idx}. [P{a_prio}] {a_type} -> `{a_target}` (Đề xuất SOC)")
        actions_text = "\n".join(top_actions_lines) if top_actions_lines else "Không có hành động khuyến nghị."

        op = getattr(report, "operational_metrics", None)
        if op is None and state is not None:
            from src.modules.reporting.metrics_impact import build_operational_metrics

            op = build_operational_metrics(report, state)
        t_triage = str(getattr(op, "triage_latency_display", None) or getattr(op, "mtta_display", "N/A"))
        t_adv = str(getattr(op, "advisory_latency_display", None) or getattr(op, "response_proposal_display", "N/A"))
        t_rep = str(getattr(op, "report_latency_display", None) or "N/A")
        exec_mode = str(getattr(op, "execution_mode_label", None) or "Deterministic / Rule-Fallback")

        embed: Dict[str, Any] = {
            "title": _truncate(f"[{sev}] {getattr(report, 'incident_title', '') or incident_id}", 250),
            "description": _truncate(getattr(report, "executive_summary", "") or rca_summary, 1800),
            "color": color,
            "fields": [
                {"name": "Mã sự cố", "value": f"`{incident_id}`", "inline": True},
                {"name": "Loại tấn công", "value": _truncate(attack_type, 250), "inline": True},
                {"name": "Thiết bị phát hiện", "value": _truncate(hosts, 250), "inline": True},
                {
                    "name": "Nguyên nhân gốc (RCA)",
                    "value": _truncate(rca_summary, 950),
                    "inline": False,
                },
                {
                    "name": "Hướng phản ứng khuyến nghị (Advisory)",
                    "value": _truncate(actions_text, 950),
                    "inline": False,
                },
                {
                    "name": "Thời gian thực đo & Chế độ",
                    "value": _truncate(
                        f"T_triage: `{t_triage}` | T_advisory: `{t_adv}` | T_report: `{t_rep}`\n"
                        f"Chế độ: `{exec_mode}`",
                        950,
                    ),
                    "inline": False,
                },
            ],
            "footer": {"text": f"Wazuh SOC PI Console | {created_ict}"},
        }
        return {
            "username": self.sender_name,
            "content": f"Báo cáo tổng hợp sự cố `{incident_id}` (Mức độ: **{sev}**)",
            "embeds": [embed],
        }

    @staticmethod
    def _render_markdown_bytes(
        report: IncidentReport,
        state: Optional[IncidentState],
    ) -> bytes:
        from src.modules.reporting.markdown_exporter import export_markdown

        md_text = export_markdown(report, state=state)
        return md_text.encode("utf-8")

    def send_incident_report(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
        webhook_url: Optional[str] = None,
        attach_markdown: Optional[bool] = None,
    ) -> DiscordDeliveryResult:
        """Send Discord embed + optional Markdown attachment and return DiscordDeliveryResult."""
        target_url = str((webhook_url if webhook_url is not None else self.webhook_url) or "").strip()
        inc_id = self._resolve_incident_id(report, state)
        masked = mask_discord_webhook_url(target_url)

        if not is_valid_discord_webhook_url(target_url):
            detail = (
                "Chưa cấu hình DISCORD_WEBHOOK_URL."
                if not target_url
                else "DISCORD_WEBHOOK_URL không đúng định dạng webhook hợp lệ của Discord."
            )
            return DiscordDeliveryResult(
                status="SKIPPED_UNCONFIGURED",
                webhook_masked=masked,
                report_id=getattr(report, "report_id", None),
                incident_id=inc_id,
                detail=detail,
            )

        post_fn = self.http_post_fn or requests.post
        if _is_pytest_runtime() and self.http_post_fn is None and not self.allow_in_pytest:
            return DiscordDeliveryResult(
                status="SKIPPED_UNCONFIGURED",
                webhook_masked=masked,
                report_id=getattr(report, "report_id", None),
                incident_id=inc_id,
                detail="Bỏ qua gửi HTTP Discord thật trong môi trường pytest.",
            )

        payload = self.build_discord_payload(report, state=state)
        should_attach = self.attach_markdown if attach_markdown is None else bool(attach_markdown)
        attachments: List[str] = []

        t0 = time.perf_counter()
        try:
            if should_attach:
                md_name = f"{_sanitize_filename_stem(getattr(report, 'report_id', None), inc_id)}.md"
                md_bytes = self._render_markdown_bytes(report, state)
                attachments.append(md_name)
                resp = post_fn(
                    target_url,
                    data={"payload_json": json.dumps(payload, ensure_ascii=False)},
                    files={"file": (md_name, md_bytes, "text/markdown; charset=utf-8")},
                    timeout=self.timeout,
                )
            else:
                resp = post_fn(
                    target_url,
                    json=payload,
                    timeout=self.timeout,
                )

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            status_code = int(getattr(resp, "status_code", 0) or 0)
            if 200 <= status_code < 300:
                return DiscordDeliveryResult(
                    status="SENT",
                    webhook_masked=masked,
                    report_id=getattr(report, "report_id", None),
                    incident_id=inc_id,
                    sent_at=datetime.now(timezone.utc),
                    latency_ms=latency_ms,
                    http_status=status_code,
                    attachments=attachments,
                    detail=f"Đã gửi báo cáo lên Discord Webhook ({masked}) [HTTP {status_code}].",
                )

            err_body = str(getattr(resp, "text", "") or "")[:300]
            return DiscordDeliveryResult(
                status="FAILED",
                webhook_masked=masked,
                report_id=getattr(report, "report_id", None),
                incident_id=inc_id,
                latency_ms=latency_ms,
                http_status=status_code,
                attachments=attachments,
                error=f"HTTP {status_code}: {err_body}",
                detail=f"Discord Webhook trả về lỗi HTTP {status_code}.",
            )
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            logger.warning("Lỗi gửi báo cáo Discord Webhook: %s", exc)
            return DiscordDeliveryResult(
                status="FAILED",
                webhook_masked=masked,
                report_id=getattr(report, "report_id", None),
                incident_id=inc_id,
                latency_ms=latency_ms,
                attachments=attachments,
                error=str(exc),
                detail=f"Lỗi kết nối Discord Webhook: {exc}",
            )


__all__ = [
    "SOCDiscordNotifier",
    "is_valid_discord_webhook_url",
    "mask_discord_webhook_url",
]
