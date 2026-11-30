"""CLI banner and preflight summary formatting helpers for runtime health checks."""

from __future__ import annotations

from typing import Optional, Sequence, Tuple

PREFLIGHT_DIVIDER = "=" * 65
STARTUP_DIVIDER = "=" * 70
PREFLIGHT_TITLE = "🔍 KIỂM TRA HỆ THỐNG SOC MULTI-AGENT (PRE-FLIGHT CHECK)"
STARTUP_TITLE = "🛡️  KHỞI ĐỘNG HỆ THỐNG SOC MULTI-AGENT (LIVE WAZUH OVA MODE)"


def format_preflight_header(
    ova_ip: str,
    host_ip: str,
    webhook_port: int,
    llm_mode: str,
) -> str:
    """Format the CLI preflight header block with target network and LLM settings."""
    return "\n".join(
        [
            "",
            PREFLIGHT_DIVIDER,
            PREFLIGHT_TITLE,
            PREFLIGHT_DIVIDER,
            (
                f"  [i] Cấu hình: Wazuh OVA={ova_ip} | "
                f"Host={host_ip}:{webhook_port} | LLM Mode={llm_mode}"
            ),
            "",
        ]
    )


def format_preflight_check_line(ok: bool, component: str, detail: str) -> str:
    """Format one [✓] or [✗] preflight check status line."""
    if ok:
        return f"  [✓] {component}: {detail}"
    return f"  [✗] {component} Lỗi: {detail}"


def format_preflight_summary(
    checks: Sequence[Tuple[bool, str, str]],
    ova_ip: str,
    host_ip: Optional[str] = None,
    webhook_port: Optional[int] = None,
    llm_mode: Optional[str] = None,
) -> str:
    """Format the full preflight report from check tuples and OVA connection status."""
    lines: list[str] = []
    if host_ip is not None and webhook_port is not None and llm_mode is not None:
        lines.append(format_preflight_header(ova_ip, host_ip, webhook_port, llm_mode))
    else:
        lines.extend(["", PREFLIGHT_DIVIDER, PREFLIGHT_TITLE, PREFLIGHT_DIVIDER])

    all_ok = True
    for ok, component, detail in checks:
        lines.append(format_preflight_check_line(ok, component, detail))
        if not ok:
            all_ok = False

    lines.append(PREFLIGHT_DIVIDER)
    if all_ok:
        lines.append(f"✅ HỆ THỐNG ĐÃ SẴN SÀNG KẾT NỐI VỚI WAZUH OVA ({ova_ip})!")
    else:
        lines.append("⚠️ MỘT SỐ KIỂM TRA CHƯA ĐẠT. VUI LÒNG XEM LỖI Ở TRÊN.")
    lines.append("")
    return "\n".join(lines)


def format_startup_banner(
    host: str,
    port_api: int,
    port_ui: int,
    ova_ip: str,
    host_ip: str,
    llm_mode: str,
) -> str:
    """Format the live SOC startup banner displaying API, UI, OVA, and LLM endpoints."""
    return "\n".join(
        [
            "",
            STARTUP_DIVIDER,
            STARTUP_TITLE,
            STARTUP_DIVIDER,
            f"  📡 Webhook Endpoint : http://{host_ip}:{port_api}/api/v1/ingest/wazuh (bind: {host}:{port_api})",
            f"  🖥️  Web Dashboard UI : http://127.0.0.1:{port_ui}",
            f"  🎯 Wazuh OVA Target : https://{ova_ip}",
            f"  🤖 LLM Provider Mode: {llm_mode}",
            STARTUP_DIVIDER,
            "Nhấn Ctrl+C để dừng toàn bộ hệ thống an toàn.\n",
        ]
    )


def format_process_launch_message(service_label: str, detail: str = "") -> str:
    """Format a concise runtime process startup status line."""
    if detail:
        return f"  [▶] Khởi chạy {service_label}: {detail}"
    return f"  [▶] Khởi chạy {service_label}..."


def format_shutdown_banner() -> str:
    """Format the safe shutdown banner printed on keyboard interrupt."""
    return "\n🛑 Đang dừng hệ thống SOC Multi-Agent an toàn... Tạm biệt!"
