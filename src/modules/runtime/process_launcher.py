# -*- coding: utf-8 -*-
"""
src/modules/runtime/process_launcher.py
Subprocess launchers for Uvicorn Webhook Receiver and Streamlit Dashboard
with signal-safe supervision and graceful termination.
"""

import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from design.modules.runtime.health_checker import (
    format_process_launch_message,
    format_shutdown_banner,
    format_startup_banner,
)
from src.lib.config import (
    get_llm_provider_mode,
    get_project_root,
    get_wazuh_host_ip,
    get_wazuh_ova_ip,
    get_webhook_port,
)

DEFAULT_STREAMLIT_THEME_BASE = "dark"


def run_webhook_server(
    host: str = "0.0.0.0",
    port: Optional[int] = None,
    *,
    app_target: str = "src.api.webhook_server:app",
    cwd: Optional[str] = None,
) -> subprocess.Popen:
    """Launch Uvicorn ASGI Webhook Receiver in a child subprocess."""
    target_port = port if port is not None else get_webhook_port()
    work_dir = cwd or str(get_project_root())
    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        app_target,
        f"--host={host}",
        f"--port={target_port}",
        "--log-level=info",
    ]
    return subprocess.Popen(cmd, cwd=work_dir)


def run_streamlit_dashboard(
    port: int = 8501,
    *,
    app_script: str = "src/ui/dashboard.py",
    theme_base: str = DEFAULT_STREAMLIT_THEME_BASE,
    cwd: Optional[str] = None,
) -> subprocess.Popen:
    """Launch Streamlit SOC Dashboard in headless mode inside a child subprocess."""
    work_dir = cwd or str(get_project_root())
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        app_script,
        f"--server.port={port}",
        "--server.headless=true",
        f"--theme.base={theme_base}",
    ]
    return subprocess.Popen(cmd, cwd=work_dir)


def terminate_processes(processes: Sequence[subprocess.Popen], timeout: float = 3.0) -> None:
    """Terminate running child processes cleanly, escalating to kill on timeout."""
    for proc in processes:
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=timeout)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def monitor_processes(
    processes: Sequence[subprocess.Popen],
    *,
    poll_interval: float = 0.5,
    stop_event: Optional[threading.Event] = None,
) -> Optional[int]:
    """Poll child processes until one exits or `stop_event` is triggered."""
    while True:
        if stop_event is not None and stop_event.is_set():
            return 0
        for proc in processes:
            code = proc.poll()
            if code is not None:
                return code
        time.sleep(poll_interval)


def _install_signal_handlers(stop_event: threading.Event) -> Dict[int, Any]:
    """Install SIGINT/SIGTERM handlers on the main thread, returning previous handlers."""
    previous: Dict[int, Any] = {}
    if threading.current_thread() is not threading.main_thread():
        return previous

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[sig] = signal.getsignal(sig)
            signal.signal(sig, _handle_signal)
        except (ValueError, OSError):
            continue
    return previous


def _restore_signal_handlers(previous: Dict[int, Any]) -> None:
    if threading.current_thread() is not threading.main_thread():
        return
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            continue


def launch_live_services(
    *,
    host: str = "0.0.0.0",
    port_api: Optional[int] = None,
    port_ui: int = 8501,
    webhook_only: bool = False,
    ui_only: bool = False,
    webhook_runner: Optional[Callable[..., subprocess.Popen]] = None,
    dashboard_runner: Optional[Callable[..., subprocess.Popen]] = None,
) -> int:
    """Print startup banner, spawn enabled services, monitor until exit, and clean up."""
    resolved_port_api = port_api if port_api is not None else get_webhook_port()
    ova_ip = get_wazuh_ova_ip()
    host_ip = get_wazuh_host_ip()
    llm_mode = get_llm_provider_mode()

    print(
        format_startup_banner(
            host=host,
            port_api=resolved_port_api,
            port_ui=port_ui,
            ova_ip=ova_ip,
            host_ip=host_ip,
            llm_mode=llm_mode,
        )
    )

    processes: List[subprocess.Popen] = []
    stop_event = threading.Event()
    prev_signals = _install_signal_handlers(stop_event)

    spawn_webhook = webhook_runner or run_webhook_server
    spawn_dashboard = dashboard_runner or run_streamlit_dashboard

    try:
        if not ui_only:
            print(format_process_launch_message("Webhook Receiver", f"port {resolved_port_api}"))
            p_api = spawn_webhook(host=host, port=resolved_port_api)
            processes.append(p_api)
            time.sleep(1)

        if not webhook_only:
            print(format_process_launch_message("Streamlit Dashboard", f"port {port_ui}"))
            p_ui = spawn_dashboard(port=port_ui)
            processes.append(p_ui)

        if not processes:
            return 0

        exit_code = monitor_processes(processes, stop_event=stop_event)
        if exit_code is not None and not stop_event.is_set():
            print(f"\n[!] Một dịch vụ đã dừng (Mã thoát: {exit_code}). Dừng hệ thống.")
        return int(exit_code or 0)
    except KeyboardInterrupt:
        print(format_shutdown_banner())
        return 0
    finally:
        _restore_signal_handlers(prev_signals)
        terminate_processes(processes)
        print("[✓] Đã dừng toàn bộ dịch vụ.")


__all__ = [
    "DEFAULT_STREAMLIT_THEME_BASE",
    "run_webhook_server",
    "run_streamlit_dashboard",
    "terminate_processes",
    "monitor_processes",
    "launch_live_services",
]
