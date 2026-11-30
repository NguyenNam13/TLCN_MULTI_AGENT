# -*- coding: utf-8 -*-
"""
src/logic/live_soc_flow.py
Tier 1 runtime orchestration flow for preflight system checks and live SOC process launch.
"""

import argparse
import sys
from typing import Any, Callable, List, Optional, Sequence, Tuple

from src.lib import config as soc_config
from src.lib.incident_store import IncidentStore
from src.modules.runtime import health_checker, process_launcher


def run_preflight_checks(
    *,
    incident_store_cls: Optional[Any] = None,
    pipeline_factory: Optional[Callable[[], Any]] = None,
    app_factory: Optional[Callable[[], Any]] = None,
    dashboard_checker: Optional[Callable[[], bool]] = None,
    fail_fast: bool = True,
) -> Tuple[bool, List[Tuple[bool, str, str]]]:
    """Run non-blocking runtime preflight checks wired to Tier 1 flows."""
    if pipeline_factory is None:
        from src.logic.soc_pipeline_flow import create_full_soc_pipeline

        pipeline_factory = create_full_soc_pipeline
    if app_factory is None:
        from src.logic.webhook_flow import create_app

        app_factory = create_app

    return health_checker.run_preflight_checks(
        incident_store_cls=incident_store_cls or IncidentStore,
        pipeline_factory=pipeline_factory,
        app_factory=app_factory,
        dashboard_checker=dashboard_checker,
        fail_fast=fail_fast,
    )


def check_system(
    *,
    incident_store_cls: Optional[Any] = None,
    pipeline_factory: Optional[Callable[[], Any]] = None,
    app_factory: Optional[Callable[[], Any]] = None,
    dashboard_checker: Optional[Callable[[], bool]] = None,
    print_output: bool = True,
) -> bool:
    """Verify dependencies, SOC pipeline, webhook server, and dashboard before launch."""
    soc_config.load_project_env()
    if pipeline_factory is None:
        from src.logic.soc_pipeline_flow import create_full_soc_pipeline

        pipeline_factory = create_full_soc_pipeline
    if app_factory is None:
        from src.logic.webhook_flow import create_app

        app_factory = create_app

    return health_checker.check_system(
        incident_store_cls=incident_store_cls or IncidentStore,
        pipeline_factory=pipeline_factory,
        app_factory=app_factory,
        dashboard_checker=dashboard_checker,
        print_output=print_output,
    )


def run_webhook_server(
    host: str = "0.0.0.0",
    port: Optional[int] = None,
    *,
    app_target: str = "src.logic.webhook_flow:app",
    cwd: Optional[str] = None,
) -> Any:
    """Launch the FastAPI/Starlette webhook receiver subprocess."""
    return process_launcher.run_webhook_server(
        host=host,
        port=port,
        app_target=app_target,
        cwd=cwd,
    )


def run_streamlit_dashboard(
    port: int = 8501,
    *,
    app_script: str = "src/ui/dashboard.py",
    theme_base: str = "dark",
    cwd: Optional[str] = None,
) -> Any:
    """Launch the Streamlit SOC dashboard subprocess."""
    return process_launcher.run_streamlit_dashboard(
        port=port,
        app_script=app_script,
        theme_base=theme_base,
        cwd=cwd,
    )


def launch_live_services(
    *,
    host: str = "0.0.0.0",
    port_api: Optional[int] = None,
    port_ui: int = 8501,
    webhook_only: bool = False,
    ui_only: bool = False,
    webhook_runner: Optional[Callable[..., Any]] = None,
    dashboard_runner: Optional[Callable[..., Any]] = None,
) -> int:
    """Start live SOC services and supervise process lifecycle until shutdown."""
    return process_launcher.launch_live_services(
        host=host,
        port_api=port_api,
        port_ui=port_ui,
        webhook_only=webhook_only,
        ui_only=ui_only,
        webhook_runner=webhook_runner or run_webhook_server,
        dashboard_runner=dashboard_runner or run_streamlit_dashboard,
    )


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI flags for launching or checking the live SOC system."""
    parser = argparse.ArgumentParser(description="Live SOC Pipeline Launcher (Wazuh + Multi-Agent + UI)")
    parser.add_argument("--check-only", action="store_true", help="Kiem tra cau hinh he thong va thoat")
    parser.add_argument("--webhook-only", action="store_true", help="Chi chay Webhook Server")
    parser.add_argument("--ui-only", action="store_true", help="Chi chay Streamlit Dashboard")
    parser.add_argument("--host", default="0.0.0.0", help="Webhook listen host (default: 0.0.0.0)")
    parser.add_argument("--port-api", type=int, default=None, help="Webhook API port (default from .env)")
    parser.add_argument("--port-ui", type=int, default=8501, help="Streamlit Dashboard port (default: 8501)")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Execute preflight checks and optionally launch live SOC services."""
    soc_config.load_project_env()
    args = _parse_args(argv)

    if args.check_only:
        ok = check_system()
        return 0 if ok else 1

    if not check_system():
        return 1

    return launch_live_services(
        host=args.host,
        port_api=args.port_api,
        port_ui=args.port_ui,
        webhook_only=args.webhook_only,
        ui_only=args.ui_only,
        webhook_runner=run_webhook_server,
        dashboard_runner=run_streamlit_dashboard,
    )


__all__ = [
    "run_preflight_checks",
    "check_system",
    "run_webhook_server",
    "run_streamlit_dashboard",
    "launch_live_services",
    "main",
]


if __name__ == "__main__":
    sys.exit(main())
