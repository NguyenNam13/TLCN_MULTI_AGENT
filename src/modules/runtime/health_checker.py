# -*- coding: utf-8 -*-
"""
src/modules/runtime/health_checker.py
Offline pre-flight health checks for IncidentStore, 6-Agent StateGraph pipeline,
Starlette Webhook ASGI app, and headless Streamlit Dashboard.
"""

import importlib
from typing import Any, Callable, List, Optional, Tuple

from design.modules.runtime.health_checker import format_preflight_summary
from src.lib.config import (
    get_llm_provider_mode,
    get_wazuh_host_ip,
    get_wazuh_ova_ip,
    get_webhook_port,
)
from src.lib.incident_store import IncidentStore
from src.modules.webhook.webhook_app import create_app as default_create_app

REQUIRED_PIPELINE_AGENTS: Tuple[str, ...] = (
    "ingestion_agent",
    "triage_agent",
    "threat_intel_agent",
    "rca_agent",
    "response_agent",
    "reporting_agent",
)


def _resolve_default_pipeline_factory() -> Callable[..., Any]:
    """Lazily resolve `create_full_soc_pipeline` without top-level src.logic imports."""
    for mod_name in ("src.logic.soc_pipeline_flow", "src.core.orchestrator"):
        try:
            mod = importlib.import_module(mod_name)
            fn = getattr(mod, "create_full_soc_pipeline", None)
            if callable(fn):
                return fn
        except Exception:
            continue
    raise RuntimeError("Không thể nạp create_full_soc_pipeline từ src.logic hoặc src.core")


def _resolve_default_dashboard_checker() -> Callable[[], Any]:
    """Lazily resolve `run_dashboard_headless_check` without top-level src.logic imports."""
    for mod_name in ("src.logic.dashboard_headless", "src.logic.dashboard_flow", "src.ui.dashboard"):
        try:
            mod = importlib.import_module(mod_name)
            fn = getattr(mod, "run_dashboard_headless_check", None)
            if callable(fn):
                return fn
        except Exception:
            continue
    raise RuntimeError("Không thể nạp run_dashboard_headless_check từ src.logic hoặc src.ui")


def run_preflight_checks(
    *,
    incident_store_cls: Optional[Any] = None,
    pipeline_factory: Optional[Callable[..., Any]] = None,
    app_factory: Optional[Callable[..., Any]] = None,
    dashboard_checker: Optional[Callable[[], Any]] = None,
    fail_fast: bool = True,
) -> Tuple[bool, List[Tuple[bool, str, str]]]:
    """Execute the 4 pre-flight checks and return `(all_ok, check_tuples)`."""
    checks: List[Tuple[bool, str, str]] = []
    store_cls = incident_store_cls or IncidentStore

    # 1. IncidentStore
    try:
        store = store_cls()
        inc_count = len(store.list_incidents())
        checks.append((True, "IncidentStore", f"Sẵn sàng (Đang lưu trữ {inc_count} sự cố)"))
    except Exception as exc:
        checks.append((False, "IncidentStore", str(exc)))
        if fail_fast:
            return False, checks

    # 2. Full 6-Agent StateGraph Pipeline
    try:
        pipe_fn = pipeline_factory or _resolve_default_pipeline_factory()
        pipeline = pipe_fn(auto_approve=False)
        missing = [
            name for name in REQUIRED_PIPELINE_AGENTS if getattr(pipeline, name, None) is None
        ]
        if missing:
            raise RuntimeError(f"Thiếu agents: {missing}")
        if getattr(pipeline, "auto_approve", None) is not False:
            raise RuntimeError("auto_approve mặc định phải là False")
        checks.append(
            (True, "Full 6-Agent StateGraph Pipeline", "Sẵn sàng (Shared LLM & RAG)")
        )
    except Exception as exc:
        checks.append((False, "StateGraph Pipeline", str(exc)))
        if fail_fast:
            return False, checks

    # 3. Webhook App
    try:
        create_fn = app_factory or default_create_app
        _ = create_fn()
        checks.append((True, "Starlette/ASGI Webhook Server", "Sẵn sàng"))
    except Exception as exc:
        checks.append((False, "Webhook Server", str(exc)))
        if fail_fast:
            return False, checks

    # 4. Dashboard Headless
    try:
        dash_fn = dashboard_checker or _resolve_default_dashboard_checker()
        res = dash_fn()
        ok = bool(res.get("ok")) if isinstance(res, dict) else bool(res)
        if not ok:
            checks.append((False, "Streamlit Dashboard", "Headless check FAIL"))
            return False, checks
        checks.append((True, "Streamlit Dashboard", "Sẵn sàng (Headless check PASS)"))
    except Exception as exc:
        checks.append((False, "Streamlit Dashboard", str(exc)))
        return False, checks

    return all(ok for ok, _, _ in checks), checks


def check_system(
    *,
    incident_store_cls: Optional[Any] = None,
    pipeline_factory: Optional[Callable[..., Any]] = None,
    app_factory: Optional[Callable[..., Any]] = None,
    dashboard_checker: Optional[Callable[[], Any]] = None,
    print_output: bool = True,
) -> bool:
    """Run full SOC pre-flight system checks and print formatted CLI summary."""
    ova_ip = get_wazuh_ova_ip()
    host_ip = get_wazuh_host_ip()
    webhook_port = get_webhook_port()
    llm_mode = get_llm_provider_mode()

    all_ok, checks = run_preflight_checks(
        incident_store_cls=incident_store_cls,
        pipeline_factory=pipeline_factory,
        app_factory=app_factory,
        dashboard_checker=dashboard_checker,
        fail_fast=True,
    )

    if print_output:
        summary = format_preflight_summary(
            checks=checks,
            ova_ip=ova_ip,
            host_ip=host_ip,
            webhook_port=webhook_port,
            llm_mode=llm_mode,
        )
        print(summary)

    return all_ok


__all__ = [
    "REQUIRED_PIPELINE_AGENTS",
    "run_preflight_checks",
    "check_system",
]
