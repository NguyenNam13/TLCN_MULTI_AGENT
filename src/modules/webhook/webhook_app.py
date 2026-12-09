# -*- coding: utf-8 -*-
"""
src/modules/webhook/webhook_app.py
Starlette ASGI Webhook Receiver (`WebhookService`, `create_app`, `get_app`, `_LazyASGIApp`, `main`)
exposing `/api/v1/health`, `/api/v1/incidents`, `/api/v1/wazuh-alert`, and `/api/v1/webhooks/wazuh`.
"""

import importlib
import inspect
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from starlette.applications import Starlette
from starlette.background import BackgroundTasks
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from src.lib.config import (
    get_discord_webhook_url,
    get_max_body_size,
    get_soc_alert_email,
    get_wazuh_allowed_ips,
    get_wazuh_burst_coalesce_seconds,
    get_wazuh_correlation_debounce_seconds,
    get_wazuh_correlation_window_seconds,
    get_wazuh_dedup_window_seconds,
    get_wazuh_min_level,
    get_wazuh_ova_ip,
    get_webhook_host,
    get_webhook_port,
    is_auto_discord_enabled,
    is_auto_email_enabled,
    is_auto_response_enabled,
    is_parallel_investigation_enabled,
    load_project_env,
)
from src.lib.incident_store import IncidentStore
from src.lib.schemas import IncidentStatus, RawLogInput
from src.lib.state import IncidentState
from src.modules.pipeline.langgraph_runner import HAS_LANGGRAPH
from src.modules.webhook.alert_correlator import AlertCorrelator
from src.modules.webhook.webhook_auth import (
    DEFAULT_SECRET,
    check_rule_level_gate,
    compute_hmac_sha256,
    extract_alert_metadata,
    parse_and_validate_alert_payload,
    resolve_webhook_secret,
    verify_auth as auth_verify_request,
)

logger = logging.getLogger("WazuhWebhookServer")


def _lazy_create_ingestion_agent() -> Optional[Any]:
    """Lazily instantiate default IngestionAgent without top-level src.logic imports."""
    for mod_name in ("src.logic.ingestion_flow", "src.agents.ingestion_agent"):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "IngestionAgent", None)
            if cls is not None:
                return cls()
        except Exception:
            continue
    return None


def _default_pipeline_factory(
    *,
    ingestion_agent: Optional[Any],
    auto_approve: bool,
    enable_parallel_investigation: bool,
    llm_provider: Optional[Any],
    use_langgraph_engine: bool,
) -> Optional[Any]:
    """Lazily build full 6-agent pipeline without importing src.logic at module import time."""
    for mod_name in ("src.logic.soc_pipeline_flow", "src.core.orchestrator"):
        try:
            mod = importlib.import_module(mod_name)
            factory = getattr(mod, "create_full_soc_pipeline", None)
            if callable(factory):
                return factory(
                    ingestion_agent=ingestion_agent,
                    auto_approve=auto_approve,
                    enable_parallel_investigation=enable_parallel_investigation,
                    llm_provider=llm_provider,
                    use_langgraph_engine=use_langgraph_engine,
                )
        except Exception:
            continue
    return None


def _invoke_alert_handler(
    handler: Callable[..., Any],
    service: "WebhookService",
    alert_dict: Dict[str, Any],
    incident_id: str,
) -> Any:
    """Invoke injected alert handler supporting 2-arg `(alert_dict, incident_id)` or 3-arg with service."""
    try:
        sig = inspect.signature(handler)
        params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if len(params) >= 3 or has_varargs:
            return handler(service, alert_dict, incident_id)
    except (TypeError, ValueError):
        pass
    return handler(alert_dict, incident_id)


class WebhookService:
    """Coordinator service for authenticating Wazuh webhooks and triggering SOC pipeline runs."""

    def __init__(
        self,
        incident_store: Optional[IncidentStore] = None,
        ingestion_agent: Optional[Any] = None,
        orchestrator: Optional[Any] = None,
        secret_token: Optional[str] = None,
        allowed_ips: Optional[List[str]] = None,
        min_level: Optional[int] = None,
        auto_approve: Optional[bool] = None,
        enable_parallel_investigation: Optional[bool] = None,
        auto_email_report: Optional[bool] = None,
        auto_discord_report: Optional[bool] = None,
        max_body_size: Optional[int] = None,
        llm_provider: Optional[Any] = None,
        use_langgraph_engine: bool = True,
        alert_handler: Optional[Callable[..., Any]] = None,
        pipeline_factory: Optional[Callable[..., Any]] = None,
        correlation_window_seconds: Optional[int] = None,
        correlation_debounce_seconds: Optional[float] = None,
    ):
        load_project_env()
        self.incident_store = incident_store or IncidentStore()
        self.auto_approve = (
            is_auto_response_enabled(default=False)
            if auto_approve is None
            else bool(auto_approve)
        )
        self.enable_parallel_investigation = (
            is_parallel_investigation_enabled(default=True)
            if enable_parallel_investigation is None
            else bool(enable_parallel_investigation)
        )
        self.auto_email_report = (
            is_auto_email_enabled(default=True)
            if auto_email_report is None
            else bool(auto_email_report)
        )
        self.auto_discord_report = (
            is_auto_discord_enabled(default=True)
            if auto_discord_report is None
            else bool(auto_discord_report)
        )
        self.alert_handler = alert_handler

        if ingestion_agent is not None:
            self.ingestion_agent = ingestion_agent
        elif orchestrator is not None and getattr(orchestrator, "ingestion_agent", None) is not None:
            self.ingestion_agent = getattr(orchestrator, "ingestion_agent")
        else:
            self.ingestion_agent = _lazy_create_ingestion_agent()

        if orchestrator is None:
            factory = pipeline_factory or _default_pipeline_factory
            self.orchestrator = factory(
                ingestion_agent=self.ingestion_agent,
                auto_approve=self.auto_approve,
                enable_parallel_investigation=self.enable_parallel_investigation,
                llm_provider=llm_provider,
                use_langgraph_engine=use_langgraph_engine,
            )
            rep_agent = getattr(self.orchestrator, "reporting_agent", None) if self.orchestrator else None
            if rep_agent is not None:
                rep_agent.auto_send_email = self.auto_email_report
                rep_agent.soc_recipient_email = get_soc_alert_email()
                rep_agent.auto_discord_report = self.auto_discord_report
                rep_agent.discord_webhook_url = get_discord_webhook_url("")
        else:
            self.orchestrator = orchestrator

        self.llm_provider = getattr(self.orchestrator, "llm_provider", None) or llm_provider
        self.secret_token = resolve_webhook_secret(secret_token)
        self.allowed_ips = allowed_ips if allowed_ips is not None else get_wazuh_allowed_ips()
        self.min_level = min_level if min_level is not None else get_wazuh_min_level()
        self.max_body_size = max_body_size if max_body_size is not None else get_max_body_size()
        self.dedup_window_seconds = get_wazuh_dedup_window_seconds(30)
        self.burst_coalesce_seconds = get_wazuh_burst_coalesce_seconds(0)
        self.correlation_window_seconds = (
            max(0, int(correlation_window_seconds))
            if correlation_window_seconds is not None
            else get_wazuh_correlation_window_seconds(0)
        )
        self.correlation_debounce_seconds = (
            max(0.0, float(correlation_debounce_seconds))
            if correlation_debounce_seconds is not None
            else get_wazuh_correlation_debounce_seconds(0.0)
        )
        self.correlator = AlertCorrelator(window_seconds=self.correlation_window_seconds)

    @staticmethod
    def compute_hmac_sha256(secret: str, payload: Union[bytes, str]) -> str:
        """Compute HMAC-SHA256 hex digest for webhook payload signing/verification."""
        return compute_hmac_sha256(secret, payload)

    def verify_auth(
        self,
        request: Request,
        raw_body: Optional[bytes] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Authenticate incoming Starlette request against allowed IPs and HMAC/token."""
        return auth_verify_request(
            request,
            secret_token=self.secret_token,
            allowed_ips=self.allowed_ips,
            raw_body=raw_body,
        )

    def _get_filtered_log_store(self) -> Optional[Any]:
        """Lazily initialize FilteredLogStore without top-level src.modules.pi import side effects."""
        if getattr(self, "_filtered_log_store", None) is None:
            try:
                import os
                from src.lib.config import get_project_root
                from src.modules.pi.correlation_trace import FilteredLogStore

                default_inc_dir = os.path.normpath(str(get_project_root() / "data" / "incidents"))
                store_dir = os.path.normpath(str(getattr(self.incident_store, "storage_dir", default_inc_dir)))
                filtered_dir = (
                    None
                    if store_dir == default_inc_dir
                    else os.path.join(store_dir, "_filtered_logs")
                )
                self._filtered_log_store = FilteredLogStore(storage_dir=filtered_dir)
            except Exception:
                self._filtered_log_store = None
        return self._filtered_log_store

    def _get_pi_controller(self) -> Any:
        """Lazily initialize PIController sharing store, RAG KB, and LLM provider."""
        if getattr(self, "_pi_controller", None) is None:
            from src.logic.pi_flow import PIController

            orch = getattr(self, "orchestrator", None)
            self._pi_controller = PIController(
                incident_store=self.incident_store,
                filtered_logs_dir=getattr(self._get_filtered_log_store(), "storage_dir", None),
                shared_rag_kb=getattr(orch, "rag_kb", None),
                llm_provider=self.llm_provider,
                enable_llm=self.llm_provider is not None,
                enable_rag=True,
                auto_approve=self.auto_approve,
            )
        return self._pi_controller

    @staticmethod
    def _persist_meaningful_and_trace(
        filtered_store: Optional[Any],
        state: IncidentState,
        incident_id: str,
        *,
        build_trace: bool = False,
    ) -> None:
        """Persist meaningful filtered events and attach 4-stage CorrelationTrace + web_alert."""
        try:
            from src.modules.pi.correlation_trace import (
                build_correlation_trace,
                build_web_alert_payload,
                is_meaningful_event,
            )
        except Exception:
            return

        events = list(getattr(state, "parsed_events", None) or [])
        meaningful = [evt for evt in events if is_meaningful_event(evt)]
        if filtered_store is not None and meaningful:
            try:
                filtered_store.save_filtered_logs(
                    incident_id,
                    meaningful,
                    dropped_count=max(0, len(events) - len(meaningful)),
                    log_source="Wazuh",
                )
            except Exception as exc:
                logger.debug(f"[{incident_id}] Could not persist filtered logs: {exc}")

        if not build_trace:
            return

        node_to_pi = {
            "ingestion": "01_ingestion",
            "triage": "02_triage",
            "enrichment": "03_threat_intel",
            "threatintelagent": "03_threat_intel",
            "rca": "04_rca",
            "response": "05_response",
            "reporting": "06_reporting",
        }
        delegated: List[str] = []
        for tr in getattr(state, "history", None) or []:
            aid = node_to_pi.get(str(getattr(tr, "node", "") or "").lower())
            if aid and aid not in delegated:
                delegated.append(aid)

        existing_trace = (state.workflow_telemetry or {}).get("correlation_trace")
        trace = existing_trace if isinstance(existing_trace, dict) else build_correlation_trace(
            state,
            mode="passive",
            pass_number=1,
            delegated_agents=delegated,
        )
        state.workflow_telemetry["correlation_trace"] = trace

        triage = getattr(state, "triage_result", None)
        is_inc = bool(triage and getattr(triage, "is_incident", False))
        if is_inc and "web_alert" not in state.workflow_telemetry:
            state.workflow_telemetry["web_alert"] = build_web_alert_payload(state, trace)

    def _build_initial_state(self, alert_dict: Dict[str, Any], incident_id: str) -> IncidentState:
        if self.ingestion_agent is not None and hasattr(self.ingestion_agent, "process"):
            return self.ingestion_agent.process(alert_dict, incident_id=incident_id)
        return IncidentState(
            incident_id=incident_id,
            raw_logs=[
                RawLogInput(
                    log_source="Wazuh",
                    raw_payload=json.dumps(alert_dict, ensure_ascii=False),
                )
            ],
        )

    def _merge_alert_into_state(self, state: IncidentState, alert_dict: Dict[str, Any]) -> None:
        raw_payload = json.dumps(alert_dict, ensure_ascii=False)
        existing_payloads = {r.raw_payload for r in (state.raw_logs or [])}
        if raw_payload not in existing_payloads:
            state.raw_logs.append(RawLogInput(log_source="Wazuh", raw_payload=raw_payload))
        if self.ingestion_agent is not None:
            if hasattr(self.ingestion_agent, "parse_wazuh_alert"):
                self.ingestion_agent.parse_wazuh_alert(alert_dict, state=state)
            if hasattr(self.ingestion_agent, "process_state"):
                self.ingestion_agent.process_state(state)

    def process_alert_background(
        self,
        alert_dict: Dict[str, Any],
        incident_id: str,
        is_new: bool = True,
    ) -> None:
        """Process accepted Wazuh alert asynchronously in Starlette BackgroundTasks."""
        inc_lock = self.correlator.get_incident_lock(incident_id)
        try:
            with inc_lock:
                if callable(self.alert_handler):
                    logger.info(f"[{incident_id}] ⚡ Bắt đầu tiến trình điều tra sự cố từ Wazuh OVA...")
                    _invoke_alert_handler(self.alert_handler, self, alert_dict, incident_id)
                    return

                existing_state = (
                    self.incident_store.get_incident(incident_id) if not is_new else None
                )
                if existing_state is not None:
                    logger.info(
                        f"[{incident_id}] 🔗 Gộp cảnh báo liên quan vào sự cố hiện có..."
                    )
                    self._merge_alert_into_state(existing_state, alert_dict)
                    initial_state = existing_state
                else:
                    logger.info(f"[{incident_id}] ⚡ Bắt đầu tiến trình điều tra sự cố từ Wazuh OVA...")
                    initial_state = self._build_initial_state(alert_dict, incident_id)

                filtered_store = self._get_filtered_log_store()
                self._persist_meaningful_and_trace(
                    filtered_store,
                    initial_state,
                    incident_id,
                    build_trace=False,
                )
                self.incident_store.save_incident(initial_state)
                already_started = self.correlator.has_orchestration_started(incident_id)

            debounce_sec = float(getattr(self, "correlation_debounce_seconds", 0.0) or 0.0)
            if is_new and debounce_sec > 0.0 and not already_started:
                time.sleep(debounce_sec)

            with inc_lock:
                if not is_new and not self.correlator.has_orchestration_started(incident_id):
                    return

                latest_state = self.incident_store.get_incident(incident_id) or initial_state
                if not is_new and latest_state.status in {
                    IncidentStatus.CONTAINED,
                    IncidentStatus.RESOLVED,
                    IncidentStatus.AWAITING_APPROVAL,
                }:
                    latest_state.status = IncidentStatus.NEW

                if self.orchestrator is None:
                    return

                self.correlator.mark_orchestration_started(incident_id)
                load_project_env(override=True)
                rep_agent = getattr(self.orchestrator, "reporting_agent", None)
                if rep_agent is not None:
                    rep_agent.auto_send_email = is_auto_email_enabled(default=self.auto_email_report)
                    rep_agent.soc_recipient_email = get_soc_alert_email()
                    rep_agent.auto_discord_report = is_auto_discord_enabled(default=self.auto_discord_report)
                    rep_agent.discord_webhook_url = get_discord_webhook_url("")

                if hasattr(self.orchestrator, "execute_until_interrupt"):
                    _, final_state = self.orchestrator.execute_until_interrupt(latest_state)
                else:
                    final_state = self.orchestrator.invoke(latest_state)

                self._persist_meaningful_and_trace(
                    filtered_store,
                    final_state,
                    incident_id,
                    build_trace=True,
                )
                self.incident_store.save_incident(final_state)
                if final_state.status == IncidentStatus.AWAITING_APPROVAL:
                    logger.info(
                        f"[{incident_id}] ⏸️ Sự cố chuyển sang trạng thái AWAITING_APPROVAL "
                        f"(tạm dừng tại điểm ngắt HITL chờ chuyên viên duyệt). "
                        f"Loại tấn công: {final_state.attack_type or 'N/A'}"
                    )
                else:
                    status_val = (
                        final_state.status.value
                        if hasattr(final_state.status, "value")
                        else final_state.status
                    )
                    logger.info(
                        f"[{incident_id}] ✅ Hoàn tất điều tra sự cố. Trạng thái: {status_val}, "
                        f"Loại tấn công: {final_state.attack_type or 'N/A'}"
                    )
        except Exception as exc:
            logger.error(f"[{incident_id}] ❌ Lỗi trong luồng điều tra sự cố: {exc}", exc_info=True)


def _resolve_health_llm_status(svc: WebhookService, orch: Any, probe_llm: bool) -> Dict[str, Any]:
    """Compute honest LLM status for `/api/v1/health` without active probing unless requested."""
    provider = getattr(svc, "llm_provider", None) or getattr(orch, "llm_provider", None)
    if provider is None:
        return {
            "configured": False,
            "connected": False,
            "active_provider": "none",
            "configured_mode": "none",
            "model": None,
            "probed": False,
        }
    if probe_llm and hasattr(provider, "check_health"):
        health = provider.check_health(force=True, timeout=1.5)
        health_data = (
            health.model_dump(mode="json") if hasattr(health, "model_dump") else dict(health)
        )
        return {"configured": True, "probed": True, **health_data}

    cached = getattr(provider, "last_health", None) or getattr(provider, "_last_health_status", None)
    if cached is not None and hasattr(cached, "model_dump"):
        return {
            "configured": True,
            "probed": False,
            **cached.model_dump(mode="json"),
        }

    active_prov = (
        provider.get_active_provider()
        if hasattr(provider, "get_active_provider")
        else getattr(provider, "last_used_provider", None) or "unknown"
    )
    return {
        "configured": True,
        "probed": False,
        "connected": None,
        "active_provider": active_prov,
        "configured_mode": getattr(provider, "provider_mode", "auto"),
        "model": getattr(provider, "model", None),
    }


def create_app(
    service: Optional[WebhookService] = None,
    *,
    alert_handler: Optional[Callable[..., Any]] = None,
    pipeline_factory: Optional[Callable[..., Any]] = None,
) -> Starlette:
    """Build Starlette ASGI application with 4 Wazuh webhook & health endpoints."""
    load_project_env()
    svc = service or WebhookService(
        alert_handler=alert_handler,
        pipeline_factory=pipeline_factory,
    )
    if service is not None and alert_handler is not None and getattr(svc, "alert_handler", None) is None:
        svc.alert_handler = alert_handler

    async def health_check(request: Request) -> JSONResponse:
        orch = getattr(svc, "orchestrator", None)
        langgraph_enabled = bool(HAS_LANGGRAPH and getattr(orch, "use_langgraph_engine", False))
        pipeline_agents = {
            "ingestion": getattr(orch, "ingestion_agent", None) is not None,
            "triage": getattr(orch, "triage_agent", None) is not None,
            "threat_intel": getattr(orch, "threat_intel_agent", None) is not None,
            "rca": getattr(orch, "rca_agent", None) is not None,
            "response": getattr(orch, "response_agent", None) is not None,
            "reporting": getattr(orch, "reporting_agent", None) is not None,
        }
        probe_llm = str(request.query_params.get("probe_llm", "false")).strip().lower() in {
            "1",
            "true",
            "yes",
        }
        llm_status = _resolve_health_llm_status(svc, orch, probe_llm)

        return JSONResponse(
            {
                "status": "healthy",
                "service": "wazuh-webhook-receiver",
                "min_rule_level": svc.min_level,
                "webhook_port": get_webhook_port(),
                "wazuh_ova_ip": get_wazuh_ova_ip(),
                "langgraph_enabled": langgraph_enabled,
                "parallel_investigation_enabled": bool(
                    getattr(
                        orch,
                        "enable_parallel_investigation",
                        getattr(svc, "enable_parallel_investigation", False),
                    )
                ),
                "auto_response_enabled": bool(
                    getattr(orch, "auto_approve", getattr(svc, "auto_approve", False))
                ),
                "soc_alert_email": get_soc_alert_email(),
                "pipeline_agents": pipeline_agents,
                "llm_status": llm_status,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )

    async def list_recent_incidents(request: Request) -> JSONResponse:
        is_auth, auth_err = svc.verify_auth(request)
        if not is_auth:
            return JSONResponse(
                {"status": "error", "error": f"Unauthorized: {auth_err}"},
                status_code=401,
            )
        try:
            limit = int(request.query_params.get("limit", 20))
        except (TypeError, ValueError):
            limit = 20
        incidents = svc.incident_store.list_incidents(limit=limit)
        results = [
            {
                "incident_id": inc.incident_id,
                "status": inc.status.value if hasattr(inc.status, "value") else str(inc.status),
                "created_at": inc.created_at.isoformat(),
                "attack_type": inc.attack_type,
                "alert_count": len(inc.raw_logs),
                "has_report": inc.final_report is not None,
            }
            for inc in incidents
        ]
        return JSONResponse({"count": len(results), "incidents": results})

    async def handle_wazuh_alert(request: Request) -> Response:
        max_body_limit = getattr(svc, "max_body_size", None) or get_max_body_size()
        content_length = request.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) > max_body_limit:
                    return JSONResponse(
                        {"status": "error", "error": f"Payload too large (Max: {max_body_limit} bytes)"},
                        status_code=413,
                    )
            except ValueError:
                pass

        try:
            body = await request.body()
            if len(body) > max_body_limit:
                return JSONResponse(
                    {"status": "error", "error": f"Payload too large (Max: {max_body_limit} bytes)"},
                    status_code=413,
                )
        except Exception as err:
            return JSONResponse({"status": "error", "error": f"Invalid request body: {err}"}, status_code=400)

        is_auth, error_msg = svc.verify_auth(request, raw_body=body)
        if not is_auth:
            status_code = 403 if "Untrusted Source IP" in (error_msg or "") else 401
            return JSONResponse({"status": "unauthorized", "error": error_msg}, status_code=status_code)

        alert_dict, payload_err = parse_and_validate_alert_payload(body)
        if payload_err is not None or alert_dict is None:
            err_code, err_body = payload_err or (400, {"status": "error", "error": "Invalid payload"})
            return JSONResponse(err_body, status_code=err_code)

        meta = extract_alert_metadata(alert_dict)
        gated = check_rule_level_gate(meta["rule_id"], meta["rule_level"], svc.min_level)
        if gated is not None:
            return JSONResponse(gated, status_code=200)

        dedup_win = getattr(svc, "dedup_window_seconds", 30)
        burst_win = getattr(svc, "burst_coalesce_seconds", 0)
        is_dup = svc.incident_store.is_duplicate_alert(
            rule_id=meta["rule_id"],
            agent_id=meta["agent_id"],
            window_seconds=dedup_win,
            src_ip=meta["src_ip"],
            user=meta["dst_user"],
            extra_context=meta.get("target_file") or meta.get("cmd_hash"),
        )
        if not is_dup and burst_win > 0:
            is_dup = svc.incident_store.is_duplicate_alert(
                rule_id=meta["rule_id"],
                agent_id=meta["agent_id"],
                window_seconds=burst_win,
                extra_context="burst",
            )
        if is_dup:
            return JSONResponse(
                {
                    "status": "deduplicated",
                    "reason": (
                        f"Duplicate alert for rule {meta['rule_id']} "
                        f"on agent {meta['agent_id']} within time window"
                    ),
                    "rule_id": meta["rule_id"],
                    "action_taken": "SKIPPED_DUPLICATE",
                },
                status_code=200,
            )

        now = datetime.now(timezone.utc)
        corr_win = getattr(svc, "correlation_window_seconds", 0)
        correlator = getattr(svc, "correlator", None)
        if correlator is not None and corr_win > 0:
            incident_id, is_new = correlator.resolve_or_register(
                meta,
                incident_store=svc.incident_store,
                window_seconds=corr_win,
            )
        else:
            incident_id = f"INC-WAZUH-{int(now.timestamp())}-{uuid.uuid4().hex[:6].upper()}"
            is_new = True

        background_tasks = BackgroundTasks()
        background_tasks.add_task(svc.process_alert_background, alert_dict, incident_id, is_new)

        action_taken = "QUEUED" if is_new else "CORRELATED_INTO_INCIDENT"
        return JSONResponse(
            {
                "status": "accepted",
                "message": (
                    "Wazuh alert received and scheduled for multi-agent investigation"
                    if is_new
                    else f"Wazuh alert correlated into active incident {incident_id}"
                ),
                "incident_id": incident_id,
                "rule_id": meta["rule_id"],
                "rule_level": meta["rule_level"],
                "action_taken": action_taken,
                "correlated": not is_new,
                "received_at": now.isoformat(),
            },
            status_code=202,
            background=background_tasks,
        )

    async def list_correlated_alerts(request: Request) -> JSONResponse:
        is_auth, auth_err = svc.verify_auth(request)
        if not is_auth:
            return JSONResponse(
                {"status": "error", "error": f"Unauthorized: {auth_err}"},
                status_code=401,
            )
        try:
            limit = int(request.query_params.get("limit", 20))
        except (TypeError, ValueError):
            limit = 20
        include_benign = str(request.query_params.get("include_benign", "false")).strip().lower() in {
            "1",
            "true",
            "yes",
        }
        incidents = svc.incident_store.list_incidents(limit=max(1, limit))

        try:
            from src.modules.pi.correlation_trace import build_correlation_trace, build_web_alert_payload
        except Exception:
            build_correlation_trace = None
            build_web_alert_payload = None

        alerts: List[Dict[str, Any]] = []
        for inc in incidents:
            telemetry = getattr(inc, "workflow_telemetry", None) or {}
            triage = getattr(inc, "triage_result", None)
            is_inc = bool(triage and getattr(triage, "is_incident", False))
            has_web_alert = isinstance(telemetry.get("web_alert"), dict)
            if not include_benign and not has_web_alert and not is_inc and inc.status == IncidentStatus.CLOSED_FALSE_POSITIVE:
                continue

            trace = telemetry.get("correlation_trace")
            if not isinstance(trace, dict) and callable(build_correlation_trace):
                trace = build_correlation_trace(inc, mode="passive", pass_number=1)

            web_alert = telemetry.get("web_alert")
            if not isinstance(web_alert, dict) and callable(build_web_alert_payload) and isinstance(trace, dict):
                web_alert = build_web_alert_payload(inc, trace)

            sev = (
                triage.severity.value
                if (triage and hasattr(triage.severity, "value"))
                else (str(triage.severity) if triage else "LOW")
            )
            alerts.append(
                {
                    "alert_id": (web_alert or {}).get("alert_id") or f"WEB-{inc.incident_id}",
                    "incident_id": inc.incident_id,
                    "status": inc.status.value if hasattr(inc.status, "value") else str(inc.status),
                    "is_incident": is_inc,
                    "severity": (web_alert or {}).get("severity", sev),
                    "attack_type": inc.attack_type or (triage.attack_type if triage else None),
                    "created_at": inc.created_at.isoformat(),
                    "updated_at": inc.updated_at.isoformat(),
                    "summary": (web_alert or {}).get("summary") or (triage.summary if triage else ""),
                    "correlation_trace": trace,
                }
            )
        return JSONResponse(json.loads(json.dumps({"count": len(alerts), "alerts": alerts}, ensure_ascii=False, default=str)))

    async def handle_pi_active_request(request: Request) -> JSONResponse:
        try:
            body = await request.body()
        except Exception as err:
            return JSONResponse({"status": "error", "error": f"Invalid request body: {err}"}, status_code=400)

        is_auth, error_msg = svc.verify_auth(request, raw_body=body)
        if not is_auth:
            status_code = 403 if "Untrusted Source IP" in (error_msg or "") else 401
            return JSONResponse({"status": "unauthorized", "error": error_msg}, status_code=status_code)

        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception as err:
            return JSONResponse({"status": "error", "error": f"Malformed JSON: {err}"}, status_code=400)

        if not isinstance(payload, dict):
            return JSONResponse({"status": "error", "error": "JSON object expected"}, status_code=400)

        query = str(payload.get("query") or payload.get("user_request") or "").strip()
        incident_id = payload.get("incident_id")
        if not query:
            return JSONResponse({"status": "error", "error": "Missing required field 'query'"}, status_code=400)

        controller = svc._get_pi_controller()
        res = controller.handle_active_request(
            query,
            incident_id=str(incident_id).strip() if incident_id else None,
        )

        raw_skill_results = res.get("skill_results") or {}
        sanitized_skills: Dict[str, Any] = {}
        for aid, sres in raw_skill_results.items():
            if isinstance(sres, dict):
                sanitized_skills[aid] = {k: v for k, v in sres.items() if k != "state"}

        body_out = {
            "status": res.get("status", "ok"),
            "mode": res.get("mode", "active"),
            "pass_number": res.get("pass_number", 2),
            "incident_id": res.get("incident_id"),
            "user_request": res.get("user_request", query),
            "intent": res.get("intent"),
            "delegated_agents": res.get("delegated_agents") or [],
            "findings": res.get("findings") or [],
            "rag_citations": res.get("rag_citations") or [],
            "correlation_trace": res.get("correlation_trace"),
            "skill_results": sanitized_skills,
        }
        if res.get("status") == "not_found":
            body_out["message"] = res.get("message")
            return JSONResponse(
                json.loads(json.dumps(body_out, ensure_ascii=False, default=str)),
                status_code=404,
            )
        return JSONResponse(
            json.loads(json.dumps(body_out, ensure_ascii=False, default=str)),
            status_code=200,
        )

    routes = [
        Route("/api/v1/health", health_check, methods=["GET"]),
        Route("/api/v1/incidents", list_recent_incidents, methods=["GET"]),
        Route("/api/v1/alerts", list_correlated_alerts, methods=["GET"]),
        Route("/api/v1/pi/request", handle_pi_active_request, methods=["POST"]),
        Route("/api/v1/wazuh-alert", handle_wazuh_alert, methods=["POST"]),
        Route("/api/v1/webhooks/wazuh", handle_wazuh_alert, methods=["POST"]),
    ]
    return Starlette(routes=routes)


_DEFAULT_APP: Optional[Starlette] = None


def get_app() -> Starlette:
    """Lazily create and cache the default Starlette ASGI app without import-time side effects."""
    global _DEFAULT_APP
    if _DEFAULT_APP is None:
        _DEFAULT_APP = create_app()
    return _DEFAULT_APP


class _LazyASGIApp:
    """Lazy ASGI proxy ensuring module imports never invoke `load_project_env()`."""

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        target = get_app()
        await target(scope, receive, send)

    def __getattr__(self, name: str) -> Any:
        return getattr(get_app(), name)


app = _LazyASGIApp()


def main() -> None:
    """CLI entrypoint starting the Uvicorn Wazuh Webhook server."""
    import uvicorn

    load_project_env(force=True)
    port = get_webhook_port()
    host = get_webhook_host()
    print(f"🚀 Khởi động Wazuh Webhook Receiver tại http://{host}:{port}")
    uvicorn.run(get_app(), host=host, port=port)


__all__ = [
    "DEFAULT_SECRET",
    "WebhookService",
    "create_app",
    "get_app",
    "app",
    "main",
]
