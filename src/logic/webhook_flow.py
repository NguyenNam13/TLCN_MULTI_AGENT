# -*- coding: utf-8 -*-
"""
src/logic/webhook_flow.py
Tier 1 webhook service orchestration wiring Wazuh HTTP ingestion to `soc_pipeline_flow` and `IncidentStore`.
"""

from typing import Any, Callable, Optional

from src.lib import config as soc_config
from src.lib.incident_store import IncidentStore
from src.logic.ingestion_flow import IngestionAgent
from src.logic.soc_pipeline_flow import create_full_soc_pipeline
from src.modules.webhook import webhook_app, webhook_auth

DEFAULT_SECRET = webhook_app.DEFAULT_SECRET
compute_hmac_sha256 = webhook_auth.compute_hmac_sha256
verify_auth = webhook_auth.verify_auth


class WebhookService(webhook_app.WebhookService):
    """Webhook receiver service pre-wired to Tier 1 `IngestionAgent`, `soc_pipeline_flow`, and `IncidentStore`."""

    def __init__(
        self,
        incident_store: Optional[IncidentStore] = None,
        ingestion_agent: Optional[IngestionAgent] = None,
        orchestrator: Optional[Any] = None,
        secret_token: Optional[str] = None,
        allowed_ips: Optional[Any] = None,
        min_level: Optional[int] = None,
        auto_approve: Optional[bool] = None,
        enable_parallel_investigation: Optional[bool] = None,
        auto_email_report: Optional[bool] = None,
        max_body_size: Optional[int] = None,
        llm_provider: Optional[Any] = None,
        use_langgraph_engine: bool = True,
        alert_handler: Optional[Callable[..., Any]] = None,
        pipeline_factory: Optional[Callable[..., Any]] = None,
        correlation_window_seconds: Optional[int] = None,
        correlation_debounce_seconds: Optional[float] = None,
    ):
        super().__init__(
            incident_store=incident_store if incident_store is not None else IncidentStore(),
            ingestion_agent=ingestion_agent if ingestion_agent is not None else IngestionAgent(),
            orchestrator=orchestrator,
            secret_token=secret_token,
            allowed_ips=allowed_ips,
            min_level=min_level,
            auto_approve=auto_approve,
            enable_parallel_investigation=enable_parallel_investigation,
            auto_email_report=auto_email_report,
            max_body_size=max_body_size,
            llm_provider=llm_provider,
            use_langgraph_engine=use_langgraph_engine,
            alert_handler=alert_handler,
            pipeline_factory=pipeline_factory or create_full_soc_pipeline,
            correlation_window_seconds=correlation_window_seconds,
            correlation_debounce_seconds=correlation_debounce_seconds,
        )


def create_app(
    service: Optional[WebhookService] = None,
    *,
    alert_handler: Optional[Callable[..., Any]] = None,
    pipeline_factory: Optional[Callable[..., Any]] = None,
) -> Any:
    """Create a Starlette ASGI application bound to Tier 1 SOC pipeline services."""
    svc = service if service is not None else WebhookService(
        alert_handler=alert_handler,
        pipeline_factory=pipeline_factory or create_full_soc_pipeline,
    )
    return webhook_app.create_app(
        service=svc,
        alert_handler=alert_handler,
        pipeline_factory=pipeline_factory or create_full_soc_pipeline,
    )


def get_app() -> Any:
    """Return a lazily initialized webhook Starlette app for ASGI servers."""
    soc_config.load_project_env()
    return create_app()


class _LazyASGIApp:
    """Defer ASGI app construction until the first request or attribute access."""

    def __init__(self) -> None:
        self._instance: Optional[Any] = None

    def _get_instance(self) -> Any:
        if self._instance is None:
            self._instance = get_app()
        return self._instance

    async def __call__(self, scope: Any, receive: Any, send: Any) -> Any:
        asgi_app = self._get_instance()
        return await asgi_app(scope, receive, send)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._get_instance(), item)


app = _LazyASGIApp()


def main() -> None:
    """Run the Wazuh webhook server using Tier 1 app factory and config."""
    soc_config.load_project_env()
    webhook_app.main()


__all__ = [
    "DEFAULT_SECRET",
    "compute_hmac_sha256",
    "verify_auth",
    "WebhookService",
    "create_app",
    "get_app",
    "app",
    "main",
]


if __name__ == "__main__":
    main()
