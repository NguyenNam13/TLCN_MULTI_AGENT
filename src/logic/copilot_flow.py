# -*- coding: utf-8 -*-
"""
src/logic/copilot_flow.py
Tier 1 SOC Copilot conversational orchestration preserving `SOCCopilotEngine` and `CopilotResponse`.
"""

from typing import Any, Dict, List, Optional

from src.lib import config as soc_config
from src.lib.llm_router import HybridLLMProvider
from src.lib.pipeline_utils import call_with_supported_kwargs
from src.lib.schemas import LLMHealthStatus
from src.lib.security_guard import detect_prompt_injection
from src.lib.state import IncidentState
from src.modules.copilot import (
    ALLOWED_COPILOT_TOOLS,
    COPILOT_TOOLS_SCHEMA,
    MAX_TOOL_ROUNDS,
    RAG_CONTEXT_MAX_CHARS,
    CopilotIntent,
    CopilotResponse,
    build_messages,
    build_security_alert_response,
    classify_intent,
    execute_hitl_intent,
    execute_tool_call,
    retrieve_copilot_rag_context,
    run_tool_calling_loop,
    serialize_incident_context,
)
from src.modules.hitl.hitl_manager import HITLManager
from src.modules.wazuh.threat_intel_client import ThreatIntelTools


class SOCCopilotEngine:
    """Conversational AI Copilot orchestrating RAG lookup, CTI tools, RBAC HITL, and LLM streaming."""

    MAX_TOOL_ROUNDS = MAX_TOOL_ROUNDS

    def __init__(
        self,
        provider_mode: Optional[str] = None,
        model: Optional[str] = None,
        fast_model: Optional[str] = None,
        reasoning_model: Optional[str] = None,
        ollama_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        api_key: Optional[str] = None,
        endpoint: Optional[str] = None,
        rag_kb: Optional[Any] = None,
        enable_rag: bool = True,
        enable_security_guard: bool = True,
        enable_tool_calling: bool = True,
        analyst_id: str = "soc_assistant",
        default_user_role: Optional[str] = None,
        user_role: Optional[str] = None,
        hitl_manager: Optional[HITLManager] = None,
        llm_provider: Optional[Any] = None,
        provider: Optional[Any] = None,
    ):
        soc_config.load_project_env()
        self.enable_rag = bool(enable_rag)
        self._rag_kb: Optional[Any] = rag_kb if self.enable_rag else None
        self._rag_init_attempted: bool = False
        self.enable_security_guard = bool(enable_security_guard)
        self.enable_tool_calling = bool(enable_tool_calling)
        self.analyst_id = analyst_id
        self.default_user_role = default_user_role if default_user_role is not None else user_role
        self.user_role = self.default_user_role
        self.hitl_manager = (
            hitl_manager if hitl_manager is not None else HITLManager(default_analyst_id=analyst_id)
        )

        injected = provider if provider is not None else llm_provider
        if injected is not None:
            self._provider = injected
        else:
            copilot_cfg = soc_config.get_agent_llm_config("pi_copilot")
            mode = provider_mode or str(copilot_cfg["provider_mode"])
            resolved_endpoint = (
                endpoint
                if endpoint is not None
                else (
                    soc_config.get_llm_endpoint(mode)
                    if provider_mode is not None and not copilot_cfg.get("has_dedicated_endpoint")
                    else str(copilot_cfg["endpoint"])
                )
            )
            self._provider = HybridLLMProvider(
                api_key=api_key if api_key is not None else str(copilot_cfg["api_key"]),
                endpoint=resolved_endpoint,
                model=model or str(copilot_cfg["model"]),
                fast_model=fast_model or str(copilot_cfg.get("fast_model") or soc_config.get_llm_model_fast()),
                reasoning_model=reasoning_model
                or str(copilot_cfg.get("reasoning_model") or soc_config.get_llm_model_reasoning()),
                ollama_url=ollama_url or soc_config.get_ollama_url(),
                ollama_model=ollama_model or soc_config.get_ollama_model(),
                provider_mode=mode,
                timeout=soc_config.get_llm_timeout(),
                max_retries=soc_config.get_llm_max_retries(),
            )

    @property
    def rag_kb(self) -> Optional[Any]:
        return self._rag_kb

    @rag_kb.setter
    def rag_kb(self, value: Optional[Any]) -> None:
        self._rag_kb = value

    @property
    def provider(self) -> Any:
        return self._provider

    @provider.setter
    def provider(self, value: Any) -> None:
        self._provider = value

    @property
    def llm_provider(self) -> Any:
        return self._provider

    @llm_provider.setter
    def llm_provider(self, value: Any) -> None:
        self._provider = value

    def _get_rag_kb(self) -> Optional[Any]:
        if not self.enable_rag:
            return None
        if self._rag_kb is None and not self._rag_init_attempted:
            self._rag_init_attempted = True
            try:
                from src.logic.rag_flow import RAGKnowledgeBaseTool

                self._rag_kb = RAGKnowledgeBaseTool()
            except Exception:
                self._rag_kb = None
        return self._rag_kb

    def update_llm_config(
        self,
        provider_mode: Optional[str] = None,
        model: Optional[str] = None,
        fast_model: Optional[str] = None,
        reasoning_model: Optional[str] = None,
        ollama_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        api_key: Optional[str] = None,
        endpoint: Optional[str] = None,
        timeout: Optional[float] = None,
        enable_fallback: Optional[bool] = None,
    ) -> Any:
        """Dynamically reconfigure Copilot's active LLM provider settings."""
        kwargs: Dict[str, Any] = {
            "provider_mode": provider_mode,
            "model": model,
            "fast_model": fast_model,
            "reasoning_model": reasoning_model,
            "ollama_url": ollama_url,
            "ollama_model": ollama_model,
            "api_key": api_key,
            "endpoint": endpoint,
            "timeout": timeout,
            "enable_fallback": enable_fallback,
        }
        provider = self._provider
        if provider is None:
            copilot_cfg = soc_config.get_agent_llm_config("pi_copilot")
            mode = provider_mode or str(copilot_cfg["provider_mode"])
            resolved_endpoint = (
                endpoint
                if endpoint is not None
                else (
                    soc_config.get_llm_endpoint(mode)
                    if provider_mode is not None and not copilot_cfg.get("has_dedicated_endpoint")
                    else str(copilot_cfg["endpoint"])
                )
            )
            self._provider = HybridLLMProvider(
                api_key=api_key if api_key is not None else str(copilot_cfg["api_key"]),
                endpoint=resolved_endpoint,
                model=model or str(copilot_cfg["model"]),
                fast_model=fast_model or str(copilot_cfg.get("fast_model") or soc_config.get_llm_model_fast()),
                reasoning_model=reasoning_model
                or str(copilot_cfg.get("reasoning_model") or soc_config.get_llm_model_reasoning()),
                ollama_url=ollama_url or soc_config.get_ollama_url(),
                ollama_model=ollama_model or soc_config.get_ollama_model(),
                provider_mode=mode,
                timeout=timeout if timeout is not None else soc_config.get_llm_timeout(),
                enable_fallback=True if enable_fallback is None else bool(enable_fallback),
            )
            return self._provider

        updater = getattr(provider, "update_config", None)
        if callable(updater):
            return call_with_supported_kwargs(updater, **kwargs)
        reconfig = getattr(provider, "reconfigure", None)
        if callable(reconfig):
            return call_with_supported_kwargs(reconfig, **kwargs)

        for key, val in kwargs.items():
            if val is not None and hasattr(provider, key):
                setattr(provider, key, val)
        return provider

    def get_llm_health(self, force: bool = False, timeout: float = 1.5) -> LLMHealthStatus:
        """Probe current LLM provider health status."""
        provider = self._provider
        if provider is None:
            return LLMHealthStatus(
                connected=False,
                active_provider="none",
                configured_mode="none",
                detail="Chưa cấu hình LLM provider",
                error="LLM provider is None",
            )
        checker = getattr(provider, "check_health", None)
        if callable(checker):
            try:
                return checker(force=force, timeout=timeout)
            except TypeError:
                return checker(force=force)
        for attr in ("get_connection_status", "get_health"):
            fallback_fn = getattr(provider, attr, None)
            if callable(fallback_fn):
                return fallback_fn()

        active = "none"
        getter = getattr(provider, "get_active_provider", None)
        if callable(getter):
            active = getter()
        elif hasattr(provider, "last_used_provider"):
            active = getattr(provider, "last_used_provider") or "none"
        elif hasattr(provider, "provider_type"):
            active = getattr(provider, "provider_type") or "none"

        return LLMHealthStatus(
            connected=False,
            active_provider=str(active),
            configured_mode=str(getattr(provider, "provider_mode", "unknown")),
            endpoint=str(getattr(provider, "endpoint", "") or ""),
            model=str(getattr(provider, "model", "") or ""),
            detail="Provider không hỗ trợ active health check",
        )

    def serialize_incident_context(self, state: IncidentState) -> str:
        """Serialize concise incident state telemetry for Copilot system grounding."""
        return serialize_incident_context(state)

    def classify_intent(self, user_message: str) -> CopilotIntent:
        """Classify user utterance into inquiry, MITRE lookup, IoC lookup, or HITL intent."""
        return classify_intent(user_message)

    def _retrieve_copilot_rag_context(
        self,
        user_message: str,
        state: Optional[IncidentState] = None,
        intent: Optional[CopilotIntent] = None,
    ) -> str:
        return retrieve_copilot_rag_context(
            user_message,
            state=state,
            intent=intent,
            rag_kb=self._rag_kb,
            rag_getter=self._get_rag_kb,
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
        )

    def _retrieve_rag_context(
        self,
        user_message: str,
        state: Optional[IncidentState] = None,
        intent: Optional[CopilotIntent] = None,
    ) -> str:
        return self._retrieve_copilot_rag_context(user_message, state=state, intent=intent)

    def _build_messages(
        self,
        user_message: str,
        state: IncidentState,
        chat_history: Optional[List[Dict[str, str]]] = None,
        intent: Optional[CopilotIntent] = None,
    ) -> List[Dict[str, Any]]:
        return build_messages(
            user_message,
            state,
            chat_history=chat_history,
            intent=intent,
            rag_kb=self._rag_kb,
            rag_getter=self._get_rag_kb,
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
        )

    def _execute_tool_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        state: IncidentState,
    ) -> Dict[str, Any]:
        return execute_tool_call(
            tool_name,
            arguments,
            state,
            hitl_manager=self.hitl_manager,
            rag_kb=self._rag_kb,
            rag_getter=self._get_rag_kb,
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
            threat_intel_cls=ThreatIntelTools,
        )

    def process_message(
        self,
        user_message: str,
        state: IncidentState,
        chat_history: Optional[List[Dict[str, str]]] = None,
        stream: bool = False,
        analyst_id: Optional[str] = None,
        user_role: Optional[str] = None,
    ) -> CopilotResponse:
        """Process an analyst prompt through security guard, RBAC HITL, RAG, and tool-calling loop."""
        msg_str = str(user_message or "")
        for idx, act in enumerate(getattr(state, "recommended_actions", []) or []):
            if not getattr(act, "action_id", None):
                act.action_id = f"ACT-{idx + 1:03d}"

        if self.enable_security_guard:
            is_inj, reason = detect_prompt_injection(msg_str)
            if is_inj:
                return build_security_alert_response(
                    state,
                    reason or "Prompt injection detected in analyst message",
                )

        intent = self.classify_intent(msg_str)
        effective_role = user_role if user_role is not None else self.default_user_role
        resolved_analyst_id = analyst_id if analyst_id is not None else self.analyst_id

        if intent in (
            CopilotIntent.APPROVE_ACTION,
            CopilotIntent.REJECT_ACTION,
            CopilotIntent.ROLLBACK_ACTION,
        ):
            hitl_response = execute_hitl_intent(
                intent,
                msg_str,
                state,
                self.hitl_manager,
                resolved_analyst_id,
                effective_role,
            )
            if hitl_response is not None:
                return hitl_response

        messages = self._build_messages(
            msg_str,
            state,
            chat_history=chat_history,
            intent=intent,
        )

        return run_tool_calling_loop(
            self._provider,
            msg_str,
            state,
            intent,
            messages,
            stream=stream,
            hitl_manager=self.hitl_manager,
            rag_kb=self._rag_kb,
            rag_getter=self._get_rag_kb,
            enable_rag=self.enable_rag,
            enable_security_guard=self.enable_security_guard,
            enable_tool_calling=self.enable_tool_calling,
            max_tool_rounds=MAX_TOOL_ROUNDS,
            threat_intel_cls=ThreatIntelTools,
        )

    def dispatch_pi_active_request(
        self,
        user_query: str,
        state: Optional[IncidentState] = None,
        incident_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Delegate an Active Mode analyst query to PIController for Pass-2 deep analysis."""
        from src.logic.pi_flow import PIController

        resolved_rag = self._get_rag_kb() if self.enable_rag else None
        controller = PIController(
            shared_rag_kb=resolved_rag,
            llm_provider=self._provider,
            enable_llm=self._provider is not None,
            enable_rag=self.enable_rag,
        )
        return controller.handle_active_request(
            user_query,
            incident_id=incident_id,
            state=state,
        )


__all__ = [
    "MAX_TOOL_ROUNDS",
    "RAG_CONTEXT_MAX_CHARS",
    "ALLOWED_COPILOT_TOOLS",
    "COPILOT_TOOLS_SCHEMA",
    "CopilotIntent",
    "CopilotResponse",
    "SOCCopilotEngine",
]
