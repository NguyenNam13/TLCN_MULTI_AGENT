# -*- coding: utf-8 -*-
"""
src/logic/ingestion_flow.py
Tier 1 Ingestion Agent flow preserving `IngestionAgent` API over `src.modules.ingestion`.
"""

from typing import Any, Dict, List, Optional, Tuple, Union

from src.lib.prompts import INGESTION_AGENT_SYSTEM_PROMPT, get_pi_system_prompt
from src.lib.schemas import ParsedEvent, WazuhAlert
from src.lib.state import IncidentState
from src.modules.ingestion import (
    build_initial_incident_state,
    decode_base64_command,
    extract_preliminary_iocs,
    load_alerts_via_streamer,
    parse_alert_to_event,
    parse_wazuh_alert_item,
    parse_zeek_log_item,
    process_ingestion_state,
)


class IngestionAgent:
    """Normalizes multi-source SIEM alerts/logs into `ParsedEvent` and `IncidentState`."""

    pi_agent_id: str = "01_ingestion"

    def __init__(
        self,
        llm_provider: Optional[Any] = None,
        enable_llm_fallback: bool = True,
        enable_security_guard: bool = True,
        wazuh_client: Optional[Any] = None,
        system_prompt: Optional[str] = None,
        llm_enabled: Optional[bool] = None,
        rag_kb: Optional[Any] = None,
        enable_rag: bool = True,
        use_pi_prompt: bool = False,
    ):
        self.pi_agent_id = self.__class__.pi_agent_id
        self.llm_provider = llm_provider
        self.enable_llm_fallback = bool(enable_llm_fallback) if llm_enabled is None else bool(llm_enabled)
        self.enable_security_guard = bool(enable_security_guard)
        self.wazuh_client = wazuh_client
        self._rag_kb = rag_kb
        self.enable_rag = bool(enable_rag)
        self.pi_rag_service: Optional[Any] = None
        self.use_pi_prompt = bool(use_pi_prompt)
        self.pi_system_prompt = get_pi_system_prompt(self.pi_agent_id)
        if system_prompt is not None:
            self.system_prompt = system_prompt
        elif self.use_pi_prompt:
            self.system_prompt = self.pi_system_prompt
        else:
            self.system_prompt = INGESTION_AGENT_SYSTEM_PROMPT

    @property
    def rag_kb(self) -> Optional[Any]:
        return self._rag_kb

    @rag_kb.setter
    def rag_kb(self, value: Optional[Any]) -> None:
        self._rag_kb = value

    def get_pi_spec(self) -> Optional[Any]:
        """Load this agent's `.pi/agents/01_ingestion` specification with graceful fallback."""
        try:
            from src.modules.pi.pi_loader import load_pi_registry

            return load_pi_registry().get_agent(self.pi_agent_id)
        except Exception:
            return None

    def get_effective_system_prompt(self) -> str:
        """Return PI-composed prompt when `use_pi_prompt=True`, else `self.system_prompt`."""
        return self.pi_system_prompt if self.use_pi_prompt else self.system_prompt

    def run_pi_skill(
        self,
        context_or_state: Any = None,
        *,
        skill_name: Optional[str] = None,
        **extra_context: Any,
    ) -> Dict[str, Any]:
        """Execute this agent's `.pi/agents/01_ingestion/skills/*.py` skill."""
        ctx: Dict[str, Any] = dict(context_or_state) if isinstance(context_or_state, dict) else (
            {"state": context_or_state} if context_or_state is not None else {}
        )
        ctx.setdefault("agent", self)
        ctx.setdefault("llm_provider", self.llm_provider)
        ctx.setdefault("system_prompt", self.pi_system_prompt)
        ctx.setdefault("rag_service", self.pi_rag_service or self._rag_kb)
        if extra_context:
            ctx.update(extra_context)
        try:
            from src.modules.pi.skill_executor import SkillExecutor

            return SkillExecutor().execute_skill(self.pi_agent_id, skill_name=skill_name, context=ctx)
        except Exception as exc:
            return {
                "status": "error",
                "agent_id": self.pi_agent_id,
                "skill": skill_name or "unknown",
                "state": ctx.get("state"),
                "data": {"error": str(exc)},
                "findings": [f"PI skill execution error ({self.pi_agent_id}): {exc}"],
                "rag_citations": [],
            }

    @property
    def llm_enabled(self) -> bool:
        return self.enable_llm_fallback

    @llm_enabled.setter
    def llm_enabled(self, value: bool) -> None:
        self.enable_llm_fallback = bool(value)

    def set_llm_provider(self, provider: Any) -> None:
        """Attach or replace the LLM provider used for unstructured log parsing fallback."""
        self.llm_provider = provider

    @staticmethod
    def decode_base64_command(command_line: Optional[str]) -> Optional[str]:
        """Decode obfuscated PowerShell/Shell base64 commands into readable text."""
        return decode_base64_command(command_line)

    @staticmethod
    def extract_preliminary_iocs(
        event: ParsedEvent,
        decoded_cmd: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Extract preliminary IP, domain, URL, and hash indicators from a parsed event."""
        return extract_preliminary_iocs(event, decoded_cmd=decoded_cmd)

    def parse_alert(self, alert_input: Union[WazuhAlert, Dict[str, Any]]) -> ParsedEvent:
        """Parse a single Wazuh alert object or dict into an enriched `ParsedEvent`."""
        return parse_alert_to_event(alert_input, wazuh_client=self.wazuh_client)

    def parse_wazuh_alert(
        self,
        alert_input: Union[WazuhAlert, Dict[str, Any], str],
        state: Optional[IncidentState] = None,
    ) -> ParsedEvent:
        """Parse a Wazuh alert and append it idempotently to `state` if supplied."""
        return parse_wazuh_alert_item(
            alert_input,
            state=state,
            wazuh_client=self.wazuh_client,
        )

    def parse_zeek_log(
        self,
        log_input: Union[Dict[str, Any], str],
        state: Optional[IncidentState] = None,
    ) -> ParsedEvent:
        """Parse a Zeek JSON/TSV log entry and append it idempotently to `state`."""
        return parse_zeek_log_item(log_input, state=state)

    def create_incident_state(
        self,
        alerts: Union[WazuhAlert, List[WazuhAlert], Dict[str, Any], List[Dict[str, Any]]],
        incident_id: Optional[str] = None,
    ) -> IncidentState:
        """Initialize an `IncidentState` with `RawLogInput` entries built from alerts."""
        return build_initial_incident_state(
            alerts,
            incident_id=incident_id,
            wazuh_client=self.wazuh_client,
        )

    def process_state(self, state: IncidentState) -> IncidentState:
        """Parse, deduplicate, and enrich all raw logs on an existing `IncidentState`."""
        return process_ingestion_state(
            state,
            llm_provider=self.llm_provider,
            system_prompt=self.system_prompt,
            enable_llm_fallback=self.enable_llm_fallback,
            enable_security_guard=self.enable_security_guard,
            wazuh_client=self.wazuh_client,
        )

    def process(
        self,
        input_data: Union[str, WazuhAlert, Dict[str, Any], List[Any], Tuple[Any, ...]],
        min_level: Optional[int] = None,
        groups: Optional[List[str]] = None,
        incident_id: Optional[str] = None,
    ) -> IncidentState:
        """Ingest a file path, single alert, or alert batch into a populated `IncidentState`."""
        alerts = load_alerts_via_streamer(
            input_data,
            min_level=min_level,
            groups=groups,
            wazuh_client=self.wazuh_client,
        )
        state = self.create_incident_state(alerts, incident_id=incident_id)
        return self.process_state(state)


__all__ = ["IngestionAgent"]
