# -*- coding: utf-8 -*-
"""
.pi/extensions/soc_tools_bridge.py
Unified bridge mapping the 6 PI sub-agents to WazuhClientTool, ThreatIntelTools,
ResponsePlaybooks, and AgentScopedRAGService.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from src.lib.schemas import IoCItem, ParsedEvent, RecommendedAction, WazuhAlert

AGENT_TOOL_REGISTRY: Dict[str, Dict[str, Any]] = {
    "01_ingestion": {
        "tools": ["WazuhClientTool", "AgentScopedRAGService"],
        "capabilities": ["parse_alert_dict", "convert_to_parsed_event", "load_alerts_from_file", "query_agent_knowledge"],
    },
    "02_triage": {
        "tools": ["ThreatIntelTools", "WazuhClientTool", "AgentScopedRAGService"],
        "capabilities": ["map_rule_level_to_severity", "is_private_ip", "lookup_ip", "query_agent_knowledge"],
    },
    "03_threat_intel": {
        "tools": ["ThreatIntelTools", "AgentScopedRAGService"],
        "capabilities": ["lookup_ip", "lookup_domain", "lookup_url", "lookup_hash", "query_agent_knowledge"],
    },
    "04_rca": {
        "tools": ["AgentScopedRAGService", "WazuhClientTool"],
        "capabilities": ["query_agent_knowledge", "retrieve_incident_knowledge"],
    },
    "05_response": {
        "tools": ["ResponsePlaybooks", "WazuhClientTool", "AgentScopedRAGService"],
        "capabilities": ["get_playbook_for_category", "create_bundle", "execute_active_response", "is_critical_system_process", "query_agent_knowledge"],
    },
    "06_reporting": {
        "tools": ["AgentScopedRAGService"],
        "capabilities": ["query_agent_knowledge", "retrieve_incident_knowledge"],
    },
}


class SOCToolsBridge:
    """Lazy tool facade exposing existing SOC tools and scoped RAG to PI sub-agents."""

    def __init__(
        self,
        shared_rag_kb: Optional[Any] = None,
        persist_root: Optional[str] = None,
        pi_root: Optional[str] = None,
    ):
        self.shared_rag_kb = shared_rag_kb
        self.persist_root = persist_root
        self.pi_root = pi_root
        self._rag_services: Dict[str, Any] = {}

    @staticmethod
    def get_wazuh_client():
        from src.modules.wazuh.client import WazuhClientTool

        return WazuhClientTool

    @staticmethod
    def get_threat_intel_tools():
        from src.modules.wazuh.threat_intel_client import ThreatIntelTools

        return ThreatIntelTools

    @staticmethod
    def get_response_playbooks():
        from src.modules.wazuh.playbooks import ResponsePlaybooks

        return ResponsePlaybooks

    def get_rag_service(self, agent_id: str) -> Any:
        if agent_id not in self._rag_services:
            from src.modules.pi.agent_rag_service import AgentScopedRAGService

            self._rag_services[agent_id] = AgentScopedRAGService(
                agent_id=agent_id,
                shared_rag_kb=self.shared_rag_kb,
                pi_root=self.pi_root,
                persist_root=self.persist_root,
            )
        return self._rag_services[agent_id]

    def get_agent_tools(self, agent_id: str) -> Dict[str, Any]:
        """Return concrete tool classes/instances mapped to `agent_id`."""
        spec = AGENT_TOOL_REGISTRY.get(agent_id, {})
        tool_names = spec.get("tools", [])
        resolved: Dict[str, Any] = {
            "agent_id": agent_id,
            "capabilities": list(spec.get("capabilities", [])),
            "rag_service": self.get_rag_service(agent_id),
        }
        if "WazuhClientTool" in tool_names:
            resolved["wazuh_client"] = self.get_wazuh_client()
        if "ThreatIntelTools" in tool_names:
            resolved["threat_intel_tools"] = self.get_threat_intel_tools()
        if "ResponsePlaybooks" in tool_names:
            resolved["response_playbooks"] = self.get_response_playbooks()
        return resolved

    def parse_wazuh_alert(self, payload: Dict[str, Any]) -> ParsedEvent:
        client = self.get_wazuh_client()
        alert: WazuhAlert = client.parse_alert_dict(payload)
        return client.convert_to_parsed_event(alert)

    def lookup_iocs(
        self,
        *,
        ips: Optional[Sequence[str]] = None,
        domains: Optional[Sequence[str]] = None,
        urls: Optional[Sequence[str]] = None,
        hashes: Optional[Sequence[str]] = None,
    ) -> List[IoCItem]:
        cti = self.get_threat_intel_tools()
        items: List[IoCItem] = []
        for ip in ips or ():
            items.append(cti.lookup_ip(str(ip)))
        for dom in domains or ():
            items.append(cti.lookup_domain(str(dom)))
        for url in urls or ():
            items.append(cti.lookup_url(str(url)))
        for h in hashes or ():
            items.append(cti.lookup_hash(str(h)))
        return items

    def get_playbook_actions(self, category: str, **kwargs: Any) -> List[RecommendedAction]:
        playbooks = self.get_response_playbooks()
        return playbooks.get_playbook_for_category(category, **kwargs)

    def query_agent_rag(
        self,
        agent_id: str,
        query_text: str,
        n_results: Optional[int] = None,
        include_shared: bool = True,
    ) -> List[Dict[str, Any]]:
        svc = self.get_rag_service(agent_id)
        return svc.query_agent_knowledge(query_text, n_results=n_results, include_shared=include_shared)


def get_agent_tools(
    agent_id: str,
    shared_rag_kb: Optional[Any] = None,
    persist_root: Optional[str] = None,
    pi_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience helper returning bridged tools and scoped RAG service for `agent_id`."""
    return SOCToolsBridge(
        shared_rag_kb=shared_rag_kb,
        persist_root=persist_root,
        pi_root=pi_root,
    ).get_agent_tools(agent_id)


__all__ = [
    "AGENT_TOOL_REGISTRY",
    "SOCToolsBridge",
    "get_agent_tools",
]
