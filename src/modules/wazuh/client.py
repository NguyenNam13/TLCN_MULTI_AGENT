# -*- coding: utf-8 -*-
"""Wazuh SIEM client adapter delegating alert parsing to `src.lib.log_parsers`."""

import json
from typing import Any, Dict, List, Optional

from src.lib.log_parsers import convert_wazuh_alert_to_parsed_event, parse_wazuh_alert_dict
from src.lib.schemas import ActionType, ParsedEvent, RecommendedAction, SeverityLevel, WazuhAlert


class WazuhClientTool:
    """Wazuh Manager client tool for alert parsing, loading, and Advisory-Only Active Response packaging."""

    @staticmethod
    def map_rule_level_to_severity(level: int) -> SeverityLevel:
        """Map a Wazuh rule severity level (0-15) to `SeverityLevel`."""
        if level >= 12:
            return SeverityLevel.CRITICAL
        if level >= 8:
            return SeverityLevel.HIGH
        if level >= 5:
            return SeverityLevel.MEDIUM
        return SeverityLevel.LOW

    @classmethod
    def parse_alert_dict(cls, data: Dict[str, Any]) -> WazuhAlert:
        """Parse a raw Wazuh alert dictionary into a `WazuhAlert` via `src.lib.log_parsers`."""
        return parse_wazuh_alert_dict(data)

    @classmethod
    def load_alerts_from_file(cls, file_path: str) -> List[WazuhAlert]:
        """Load `WazuhAlert` entries from a JSON array or NDJSON `alerts.json` file."""
        alerts: List[WazuhAlert] = []
        with open(file_path, "r", encoding="utf-8") as fh:
            content = fh.read().strip()
            if not content:
                return alerts

            if content.startswith("["):
                items = json.loads(content)
                for item in items:
                    alerts.append(cls.parse_alert_dict(item))
            else:
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped:
                        alerts.append(cls.parse_alert_dict(json.loads(stripped)))
        return alerts

    @classmethod
    def convert_to_parsed_event(cls, alert: WazuhAlert) -> ParsedEvent:
        """Convert a `WazuhAlert` into a normalized `ParsedEvent` via `src.lib.log_parsers`."""
        return convert_wazuh_alert_to_parsed_event(alert)

    @classmethod
    def execute_active_response(
        cls,
        agent_id: str,
        command: str,
        target_ip: Optional[str] = None,
    ) -> RecommendedAction:
        """Build an Advisory-Only `RecommendedAction` packaging a Wazuh Active Response reference command."""
        action_map = {
            "firewall-drop": ActionType.BLOCK_IP,
            "host-isolate": ActionType.ISOLATE_HOST,
            "kill-process": ActionType.KILL_PROCESS,
        }
        act_type = action_map.get(command, ActionType.WAZUH_ACTIVE_RESPONSE)
        target = target_ip if target_ip else f"Agent-{agent_id}"

        return RecommendedAction(
            action_type=act_type,
            target=target,
            description=f"[Khuyến nghị thủ công — chưa thực thi] Wazuh Active Response [{command}] trên Agent ID {agent_id} (Target: {target}).",
            priority=1,
            require_human_approval=True,
            parameters={
                "execution_status": "ADVISORY_ONLY",
                "advisory_only": True,
                "wazuh_agent_id": str(agent_id),
                "command": str(command),
            },
        )


__all__ = ["WazuhClientTool"]
