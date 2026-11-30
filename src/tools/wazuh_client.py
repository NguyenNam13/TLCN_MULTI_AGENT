# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `WazuhClientTool` from `src.modules.wazuh.client`."""

from src.logic.wazuh_tool_flow import load_and_parse_wazuh_alerts
from src.modules.wazuh.client import WazuhClientTool

__all__ = ["WazuhClientTool", "load_and_parse_wazuh_alerts"]
