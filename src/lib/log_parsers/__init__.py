# -*- coding: utf-8 -*-
"""Gói phân tích và chuẩn hóa log đa định dạng thuộc Tầng 3 src/lib/."""

from typing import Any, Dict, Union

from src.lib.schemas import ParsedEvent

from .network_parsers import parse_suricata_alert, parse_zeek_conn
from .syslog_web_parsers import (
    extract_encoded_powershell_payload,
    extract_syslog_ip_and_user,
    parse_generic_wazuh,
    parse_linux_syslog,
    parse_web_log,
    safe_parse_port,
)
from .windows_parsers import (
    convert_wazuh_alert_to_parsed_event,
    extract_win_eventdata_fields,
    parse_sysmon,
    parse_wazuh_alert,
    parse_wazuh_alert_dict,
    parse_windows_evtx,
)


class LogParserTool:
    """Bộ công cụ trích xuất và chuẩn hóa log an ninh mạng đa định dạng."""

    @staticmethod
    def parse_sysmon(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích log Sysmon thành ParsedEvent."""
        return parse_sysmon(raw_payload)

    @staticmethod
    def parse_zeek_conn(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích log Zeek conn.log thành ParsedEvent."""
        return parse_zeek_conn(raw_payload)

    @staticmethod
    def parse_windows_evtx(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích log Windows Security EVTX thành ParsedEvent."""
        return parse_windows_evtx(raw_payload)

    @staticmethod
    def parse_wazuh_alert(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích cảnh báo từ Wazuh SIEM thành ParsedEvent."""
        return parse_wazuh_alert(raw_payload)

    @staticmethod
    def parse_suricata_alert(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích cảnh báo Suricata IDS/NIDS thành ParsedEvent."""
        return parse_suricata_alert(raw_payload)

    @staticmethod
    def parse_linux_syslog(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích Linux Syslog thành ParsedEvent."""
        return parse_linux_syslog(raw_payload)

    @staticmethod
    def parse_web_log(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Phân tích Web Server logs thành ParsedEvent."""
        return parse_web_log(raw_payload)

    @staticmethod
    def parse_generic_wazuh(raw_payload: Union[str, Dict[str, Any]]) -> ParsedEvent:
        """Parser tổng quát an toàn cho log không có parser chuyên dụng."""
        return parse_generic_wazuh(raw_payload)


__all__ = [
    "LogParserTool",
    "parse_sysmon",
    "parse_zeek_conn",
    "parse_windows_evtx",
    "parse_wazuh_alert",
    "parse_suricata_alert",
    "parse_linux_syslog",
    "parse_web_log",
    "parse_generic_wazuh",
    "parse_wazuh_alert_dict",
    "convert_wazuh_alert_to_parsed_event",
    "extract_win_eventdata_fields",
    "extract_syslog_ip_and_user",
    "extract_encoded_powershell_payload",
    "safe_parse_port",
]
