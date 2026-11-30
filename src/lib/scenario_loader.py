# -*- coding: utf-8 -*-
"""Nạp dữ liệu kịch bản Wazuh/JSON, khởi tạo IncidentState và lưu bền vững qua IncidentStore."""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.lib.config import get_project_root, get_webhook_port
from src.lib.incident_store import IncidentStore
from src.lib.schemas import IncidentStatus, RawLogInput
from src.lib.state import IncidentState

SCENARIO_CATALOG: Dict[str, Dict[str, Any]] = {
    "live_wazuh": {
        "title": "🔴 Live Wazuh OVA (Nhận cảnh báo tự động qua Webhook)",
        "file_names": [],
        "description": "Nhận luồng cảnh báo tự động thời gian thực từ máy chủ Wazuh OVA qua Webhook.",
        "expected_severity": "LIVE / DYNAMIC",
    },
    "malware": {
        "title": "🦠 Malware Infection (Lây nhiễm Trojan/Emotet & Reverse Shell)",
        "file_names": ["wazuh_alerts_scenario2_malware.json", "scenario2_malware_infection.json"],
        "description": "Kịch bản phát hiện PowerShell tải payload mã độc từ IP lạ, kết nối C2 và tạo tiến trình bất thường.",
        "expected_severity": "MEDIUM / HIGH",
    },
    "phishing": {
        "title": "🎣 Credential Theft / Phishing (Đánh cắp tài khoản & Password Spraying)",
        "file_names": ["wazuh_alerts_scenario1_phishing.json", "scenario1_credential_theft.json"],
        "description": "Kịch bản tấn công Password Spraying liên tiếp vào tài khoản Domain, kích hoạt brute force rule.",
        "expected_severity": "HIGH",
    },
    "network_scan": {
        "title": "🌐 Network Scanning (Dò quét cổng & Do thám lỗ hổng)",
        "file_names": ["wazuh_alerts_scenario3_network_scan.json", "scenario3_network_scanning.json"],
        "description": "Kịch bản tấn công quét mạng diện rộng qua Zeek/Wazuh nhắm vào nhiều cổng dịch vụ.",
        "expected_severity": "MEDIUM",
    },
    "benign": {
        "title": "✅ Benign / False Positive (Hoạt động Quản trị Bình thường)",
        "file_names": ["wazuh_alerts_scenario4_benign.json", "scenario4_benign.json"],
        "description": "Kịch bản hoạt động bảo trì hệ thống hợp lệ, thử nghiệm tính năng rẽ nhánh False Positive.",
        "expected_severity": "LOW / FALSE_POSITIVE",
    },
}


def resolve_scenario_file_path(file_names: List[str]) -> Optional[str]:
    """Tìm đường dẫn tệp JSON kịch bản trong thư mục data/raw/wazuh/."""
    candidate_dirs = [
        os.path.join("data", "raw", "wazuh"),
        os.path.join(str(get_project_root()), "data", "raw", "wazuh"),
    ]
    for fname in file_names:
        for cdir in candidate_dirs:
            candidate_path = os.path.join(cdir, fname)
            if os.path.isfile(candidate_path):
                return candidate_path
    return None


def extract_raw_alert_dicts(inc: IncidentState) -> List[Dict[str, Any]]:
    """Trích xuất danh sách cảnh báo JSON dict từ raw_logs của một IncidentState."""
    alerts: List[Dict[str, Any]] = []
    for raw_item in inc.raw_logs:
        try:
            alerts.append(json.loads(raw_item.raw_payload))
        except Exception:
            pass
    return alerts


def load_scenario_alerts(
    scenario_key: str,
    custom_json_content: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], str]:
    """Nạp danh sách cảnh báo từ Live Wazuh store, tệp mẫu hoặc JSON tùy chỉnh."""
    if scenario_key == "custom" and custom_json_content:
        try:
            data = json.loads(custom_json_content)
            if isinstance(data, list):
                return data, "Tùy chỉnh: File JSON người dùng cung cấp"
            if isinstance(data, dict):
                return [data], "Tùy chỉnh: File JSON người dùng cung cấp"
        except Exception as exc:
            return [], f"Lỗi đọc file JSON tùy chỉnh: {exc}"

    if scenario_key == "live_wazuh":
        try:
            store = IncidentStore()
            # Chỉ lấy sự cố thực tế nhận qua Webhook (INC-WAZUH-), không trộn kịch bản mẫu offline
            live_incidents = [
                inc
                for inc in store.list_incidents(limit=20)
                if inc.incident_id.startswith("INC-WAZUH-")
            ]
            if live_incidents:
                latest_inc = live_incidents[0]
                alerts = extract_raw_alert_dicts(latest_inc)
                if alerts:
                    return (
                        alerts,
                        f"🔴 Live Wazuh: Sự cố {latest_inc.incident_id} ({latest_inc.attack_type or 'Mới nhận'})",
                    )
        except Exception:
            pass
        webhook_port = get_webhook_port()
        return (
            [],
            f"🔴 Live Wazuh: Đang chờ nhận cảnh báo từ Wazuh OVA (:{webhook_port}/api/v1/wazuh-alert)...",
        )

    info = SCENARIO_CATALOG.get(scenario_key) or SCENARIO_CATALOG["malware"]
    fpath = resolve_scenario_file_path(info["file_names"])
    if not fpath:
        mock_alert = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "rule": {
                "id": "100001",
                "level": 8,
                "description": f"Fallback alert for {scenario_key}",
                "mitre": {"id": ["T1059.001"], "tactic": ["Execution"], "technique": ["PowerShell"]},
                "groups": ["windows", "sysmon"],
            },
            "agent": {"id": "001", "name": "HCMUTE-PC-01", "ip": "192.168.1.105"},
            "full_log": "Fallback log line",
            "data": {"srcip": "194.26.29.112", "commandLine": "powershell.exe -enc AAAA"},
        }
        return [mock_alert], info["title"]

    with open(fpath, "r", encoding="utf-8") as fh:
        content = fh.read().strip()
        if content.startswith("["):
            items = json.loads(content)
        else:
            items = [json.loads(line) for line in content.split("\n") if line.strip()]

    return items, info["title"]


def create_initial_incident_state(
    scenario_key: str,
    raw_alerts: List[Dict[str, Any]],
) -> IncidentState:
    """Khởi tạo IncidentState mới chuẩn hóa từ danh sách cảnh báo Wazuh."""
    now = datetime.now(timezone.utc)
    if scenario_key == "live_wazuh" and not raw_alerts:
        inc_id = f"INC-WAZUH-STANDBY-{now.strftime('%H%M%S')}"
    else:
        inc_id = f"INC-{scenario_key.upper()[:4]}-{now.strftime('%H%M%S')}"

    raw_logs = [
        RawLogInput(
            log_source="wazuh",
            raw_payload=json.dumps(alert_dict),
            collected_at=now,
        )
        for alert_dict in raw_alerts
    ]

    return IncidentState(
        incident_id=inc_id,
        status=IncidentStatus.NEW,
        raw_logs=raw_logs,
        created_at=now,
        updated_at=now,
    )


def persist_incident_state(state: IncidentState) -> Optional[str]:
    """Lưu đối tượng IncidentState xuống IncidentStore trên ổ đĩa."""
    if not state or not state.incident_id:
        return None
    try:
        return IncidentStore().save_incident(state)
    except Exception as exc:
        print(f"[ERROR] Không thể lưu IncidentState {state.incident_id} vào IncidentStore: {exc}")
        return None


__all__ = [
    "SCENARIO_CATALOG",
    "resolve_scenario_file_path",
    "extract_raw_alert_dicts",
    "load_scenario_alerts",
    "create_initial_incident_state",
    "persist_incident_state",
]
