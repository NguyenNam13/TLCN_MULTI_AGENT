# -*- coding: utf-8 -*-
"""
src/modules/dataset_training/dataset_validator.py
Validator for Wazuh SIEM alert datasets checking Pydantic v2 schemas,
MITRE ATT&CK coverage, and severity distribution.
"""

from __future__ import annotations

import glob
import json
import os
from typing import Any, Dict, List, Optional, Tuple

from pydantic import ValidationError

from src.lib.schemas import SeverityLevel, WazuhAlert


def _map_rule_level_to_severity(level: int) -> SeverityLevel:
    """Resolve SeverityLevel from Wazuh rule level lazily via `WazuhClientTool` with fallback."""
    try:
        from src.modules.wazuh.client import WazuhClientTool

        return WazuhClientTool.map_rule_level_to_severity(level)
    except Exception:
        if level >= 12:
            return SeverityLevel.CRITICAL
        if level >= 8:
            return SeverityLevel.HIGH
        if level >= 5:
            return SeverityLevel.MEDIUM
        return SeverityLevel.LOW


def _normalize_alert_with_fallback(alert_dict: Dict[str, Any]) -> WazuhAlert:
    """Normalize dict via `WazuhClientTool.parse_alert_dict` or `src.lib.log_parsers`."""
    try:
        from src.modules.wazuh.client import WazuhClientTool

        return WazuhClientTool.parse_alert_dict(alert_dict)
    except Exception:
        from src.lib.log_parsers import parse_wazuh_alert_dict

        return parse_wazuh_alert_dict(alert_dict)


class DatasetValidator:
    """Validation utility for Wazuh SIEM alert JSON datasets."""

    @staticmethod
    def validate_alert_dict(
        alert_dict: Dict[str, Any],
    ) -> Tuple[bool, Optional[WazuhAlert], List[str]]:
        """Validate a single alert dict against Pydantic v2 `WazuhAlert`."""
        errors: List[str] = []
        try:
            alert_obj = WazuhAlert.model_validate(alert_dict)
            return True, alert_obj, []
        except ValidationError as e:
            for err in e.errors():
                loc = " -> ".join(str(x) for x in err.get("loc", []))
                errors.append(f"Field '{loc}': {err.get('msg')} (type: {err.get('type')})")
            return False, None, errors
        except Exception as ex:
            return False, None, [f"Unexpected error: {str(ex)}"]

    @classmethod
    def validate_file(cls, file_path: str) -> Dict[str, Any]:
        """Read and validate all Wazuh alert records inside a JSON file."""
        result: Dict[str, Any] = {
            "file_path": file_path,
            "filename": os.path.basename(file_path),
            "is_valid": True,
            "total_alerts": 0,
            "valid_alerts": 0,
            "alerts": [],
            "errors": [],
        }

        if not os.path.exists(file_path):
            result["is_valid"] = False
            result["errors"].append(f"Tệp không tồn tại: {file_path}")
            return result

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if not content:
                    result["is_valid"] = False
                    result["errors"].append("Tệp rỗng không có dữ liệu.")
                    return result
                raw_data = json.loads(content)
        except json.JSONDecodeError as jde:
            result["is_valid"] = False
            result["errors"].append(f"Lỗi định dạng JSON: {str(jde)}")
            return result
        except Exception as e:
            result["is_valid"] = False
            result["errors"].append(f"Không thể đọc tệp: {str(e)}")
            return result

        if isinstance(raw_data, dict):
            raw_items = [raw_data]
        elif isinstance(raw_data, list):
            raw_items = raw_data
        else:
            result["is_valid"] = False
            result["errors"].append("Cấu trúc JSON gốc phải là Object hoặc Array.")
            return result

        result["total_alerts"] = len(raw_items)
        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                result["is_valid"] = False
                result["errors"].append(f"Bản ghi #{idx} không phải là dictionary hợp lệ.")
                continue

            is_valid, alert_obj, err_msgs = cls.validate_alert_dict(item)
            if is_valid and alert_obj:
                result["valid_alerts"] += 1
                result["alerts"].append(alert_obj)
            else:
                result["is_valid"] = False
                for em in err_msgs:
                    result["errors"].append(f"Alert #{idx} (ID: {item.get('id', 'N/A')}): {em}")

        return result

    @classmethod
    def validate_directory(cls, dir_path: str) -> Dict[str, Any]:
        """Scan and validate all `*.json` alert dataset files in `dir_path`."""
        summary: Dict[str, Any] = {
            "directory": dir_path,
            "total_files": 0,
            "valid_files": 0,
            "total_alerts": 0,
            "valid_alerts": 0,
            "is_all_valid": True,
            "files": [],
            "all_alerts": [],
            "errors": [],
        }

        file_list = sorted(glob.glob(os.path.join(dir_path, "*.json")))
        summary["total_files"] = len(file_list)

        for fpath in file_list:
            f_res = cls.validate_file(fpath)
            summary["files"].append(f_res)
            summary["total_alerts"] += f_res["total_alerts"]
            summary["valid_alerts"] += f_res["valid_alerts"]
            summary["all_alerts"].extend(f_res["alerts"])

            if f_res["is_valid"]:
                summary["valid_files"] += 1
            else:
                summary["is_all_valid"] = False
                for err in f_res["errors"]:
                    summary["errors"].append(f"[{os.path.basename(fpath)}] {err}")

        if summary["total_files"] == 0:
            summary["is_all_valid"] = False
            summary["errors"].append(f"Không tìm thấy file JSON nào trong: {dir_path}")

        return summary

    @staticmethod
    def get_mitre_coverage(alerts: List[WazuhAlert]) -> Dict[str, Any]:
        """Aggregate MITRE ATT&CK tactic and technique coverage from validated alerts."""
        unique_tactics = set()
        unique_techniques = set()
        unique_technique_ids = set()
        tactic_technique_map: Dict[str, List[str]] = {}

        for alert in alerts:
            rule = alert.rule
            if rule.mitre:
                for tac in rule.mitre.tactic:
                    unique_tactics.add(tac)
                    tactic_technique_map.setdefault(tac, [])
                for tid in rule.mitre.id:
                    unique_technique_ids.add(tid)
                for tech in rule.mitre.technique:
                    unique_techniques.add(tech)
                for tac in rule.mitre.tactic:
                    for tid in rule.mitre.id:
                        if tid not in tactic_technique_map[tac]:
                            tactic_technique_map[tac].append(tid)

        return {
            "total_tactics": len(unique_tactics),
            "tactics": sorted(unique_tactics),
            "total_techniques": len(unique_techniques),
            "techniques": sorted(unique_techniques),
            "total_technique_ids": len(unique_technique_ids),
            "technique_ids": sorted(unique_technique_ids),
            "tactic_technique_map": tactic_technique_map,
        }

    @staticmethod
    def get_severity_distribution(alerts: List[WazuhAlert]) -> Dict[str, int]:
        """Compute alert count per `SeverityLevel`."""
        distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for alert in alerts:
            sev = _map_rule_level_to_severity(alert.rule.level)
            distribution[sev.value] += 1
        return distribution


__all__ = [
    "DatasetValidator",
    "_map_rule_level_to_severity",
    "_normalize_alert_with_fallback",
]
