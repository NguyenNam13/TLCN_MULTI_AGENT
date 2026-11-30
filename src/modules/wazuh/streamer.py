# -*- coding: utf-8 -*-
"""Memory-efficient streaming and batching reader for Wazuh SIEM alerts."""

import json
import os
from typing import Any, Dict, Iterator, List, Optional, Sequence, Union

from src.lib.schemas import WazuhAlert
from src.modules.wazuh.client import WazuhClientTool


class WazuhAlertStreamer:
    """Streaming and batching Wazuh alert iterator with multi-criteria filtering."""

    def __init__(
        self,
        source: Union[str, Sequence[Union[Dict[str, Any], WazuhAlert]]],
        min_level: Optional[int] = None,
        max_level: Optional[int] = None,
        groups: Optional[List[str]] = None,
        agent_id: Optional[str] = None,
        agent_name: Optional[str] = None,
        rule_id: Optional[str] = None,
    ):
        """Initialize streamer from an alerts file path or an in-memory alert sequence."""
        self.source = source
        self.min_level = min_level
        self.max_level = max_level
        self.groups = [g.lower() for g in groups] if groups else None
        self.agent_id = str(agent_id) if agent_id is not None else None
        self.agent_name = agent_name.lower() if agent_name else None
        self.rule_id = str(rule_id) if rule_id is not None else None

    @classmethod
    def from_file(cls, file_path: str, **kwargs: Any) -> "WazuhAlertStreamer":
        """Create a `WazuhAlertStreamer` backed by an alerts file path."""
        return cls(source=file_path, **kwargs)

    @classmethod
    def from_list(
        cls, alerts: Sequence[Union[Dict[str, Any], WazuhAlert]], **kwargs: Any
    ) -> "WazuhAlertStreamer":
        """Create a `WazuhAlertStreamer` backed by an in-memory list or tuple of alerts."""
        return cls(source=alerts, **kwargs)

    def matches_filter(self, alert: WazuhAlert) -> bool:
        """Return True if `alert` satisfies all configured level, rule, group, and agent filters."""
        if self.min_level is not None and alert.rule.level < self.min_level:
            return False
        if self.max_level is not None and alert.rule.level > self.max_level:
            return False
        if self.rule_id is not None and str(alert.rule.id) != self.rule_id:
            return False

        if self.groups is not None:
            alert_groups = [g.lower() for g in alert.rule.groups]
            if not any(target_group in alert_groups for target_group in self.groups):
                return False

        if self.agent_id is not None and str(alert.agent.id) != self.agent_id:
            return False

        if self.agent_name is not None:
            if not alert.agent.name or alert.agent.name.lower() != self.agent_name:
                return False

        return True

    def _normalize_alert(self, item: Union[Dict[str, Any], WazuhAlert]) -> WazuhAlert:
        """Normalize a raw dictionary or `WazuhAlert` into a `WazuhAlert`."""
        if isinstance(item, WazuhAlert):
            return item
        if isinstance(item, dict):
            return WazuhClientTool.parse_alert_dict(item)
        raise ValueError(f"Không thể chuyển đổi kiểu dữ liệu {type(item)} thành WazuhAlert.")

    def _iter_raw_items(self) -> Iterator[Union[Dict[str, Any], WazuhAlert]]:
        if isinstance(self.source, str):
            file_path = self.source
            if not os.path.exists(file_path):
                raise FileNotFoundError(f"Tệp cảnh báo không tồn tại: {file_path}")

            with open(file_path, "r", encoding="utf-8") as fh:
                first_char = ""
                while True:
                    ch = fh.read(1)
                    if not ch:
                        break
                    if not ch.isspace() and ch != "\ufeff":
                        first_char = ch
                        break
                fh.seek(0)

                if first_char == "[":
                    items = json.load(fh)
                    for raw_item in items:
                        if isinstance(raw_item, dict):
                            yield raw_item
                else:
                    for line in fh:
                        line_str = line.strip()
                        if not line_str:
                            continue
                        try:
                            raw_item = json.loads(line_str)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(raw_item, dict):
                            yield raw_item
        elif isinstance(self.source, (list, tuple)):
            for item in self.source:
                yield item
        else:
            raise TypeError(f"Kiểu nguồn dữ liệu không hợp lệ: {type(self.source)}")

    def stream_alerts(self) -> Iterator[WazuhAlert]:
        """Yield normalized `WazuhAlert` objects matching configured filters."""
        for raw_item in self._iter_raw_items():
            alert = self._normalize_alert(raw_item)
            if self.matches_filter(alert):
                yield alert

    def batch_alerts(self, batch_size: int = 10) -> Iterator[List[WazuhAlert]]:
        """Yield lists of up to `batch_size` filtered `WazuhAlert` items."""
        if batch_size <= 0:
            raise ValueError("batch_size phải lớn hơn 0.")

        current_batch: List[WazuhAlert] = []
        for alert in self.stream_alerts():
            current_batch.append(alert)
            if len(current_batch) >= batch_size:
                yield current_batch
                current_batch = []

        if current_batch:
            yield current_batch

    def get_all_alerts(self) -> List[WazuhAlert]:
        """Return a list of all filtered alerts from the configured source."""
        return list(self.stream_alerts())

    def count(self) -> int:
        """Count filtered alerts yielded by `stream_alerts`."""
        return sum(1 for _ in self.stream_alerts())


__all__ = ["WazuhAlertStreamer"]
