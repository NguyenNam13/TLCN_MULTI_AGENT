# -*- coding: utf-8 -*-
"""Tiện ích ghi cấu hình .env giữ nguyên cấu trúc và kiểm tra cổng Webhook cục bộ."""

import re
import socket
from pathlib import Path
from typing import Dict, List, Union


def is_local_webhook_listening(port: int) -> bool:
    """Kiểm tra cổng Webhook Receiver cục bộ qua TCP socket (timeout 0.12s)."""
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.12):
            return True
    except OSError:
        return False


def upsert_dotenv_values(env_path: Union[Path, str], updates: Dict[str, str]) -> Path:
    """Cập nhật hoặc bổ sung biến cấu hình vào tệp .env mà vẫn giữ nguyên các dòng hiện có."""
    target_path = Path(env_path)
    existing_lines: List[str] = []
    if target_path.is_file():
        existing_lines = target_path.read_text(encoding="utf-8").splitlines()

    def _format_val(val: str) -> str:
        if any(ch.isspace() or ch in {"#", '"', "'"} for ch in val):
            escaped = val.replace("\\", "\\\\").replace('"', '\\"')
            return f'"{escaped}"'
        return val

    remaining = dict(updates)
    new_lines: List[str] = []
    key_pattern = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=.*$")

    for line in existing_lines:
        match = key_pattern.match(line.strip())
        if match and match.group(1) in remaining:
            key = match.group(1)
            new_lines.append(f"{key}={_format_val(remaining.pop(key))}")
        else:
            new_lines.append(line)

    if remaining:
        if new_lines and new_lines[-1].strip() != "":
            new_lines.append("")
        for key, val in remaining.items():
            new_lines.append(f"{key}={_format_val(val)}")

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return target_path


__all__ = ["is_local_webhook_listening", "upsert_dotenv_values"]
