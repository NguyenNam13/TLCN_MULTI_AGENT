# -*- coding: utf-8 -*-
"""Shared text extraction, positive-match negation filtering, and grounding regex helpers."""

import re
from typing import Any, Iterable, List, Optional, Set

NEGATION_PREFIX_RE = re.compile(
    r"(?:không(?:\s+(?:có|phát\s+hiện|ghi\s+nhận|qua|liên\s+quan|chứa|bị))?|"
    r"chưa(?:\s+(?:có|phát\s+hiện|ghi\s+nhận))?|"
    r"\bno\b|\bwithout\b|\bnot\b|\bnon-)\s*(?:\w+\s+){0,3}$",
    re.IGNORECASE,
)

MITRE_CODE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

IPV4_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)"
)

PROC_EXT_RE = re.compile(
    r"\b([A-Za-z0-9_\-]+\.(?:exe|dll|ps1|bat|cmd|vbs))\b",
    re.IGNORECASE,
)

PID_RE = re.compile(r"\bPID\s*[:=#]?\s*(\d{2,7})\b", re.IGNORECASE)

HASH_RE = re.compile(r"\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")

LSASS_RE = re.compile(r"\blsass(?:\.exe)?\b", re.IGNORECASE)

FORBIDDEN_MTTA_8_RE = re.compile(
    r"MTTA\*{0,2}\s*[:=]?\s*\*{0,2}\s*8\s*phút",
    re.IGNORECASE,
)


def collect_text_blobs(val: Any, out: Optional[List[str]] = None) -> List[str]:
    """Recursively collect non-empty strings from nested dicts, sequences, or Pydantic models."""
    target = out if out is not None else []
    if val is None:
        return target
    if isinstance(val, str):
        if val.strip():
            target.append(val)
    elif isinstance(val, dict):
        for v in val.values():
            collect_text_blobs(v, target)
    elif isinstance(val, (list, tuple, set)):
        for item in val:
            collect_text_blobs(item, target)
    elif hasattr(val, "model_dump"):
        collect_text_blobs(val.model_dump(), target)
    return target


# Alias preserving legacy response_agent/grounding naming.
collect_text_blobs_from_value = collect_text_blobs


def has_positive_match(
    text: str,
    pattern: re.Pattern[str],
    *,
    window: int = 45,
    same_line: bool = True,
) -> bool:
    """Return True if `pattern` matches `text` without a negation prefix immediately preceding it."""
    if not text:
        return False
    for match in pattern.finditer(text):
        floor = (text.rfind("\n", 0, match.start()) + 1) if same_line else 0
        prefix = text[max(floor, match.start() - window) : match.start()]
        if not NEGATION_PREFIX_RE.search(prefix):
            return True
    return False


def normalize_proc_basename(value: Optional[str]) -> str:
    """Normalize a process path or executable name to lowercase basename without quotes."""
    if not value:
        return ""
    cleaned = str(value).strip().strip("\"'`").replace("\\", "/")
    if "/" in cleaned:
        cleaned = cleaned.split("/")[-1]
    return cleaned.lower()


def deduplicate_preserve_order(
    items: Iterable[str],
    *,
    case_insensitive: bool = False,
) -> List[str]:
    """Deduplicate strings while preserving their first-seen order."""
    result: List[str] = []
    seen: Set[str] = set()
    for raw in items:
        item = str(raw or "").strip()
        if not item:
            continue
        key = item.lower() if case_insensitive else item
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


__all__ = [
    "NEGATION_PREFIX_RE",
    "MITRE_CODE_RE",
    "IPV4_RE",
    "PROC_EXT_RE",
    "PID_RE",
    "HASH_RE",
    "LSASS_RE",
    "FORBIDDEN_MTTA_8_RE",
    "collect_text_blobs",
    "collect_text_blobs_from_value",
    "has_positive_match",
    "normalize_proc_basename",
    "deduplicate_preserve_order",
]
