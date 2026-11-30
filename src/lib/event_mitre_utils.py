# -*- coding: utf-8 -*-
"""
src/lib/event_mitre_utils.py
Shared integer parsing, Wazuh/Sysmon MITRE ID extraction, decoded command resolution,
and MITRE technique-prefix to tactic inference.
"""

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.lib.mitre_catalog import MITRE_PREFIX_TACTIC_MAP, MITRE_TACTIC_ORDER
from src.lib.text_utils import deduplicate_preserve_order


def safe_int(
    val: Any,
    default: Optional[int] = 0,
    *,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
    reject_bool: bool = True,
) -> Optional[int]:
    """Safely coerce `val` to int with optional bounds and boolean rejection."""
    if val is None or (reject_bool and isinstance(val, bool)):
        return default
    try:
        parsed = int(str(val).strip()) if isinstance(val, str) else int(val)
    except (TypeError, ValueError):
        return default
    if min_val is not None and parsed < min_val:
        return default
    if max_val is not None and parsed > max_val:
        return default
    return parsed


def _get_field_or_attr(obj: Any, key: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(key)
    return getattr(obj, key, None)


def _iter_events(events_or_event: Any) -> Iterable[Any]:
    if events_or_event is None:
        return ()
    if isinstance(events_or_event, (list, tuple, set)):
        return events_or_event
    return (events_or_event,)


def extract_event_mitre_ids(
    events_or_event: Any,
    *,
    keys: Tuple[str, ...] = ("wazuh_mitre_ids", "mitre_ids"),
) -> List[str]:
    """Extract normalized uppercase MITRE technique IDs from event objects/raw_attributes."""
    collected: List[str] = []
    for evt in _iter_events(events_or_event):
        raw_attrs = _get_field_or_attr(evt, "raw_attributes")
        sources: List[Any] = []
        for k in keys:
            direct_val = _get_field_or_attr(evt, k)
            if direct_val is not None:
                sources.append(direct_val)
            if isinstance(raw_attrs, dict) and raw_attrs.get(k) is not None:
                sources.append(raw_attrs.get(k))

        for src in sources:
            if isinstance(src, str):
                parts = [p.strip().upper() for p in src.replace(";", ",").split(",") if p.strip()]
                collected.extend(parts)
            elif isinstance(src, (list, tuple, set)):
                for item in src:
                    tid = str(item or "").strip().upper()
                    if tid:
                        collected.append(tid)

    return deduplicate_preserve_order(collected, case_insensitive=True)


def extract_decoded_command(event: Any) -> Optional[str]:
    """Extract the clearest non-empty deobfuscated command from an event if present."""
    if event is None:
        return None

    direct = _get_field_or_attr(event, "decoded_command")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    raw_attrs = _get_field_or_attr(event, "raw_attributes")
    if not isinstance(raw_attrs, dict):
        return None

    attr_decoded = raw_attrs.get("decoded_command")
    if isinstance(attr_decoded, str) and attr_decoded.strip():
        return attr_decoded.strip()

    deobf = raw_attrs.get("deobfuscation_result")
    if isinstance(deobf, dict):
        for key in ("final_command", "decoded_command"):
            candidate = deobf.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()

    return None


def extract_decoded_command_maps(
    events: Iterable[Any],
) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
    """Build `(by_pid, by_cmd, by_proc)` decoded-command lookup maps matching RCA Agent logic."""
    by_pid: Dict[str, str] = {}
    by_cmd: Dict[str, str] = {}
    by_proc: Dict[str, str] = {}

    for evt in events or ():
        decoded = extract_decoded_command(evt)
        if not decoded:
            continue

        raw_attrs = _get_field_or_attr(evt, "raw_attributes")
        if not isinstance(raw_attrs, dict):
            raw_attrs = {}

        pid = str(raw_attrs.get("process_id") or raw_attrs.get("pid") or "").strip()
        cmd = str(_get_field_or_attr(evt, "command_line") or "").strip()
        proc = str(_get_field_or_attr(evt, "process_name") or "").strip().lower()

        if pid and pid not in by_pid:
            by_pid[pid] = decoded
        if cmd and cmd not in by_cmd:
            by_cmd[cmd] = decoded
        if proc and proc not in by_proc:
            by_proc[proc] = decoded

    return by_pid, by_cmd, by_proc


def infer_tactics_from_mitre(
    mitre_techs: Iterable[str],
    *,
    ordered: bool = False,
) -> List[str]:
    """Map MITRE ATT&CK technique IDs (`Txxxx[.xxx]`) to primary tactic names."""
    normalized_ids = sorted(
        {str(t).strip().upper() for t in (mitre_techs or ()) if t and str(t).strip()}
    )
    tactics: List[str] = []
    seen: Set[str] = set()

    for tid in normalized_ids:
        prefix = tid.split(".", 1)[0]
        tactic = MITRE_PREFIX_TACTIC_MAP.get(prefix)
        if tactic and tactic not in seen:
            seen.add(tactic)
            tactics.append(tactic)

    if not ordered:
        return tactics

    ordered_result = [tac for tac in MITRE_TACTIC_ORDER if tac in seen]
    for tac in tactics:
        if tac not in ordered_result:
            ordered_result.append(tac)
    return ordered_result


__all__ = [
    "safe_int",
    "extract_event_mitre_ids",
    "extract_decoded_command",
    "extract_decoded_command_maps",
    "infer_tactics_from_mitre",
]
