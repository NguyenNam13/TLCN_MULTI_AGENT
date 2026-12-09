# -*- coding: utf-8 -*-
"""
src/modules/webhook/alert_correlator.py
Cross-rule attack-chain correlator & per-incident serialization lock registry for Wazuh webhooks.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
import time
import uuid
from typing import Any, Dict, FrozenSet, Optional, Set, Tuple

from src.lib.schemas import IncidentStatus

# Kill-chain rule families on the same endpoint that belong to one investigative incident
_KILL_CHAIN_FAMILIES: Tuple[Tuple[str, FrozenSet[str]], ...] = (
    ("execution_lolbin_c2", frozenset({"100101", "100107", "100108", "92032", "92211"})),
    ("ransomware_sabotage", frozenset({"100106", "100116", "100117"})),
    ("credential_dump", frozenset({"100102", "100112"})),
    ("brute_force", frozenset({"100103", "60122", "60204", "5710", "5712", "5763", "5551"})),
)


def _rule_family(rule_id: str) -> Optional[str]:
    rid = str(rule_id or "").strip()
    for family_name, members in _KILL_CHAIN_FAMILIES:
        if rid in members:
            return family_name
    return None


@dataclass
class _CorrelationEntry:
    incident_id: str
    agent_id: str
    created_mono: float
    last_seen_mono: float
    rule_ids: Set[str] = field(default_factory=set)
    families: Set[str] = field(default_factory=set)
    process_ids: Set[str] = field(default_factory=set)
    parent_process_ids: Set[str] = field(default_factory=set)
    src_ips: Set[str] = field(default_factory=set)
    dest_ips: Set[str] = field(default_factory=set)
    dst_users: Set[str] = field(default_factory=set)
    orchestration_started: bool = False


class AlertCorrelator:
    """Tracks recent host/process/kill-chain activity to merge related Wazuh alerts."""

    def __init__(self, window_seconds: int = 0) -> None:
        self.window_seconds = max(0, int(window_seconds))
        self._lock = threading.Lock()
        self._entries: Dict[str, _CorrelationEntry] = {}
        self._incident_locks: Dict[str, threading.RLock] = {}

    def clear(self) -> None:
        """Reset correlation entries and per-incident locks."""
        with self._lock:
            self._entries.clear()
            self._incident_locks.clear()

    def get_incident_lock(self, incident_id: str) -> threading.RLock:
        """Return the re-entrant lock serializing state updates & orchestration per incident."""
        with self._lock:
            lock = self._incident_locks.get(incident_id)
            if lock is None:
                lock = threading.RLock()
                self._incident_locks[incident_id] = lock
            return lock

    def mark_orchestration_started(self, incident_id: str) -> None:
        """Record that orchestrator execution has begun for `incident_id`."""
        with self._lock:
            entry = self._entries.get(incident_id)
            if entry is not None:
                entry.orchestration_started = True

    def has_orchestration_started(self, incident_id: str) -> bool:
        """Return whether orchestrator execution has already started for `incident_id`."""
        with self._lock:
            entry = self._entries.get(incident_id)
            return bool(entry.orchestration_started) if entry is not None else False

    def _evict_expired_locked(self, now_mono: float) -> None:
        if self.window_seconds <= 0:
            self._entries.clear()
            return
        expired = [
            inc_id
            for inc_id, entry in self._entries.items()
            if (now_mono - entry.last_seen_mono) > float(self.window_seconds)
        ]
        for inc_id in expired:
            self._entries.pop(inc_id, None)

    @staticmethod
    def _matches_entry(
        entry: _CorrelationEntry,
        *,
        agent_id: str,
        rule_id: str,
        family: Optional[str],
        src_ip: Optional[str],
        dest_ip: Optional[str],
        dst_user: Optional[str],
        process_id: Optional[str],
        parent_process_id: Optional[str],
    ) -> bool:
        if entry.agent_id != agent_id:
            return False

        # Never merge unrelated brute-force alerts with execution/ransomware/dump chains by IP alone
        if family and entry.families and family not in entry.families:
            if "brute_force" in entry.families or family == "brute_force":
                return False

        # 1. Explicit kill-chain family affinity on the same host (e.g., 100101 + 100107, 100117 + 100106)
        if family and family in entry.families:
            return True

        # 2. Direct process lineage overlap on the same host
        pids_incoming = {p for p in (process_id, parent_process_id) if p}
        pids_existing = entry.process_ids | entry.parent_process_ids
        if pids_incoming and (pids_incoming & pids_existing):
            return True

        # 3. Same rule_id firing on distinct files/commands on the same host
        if rule_id and rule_id in entry.rule_ids:
            return True

        # 4. Same directional remote peer IP + compatible uncategorized rule on same host
        if src_ip and src_ip in entry.src_ips and not (family and entry.families and family not in entry.families):
            return True
        if dest_ip and dest_ip in entry.dest_ips and not (family and entry.families and family not in entry.families):
            return True

        # 5. Same targeted user + same directional IP
        if dst_user and dst_user in entry.dst_users and ((src_ip and src_ip in entry.src_ips) or (dest_ip and dest_ip in entry.dest_ips)):
            return True

        return False

    def resolve_or_register(
        self,
        meta: Dict[str, Any],
        *,
        incident_store: Optional[Any] = None,
        window_seconds: Optional[int] = None,
    ) -> Tuple[str, bool]:
        """Resolve an existing correlated `incident_id` or mint a new one.

        Returns `(incident_id, is_new)`.
        """
        effective_window = self.window_seconds if window_seconds is None else max(0, int(window_seconds))
        now_dt = datetime.now(timezone.utc)
        now_mono = time.monotonic()

        agent_id = str(meta.get("agent_id") or "000").strip()
        rule_id = str(meta.get("rule_id") or "0").strip()
        src_ip = str(meta.get("src_ip") or "").strip() or None
        dest_ip = str(meta.get("dest_ip") or "").strip() or None
        dst_user = str(meta.get("dst_user") or "").strip() or None
        process_id = str(meta.get("process_id") or "").strip() or None
        parent_process_id = str(meta.get("parent_process_id") or "").strip() or None
        family = _rule_family(rule_id)

        with self._lock:
            self.window_seconds = effective_window
            self._evict_expired_locked(now_mono)

            if effective_window > 0:
                candidates = sorted(
                    self._entries.values(),
                    key=lambda item: item.last_seen_mono,
                    reverse=True,
                )
                for entry in candidates:
                    if not self._matches_entry(
                        entry,
                        agent_id=agent_id,
                        rule_id=rule_id,
                        family=family,
                        src_ip=src_ip,
                        dest_ip=dest_ip,
                        dst_user=dst_user,
                        process_id=process_id,
                        parent_process_id=parent_process_id,
                    ):
                        continue

                    if incident_store is not None and hasattr(incident_store, "get_incident"):
                        existing_state = incident_store.get_incident(entry.incident_id)
                        if existing_state is not None:
                            status_val = getattr(existing_state, "status", None)
                            if status_val == IncidentStatus.CLOSED_FALSE_POSITIVE:
                                continue
                        elif (now_mono - entry.created_mono) > 2.0:
                            # Cleared or removed from store; do not correlate into a deleted incident
                            self._entries.pop(entry.incident_id, None)
                            continue

                    entry.last_seen_mono = now_mono
                    if rule_id:
                        entry.rule_ids.add(rule_id)
                    if family:
                        entry.families.add(family)
                    if process_id:
                        entry.process_ids.add(process_id)
                    if parent_process_id:
                        entry.parent_process_ids.add(parent_process_id)
                    if src_ip:
                        entry.src_ips.add(src_ip)
                    if dest_ip:
                        entry.dest_ips.add(dest_ip)
                    if dst_user:
                        entry.dst_users.add(dst_user)
                    return entry.incident_id, False

            incident_id = f"INC-WAZUH-{int(now_dt.timestamp())}-{uuid.uuid4().hex[:6].upper()}"
            self._incident_locks.setdefault(incident_id, threading.RLock())
            if effective_window > 0:
                self._entries[incident_id] = _CorrelationEntry(
                    incident_id=incident_id,
                    agent_id=agent_id,
                    created_mono=now_mono,
                    last_seen_mono=now_mono,
                    rule_ids={rule_id} if rule_id else set(),
                    families={family} if family else set(),
                    process_ids={process_id} if process_id else set(),
                    parent_process_ids={parent_process_id} if parent_process_id else set(),
                    src_ips={src_ip} if src_ip else set(),
                    dest_ips={dest_ip} if dest_ip else set(),
                    dst_users={dst_user} if dst_user else set(),
                )
            return incident_id, True


__all__ = ["AlertCorrelator"]
