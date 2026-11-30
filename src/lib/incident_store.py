# -*- coding: utf-8 -*-
"""
src/lib/incident_store.py
Thread-safe JSON persistence store for IncidentState with mtime caching and alert deduplication.
"""

import logging
import os
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from src.lib.config import get_project_root
from src.lib.state import IncidentState

logger = logging.getLogger("IncidentStore")


class IncidentStore:
    """Thread-safe JSON persistence store for IncidentState objects."""

    def __init__(self, storage_dir: Optional[str] = None):
        """Initialize persistence directory, mtime state cache, and dedup cache."""
        if storage_dir is None:
            storage_dir = str(get_project_root() / "data" / "incidents")

        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)

        self._lock = threading.Lock()
        self._dedup_cache: Dict[Tuple[str, str, str, str, str], datetime] = {}
        self._state_cache: Dict[str, Tuple[float, IncidentState]] = {}

    def _get_file_path(self, incident_id: str) -> str:
        """Build sanitized JSON file path for a given incident_id."""
        safe_id = "".join(c for c in incident_id if c.isalnum() or c in ("-", "_"))
        return os.path.join(self.storage_dir, f"{safe_id}.json")

    def save_incident(self, state: IncidentState) -> str:
        """Atomically persist IncidentState to JSON and update the in-memory cache."""
        file_path = self._get_file_path(state.incident_id)
        try:
            json_str = state.model_dump_json(indent=2)
            with self._lock:
                # Write to a temp file in the same directory then atomically replace.
                with tempfile.NamedTemporaryFile(
                    "w", dir=self.storage_dir, delete=False, encoding="utf-8"
                ) as tf:
                    tf.write(json_str)
                    temp_name = tf.name
                os.replace(temp_name, file_path)
                mtime = os.path.getmtime(file_path)
                self._state_cache[file_path] = (mtime, state)
            logger.debug(f"Đã lưu IncidentState: {state.incident_id} tại {file_path}")
            return file_path
        except Exception as e:
            logger.error(f"Lỗi khi lưu IncidentState {state.incident_id}: {e}", exc_info=True)
            raise

    def get_incident(self, incident_id: str) -> Optional[IncidentState]:
        """Load IncidentState by ID using mtime-validated in-memory cache."""
        file_path = self._get_file_path(incident_id)
        if not os.path.exists(file_path):
            return None

        try:
            with self._lock:
                mtime = os.path.getmtime(file_path)
                if file_path in self._state_cache:
                    cached_mtime, cached_state = self._state_cache[file_path]
                    if cached_mtime == mtime:
                        return cached_state

            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
            state = IncidentState.model_validate_json(content)
            with self._lock:
                self._state_cache[file_path] = (mtime, state)
            return state
        except Exception as e:
            logger.error(f"Lỗi khi nạp IncidentState {incident_id} từ {file_path}: {e}", exc_info=True)
            return None

    def list_incidents(self, limit: int = 50) -> List[IncidentState]:
        """List stored incidents sorted by created_at descending, using scandir and mtime cache."""
        if not os.path.exists(self.storage_dir):
            return []

        with self._lock:
            file_entries: List[Tuple[str, float]] = []
            try:
                with os.scandir(self.storage_dir) as it:
                    for entry in it:
                        if entry.is_file() and entry.name.endswith(".json") and not entry.name.endswith(".tmp"):
                            try:
                                file_entries.append((entry.path, entry.stat().st_mtime))
                            except OSError:
                                continue
            except Exception as e:
                logger.warning(f"Lỗi quét thư mục incidents: {e}")
                return []

            if not file_entries:
                return []

            file_entries.sort(key=lambda x: x[1], reverse=True)

            incidents: List[IncidentState] = []
            active_paths = set()

            for fpath, mtime in file_entries:
                active_paths.add(fpath)
                inc: Optional[IncidentState] = None

                if fpath in self._state_cache:
                    cached_mtime, cached_inc = self._state_cache[fpath]
                    if cached_mtime == mtime:
                        inc = cached_inc

                if inc is None:
                    try:
                        with open(fpath, "r", encoding="utf-8") as f:
                            data = f.read()
                        inc = IncidentState.model_validate_json(data)
                        self._state_cache[fpath] = (mtime, inc)
                    except Exception as e:
                        logger.warning(f"Bỏ qua file không hợp lệ {fpath}: {e}")
                        continue

                incidents.append(inc)

            stale_keys = [k for k in self._state_cache.keys() if k not in active_paths]
            for k in stale_keys:
                self._state_cache.pop(k, None)

            incidents.sort(key=lambda x: x.created_at, reverse=True)
            return incidents[:limit]

    def delete_incident(self, incident_id: str) -> bool:
        """Delete an incident file from disk and evict its cache entry."""
        file_path = self._get_file_path(incident_id)
        with self._lock:
            self._state_cache.pop(file_path, None)
            if os.path.exists(file_path):
                os.remove(file_path)
                return True
        return False

    def clear(self) -> None:
        """Remove all incident JSON/temp files and clear caches (intended for tests)."""
        with self._lock:
            self._state_cache.clear()
            self._dedup_cache.clear()
            if os.path.exists(self.storage_dir):
                for fname in os.listdir(self.storage_dir):
                    if fname.endswith(".json") or fname.endswith(".tmp"):
                        try:
                            os.remove(os.path.join(self.storage_dir, fname))
                        except Exception:
                            pass

    def is_duplicate_alert(
        self,
        rule_id: str,
        agent_id: str,
        window_seconds: int = 60,
        src_ip: Optional[str] = None,
        user: Optional[str] = None,
        extra_context: Optional[str] = None,
    ) -> bool:
        """Return True if the same alert context key occurred within `window_seconds`."""
        with self._lock:
            now = datetime.now(timezone.utc)
            key = (
                str(rule_id),
                str(agent_id),
                str(src_ip or ""),
                str(user or ""),
                str(extra_context or ""),
            )

            # Prune dedup keys older than 1 hour.
            cutoff = now - timedelta(hours=1)
            self._dedup_cache = {k: ts for k, ts in self._dedup_cache.items() if ts >= cutoff}

            last_seen = self._dedup_cache.get(key)
            if last_seen and (now - last_seen).total_seconds() < window_seconds:
                return True

            self._dedup_cache[key] = now
            return False


__all__ = ["IncidentStore"]
