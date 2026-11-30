# -*- coding: utf-8 -*-
"""Unified UTC / Vietnam (ICT, UTC+7) timestamp normalization and duration formatting helpers."""

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

# Vietnam standard timezone (Indochina Time - ICT, UTC+7).
VN_TIMEZONE = timezone(timedelta(hours=7), name="ICT")


def ensure_utc(dt_val: Any) -> Optional[datetime]:
    """Normalize a datetime or ISO-8601 string (including Sysmon space separator) to UTC."""
    if dt_val is None:
        return None
    if isinstance(dt_val, str):
        raw = dt_val.strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        if " " in raw and "T" not in raw:
            raw = raw.replace(" ", "T", 1)
        try:
            dt_val = datetime.fromisoformat(raw)
        except ValueError:
            return None
    if isinstance(dt_val, datetime):
        if dt_val.tzinfo is None:
            return dt_val.replace(tzinfo=timezone.utc)
        return dt_val.astimezone(timezone.utc)
    return None


def coerce_datetime_utc(
    value: Any,
    default: Optional[datetime] = None,
) -> Optional[datetime]:
    """Convert any datetime or ISO-8601 value to UTC datetime, returning `default` on failure."""
    parsed = ensure_utc(value)
    return parsed if parsed is not None else default


def to_vn_time(dt: Optional[datetime]) -> Optional[datetime]:
    """Convert a datetime (or ISO string) to Vietnam timezone (UTC+7 / ICT)."""
    if dt is None:
        return None
    utc_dt = ensure_utc(dt)
    if utc_dt is None:
        return None
    return utc_dt.astimezone(VN_TIMEZONE)


def format_vn_time(
    dt: Optional[datetime],
    fmt: str = "%Y-%m-%d %H:%M:%S (ICT)",
    fallback: str = "N/A",
) -> str:
    """Format a datetime in Vietnam timezone (ICT), returning `fallback` when None/invalid."""
    vn_dt = to_vn_time(dt)
    if vn_dt is None:
        return fallback
    return vn_dt.strftime(fmt)


def format_duration_vi(
    seconds: Optional[float],
    fallback: str = "N/A (Chưa đo)",
    *,
    compact_seconds: bool = False,
) -> str:
    """Format a duration in seconds as Vietnamese human-readable text."""
    if seconds is None:
        return fallback
    secs = max(0.0, float(seconds))
    if secs < 1.0:
        if compact_seconds:
            return "0 giây" if secs == 0.0 else f"{secs:.2f} giây"
        return f"{secs * 1000:.0f} ms ({secs:.2f} giây)"
    if secs < 60.0:
        if compact_seconds:
            return f"{int(round(secs))} giây"
        return f"{secs:.2f} giây"
    if secs < 3600.0:
        mins = int(secs // 60)
        rem_secs = int(round(secs % 60))
        if rem_secs == 60:
            mins += 1
            rem_secs = 0
        return f"{mins} phút {rem_secs} giây" if rem_secs > 0 else f"{mins} phút"
    hours = int(secs // 3600)
    mins = int((secs % 3600) // 60)
    return f"{hours} giờ {mins} phút" if mins > 0 else f"{hours} giờ"


def now_utc() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def now_vn() -> datetime:
    """Return current timezone-aware Vietnam (ICT) datetime."""
    return datetime.now(VN_TIMEZONE)


__all__ = [
    "VN_TIMEZONE",
    "ensure_utc",
    "coerce_datetime_utc",
    "to_vn_time",
    "format_vn_time",
    "format_duration_vi",
    "now_utc",
    "now_vn",
]
