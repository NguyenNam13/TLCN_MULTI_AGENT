# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `src.lib.time_utils`."""

from src.lib.time_utils import (
    VN_TIMEZONE,
    coerce_datetime_utc,
    ensure_utc,
    format_duration_vi,
    format_vn_time,
    now_utc,
    now_vn,
    to_vn_time,
)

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
