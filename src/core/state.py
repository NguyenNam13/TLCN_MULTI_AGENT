# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `src.lib.state` and legacy datetime/duration aliases."""

from src.lib.state import IncidentState, IncidentStateDict, StateTransition
from src.lib.time_utils import ensure_utc as _ensure_utc
from src.lib.time_utils import format_duration_vi as _format_duration_friendly

__all__ = [
    "StateTransition",
    "IncidentState",
    "IncidentStateDict",
    "_ensure_utc",
    "_format_duration_friendly",
]
