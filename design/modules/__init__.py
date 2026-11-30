# -*- coding: utf-8 -*-
"""Presentation modules for TLCN_MULTI_AGENT mirroring `src/modules/`."""

from __future__ import annotations

import importlib
from typing import Any, List

SUBPACKAGES: List[str] = [
    "copilot",
    "dashboard",
    "evaluation",
    "hitl",
    "notifications",
    "pipeline",
    "rca",
    "reporting",
    "response",
    "runtime",
    "threat_intel",
    "triage",
    "wazuh",
]

__all__ = list(SUBPACKAGES)


def __getattr__(name: str) -> Any:
    """Lazily import presentation subpackages on attribute access."""
    if name in SUBPACKAGES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(__all__)
