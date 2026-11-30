# -*- coding: utf-8 -*-
"""Tier 2 business and infrastructure domain modules package (`src/modules/`)."""

from __future__ import annotations

import importlib
from typing import Any, List

SUBPACKAGES: List[str] = [
    "copilot",
    "dashboard",
    "dataset_training",
    "evaluation",
    "hitl",
    "ingestion",
    "notifications",
    "pipeline",
    "rag",
    "rca",
    "reporting",
    "response",
    "runtime",
    "threat_intel",
    "triage",
    "wazuh",
    "webhook",
]

__all__ = list(SUBPACKAGES)


def __getattr__(name: str) -> Any:
    """Lazily resolve Tier 2 subpackages on attribute access to avoid eager cross-domain side effects."""
    if name in SUBPACKAGES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(__all__)
