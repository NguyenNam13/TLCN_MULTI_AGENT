# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting grounding auditor from `src.modules.evaluation.grounding_auditor`."""

from src.modules.evaluation.grounding_auditor import (
    _collect_grounding_reference,
    _mitre_exists_in_rag,
    audit_case_grounding,
)

__all__ = [
    "audit_case_grounding",
    "_collect_grounding_reference",
    "_mitre_exists_in_rag",
]
