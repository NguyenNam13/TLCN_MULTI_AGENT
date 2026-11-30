# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting benchmark dataset builders from `src.modules.evaluation`."""

from src.modules.evaluation.dataset_builder import (
    _build_loghub_public_cases,
    _build_mordor_public_cases,
    _build_wazuh_known_cases,
    _event_blob,
    _load_jsonl_cases,
    _normalize_splits,
    _read_nonempty_lines,
    build_benchmark_dataset,
)
from src.modules.evaluation.dataset_fixtures import (
    FIXED_EVAL_TS,
    LOGHUB_FILE_SPECS,
    MORDOR_ATTACK_KEYWORDS,
    MORDOR_BENIGN_EXCLUDE_KEYWORDS,
    MORDOR_BENIGN_SKIP_EIDS,
    WAZUH_BENIGN_TEMPLATES,
    WAZUH_SCENARIO_SPECS,
    build_benign_wazuh_alert_dict,
)

__all__ = [
    "build_benchmark_dataset",
    "_normalize_splits",
    "_build_wazuh_known_cases",
    "_event_blob",
    "_build_mordor_public_cases",
    "_read_nonempty_lines",
    "_build_loghub_public_cases",
    "_load_jsonl_cases",
    "FIXED_EVAL_TS",
    "WAZUH_SCENARIO_SPECS",
    "WAZUH_BENIGN_TEMPLATES",
    "MORDOR_BENIGN_SKIP_EIDS",
    "MORDOR_ATTACK_KEYWORDS",
    "MORDOR_BENIGN_EXCLUDE_KEYWORDS",
    "LOGHUB_FILE_SPECS",
    "build_benign_wazuh_alert_dict",
]
