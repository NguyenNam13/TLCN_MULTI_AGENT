# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting `DatasetValidator` from `src.modules.dataset_training`."""

from src.logic.dataset_training_flow import validate_dataset_directory
from src.modules.dataset_training.dataset_validator import (
    DatasetValidator,
    _map_rule_level_to_severity,
    _normalize_alert_with_fallback,
)

__all__ = [
    "DatasetValidator",
    "_map_rule_level_to_severity",
    "_normalize_alert_with_fallback",
    "validate_dataset_directory",
]
