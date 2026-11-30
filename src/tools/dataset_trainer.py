# -*- coding: utf-8 -*-
"""Compatibility shim re-exporting dataset training helpers from `src.modules.dataset_training` & `src.logic.dataset_training_flow`."""

import sys

from src.logic.dataset_training_flow import main, train_from_public_datasets
from src.modules.dataset_training import (
    LOGHUB_SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_EVENT_IDS,
    SUSPICIOUS_KEYWORDS,
    PublicDatasetTrainer,
    _infer_loghub_scenario_meta,
    _infer_mordor_scenario_meta,
    infer_loghub_scenario_meta,
    infer_mordor_scenario_meta,
    ingest_knowledge_docs,
    is_suspicious_event,
    load_loghub_file,
    load_mordor_file,
    parse_mordor_event,
    train_datasets_pipeline,
)
from src.modules.dataset_training.mordor_loader import (
    extract_mordor_hash,
    normalize_mordor_source_type,
    parse_mordor_timestamp,
)

__all__ = [
    "SUSPICIOUS_EVENT_IDS",
    "SUSPICIOUS_KEYWORDS",
    "LOGHUB_SUSPICIOUS_KEYWORDS",
    "parse_mordor_timestamp",
    "normalize_mordor_source_type",
    "extract_mordor_hash",
    "parse_mordor_event",
    "is_suspicious_event",
    "load_mordor_file",
    "infer_mordor_scenario_meta",
    "_infer_mordor_scenario_meta",
    "load_loghub_file",
    "infer_loghub_scenario_meta",
    "_infer_loghub_scenario_meta",
    "ingest_knowledge_docs",
    "train_datasets_pipeline",
    "train_from_public_datasets",
    "PublicDatasetTrainer",
    "main",
]

if __name__ == "__main__":
    sys.exit(main())
