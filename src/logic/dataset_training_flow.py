# -*- coding: utf-8 -*-
"""
src/logic/dataset_training_flow.py
Tier 1 dataset training and validation orchestration flow over `src.modules.dataset_training`.
"""

import argparse
import json
import sys
from typing import Any, Dict, Optional, Sequence

from src.lib import config as soc_config
from src.modules.dataset_training import (
    LOGHUB_SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_EVENT_IDS,
    SUSPICIOUS_KEYWORDS,
    DatasetValidator,
    PublicDatasetTrainer,
    infer_loghub_scenario_meta,
    infer_mordor_scenario_meta,
    ingest_knowledge_docs,
    is_suspicious_event,
    load_loghub_file,
    load_mordor_file,
    parse_mordor_event,
    train_datasets_pipeline,
)


def train_from_public_datasets(
    mordor_dir: Optional[str] = None,
    wazuh_dir: Optional[str] = None,
    output_model_path: Optional[str] = None,
    rag_kb: Optional[Any] = None,
    loghub_dir: Optional[str] = None,
    knowledge_docs_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Train detection profiles and sync OTRF/RAG knowledge docs from public security datasets."""
    soc_config.load_project_env()
    resolved_rag = rag_kb
    if resolved_rag is None:
        try:
            from src.logic.rag_flow import RAGKnowledgeBaseTool

            resolved_rag = RAGKnowledgeBaseTool()
        except Exception:
            resolved_rag = None

    return train_datasets_pipeline(
        mordor_dir=mordor_dir,
        wazuh_dir=wazuh_dir,
        output_model_path=output_model_path,
        rag_kb=resolved_rag,
        loghub_dir=loghub_dir,
        knowledge_docs_dir=knowledge_docs_dir,
    )


def validate_dataset_directory(
    directory_path: str,
    *,
    sample_limit: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate alert JSONL files in `directory_path` and summarize MITRE/severity coverage."""
    _ = sample_limit
    validator = DatasetValidator()
    summary = validator.validate_directory(directory_path)
    return {
        "summary": summary,
        "mitre_coverage": validator.get_mitre_coverage(),
        "severity_distribution": validator.get_severity_distribution(),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for training profiles and validating local security datasets."""
    soc_config.load_project_env()
    parser = argparse.ArgumentParser(description="SOC Public Dataset Trainer & Validator")
    parser.add_argument("--mordor-dir", default=None, help="Path to Mordor JSON datasets")
    parser.add_argument("--wazuh-dir", default=None, help="Path to Wazuh sample alerts directory")
    parser.add_argument("--loghub-dir", default=None, help="Path to Loghub dataset directory")
    parser.add_argument("--knowledge-docs-dir", default=None, help="Path to OTRF knowledge YAML dir")
    parser.add_argument("--output-model-path", default=None, help="Output path for trained profiles JSON")
    parser.add_argument("--validate-dir", default=None, help="Optional alert directory to validate only")
    args = parser.parse_args(argv)

    if args.validate_dir:
        report = validate_dataset_directory(args.validate_dir)
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0

    result = train_from_public_datasets(
        mordor_dir=args.mordor_dir,
        wazuh_dir=args.wazuh_dir,
        output_model_path=args.output_model_path,
        loghub_dir=args.loghub_dir,
        knowledge_docs_dir=args.knowledge_docs_dir,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


__all__ = [
    "SUSPICIOUS_EVENT_IDS",
    "SUSPICIOUS_KEYWORDS",
    "LOGHUB_SUSPICIOUS_KEYWORDS",
    "DatasetValidator",
    "PublicDatasetTrainer",
    "parse_mordor_event",
    "is_suspicious_event",
    "load_mordor_file",
    "infer_mordor_scenario_meta",
    "load_loghub_file",
    "infer_loghub_scenario_meta",
    "ingest_knowledge_docs",
    "train_datasets_pipeline",
    "train_from_public_datasets",
    "validate_dataset_directory",
    "main",
]


if __name__ == "__main__":
    sys.exit(main())
