# -*- coding: utf-8 -*-
"""Compatibility facade package `src.tools` re-exporting SOC tools and utilities."""

from src.tools.dataset_trainer import PublicDatasetTrainer, train_from_public_datasets
from src.tools.dataset_validator import DatasetValidator
from src.tools.deobfuscator import AdvancedPowerShellDeobfuscator, DeobfuscationResult
from src.tools.email_notifier import DEFAULT_SOC_RECIPIENT, SOCEmailNotifier
from src.tools.parsers import LogParserTool
from src.tools.playbooks import ResponsePlaybooks
from src.tools.rag_embeddings import EmbeddingProviderFactory, LocalCharNgramDenseProvider
from src.tools.rag_knowledge_base import RAGKnowledgeBaseTool
from src.tools.threat_intel import ThreatIntelTools
from src.tools.wazuh_client import WazuhClientTool
from src.tools.wazuh_stream import WazuhAlertStreamer

__all__ = [
    "AdvancedPowerShellDeobfuscator",
    "DeobfuscationResult",
    "LogParserTool",
    "ResponsePlaybooks",
    "EmbeddingProviderFactory",
    "LocalCharNgramDenseProvider",
    "RAGKnowledgeBaseTool",
    "ThreatIntelTools",
    "WazuhClientTool",
    "WazuhAlertStreamer",
    "PublicDatasetTrainer",
    "train_from_public_datasets",
    "DatasetValidator",
    "DEFAULT_SOC_RECIPIENT",
    "SOCEmailNotifier",
]
