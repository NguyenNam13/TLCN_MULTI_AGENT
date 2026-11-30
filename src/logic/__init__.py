# -*- coding: utf-8 -*-
"""
src/logic
Tier 1 orchestration layer exposing lazy submodule and facade exports without import cycles.
"""

import importlib
from typing import Any, Dict, List, Tuple

_SUBMODULE_NAMES = (
    "live_soc_flow",
    "soc_pipeline_flow",
    "webhook_flow",
    "ingestion_flow",
    "triage_flow",
    "threat_intel_flow",
    "rca_flow",
    "response_flow",
    "reporting_flow",
    "rag_flow",
    "wazuh_tool_flow",
    "dataset_training_flow",
    "copilot_flow",
    "evaluation_flow",
    "dashboard_flow",
    "dashboard_headless",
)

_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    "check_system": ("src.logic.live_soc_flow", "check_system"),
    "launch_live_services": ("src.logic.live_soc_flow", "launch_live_services"),
    "StateGraphOrchestrator": ("src.logic.soc_pipeline_flow", "StateGraphOrchestrator"),
    "create_full_soc_pipeline": ("src.logic.soc_pipeline_flow", "create_full_soc_pipeline"),
    "create_soc_pipeline": ("src.logic.soc_pipeline_flow", "create_soc_pipeline"),
    "run_pipeline": ("src.logic.soc_pipeline_flow", "run_pipeline"),
    "execute_until_interrupt": ("src.logic.soc_pipeline_flow", "execute_until_interrupt"),
    "resume_from_interrupt": ("src.logic.soc_pipeline_flow", "resume_from_interrupt"),
    "to_mermaid": ("src.logic.soc_pipeline_flow", "to_mermaid"),
    "WebhookService": ("src.logic.webhook_flow", "WebhookService"),
    "create_app": ("src.logic.webhook_flow", "create_app"),
    "get_app": ("src.logic.webhook_flow", "get_app"),
    "IngestionAgent": ("src.logic.ingestion_flow", "IngestionAgent"),
    "TriageAgent": ("src.logic.triage_flow", "TriageAgent"),
    "ThreatIntelAgent": ("src.logic.threat_intel_flow", "ThreatIntelAgent"),
    "RCAAgent": ("src.logic.rca_flow", "RCAAgent"),
    "ResponseAgent": ("src.logic.response_flow", "ResponseAgent"),
    "ResponseRecommendationAgent": ("src.logic.response_flow", "ResponseRecommendationAgent"),
    "ReportingAgent": ("src.logic.reporting_flow", "ReportingAgent"),
    "RAGKnowledgeBaseTool": ("src.logic.rag_flow", "RAGKnowledgeBaseTool"),
    "RAGKnowledgeBaseService": ("src.logic.rag_flow", "RAGKnowledgeBaseService"),
    "WazuhClientTool": ("src.logic.wazuh_tool_flow", "WazuhClientTool"),
    "WazuhAlertStreamer": ("src.logic.wazuh_tool_flow", "WazuhAlertStreamer"),
    "ResponsePlaybooks": ("src.logic.wazuh_tool_flow", "ResponsePlaybooks"),
    "ThreatIntelTools": ("src.logic.wazuh_tool_flow", "ThreatIntelTools"),
    "PublicDatasetTrainer": ("src.logic.dataset_training_flow", "PublicDatasetTrainer"),
    "DatasetValidator": ("src.logic.dataset_training_flow", "DatasetValidator"),
    "train_from_public_datasets": ("src.logic.dataset_training_flow", "train_from_public_datasets"),
    "SOCCopilotEngine": ("src.logic.copilot_flow", "SOCCopilotEngine"),
    "CopilotResponse": ("src.logic.copilot_flow", "CopilotResponse"),
    "CopilotIntent": ("src.logic.copilot_flow", "CopilotIntent"),
    "run_evaluation": ("src.logic.evaluation_flow", "run_evaluation"),
    "evaluate_single_case": ("src.logic.evaluation_flow", "evaluate_single_case"),
}

__all__ = [*_SUBMODULE_NAMES, *_LAZY_EXPORTS.keys()]


def __getattr__(name: str) -> Any:
    if name in _SUBMODULE_NAMES:
        module = importlib.import_module(f"src.logic.{name}")
        globals()[name] = module
        return module
    if name in _LAZY_EXPORTS:
        module_path, attr_name = _LAZY_EXPORTS[name]
        module = importlib.import_module(module_path)
        value = getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module 'src.logic' has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(set(globals().keys()) | set(__all__))
