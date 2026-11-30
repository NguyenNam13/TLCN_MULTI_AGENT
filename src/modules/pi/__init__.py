# -*- coding: utf-8 -*-
"""
src/modules/pi/__init__.py
Layer 2 exports for the Process Intelligence (PI) loader, skill executor,
isolated per-agent RAG, task router, and 4-stage correlation trace modules.
"""

from src.modules.pi.agent_rag_service import (
    AgentScopedRAGService,
    build_all_agent_rag_services,
)
from src.modules.pi.correlation_trace import (
    FilteredLogStore,
    build_correlation_trace,
    build_web_alert_payload,
    is_meaningful_event,
)
from src.modules.pi.pi_loader import (
    AGENT_ORDER,
    POLICY_FILES,
    PIAgentSpec,
    PILoader,
    PIRegistry,
    compose_agent_system_prompt,
    load_pi_registry,
)
from src.modules.pi.skill_executor import (
    VALID_SKILL_STATUSES,
    SkillDescriptor,
    SkillExecutor,
)
from src.modules.pi.task_router import PITaskRouter

__all__ = [
    "AGENT_ORDER",
    "POLICY_FILES",
    "VALID_SKILL_STATUSES",
    "PIAgentSpec",
    "PIRegistry",
    "PILoader",
    "load_pi_registry",
    "compose_agent_system_prompt",
    "SkillDescriptor",
    "SkillExecutor",
    "AgentScopedRAGService",
    "build_all_agent_rag_services",
    "PITaskRouter",
    "FilteredLogStore",
    "is_meaningful_event",
    "build_correlation_trace",
    "build_web_alert_payload",
]
