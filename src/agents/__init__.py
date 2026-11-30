# -*- coding: utf-8 -*-
"""Compatibility facade package `src.agents` re-exporting the 6 SOC agent classes."""

from src.agents.ingestion_agent import IngestionAgent
from src.agents.rca_agent import RCAAgent
from src.agents.reporting_agent import ReportingAgent
from src.agents.response_agent import ResponseAgent, ResponseRecommendationAgent
from src.agents.threat_intel_agent import ThreatIntelAgent
from src.agents.triage_agent import TriageAgent

__all__ = [
    "IngestionAgent",
    "TriageAgent",
    "ThreatIntelAgent",
    "RCAAgent",
    "ResponseAgent",
    "ResponseRecommendationAgent",
    "ReportingAgent",
]
