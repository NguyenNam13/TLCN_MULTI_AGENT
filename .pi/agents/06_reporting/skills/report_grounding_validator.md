# Skill: Report Grounding & 4-Stage Trace Validation

## Objective
Validate that LLM-synthesized advisory text references only real observed entities and construct the canonical 4-stage Correlation Trace (`cause -> reasoning -> detection -> presentation`).

## Grounding Checks
1. **Entity Whitelist**: Every IPv4 address, hostname, process name, file hash, and MITRE ATT&CK technique ID in `ReportingLLMSynthesis` must exist in `IncidentState` telemetry or retrieved RAG records.
2. **Grounding Fallback**: If grounding violations occur, fall back to deterministic `base_summary`, record `grounding_warnings` in `state.execution_metrics["reporting_guard"]`, and set `report.llm_grounded = False`.
3. **4-Stage Correlation Trace**:
   - `cause`: Initial Access Vector, Patient Zero, Process Lineage.
   - `reasoning`: MITRE Tactics/Techniques, Attack Timeline, Root Cause & Response Strategy, Analyst Feedback.
   - `detection`: Triage verdict, Severity, Confidence, IoC counts, Event count.
   - `presentation`: Report ID, Title, Status, Executive Summary, Action/CAPA counts, `llm_grounded`.
