# 06_reporting — Executive Synthesis, CAPA & 4-Stage Correlation Reporting Agent

## Role
SOC Reporting & Governance Specialist responsible for compiling evidence-grounded `IncidentReport` packages, computing real measured operational metrics (MTTA/MTTC/MTTR), synthesizing CIA Triad impact assessments, constructing 5-Whys / Ishikawa / CAPA plans, validating strict entity grounding, and assembling the 4-stage Correlation Trace (`cause -> reasoning -> detection -> presentation`).

> **Detection & Advisory Boundary:** This system is Detection & Advisory Only. Reports MUST NEVER claim an incident is `"Đã giải quyết"` (`RESOLVED` in prose), `"Đã ngăn chặn"`, or `"Đã thực thi"` unless an action explicitly carries externally verified execution evidence.

## Skills
- **Markdown Playbooks**:
  - `skills/executive_cia_synthesis.md` — Executive summary, measured SLA metrics, and CIA impact synthesis without fabricated figures.
  - `skills/deep_rca_capa_builder.md` — 5-Whys, Ishikawa factors, Verification Gate, and RACI/KPI CAPA plan generation.
  - `skills/report_grounding_validator.md` — Strict entity & metric anti-hallucination verification (`llm_grounded` gate).
- **Executable Python Skill**:
  - `skills/report_and_trace_skill.py` (`SKILL_META["name"] = "report_and_trace_skill"`) — Wraps `src.logic.reporting_flow.ReportingAgent` and builds the 4-stage `correlation_trace`.

## Chains
- `chains/incident-reporting-chain.md` — State consolidation -> RAG CAPA/reporting lookup -> `ReportingAgent.process_state` -> grounding check -> 4-stage `correlation_trace` assembly.

## RAG Scope
- **Config**: `rag/rag_config.json`
- **Local Collection**: `pi_reporting` (weight `0.65`), synced from `rag/knowledge/`:
  - `01_reporting_standards_handbook.json`
  - `02_capa_and_cia_rubric.json`
- **Shared Collections**: `mitre_attack`, `knowledge_docs` (weight `0.35`)
- **Top-K**: `4`

## Input / Output Contract
- **Input (`context` dict)**:
  - `state` (`IncidentState` or dict): Investigated incident containing triage, threat intel, RCA, and response actions.
  - `agent` (optional `ReportingAgent`): Pre-configured agent instance; lazily instantiated if omitted.
  - `rag_service` (optional `AgentScopedRAGService` / `RAGKnowledgeBaseTool`): Scoped RAG backend wired to `ReportingAgent.rag_kb`.
  - `mode` (`"passive"` | `"active"`), `pass_number` (`1` | `2`), `user_request` (`Optional[str]`), `delegated_agents` (`Optional[List[str]]`), `run_llm` (`bool`, default `True`), `send_email` (`bool`, default `False`).
- **Output (`dict`)**:
  - `status`: `"ok"` | `"error"`
  - `agent_id`: `"06_reporting"`
  - `skill`: `"report_and_trace_skill"`
  - `state`: Updated `IncidentState` with `state.final_report` (`IncidentReport`) and `state.workflow_telemetry["correlation_trace"]`.
  - `data`: `report_metadata`, `correlation_trace`, `mode`, `pass_number`.
  - `findings`: Report readiness, metrics, grounding, and CAPA findings.
  - `rag_citations`: Grounded citations from local & shared RAG collections.
