# Chain: Incident Reporting & Correlation Trace Chain (`06_reporting`)

## Execution Flow
1. **State Preparation**: Validate `IncidentState`; attach Pass-2 `user_request` context if operating in `active` mode.
2. **Scoped RAG Retrieval**: Query `pi_reporting` (`01_reporting_standards_handbook.json`, `02_capa_and_cia_rubric.json`) plus shared `mitre_attack` and `knowledge_docs` collections for CAPA & reporting standards.
3. **Report Compilation**: Run `ReportingAgent.process_state(state, run_llm=..., send_email=...)` to generate `IncidentReport` (metrics, CIA impact, deep RCA, verification gate, CAPA plan, grounding check).
4. **4-Stage Correlation Trace**: Invoke `src.modules.pi.correlation_trace.build_correlation_trace` (or fallback builder) to assemble `cause -> reasoning -> detection -> presentation` and persist into `state.workflow_telemetry["correlation_trace"]`.
5. **Delivery**: Return structured `report_metadata`, `correlation_trace`, `findings`, and `rag_citations` to PI Controller / Web UI.
