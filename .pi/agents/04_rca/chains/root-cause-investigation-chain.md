# Chain: Root Cause Investigation Chain (`04_rca`)

## Execution Flow
1. **Context Validation**: Ensure `IncidentState` has `parsed_events`; merge any Pass-2 `user_request` into `state.analyst_feedback`.
2. **RAG Knowledge Retrieval**: Query `pi_rca` local DFIR patterns and shared `mitre_attack` / `knowledge_docs` collections via `AgentScopedRAGService.query_agent_knowledge`.
3. **Lineage & Initial Access Analysis**: Run `RCAAgent.analyze_state` (if `rca_result` is missing) or `RCAAgent.correlate_with_threat_intel` (to reconcile CTI and Pass-2 analyst feedback).
4. **Structured Cause & Reasoning Extraction**:
   - **Cause**: `initial_access_vector`, `patient_zero`, `process_lineage`
   - **Reasoning**: `correlation_evidence` (timeline, scope, root cause summary) and `mitre_tactics`
5. **Handoff**: Pass updated `IncidentState` to `05_response` (containment planning) and `06_reporting` (4-stage correlation trace).
