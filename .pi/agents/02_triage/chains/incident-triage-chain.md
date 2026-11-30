# Chain: Incident Triage & Error Anomaly Gate

## Trigger
Clean `ParsedEvent` stream produced by `01_ingestion` (Passive Mode) or re-evaluation during Active Mode.

## Steps
1. **Event Preparation**:
   - Coerce `IncidentState` and verify non-empty `parsed_events`.
   - Attach `llm_provider` (if available) and `rag_kb` (if supported) to `TriageAgent`.
2. **Ensemble & Tiered Triage Execution**:
   - Run `TriageAgent.triage(state)` to obtain `TriageOutput` (`is_incident`, `severity`, `confidence_score`, `attack_category`, `attack_type`).
3. **Operational & Security Error Anomaly Scan**:
   - Inspect every event for:
     - Critical/error log levels (`[error]`, `critical`, `fatal`, `exception`, `workerenv in error state`)
     - HTTP 5xx responses (`500`, `502`, `503`, `504`) and authentication failures (`4625`, `failed password`, `authentication failure`, `invalid user`)
     - High-severity Wazuh rules (`wazuh_rule_level >= 7`)
     - LOLBin execution (`certutil`, `mshta`, `regsvr32`, `bitsadmin`, `powershell -enc`, `schtasks`, `mimikatz`)
     - Prompt injection signals (`SecurityGuard`) and C2 indicators (malicious/external IPs, beacons)
4. **Correlation & Web Alert Decision**:
   - Compute `is_error_alert` and `should_correlate_and_push_web = bool(is_incident or is_error_alert)`.
   - Query `AgentScopedRAGService` (`pi_triage` + `wazuh_rules` + `knowledge_docs`) for scoring/baseline citations.
   - If `should_correlate_and_push_web` is `True`, route onward to `03_threat_intel` + `04_rca` + `05_response` + `06_reporting`; otherwise terminate cleanly as benign/FP.
