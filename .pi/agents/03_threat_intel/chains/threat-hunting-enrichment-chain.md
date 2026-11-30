# Chain: Threat Hunting & CTI Enrichment

## Trigger
Confirmed incident or error anomaly from `02_triage`, or Active Mode deep CTI/MITRE request (`threat_intel`, `enrichment`, `ioc`, `mitre`, `active_pass_2`).

## Steps
1. **Context & Agent Wiring**:
   - Coerce `IncidentState` and populate `parsed_events` if passed in `context["events"]`.
   - Instantiate `ThreatIntelAgent` lazily with `rag_kb=rag_service` and optional `llm_provider`.
2. **IoC Extraction & Parallel CTI Lookup**:
   - Extract public IPs, domains, URLs, and hashes from events and decoded commands.
   - Lookup reputation concurrently via `ThreatIntelTools` + RAG `threat_feed`.
3. **MITRE ATT&CK & RAG Knowledge Enrichment**:
   - Combine deterministic behavioral rules, SIEM MITRE tags, and `AgentScopedRAGService` (`pi_threat_intel` + `mitre_attack` + `threat_feed`).
4. **Self-Correction Escalation Check**:
   - If `max(highest_ioc_score, threat_score) >= 80` and `state.triage_result.severity` is `LOW` or `MEDIUM`, upgrade triage severity to `CRITICAL` and record transition.
5. **Structured Output**:
   - Return extracted IoCs, malicious count, MITRE techniques, threat score, `self_correction_escalated` flag, findings, and `rag_citations`.
