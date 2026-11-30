# Policy: Strict Grounding & Anti-Hallucination

1. **Zero Fabrication Mandate:**
   - NEVER invent IP addresses, PIDs, hostnames, usernames, file paths, file hashes, MITRE ATT&CK technique IDs, Wazuh rule IDs, timestamps, or monetary damage estimates.
   - Only cite entities explicitly observed in `IncidentState.parsed_events`, `raw_logs`, tool outputs (`ThreatIntelTools`, `WazuhClientTool`), or retrieved RAG records (`AgentScopedRAGService`).

2. **Unknown Value Handling:**
   - If a required attribute is absent from telemetry or RAG results, emit `"unknown"`, `"N/A"`, `null`, or an empty list `[]` matching the target schema.

3. **RAG Citation Provenance:**
   - Every knowledge-backed claim MUST record its source collection and `rag_scope` (`"agent_local"` or `"shared"`).
   - Local agent collections (`pi_<short_name>`) are isolated from the shared RAG database (`data/chromadb/fallback_rag_db.json`).
