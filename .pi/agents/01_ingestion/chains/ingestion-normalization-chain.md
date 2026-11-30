# Chain: Ingestion & Normalization Pipeline

## Trigger
Passive telemetry arrival (`passive_log`) or manual log normalization request (`ingestion`, `normalize`).

## Steps
1. **Input Coercion & Pre-Filter**:
   - Accept `state`, `raw_logs`, and/or `events` from execution context.
   - Reject blank strings, empty dicts (`{}`), null payloads, and pure heartbeat/keepalive records before parser invocation, recording exact `dropped_reasons`.
2. **Deterministic Multi-Source Parsing (`IngestionAgent`)**:
   - Route each meaningful `RawLogInput` through source-specific parsers (Wazuh, Sysmon, Zeek, Suricata, Linux Syslog, Web, Windows EVTX).
   - Invoke fast-tier LLM fallback only when deterministic parsing yields an unstructured generic stub and a live `llm_provider` is configured.
3. **Deobfuscation & Preliminary IoC Extraction**:
   - Decode Base64 / PowerShell obfuscation into `raw_attributes["decoded_command"]`.
   - Populate `raw_attributes["preliminary_iocs"]` with public/private IPs, URLs, domains, and file hashes.
4. **Structured Meaningfulness Gate & Deduplication**:
   - Keep ONLY events possessing real structured data (`command_line`, `process_name`, `source_ip`, `dest_ip`, `user_name`, `file_hash`, meaningful `wazuh_rule_id`/`wazuh_rule_description`, or substantive `raw_payload`).
   - Deduplicate against `state.parsed_events` and `ingested_raw_keys`.
5. **Knowledge Grounding & Persistence**:
   - Query `AgentScopedRAGService` (`pi_ingestion` + `wazuh_rules`) for schema/obfuscation context if available.
   - Persist kept events via `FilteredLogStore` if provided.
   - If `kept_count == 0`, return `status="dropped_empty"` and halt downstream passive alerting.
