# 01_ingestion — Data Ingestion & Normalization Agent

## Role
Tier-1 telemetry ingestion, multi-source normalization, command deobfuscation, noise filtering, and idempotent deduplication agent. Converts raw SIEM/EDR/network logs (`RawLogInput`) into clean, structured `ParsedEvent` records stored on `IncidentState` and persisted via `FilteredLogStore`.

## Responsibilities
1. **Multi-Source Parsing**: Route raw payloads to deterministic parsers (`Wazuh`, `Sysmon`, `Zeek`, `Suricata`, `Linux Syslog/Auditd`, `Web/Apache/Nginx`, `Windows EVTX`, or generic fallback) via `IngestionAgent`.
2. **Noise Filtering (Passive Gate)**: Drop empty strings, whitespace-only payloads, empty JSON objects (`{}`), heartbeat/keepalive noise, and unstructured stubs lacking any real telemetry (`command_line`, `process_name`, `source_ip`, `dest_ip`, `user_name`, `file_hash`, meaningful `wazuh_rule_id`/`wazuh_rule_description`, or substantive `raw_payload`).
3. **Deobfuscation & Preliminary IoCs**: Decode Base64 / PowerShell obfuscation (`-enc`, `FromBase64String`, backticks, concat) into `raw_attributes["decoded_command"]` and extract preliminary IPs, domains, URLs, and hashes.
4. **Idempotent Deduplication**: Maintain `ingested_raw_keys` and 17-field event signatures so re-ingested batches never duplicate events.
5. **LLM Unstructured Fallback**: Only invoke fast-tier LLM normalization when deterministic parsing yields an unstructured generic record and a live `llm_provider` is available, wrapping untrusted text in `<raw_untrusted_log>` tags.

## Skills
- **Executable Python Skill**: `skills/parse_and_filter_skill.py` (`SKILL_META.name = "parse_and_filter_skill"`)
  - Triggers: `passive_log`, `ingestion`, `normalize`
- **Procedural Markdown Skills**:
  - `skills/multi_source_parser.md`
  - `skills/powershell_deobfuscation.md`
  - `skills/alert_deduplication.md`

## Chains
- `chains/ingestion-normalization-chain.md`

## RAG Scope
- Config: `rag/rag_config.json`
- Local collection: `pi_ingestion` (weight `0.65`)
- Allowed shared collections: `["wazuh_rules"]` (weight `0.35`)
- Knowledge files:
  - `rag/knowledge/01_log_schemas_reference.json`
  - `rag/knowledge/02_obfuscation_signatures.json`

## Input / Output Contract
- **Input (`context`)**: `state` (`IncidentState` or dict), optional `raw_logs`, `events`, `agent` (`IngestionAgent`), `llm_provider`, `rag_service`, `filtered_log_store`, `incident_id`.
- **Output (`dict`)**:
  - `status`: `"ok"` if at least one meaningful event is kept, `"dropped_empty"` if all inputs were empty/noise.
  - `agent_id`: `"01_ingestion"`
  - `skill`: `"parse_and_filter_skill"`
  - `state`: Updated `IncidentState` with filtered, deduplicated `parsed_events`.
  - `data`: `{"kept_count", "dropped_count", "dropped_reasons", "kept_events"}`
  - `findings`: List of concise ingestion/deobfuscation findings.
  - `rag_citations`: Grounded citations from `pi_ingestion` and `wazuh_rules`.
