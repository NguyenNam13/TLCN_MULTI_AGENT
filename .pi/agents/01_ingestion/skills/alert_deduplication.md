# Skill: Idempotent Alert & Event Deduplication

## Purpose
Prevent duplicate `RawLogInput` and `ParsedEvent` entries when logs are re-played, batched, or re-ingested across Passive and Active passes.

## Two-Layer Deduplication Keys
1. **Raw Log Content Key (`compute_raw_log_key`)**:
   - Format: `<source>:<crc32>:<byte_len>:<sha256_16>`
   - Tracked in `state.workflow_telemetry["ingested_raw_keys"]`.
   - Any raw log matching an already-seen raw key is skipped prior to parser dispatch.
2. **17-Field Event Signature (`compute_event_signature`)**:
   - Normalizes dynamic IDs (`Suricata-*-<hex>`, `LinuxSyslog-*-<hex>`, `UNKNOWN-*-<hex>`, `EVT-UNKNOWN-*`).
   - Tuple includes normalized `event_id`, UTC `timestamp`, `source_type`, `host_name`, `user_name`, `process_name`, `process_path`, `command_line`, `parent_process`, `parent_command_line`, `source_ip`, `source_port`, `dest_ip`, `dest_port`, `file_hash`, `wazuh_rule_id`, and `wazuh_rule_level`.
   - Deduped events preserve the earliest enriched copy and merge deduplicated `preliminary_iocs`.

## Quality Checks
- Ensure `state.parsed_events` never contains duplicate signatures after ingestion.
- Record `kept_count`, `dropped_count`, and `dropped_reasons` transparently so downstream stages know whether logs were dropped as noise vs. deduplicated.
