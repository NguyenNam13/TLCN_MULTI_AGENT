# Skill: Multi-Source Log Parsing & Normalization

## Purpose
Normalize heterogeneous security telemetry into the canonical `ParsedEvent` Pydantic schema (`src/lib/schemas.py`) with zero fabricated fields.

## Supported Log Sources & Parsers
1. **Wazuh SIEM (`wazuh`)**: Extracts `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id`, `agent.name`, `agent.ip`, and decoded `data.*` fields (Sysmon/Windows/Zeek).
2. **Sysmon (`sysmon`)**: Maps Event IDs (1 Process Create, 3 Network Connection, 10 ProcessAccess, 11 FileCreate, 13 RegistryEvent, 22 DNS Query) to `process_name`, `process_path`, `command_line`, `parent_process`, `parent_command_line`, `file_hash`, and `raw_attributes`.
3. **Zeek (`zeek`)**: Parses TSV/JSON `conn.log`, `dns.log`, `http.log` into `source_ip`, `source_port`, `dest_ip`, `dest_port`, and protocol metadata.
4. **Suricata / IDS (`suricata`, `nids`, `ids`)**: Extracts signature alerts, 5-tuple network metadata, and severity.
5. **Linux Syslog / SSH / Auditd (`linux`, `syslog`, `ssh`, `auditd`)**: Extracts daemon/process, source IP, user account, and auth failure/success messages.
6. **Web Server (`web`, `apache`, `nginx`, `http`)**: Extracts client `source_ip`, HTTP request line, status codes (especially 4xx/5xx), and URI path traversal or exploit strings.
7. **Windows EVTX (`evtx`, `windows`)**: Maps Event IDs (4624, 4625, 4688, 4104, 1102, 7045) to user, host, process, and target details.

## Noise Drop Policy
Before and after parsing, reject records that carry no actionable telemetry:
- Empty/whitespace strings, `"{}"`, `"[]"`, `"null"`.
- Heartbeat/keepalive/healthcheck pings without alert rules or IoCs.
- Generic fallback outputs where `process_name` is `"generic_process"`/`"unknown"`, `user_name` is empty/`"unknown-user"`, and `command_line`, IPs, `file_hash`, and `wazuh_rule_id` are all absent or placeholder.

## Grounding Guardrails
- Leave missing fields as `None` (`null`); never invent IPs, hashes, or hostnames.
- Wrap untrusted raw text in `<raw_untrusted_log>...</raw_untrusted_log>` before any LLM fallback call.
