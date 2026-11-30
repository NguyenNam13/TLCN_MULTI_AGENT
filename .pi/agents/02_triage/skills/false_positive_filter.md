# Skill: False Positive & Routine Baseline Filtering

## Purpose
Prevent SOC alert fatigue by accurately recognizing routine administrative activity and harmless system telemetry while avoiding unsafe blind spots.

## Eligible Benign Patterns (Fast-Path)
1. **Wazuh Rule `60100`**: Routine Windows successful logon/activity at `level < 7` with zero suspicious IoCs, LOLBins, or prompt injection markers.
2. **Wazuh Rule `5715` (Levels 1–4)**: Normal SSHD authentication success (`session opened`, `accepted publickey`) when description does not mention `scan`, `probe`, `grabbing`, or `attack`.
3. **Routine Informational Notices**: Syslog `[notice]` entries, scheduled service accounts (`svc_backup`) from known internal subnets without privilege escalation or lateral share access (`C$`/`ADMIN$`).
4. **Benign Network Diagnostics**: Simple `ping`, `nslookup`, `ipconfig`, `hostname` commands with no external malicious IP or obfuscated payload.

## Hard Disqualifiers (Never Mark Benign)
- Presence of `decoded_command`, `encoded_payload`, `-enc`, or `DownloadString` / `IEX`.
- Any `SecurityGuard` prompt injection detection.
- Known malicious external IP, suspicious public IoC, or non-empty `file_hash` linked to malware.
- Operational `CRITICAL`/`ERROR` service failures, HTTP 5xx anomalies, or repeated auth failures (`4625`, `Failed password`).
