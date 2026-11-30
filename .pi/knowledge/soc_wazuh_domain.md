# Shared SOC & Wazuh SIEM Domain Knowledge

## 1. Wazuh Rule Severity Scale (0-15)
- **Level 0-4:** Informational / routine baseline authentication or audit noise.
- **Level 5-6:** Low-to-medium operational anomalies; inspect context before escalating.
- **Level 7-9:** Significant security alert (`DEFAULT_WAZUH_MIN_LEVEL = 7`); triggers investigation unless proven benign.
- **Level 10-11:** High-severity intrusion signal (brute force, suspicious LOLBin, privilege anomaly).
- **Level 12-15:** Critical security alert (active malware, C2 beacon, credential dumping, ransomware behavior).

## 2. Primary Telemetry Sources
- **Wazuh SIEM Alerts:** `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id/tactic/technique`, `agent.id/name/ip`, `data.*`.
- **Sysmon:** Event ID 1 (Process Create), 3 (Network Connect), 7 (Image Loaded), 10 (ProcessAccess), 11 (FileCreate), 13 (RegistryEvent), 22 (DNSEvent).
- **Windows Security EVTX:** 4624 (Logon), 4625 (Failed Logon), 4672 (Special Privileges), 4688 (Process Creation), 4698 (Scheduled Task).
- **Zeek:** `conn.log` (`id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `conn_state`), `http.log`, `dns.log`.

## 3. NIST SP 800-61 Response Alignment
- **Containment:** `BLOCK_IP`, `ISOLATE_HOST`, `KILL_PROCESS`, `REVOKE_USER`, `WAZUH_ACTIVE_RESPONSE`.
- **Eradication & Recovery:** `RESET_PASSWORD`, `PATCH_SYSTEM`, integrity verification gate, CAPA plan.
- **Ground-Truth Metrics:** `MTTA`, `MTTC`, `MTTR` computed strictly from `IncidentState.history` UTC milestones.
