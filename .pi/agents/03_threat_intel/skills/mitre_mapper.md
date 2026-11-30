# Skill: Behavioral & RAG MITRE ATT&CK Mapping

## Purpose
Map observed process behaviors, command patterns, and SIEM metadata to exact MITRE ATT&CK technique IDs (`Txxxx` or `Txxxx.xxx`) without hallucinating unsupported IDs.

## Mapping Precedence
1. **Explicit SIEM Metadata**: Preserve `wazuh_mitre_ids` already verified by Wazuh rules.
2. **Deterministic Behavioral Rules (13 Mordor/LogHub Patterns)**:
   - `T1003.003`: `ntdsutil` / `ntds.dit` shadow copy extraction
   - `T1003.001`: LSASS memory dumping (`mimikatz`, `dumpert`, `comsvcs.dll minidump`, Sysmon EID 10 `lsass.exe`)
   - `T1059.001`: PowerShell encoded/obfuscated execution (`-enc`, `DownloadString`, `IEX`)
   - `T1218.005` / `T1105`: `mshta.exe`, `certutil.exe -urlcache`, `bitsadmin` remote transfer
   - `T1053.005`: `schtasks` persistence
   - `T1021.002` / `T1021.006`: SMB admin shares (`C$`/`ADMIN$`) and WSMan/WinRM lateral movement
   - `T1110`: SSH/PAM/Windows 4625 brute-force authentication failures
3. **Precision-Guarded RAG Lookup**: Query `mitre_attack` (`threshold >= 0.28`) only on non-trivial events, filtering out boilerplate Windows event text.
4. **LLM Synthesis (OOD Fallback)**: Invoked only when deterministic techniques are sparse (`< 2` without explicit SIEM MITRE) and a live `llm_provider` is attached, capped at valid `Txxxx` / `Txxxx.xxx` IDs.
