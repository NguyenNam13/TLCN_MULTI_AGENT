# Skill: Initial Access Vector Inference

## Objective
Determine the most plausible, evidence-backed `initial_access_vector` and `confirmed_attack_type` without speculative attribution.

## Heuristics
- **Phishing / Malicious Document**: `winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe` spawning `cmd.exe`, `powershell.exe`, `mshta.exe`, `wscript.exe`, or `certutil.exe`.
- **Exploit Public-Facing Application / WebShell**: `w3wp.exe`, `httpd`, `nginx`, `tomcat`, `node` spawning shell/discovery utilities (`whoami`, `net`, `curl`, `bash -c`).
- **Valid Accounts / Brute-Force / Lateral Movement**: Repeated authentication failures (`EVTX 4625`) followed by `EVTX 4624` (Type 3/10), `psexec`, `wmic`, `winrm`, or remote SMB/RDP execution.
- **LOLBin / Ingress Tool Transfer**: Direct execution of `certutil -urlcache`, `bitsadmin`, `rundll32`, `regsvr32 /i:http`, or encoded PowerShell (`-enc`).
- **Fallback**: When telemetry lacks the entry event, label explicitly as `"Unknown / Insufficient Entry Telemetry"` rather than inventing an unverified vector.
