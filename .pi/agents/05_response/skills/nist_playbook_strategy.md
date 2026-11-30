# Skill: NIST SP 800-61 Playbook Strategy

## Objective
Map confirmed incident scenarios (Malware/C2, Phishing/Credential Compromise, WebShell, Lateral Movement) to structured containment, eradication, and recovery actions with rollback scripts.

## Phased Playbook Rules
1. **Containment (`IncidentPhase.CONTAINMENT`)**:
   - Block verified malicious public C2 IPs (`BLOCK_IP` / `WAZUH_ACTIVE_RESPONSE` `firewall-drop`).
   - Isolate compromised endpoints (`ISOLATE_HOST` / `host-isolate`) unless excluded by critical-infrastructure feedback.
   - Never block private/RFC1918/reserved IPs as external C2 targets.
2. **Eradication (`IncidentPhase.ERADICATION`)**:
   - Terminate malicious non-protected processes (`KILL_PROCESS`) after preserving pre-response forensic snapshots.
   - Revoke or reset compromised user accounts (`REVOKE_USER` / `RESET_PASSWORD`), excluding built-in system accounts (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`).
3. **Recovery (`IncidentPhase.RECOVERY`)**:
   - Patch exploited services (`PATCH_SYSTEM`), verify integrity gates, and attach rollback commands in `ActionScriptBundle`.
