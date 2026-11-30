# Policy: Human-in-the-Loop (HITL) & Operational Safety

1. **Mandatory HITL Approval Gate:**
   - High-impact containment actions (`ISOLATE_HOST`, `KILL_PROCESS`, `WAZUH_ACTIVE_RESPONSE`) MUST keep `require_human_approval=True` and `is_approved=None` until reviewed by an authorized SOC Analyst / Manager.
   - No automated skill or LLM adjustment may bypass HITL approval for destructive actions.

2. **Protected OS Processes & Critical Infrastructure:**
   - NEVER recommend `KILL_PROCESS` on OS-protected processes defined in `src/lib/rbac.py:PROTECTED_PROCESSES` (`svchost.exe`, `lsass.exe`, `explorer.exe`, `csrss.exe`, `smss.exe`, `services.exe`, `wininit.exe`, `winlogon.exe`, `spoolsv.exe`, `system`).
   - Respect analyst feedback such as `"Domain Controller"` / `"không cô lập"` by suppressing `ISOLATE_HOST` on critical infrastructure and pivoting to `BLOCK_IP` or targeted monitoring.

3. **Pre-Response Evidence & Rollback:**
   - Containment playbooks generated via `ResponsePlaybooks.create_bundle()` MUST include rollback scripts and pre-response forensic snapshot commands where applicable.
