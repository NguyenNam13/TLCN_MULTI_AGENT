# Skill: HITL & Pass-2 Feedback Adjustment

## Objective
Incorporate analyst or Pass-2 active-mode feedback (`state.analyst_feedback`) to reprioritize, customize rationale, or suppress disruptive actions while strictly preserving safety guardrails.

## Rules
1. **No-Isolate / Critical Infrastructure Protection**:
   - When feedback indicates a Domain Controller, database server, or explicit "do not isolate" / "không cô lập" directive, suppress `ISOLATE_HOST` (and host-isolate active responses) and fall back to safe `KILL_PROCESS` / `BLOCK_IP` containment.
2. **Protected Processes & System Accounts**:
   - Never generate or approve `KILL_PROCESS` targeting critical OS processes (`lsass.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `svchost.exe`, `System`, `init`, `systemd`).
   - Never revoke built-in `SYSTEM_ACCOUNTS`.
3. **Immutable HITL Requirement**:
   - Feedback may adjust `priority` (`1-5`) or suppress actions (`SUPPRESS_PER_FEEDBACK`), but must NEVER flip `require_human_approval` from `True` to `False` on `HIGH_RISK_ACTIONS` (`ISOLATE_HOST`, `BLOCK_IP`, `REVOKE_USER`, `RESET_PASSWORD`, `WAZUH_ACTIVE_RESPONSE`).
