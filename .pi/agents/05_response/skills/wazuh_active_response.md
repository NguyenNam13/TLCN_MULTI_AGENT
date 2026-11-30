# Skill: Wazuh Active Response Binding

## Objective
Generate safe, target-validated Wazuh Active Response actions bound to real Wazuh agent IDs observed in telemetry.

## Guardrails
- **Agent Binding**: Only emit `WAZUH_ACTIVE_RESPONSE` when a valid `agent_id` is present in `ParsedEvent.raw_attributes` or Wazuh metadata.
- **Command Selection**:
  - `firewall-drop` (with `target_ip`) for confirmed malicious public IPs.
  - `host-isolate` for compromised workstation/endpoint containment.
- **IP Validation**: Reject loopback, link-local, RFC1918, and documentation test-net (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) only when policy treats them as non-routable; always pass through `ResponseAgent.is_private_ip` / `is_private_response_ip`.
- **HITL Enforcement**: `WAZUH_ACTIVE_RESPONSE` and `ISOLATE_HOST` are high-risk actions and must always retain `require_human_approval=True` and `is_approved=None` prior to analyst sign-off.
