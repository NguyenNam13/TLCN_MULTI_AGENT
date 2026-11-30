# Chain: Containment & Response Chain (`05_response`)

## Execution Flow
1. **False Positive Short-Circuit**: If `state.status == CLOSED_FALSE_POSITIVE` or `triage_result.is_incident == False`, emit zero actions and transition cleanly.
2. **Scenario Classification & Candidate Generation**: Extract hosts, IPs, PIDs, users, and Wazuh agent IDs; build deterministic NIST SP 800-61 candidates.
3. **Scoped RAG Query**: Retrieve local NIST/safety rules (`pi_response`) and shared `wazuh_rules` / `mitre_attack` guidance.
4. **Pass-2 Feedback & Guardrail Enforcement**: Merge `user_request` into `state.analyst_feedback`, run `ResponseAgent.process_state`, enforce protected process & HITL invariants (`is_approved = None`).
5. **Handoff**: Pass updated `state.recommended_actions` and `hitl_pending_count` to `06_reporting` and HITL approval queue.
