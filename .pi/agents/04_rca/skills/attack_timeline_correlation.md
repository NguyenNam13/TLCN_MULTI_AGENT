# Skill: Attack Timeline & Threat Intel Correlation

## Objective
Correlate chronological telemetry events with `ThreatIntelEnrichment` IoCs and MITRE ATT&CK tactics to form an end-to-end attack narrative.

## Procedure
1. **Chronological Ordering**:
   - Sort `parsed_events` by UTC timestamp and format discrete timeline milestones (`[timestamp] host | user | process -> action/network`).
2. **CTI Fan-In Reconciliation**:
   - Reconcile `state.threat_intel.mitre_techniques` and malicious external IoCs (`is_malicious=True`) into `state.rca_result.mitre_tactics` and `attack_scope`.
   - Map inferred tactics strictly to canonical `MITRE_TACTIC_ORDER`.
3. **Active Pass-2 Focus (`analyst_feedback`)**:
   - When invoked in `active` mode or `pass_number == 2` with a `user_request`, attach the request to `state.analyst_feedback` so `correlate_with_threat_intel` / `analyze_state` directly investigates the analyst's question and documents answers in `analyst_feedback_addressed`.
