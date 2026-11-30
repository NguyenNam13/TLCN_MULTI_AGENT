# Skill: Multi-Model Ensemble Consensus

## Purpose
Combine heterogeneous detection perspectives into a single deterministic `TriageOutput` verdict with calibrated confidence and severity.

## Ensemble Weights (Default)
- **Model A — Heuristic & Mordor/OTRF Evaluator (`0.30`)**: Scores 7 signature groups, Wazuh rule levels, SSH/Apache error patterns, and trained dataset profiles (`trained_log_profiles.json`).
- **Model B — LLM CoT & SecurityGuard (`0.40`)**: Evaluates semantic intent, parent-child context, OOD LOLBins, and prompt injection short-circuits. Abstains safely (`abstain=True`) when LLM is disabled or fast-path applies.
- **Model C — MITRE & IoC Classifier (`0.30`)**: Maps behavioral MITRE tactics/techniques and checks preliminary/external IoC threat indicators.

## Consensus Rules
1. When `enable_tiered_routing=True` and `is_eligible_for_fast_triage(events)` holds (and no `SecurityGuard` hit occurs), bypass Model B LLM to achieve zero-token deterministic triage (`tier="fast_heuristic"`).
2. If `SecurityGuard` detects prompt injection in any event field, short-circuit Model B immediately with `provider_used="security_guard"` and force `is_incident=True`.
3. Combine non-abstaining model verdicts by weighted score, ensuring critical indicators (LOLBins, credential dumping, Wazuh >= 10, C2 IPs) cannot be diluted into False Positive.
