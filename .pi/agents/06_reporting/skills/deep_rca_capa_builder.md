# Skill: Deep RCA (5-Whys / Ishikawa) & CAPA Plan Builder

## Objective
Transform `RootCauseAnalysis`, `ThreatIntelEnrichment`, and `RecommendedAction` outcomes into structured root-cause breakdowns (`DeepRCABreakdown`), pre-recovery verification gates (`VerificationGateItem`), and prioritized CAPA items (`CAPAItem`).

## Procedure
1. **True Positive Incidents**:
   - Build 3-tier RCA (`proximate_cause`, `contributing_factors`, `root_cause`), up to 5 causal `five_whys` links, and `ishikawa_factors` categorized across `Con người`, `Quy trình`, `Công nghệ`, and `Giám sát`.
   - Generate `CAPAItem` entries (`code`, `item`, `category`, `priority` P1-P3, `raci`, `timeline`, `kpi`) mapped directly to observed gaps (e.g., macro GPO hardening, LOLBin telemetry rules, WebShell upload validation).
   - Emit `VerificationGateItem` checks verifying containment execution, rollback readiness, and IoC clearance before recovery.
2. **False Positive / Benign Events**:
   - Set `DeepRCABreakdown.applicable = False` with empty `five_whys` and `ishikawa_factors`.
   - Recommend detection-tuning CAPA only if noise reduction is warranted.
