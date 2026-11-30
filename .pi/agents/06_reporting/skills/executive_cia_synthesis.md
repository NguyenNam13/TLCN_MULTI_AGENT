# Skill: Executive & CIA Impact Synthesis

## Objective
Compile management-ready executive summaries and CIA Triad (`Confidentiality`, `Integrity`, `Availability`) impact assessments anchored strictly in observed `IncidentState` evidence and measured timestamps.

## Rules
1. **Measured Metrics Only**:
   - Compute `MTTA`, `MTTC`, `MTTR`, and `SLA` strictly from `IncidentState.get_timing_summary()`.
   - Missing timestamps MUST render as `"N/A (Chưa đo)"` — never invent synthetic durations or SLA breaches.
2. **CIA Triad Grounding**:
   - **Confidentiality**: Elevate only on verified external C2 exfiltration, credential dumping, or unauthorized access.
   - **Integrity**: Elevate on dropped payloads, file/registry tampering, WebShell uploads, or persistence creation.
   - **Availability**: Elevate on host isolation, service crash, or ransomware/destructive activity.
   - False Positive / Benign incidents must report `"Không (None)"` across CIA dimensions and never claim financial loss.
3. **No Fabricated Figures**: Never output unmeasured monetary losses, headcount figures, or external organization names unless supplied in state/config.
4. **Detection & Advisory Only**: The platform detects incidents and proposes recommendations — never claim `"Đã giải quyết"`, `"Đã ngăn chặn"`, or `"Đã thực thi"` unless an action carries explicit external execution verification.
