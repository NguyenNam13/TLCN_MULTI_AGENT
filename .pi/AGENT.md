# Central PI Controller — SOC Multi-Agent System (`TLCN_MULTI_AGENT`)

> **Controller:** `PIController` (`src/logic/pi_flow.py`) | **Router:** `PITaskRouter` (`src/modules/pi/task_router.py`)
> **Routing Manifest:** `.pi/routing.yaml` | **Tools Bridge:** `.pi/extensions/soc_tools_bridge.py`

---

## 1. Architecture Overview

The Process Intelligence (PI) layer wraps the 6 SOC Multi-Agent stages into modular, prompt-driven, skill-executable, RAG-isolated sub-agents under `.pi/agents/`:

| Agent ID | Short Name | Stage | Folder | Primary Python Skill | Isolated RAG Collection | Shared Collections |
|---|---|---|---|---|---|---|
| `01_ingestion` | `ingestion` | `ingestion` | `.pi/agents/01_ingestion` | `parse_and_filter_skill` | `pi_ingestion` | `wazuh_rules` |
| `02_triage` | `triage` | `triage` | `.pi/agents/02_triage` | `error_anomaly_detector_skill` | `pi_triage` | `wazuh_rules`, `knowledge_docs` |
| `03_threat_intel` | `threat_intel` | `threat_intel` | `.pi/agents/03_threat_intel` | `ioc_mitre_enricher_skill` | `pi_threat_intel` | `mitre_attack`, `threat_feed` |
| `04_rca` | `rca` | `rca` | `.pi/agents/04_rca` | `alert_correlation_skill` | `pi_rca` | `mitre_attack`, `knowledge_docs` |
| `05_response` | `response` | `response` | `.pi/agents/05_response` | `containment_playbook_skill` | `pi_response` | `wazuh_rules`, `mitre_attack` |
| `06_reporting` | `reporting` | `reporting` | `.pi/agents/06_reporting` | `report_and_trace_skill` | `pi_reporting` | `mitre_attack`, `knowledge_docs` |

Each sub-agent receives:
1. Global safety policies (`.pi/policies/strict_grounding.md`, `hitl_safety.md`, `prompt_injection_defense.md`).
2. Agent-specific `AGENT.md`, `skills/*.md`, and `chains/*.md` composed with `SECURITY_GUARDRAIL_SYSTEM_CLAUSE`.
3. Dedicated isolated RAG store at `data/chromadb/pi_agents/<agent_id>/` via `AgentScopedRAGService` (zero writes to shared `data/chromadb/fallback_rag_db.json`).
4. Executable Python skill modules (`.pi/agents/<agent_id>/skills/*.py`) invoked by `SkillExecutor`.

---

## 2. Operating Modes

### 2.1 Passive Mode (`handle_passive_log`, Pass-1 Automated Pipeline)
Triggered automatically when raw telemetry arrives (Wazuh SIEM alert, Sysmon, Zeek, EVTX, Firewall, Application error log):

```text
Receive Raw Log
  └─▶ 01_ingestion (parse_and_filter_skill.py)
        ├─ [0 meaningful logs / empty / heartbeat noise] ──▶ Return status="dropped_empty", kept_count=0, web_alert_pushed=False
        └─ [>= 1 meaningful structured logs]
              └─▶ Persist clean logs to FilteredLogStore (data/filtered_logs/<incident_id>.json) & IncidentStore
                    └─▶ 02_triage (error_anomaly_detector_skill.py)
                          ├─ [Benign / False Positive & no error alert]
                          │     └─▶ Build clean 4-stage CorrelationTrace (is_incident=False, web_alert_pushed=False) -> Save IncidentStore
                          └─ [Incident or Operational Error Anomaly Detected]
                                └─▶ 03_threat_intel (ioc_mitre_enricher_skill.py)
                                      └─▶ 04_rca (alert_correlation_skill.py)
                                            └─▶ 05_response (containment_playbook_skill.py)
                                                  └─▶ 06_reporting (report_and_trace_skill.py)
                                                        └─▶ Build 4-stage CorrelationTrace (mode="passive", pass_number=1)
                                                              └─▶ Store trace + web_alert in state.workflow_telemetry -> Save IncidentStore -> Push Web Alert
```

### 2.2 Active Mode (`handle_active_request`, Pass-2 Interactive Deep Analysis)
Triggered when an analyst submits an investigative query or follow-up instruction (`user_request`):

```text
User Request (VI / EN)
  └─▶ PITaskRouter.route_user_request(user_request, state)
        └─▶ Load persisted clean logs from FilteredLogStore / IncidentStore
              └─▶ Delegate to targeted sub-agents (Pass-2) with user_request + Scoped RAG
                    └─▶ Rebuild 4-stage CorrelationTrace (mode="active", pass_number=2, user_request, delegated_agents)
                          └─▶ Save updated IncidentState to IncidentStore -> Return structured response
```

---

## 3. Task Delegation Matrix

| Intent / Focus Area | Vietnamese Keywords | English Keywords | Delegated Sub-Agents |
|---|---|---|---|
| `full_investigation` | điều tra toàn diện, phân tích toàn bộ, truy vết tổng thể | full investigation, deep analysis, correlate all | `03_threat_intel`, `04_rca`, `05_response`, `06_reporting` |
| `threat_intel` | ioc, tình báo, mã độc, ip độc hại, hash, mitre, apt | threat intel, cti, ioc, mitre, virustotal, abuseipdb | `03_threat_intel`, `04_rca` |
| `rca` | nguyên nhân, nguồn gốc, tiến trình, cây tiến trình, dòng thời gian | root cause, rca, lineage, process tree, initial access, timeline | `04_rca`, `03_threat_intel` |
| `response` | phản ứng, ngăn chặn, cô lập, chặn ip, diệt tiến trình, hitl, playbook | response, containment, isolate, block ip, kill process, remediation | `05_response`, `04_rca` |
| `reporting` | báo cáo, tổng hợp, tóm tắt, capa, cia, sla | report, summary, executive, capa, cia, mtta, mttr | `06_reporting`, `04_rca` |
| `triage` | phân loại, mức độ, nghiêm trọng, dương tính giả, lỗi hệ thống | triage, severity, false positive, anomaly, error | `02_triage`, `04_rca` |
| `ingestion` | log thô, giải mã, base64, bóc tách, chuẩn hóa | parse, ingestion, decode, base64, normalize | `01_ingestion`, `02_triage` |

---

## 4. Mandatory 4-Stage Output Contract (`CorrelationTrace`)

Every passive incident/benign completion and every active Pass-2 analysis MUST produce a grounded 4-stage `CorrelationTrace` stored in `state.workflow_telemetry["correlation_trace"]`:

1. **`cause` (Nguyên nhân):**
   - `initial_access_vector`, `patient_zero`, `process_lineage`, `root_cause_summary`, `attack_scope`
2. **`reasoning` (Suy luận):**
   - `triage_summary`, `triage_rule_or_model`, `correlation_evidence`, `mitre_tactics`, `cti_summary`, `analyst_feedback`, `rag_citations`
3. **`detection` (Phát hiện):**
   - `is_incident`, `severity`, `confidence_score`, `attack_type`, `attack_category`, `event_count`, `iocs`, `mitre_techniques`, `wazuh_rules`, `anomaly_signals`
4. **`presentation` (Hiển thị):**
   - `executive_summary`, `status`, `recommended_actions`, `hitl_pending_count`, `web_alert_ready`, `report_id`, `operational_metrics`
