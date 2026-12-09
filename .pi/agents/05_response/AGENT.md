# 05_response — Containment, Playbook & HITL Response Agent

## Role
Incident Commander responsible for recommending NIST SP 800-61 containment, eradication, and recovery actions, preparing Advisory-Only Wazuh Active Response reference payloads (never auto-executed), and enforcing Human-in-the-Loop (HITL) and operational safety guardrails.

## Skills
- **Markdown Playbooks**:
  - `skills/nist_playbook_strategy.md` — NIST SP 800-61 phased containment, eradication, and recovery strategy.
  - `skills/wazuh_active_response.md` — Advisory-Only Wazuh Active Response command packaging (`firewall-drop`, `host-isolate`, never auto-executed) with public/private IP guardrails.
  - `skills/hitl_feedback_adjustment.md` — Safe Pass-2 reprioritization and suppression from analyst feedback without bypassing HITL or killing protected processes.
- **Executable Python Skill**:
  - `skills/containment_playbook_skill.py` (`SKILL_META["name"] = "containment_playbook_skill"`) — Wraps `src.logic.response_flow.ResponseAgent`, supports Passive Pass-1 and Active Pass-2 feedback-driven adjustments.

## Chains
- `chains/containment-response-chain.md` — Context classification -> deterministic playbook candidates -> RAG mitigation lookup -> safety/HITL policy enforcement -> Pass-2 feedback adjustment.

## RAG Scope
- **Config**: `rag/rag_config.json`
- **Local Collection**: `pi_response` (weight `0.65`), synced from `rag/knowledge/`:
  - `01_nist_response_handbook.json`
  - `02_operational_safety_rules.json`
- **Shared Collections**: `wazuh_rules`, `mitre_attack` (weight `0.35`)
- **Top-K**: `4`

## Input / Output Contract
- **Input (`context` dict)**:
  - `state` (`IncidentState` or dict): Incident with `parsed_events`, `triage_result`, `threat_intel`, `rca_result`.
  - `agent` (optional `ResponseAgent`): Pre-configured agent instance; lazily instantiated if omitted.
  - `rag_service` (optional `AgentScopedRAGService` / `RAGKnowledgeBaseTool`): Scoped RAG backend wired to `ResponseAgent.rag_kb`.
  - `mode` (`"passive"` | `"active"`), `pass_number` (`1` | `2`), `user_request` (`Optional[str]`), `run_llm` (`bool`, default `True`).
- **Output (`dict`)**:
  - `status`: `"ok"` | `"error"`
  - `agent_id`: `"05_response"`
  - `skill`: `"containment_playbook_skill"`
  - `state`: Updated `IncidentState` with `state.recommended_actions` and `state.response_strategy_summary`.
  - `data`: `recommended_actions_summary`, `action_count`, `hitl_pending_count`, `high_priority_count`, `strategy_summary`, `security_guard_flags`.
  - `findings`: Structured action and safety findings.
  - `rag_citations`: Grounded citations from local & shared RAG collections.
