# 04_rca — Root Cause Analysis & Alert Correlation Agent

## Role
SOC Tier 3 / DFIR Root Cause Analysis Investigator responsible for reconstructing process lineage trees, correlating multi-source telemetry with Threat Intelligence (CTI), inferring the Initial Access Vector, and synthesizing evidence-grounded root cause narratives.

## Skills
- **Markdown Playbooks**:
  - `skills/process_lineage_graph.md` — Parent-child process tree reconstruction and Patient Zero identification.
  - `skills/attack_timeline_correlation.md` — Chronological timeline synthesis and CTI/MITRE ATT&CK tactic alignment.
  - `skills/initial_access_inference.md` — Initial Access Vector classification across Office macros, LOLBins, WebShells, and identity chains.
- **Executable Python Skill**:
  - `skills/alert_correlation_skill.py` (`SKILL_META["name"] = "alert_correlation_skill"`) — Wraps `src.logic.rca_flow.RCAAgent`, supports Passive Pass-1 analysis and Active Pass-2 user-focused re-correlation.

## Chains
- `chains/root-cause-investigation-chain.md` — Deterministic lineage -> CTI correlation -> Pass-2 analyst feedback refinement -> cognitive synthesis.

## RAG Scope
- **Config**: `rag/rag_config.json`
- **Local Collection**: `pi_rca` (weight `0.65`), synced from `rag/knowledge/`:
  - `01_dfir_lineage_patterns.json`
  - `02_initial_access_catalog.json`
- **Shared Collections**: `mitre_attack`, `knowledge_docs` (weight `0.35`)
- **Top-K**: `4`

## Input / Output Contract
- **Input (`context` dict)**:
  - `state` (`IncidentState` or dict): Incident containing `parsed_events`, optional `triage_result`, and optional `threat_intel`.
  - `agent` (optional `RCAAgent`): Pre-configured agent instance; lazily instantiated if omitted.
  - `rag_service` (optional `AgentScopedRAGService` / `RAGKnowledgeBaseTool`): Scoped RAG backend wired to `RCAAgent.rag_kb`.
  - `mode` (`"passive"` | `"active"`), `pass_number` (`1` | `2`), `user_request` (`Optional[str]`), `run_llm` (`bool`, default `True`).
- **Output (`dict`)**:
  - `status`: `"ok"` | `"error"`
  - `agent_id`: `"04_rca"`
  - `skill`: `"alert_correlation_skill"`
  - `state`: Updated `IncidentState` with `state.rca_result` (`RootCauseAnalysis`) populated.
  - `data`: `cause` (`initial_access_vector`, `patient_zero`, `process_lineage`) and `reasoning` (`correlation_evidence`, `mitre_tactics`).
  - `findings`: Structured evidence bullet list.
  - `rag_citations`: Grounded citations returned from local & shared RAG collections.
