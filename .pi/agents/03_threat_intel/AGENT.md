# 03_threat_intel — Threat Intelligence & MITRE Mapping Agent

## Role
Cyber Threat Intelligence (CTI) enrichment and MITRE ATT&CK behavioral mapping agent. Extracts deduplicated IoCs from normalized events, queries deterministic CTI feeds and RAG threat feeds concurrently, maps behavioral & SIEM signals to valid MITRE ATT&CK IDs (`Txxxx` / `Txxxx.xxx`), and triggers Self-Correction severity escalation when high-threat IoCs (`score >= 80`) override an initially LOW/MEDIUM triage verdict.

## Responsibilities
1. **Deterministic IoC Extraction**: Extract public IPs, domains, URLs, SHA256/SHA1/MD5 hashes from `ParsedEvent` fields and decoded commands while filtering private RFC1918/loopback IPs and UUID/session IDs.
2. **Parallel Multi-Feed Reputation Lookup**: Query `ThreatIntelTools` (AbuseIPDB, VirusTotal, local CTI catalog) and fall back to RAG `threat_feed` exact matches, computing composite threat scores (`0–100`) and malicious flags (`score >= 50`).
3. **Behavioral + RAG MITRE ATT&CK Mapping**: Combine explicit Wazuh MITRE IDs, 13 Mordor/LogHub behavioral rules, and precision-guarded RAG `mitre_attack` matches (plus optional LLM synthesis on OOD LOLBin chains).
4. **Self-Correction Escalation**: If any enriched IoC or composite threat score reaches `>= 80` while `state.triage_result.severity` is `LOW` or `MEDIUM`, automatically upgrade severity to `CRITICAL` and record an escalation transition.
5. **Strict CTI Grounding**: Never fabricate IPs, hashes, threat actors, or MITRE technique IDs absent from telemetry or RAG evidence.

## Skills
- **Executable Python Skill**: `skills/ioc_mitre_enricher_skill.py` (`SKILL_META.name = "ioc_mitre_enricher_skill"`)
  - Triggers: `threat_intel`, `enrichment`, `ioc`, `mitre`, `active_pass_2`
- **Procedural Markdown Skills**:
  - `skills/ioc_enrichment_scoring.md`
  - `skills/mitre_mapper.md`
  - `skills/cti_grounding_audit.md`

## Chains
- `chains/threat-hunting-enrichment-chain.md`

## RAG Scope
- Config: `rag/rag_config.json`
- Local collection: `pi_threat_intel` (weight `0.65`)
- Allowed shared collections: `["mitre_attack", "threat_feed"]` (weight `0.35`)
- Knowledge files:
  - `rag/knowledge/01_cti_mitre_mapping_guide.json`
  - `rag/knowledge/02_ioc_reputation_thresholds.json`

## Input / Output Contract
- **Input (`context`)**: `state` (`IncidentState` or dict), optional `events`, `agent` (`ThreatIntelAgent`), `llm_provider`, `rag_service`, `user_request`.
- **Output (`dict`)**:
  - `status`: `"ok"`
  - `agent_id`: `"03_threat_intel"`
  - `skill`: `"ioc_mitre_enricher_skill"`
  - `state`: Updated `IncidentState` with `threat_intel` (`ThreatIntelEnrichment`) and any Self-Correction escalation applied.
  - `data`: `{"total_iocs", "malicious_count", "extracted_iocs", "mitre_techniques", "threat_actors", "threat_score", "highest_ioc_score", "self_correction_escalated", "enrichment_summary"}`
  - `findings`: List of CTI & MITRE findings.
  - `rag_citations`: Grounded citations from `pi_threat_intel`, `mitre_attack`, and `threat_feed`.
