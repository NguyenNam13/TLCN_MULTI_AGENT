# Skill: CTI Grounding & Evidence Audit

## Purpose
Guarantee 100% factual grounding of every IoC, threat score, threat actor attribution, and MITRE technique emitted by `03_threat_intel`.

## Mandatory Audit Rules
1. **Zero Fabrication**: Never synthesize public IPv4 addresses, domains, file hashes, APT actor names, or VirusTotal/AbuseIPDB ratios not observed in `ParsedEvent`, deterministic CTI feeds, or retrieved RAG records.
2. **Format Validation**: Every MITRE ID must match `^T\d{4}(?:\.\d{3})?$`. Reject malformed or narrative-only IDs.
3. **Private vs. Public Boundary**: Never classify RFC1918 (`10.x`, `172.16-31.x`, `192.168.x`) or loopback (`127.0.0.1`) addresses as external C2 IoCs.
4. **Citation Traceability**: Attach `rag_citations` containing document `id`, `collection`, `rag_scope` (`agent_local` vs `shared`), and retrieval `score` for every RAG-assisted determination.
