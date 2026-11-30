# Skill: IoC Extraction & Multi-Feed Reputation Scoring

## Purpose
Extract valid Indicators of Compromise (IPs, domains, URLs, hashes) without false-positive UUID/filename pollution, enrich them via CTI feeds and RAG `threat_feed`, and compute calibrated threat scores.

## Extraction Hygiene
- **IPs**: Extract from `source_ip`, `dest_ip`, and command/attribute text; filter private/reserved ranges via `is_private_ip`.
- **Domains & URLs**: Parse netlocs from URLs and domain regex matches while excluding Windows binary/script extensions (`.exe`, `.dll`, `.ps1`, `.bat`, `.json`, `.log`).
- **Hashes**: Extract SHA256 (64 hex) and explicit MD5 (32 hex) while ignoring UUID/GUID/session/trace/correlation IDs (`uuid=...`, `session_id=...`).

## Reputation Scoring & Self-Correction
- `reputation_score >= 50`: Marks `IoCItem.is_malicious = True`.
- Composite `threat_score` (`0–100`): `min(100, max_malicious_score + min(15, (malicious_count - 1) * 5))`.
- **Self-Correction Escalation (`>= 80`)**: When `highest_ioc_score >= 80` (or `threat_score >= 80`) and `state.triage_result.severity` is `LOW` or `MEDIUM`, escalate `state.triage_result.severity` to `CRITICAL` and record an explicit escalation transition.
