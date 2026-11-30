"""RAG fallback guidance templates and playbook instruction prefix tags."""

from __future__ import annotations

from typing import Sequence, Tuple

FALLBACK_RAG_GUIDANCE_TEMPLATE = (
    "Tuân thủ quy trình kiểm soát và xử lý sự cố theo NIST SP 800-61."
)

DEFAULT_FALLBACK_RAG_GUIDANCE = f"[NIST/MITRE RAG Guidance] {FALLBACK_RAG_GUIDANCE_TEMPLATE}"

GUIDANCE_PREFIX_TAGS = {
    "rag": "[NIST/MITRE RAG Guidance]",
    "playbook": "[NIST SP 800-61 Playbook]",
    "hitl": "[HITL Policy Note]",
}

LEGACY_GUIDANCE_TAGS: Tuple[str, ...] = (
    "[NIST/MITRE RAG Guidance]",
    "[NIST/MITRE RAG Strategy]",
    "[RAG Strategy]",
)


def format_fallback_rag_guidance(
    remediations: Sequence[str] = (),
    mitigations: Sequence[str] = (),
    *,
    include_tag: bool = True,
) -> str:
    """Build deterministic RAG fallback guidance text from MITRE mitigations or Wazuh remediations."""
    snippets: list[str] = []
    clean_rem = [str(item).strip() for item in remediations if item and str(item).strip()]
    clean_mit = [str(item).strip() for item in mitigations if item and str(item).strip()]
    if clean_rem:
        snippets.append(f"Wazuh Remediation: {clean_rem[0]}")
    if clean_mit:
        snippets.append(f"MITRE Mitigation: {clean_mit[0]}")

    body = " | ".join(snippets) if snippets else FALLBACK_RAG_GUIDANCE_TEMPLATE
    if not include_tag:
        return body
    return f"{GUIDANCE_PREFIX_TAGS['rag']} {body}"


def append_guidance_tag(
    current_instructions: str,
    strategy_summary: str,
    tag_key: str = "rag",
) -> str:
    """Append tagged NIST/MITRE guidance lines to action instructions without duplicating tags."""
    tag = GUIDANCE_PREFIX_TAGS.get(tag_key, GUIDANCE_PREFIX_TAGS["rag"])
    cleaned_summary = (strategy_summary or "").strip() or FALLBACK_RAG_GUIDANCE_TEMPLATE
    has_known_prefix = any(cleaned_summary.startswith(prefix) for prefix in LEGACY_GUIDANCE_TAGS)
    tagged_block = cleaned_summary if (has_known_prefix or cleaned_summary.startswith(tag)) else f"{tag} {cleaned_summary}"

    base = (current_instructions or "").strip()
    if not base:
        return tagged_block
    if tag in base or any(existing in base for existing in LEGACY_GUIDANCE_TAGS):
        return base
    return f"{base} {tagged_block}".strip()
