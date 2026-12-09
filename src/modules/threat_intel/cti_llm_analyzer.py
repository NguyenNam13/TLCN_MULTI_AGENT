# -*- coding: utf-8 -*-
"""Structured CTI LLM analyzer (OOD MITRE refinement, IPv4 anti-hallucination, enrichment summary)."""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from design.modules.threat_intel.cti_llm_analyzer import (
    format_cti_llm_prompt_layout,
    format_cti_transition_message,
    format_enrichment_summary,
)
from src.lib.llm_client import invoke_structured_llm, is_live_llm_provider, parse_llm_json_to_model
from src.lib.network_utils import collect_allowed_ipv4s, has_fabricated_external_ipv4
from src.lib.prompts import THREAT_INTEL_AGENT_SYSTEM_PROMPT
from src.lib.schemas import IoCItem, ParsedEvent, ThreatIntelLLMAnalysis
from src.lib.security_guard import (
    UNTRUSTED_LOG_SECURITY_HEADER,
    inspect_and_wrap_untrusted,
    sanitize_prompt_text,
)
from src.lib.state import IncidentState

logger = logging.getLogger("ThreatIntelAgent")

_STRICT_MITRE_ID_REGEX = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def build_cti_llm_prompt(
    ioc_items: List[IoCItem],
    deterministic_mitre: List[str],
    safe_behavior: str,
    rag_mitre_context: List[Dict[str, Any]],
    *,
    enable_security_guard: bool = True,
) -> str:
    """Build SecurityGuard-wrapped CTI LLM prompt reusing `design.modules.threat_intel.cti_llm_analyzer`."""
    rag_parts: List[str] = []
    for c in (rag_mitre_context or [])[:3]:
        if isinstance(c, dict) and c.get("technique_id"):
            tid_s = sanitize_prompt_text(str(c.get("technique_id")), max_len=24)
            name_s = sanitize_prompt_text(str(c.get("name", "")), max_len=80)
            tactic_s = sanitize_prompt_text(str(c.get("tactic", "")), max_len=40)
            rag_parts.append(f"{tid_s} ({name_s}" + (f" / {tactic_s}" if tactic_s else "") + ")")
    rag_hint = ", ".join(rag_parts) or "None"

    ioc_parts: List[str] = []
    for ioc in (ioc_items or [])[:6]:
        val_s = sanitize_prompt_text(str(ioc.value or ""), max_len=120)
        type_s = sanitize_prompt_text(str(ioc.ioc_type or ""), max_len=20)
        score_v = ioc.reputation_score if ioc.reputation_score is not None else 0
        actor_s = sanitize_prompt_text(str(ioc.threat_actor or ""), max_len=60) if ioc.threat_actor else ""
        entry = f"{type_s}:{val_s} (malicious={bool(ioc.is_malicious)}, score={score_v}"
        if actor_s:
            entry += f", actor={actor_s}"
        entry += ")"
        ioc_parts.append(entry)
    ioc_hint = "; ".join(ioc_parts) if ioc_parts else "None"

    det_mitre_hint = (
        ", ".join(
            sorted({str(t).strip().upper() for t in (deterministic_mitre or []) if isinstance(t, str) and t.strip()})
        )
        or "None"
    )
    header_block = UNTRUSTED_LOG_SECURITY_HEADER if enable_security_guard else "SecurityGuard: Disabled"
    layout = format_cti_llm_prompt_layout(
        header_block=header_block,
        det_mitre_hint=det_mitre_hint,
        ioc_hint=ioc_hint,
        rag_hint=rag_hint,
        safe_behavior=safe_behavior,
    )
    return (
        f"{layout}\n\n"
        "Return ONLY valid JSON matching ThreatIntelLLMAnalysis with fields:\n"
        "- mitre_techniques: list of up to 3 valid MITRE ATT&CK IDs (format Txxxx or Txxxx.xxx) grounded in evidence.\n"
        "- mitre_rationale: concise rationale explaining the mapped techniques.\n"
        "- threat_assessment_summary: concise 1-2 sentence threat assessment grounded strictly in the provided data "
        "(never invent external IPs, hashes, threat actors, or reputation scores).\n"
        "- evidence_citations: short list of observed evidence fields.\n"
    )


def analyze_cti_with_llm(
    events: List[ParsedEvent],
    ioc_items: List[IoCItem],
    deterministic_mitre: List[str],
    behavior_query: str,
    rag_mitre_context: List[Dict[str, Any]],
    *,
    llm_provider: Any = None,
    llm_enabled: bool = False,
    system_prompt: Optional[str] = None,
    enable_security_guard: bool = True,
    incident_state: Optional[IncidentState] = None,
) -> Tuple[Optional[ThreatIntelLLMAnalysis], bool, List[Dict[str, str]]]:
    """Run structured LLM CTI analysis (fast tier) with MITRE ID cap=3 and IPv4 grounding check."""
    if not llm_enabled or not is_live_llm_provider(llm_provider):
        return None, False, []
    if not (behavior_query or "").strip():
        return None, False, []

    security_flags: List[Dict[str, str]] = []
    if enable_security_guard:
        safe_behavior, is_inj, reason = inspect_and_wrap_untrusted(
            behavior_query,
            field_name="cti_behavior_query",
            max_len=600,
            include_notice=False,
        )
        if is_inj:
            security_flags.append({
                "field": "cti_behavior_query",
                "reason": reason or "prompt_injection_detected",
            })
    else:
        safe_behavior = str(behavior_query)[:600]

    prompt = build_cti_llm_prompt(
        ioc_items=ioc_items,
        deterministic_mitre=deterministic_mitre,
        safe_behavior=safe_behavior,
        rag_mitre_context=rag_mitre_context,
        enable_security_guard=enable_security_guard,
    )

    structured_obj, used_real_llm, info = invoke_structured_llm(
        llm_provider,
        prompt,
        ThreatIntelLLMAnalysis,
        system_prompt=system_prompt or THREAT_INTEL_AGENT_SYSTEM_PROMPT,
        incident_state=incident_state,
        model_tier="fast",
        temperature=0.1,
        max_tokens=600,
        agent_name="ThreatIntelAgent",
    )

    raw_analysis: Optional[ThreatIntelLLMAnalysis] = None
    if used_real_llm and isinstance(structured_obj, ThreatIntelLLMAnalysis):
        raw_analysis = structured_obj
    elif used_real_llm and isinstance(structured_obj, dict):
        try:
            raw_analysis = ThreatIntelLLMAnalysis.model_validate(structured_obj)
        except Exception:
            raw_analysis = None
    elif used_real_llm and structured_obj is None and isinstance(info, str) and info.strip():
        try:
            raw_analysis = parse_llm_json_to_model(info, ThreatIntelLLMAnalysis)
        except Exception:
            extracted_ids: List[str] = []
            for tok in re.split(r"[\s,;]+", info.strip()):
                clean_tok = tok.strip(".,;:\"'()[]{}<>").upper()
                if _STRICT_MITRE_ID_REGEX.fullmatch(clean_tok) and clean_tok not in extracted_ids:
                    extracted_ids.append(clean_tok)
            if extracted_ids:
                raw_analysis = ThreatIntelLLMAnalysis(mitre_techniques=extracted_ids)

    if raw_analysis is None:
        return None, False, security_flags

    existing_set = {
        str(t).strip().upper()
        for t in (deterministic_mitre or [])
        if isinstance(t, str) and t.strip()
    }
    validated_additions: List[str] = []
    for raw_tid in raw_analysis.mitre_techniques or []:
        if not isinstance(raw_tid, str):
            continue
        cand = raw_tid.strip().upper()
        if not _STRICT_MITRE_ID_REGEX.fullmatch(cand):
            continue
        if cand in existing_set or cand in validated_additions:
            continue
        validated_additions.append(cand)
        if len(validated_additions) >= 3:
            break

    allowed_ips = collect_allowed_ipv4s(events, ioc_items)

    summary_clean = re.sub(r"\s+", " ", str(raw_analysis.threat_assessment_summary or "")).strip()[:400]
    if summary_clean and has_fabricated_external_ipv4(summary_clean, allowed_ips, allow_doc_test_nets=True):
        logger.warning("[ThreatIntelAgent] Từ chối threat_assessment_summary do phát hiện IPv4 ngoại lai bịa đặt.")
        summary_clean = ""

    rationale_clean = re.sub(r"\s+", " ", str(raw_analysis.mitre_rationale or "")).strip()[:400]
    if rationale_clean and has_fabricated_external_ipv4(rationale_clean, allowed_ips, allow_doc_test_nets=True):
        rationale_clean = ""

    citations_clean: List[str] = []
    for cite in raw_analysis.evidence_citations or []:
        if not isinstance(cite, str):
            continue
        c_clean = re.sub(r"\s+", " ", cite).strip()[:160]
        if not c_clean or has_fabricated_external_ipv4(c_clean, allowed_ips, allow_doc_test_nets=True):
            continue
        if c_clean not in citations_clean:
            citations_clean.append(c_clean)
        if len(citations_clean) >= 6:
            break

    validated = ThreatIntelLLMAnalysis(
        mitre_techniques=validated_additions,
        mitre_rationale=rationale_clean,
        threat_assessment_summary=summary_clean,
        evidence_citations=citations_clean,
    )
    return validated, True, security_flags


def build_cti_enrichment_summary(
    *,
    is_incident_malicious: bool,
    malicious_count: int,
    total_iocs: int,
    threat_score: int,
    threat_actors: Sequence[str],
    mitre_count: int,
    llm_assessment: Optional[str] = None,
) -> str:
    """Build 3-state enrichment summary eliminating `0/0 IoC ... Nguy cơ cao` contradictions."""
    if malicious_count > 0:
        headline = (
            f"Phát hiện {malicious_count}/{total_iocs} IoC độc hại đã xác nhận. "
            f"Threat Score: {threat_score}/100 (Nguy cơ cao). "
            f"Nhóm tấn công liên quan: {', '.join(threat_actors) if threat_actors else 'Chưa xác định'}. "
            f"Ánh xạ {mitre_count} kỹ thuật MITRE ATT&CK."
        )
    elif is_incident_malicious and total_iocs > 0:
        headline = (
            f"Đã kiểm tra {total_iocs} IoC mạng bên ngoài (0 khớp blacklist công cộng; cần đối chiếu ngữ cảnh nội bộ). "
            f"Đánh giá rủi ro theo {mitre_count} kỹ thuật MITRE ATT&CK và hành vi endpoint."
        )
    elif is_incident_malicious and total_iocs == 0:
        headline = (
            f"Không có IoC mạng/hash bên ngoài (sự cố hành vi nội bộ Endpoint). "
            f"Đánh giá rủi ro theo {mitre_count} kỹ thuật MITRE ATT&CK (Không áp dụng điểm CTI IoC)."
        )
    else:
        headline = (
            f"Đã kiểm tra {total_iocs} IoC (không phát hiện dấu hiệu độc hại bên ngoài). "
            f"Threat Score: {threat_score}/100 (An toàn/Sạch). "
            f"Ánh xạ {mitre_count} kỹ thuật MITRE ATT&CK liên quan."
        )

    design_block = format_enrichment_summary(
        is_malicious=is_incident_malicious,
        malicious_count=malicious_count,
        total_iocs=total_iocs,
        threat_score=threat_score,
        threat_actors=threat_actors,
        mitre_count=mitre_count,
        llm_assessment=None,
    )
    summary = f"{headline}\n{design_block}"
    if llm_assessment and llm_assessment.strip():
        summary = f"{summary}\nNhận định CTI (LLM): {llm_assessment.strip()}"
    return summary


__all__ = [
    "build_cti_llm_prompt",
    "analyze_cti_with_llm",
    "build_cti_enrichment_summary",
    "format_cti_transition_message",
]
