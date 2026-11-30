# -*- coding: utf-8 -*-
"""3-tier RAG remediation lookup and LLM response strategy synthesis."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from design.modules.response.action_builder import format_response_strategy_prompt
from design.modules.response.rag_strategy import format_fallback_rag_guidance
from src.lib.event_mitre_utils import extract_event_mitre_ids
from src.lib.llm_client import invoke_structured_llm
from src.lib.pipeline_utils import build_default_llm_provider
from src.lib.prompts import RESPONSE_AGENT_SYSTEM_PROMPT
from src.lib.schemas import RecommendedAction, ResponseLLMStrategy
from src.lib.security_guard import UNTRUSTED_LOG_SECURITY_HEADER, sanitize_prompt_text
from src.lib.state import IncidentState
from src.modules.response.context_classifier import extract_response_context
from src.modules.response.guardrails import (
    collect_observed_grounding_entities,
    sanitize_text_grounding,
    wrap_response_untrusted,
)

logger = logging.getLogger("ResponseAgent")

RAG_SCORE_THRESHOLD = 0.30


def resolve_default_rag_kb(rag_kb: Optional[Any] = None) -> Optional[Any]:
    """Instantiate default RAG knowledge base from `src.modules.rag` or `src.tools` if omitted."""
    if rag_kb is not None:
        return rag_kb
    try:
        from src.modules.rag import RAGKnowledgeBaseTool

        return RAGKnowledgeBaseTool()
    except Exception:
        try:
            from src.tools.rag_knowledge_base import RAGKnowledgeBaseTool as LegacyRAGKB

            return LegacyRAGKB()
        except Exception as exc:
            logger.warning(f"Không thể khởi tạo RAGKnowledgeBaseTool: {exc}")
            return None


def lookup_rag_remediation(
    rag_kb: Optional[Any],
    state: IncidentState,
    observed_entities: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Perform 3-tier RAG lookup (exact ID -> retrieve_incident_knowledge -> semantic fallback >= 0.30)."""
    mitre_ids: List[str] = []
    rule_ids: List[str] = []

    if state.threat_intel and state.threat_intel.mitre_techniques:
        for tid in state.threat_intel.mitre_techniques:
            tid_str = str(tid).strip()
            if tid_str and tid_str not in mitre_ids:
                mitre_ids.append(tid_str)

    for m_id in extract_event_mitre_ids(state.parsed_events, keys=("wazuh_mitre_ids", "mitre_ids")):
        if m_id not in mitre_ids:
            mitre_ids.append(m_id)

    for event in state.parsed_events:
        raw_attrs = event.raw_attributes or {}
        r_id = raw_attrs.get("wazuh_rule_id")
        if r_id is not None:
            r_id_str = str(r_id).strip()
            if r_id_str and r_id_str not in rule_ids:
                rule_ids.append(r_id_str)

    query_parts: List[str] = []
    if state.triage_result:
        if state.triage_result.attack_type:
            query_parts.append(str(state.triage_result.attack_type))
        if state.triage_result.summary:
            query_parts.append(str(state.triage_result.summary))
    if state.rca_result:
        if state.rca_result.confirmed_attack_type:
            query_parts.append(str(state.rca_result.confirmed_attack_type))
        if state.rca_result.initial_access_vector:
            query_parts.append(str(state.rca_result.initial_access_vector))

    query_text = " ".join(p.strip() for p in query_parts if p and p.strip())

    ttp_matches: List[Dict[str, Any]] = []
    rule_matches: List[Dict[str, Any]] = []
    mitigations: List[str] = []
    remediations: List[str] = []

    if rag_kb is None:
        return {
            "mitre_ids": mitre_ids,
            "rule_ids": rule_ids,
            "query_text": query_text,
            "ttp_matches": ttp_matches,
            "rule_matches": rule_matches,
            "mitigations": mitigations,
            "remediations": remediations,
        }

    observed = observed_entities or collect_observed_grounding_entities(state)
    has_lsass_evidence: bool = observed["has_lsass_evidence"]
    mitre_id_set = {m.upper() for m in mitre_ids}
    rule_id_set = {r.strip() for r in rule_ids}
    seen_ttp_ids: Set[str] = set()
    seen_rule_ids: Set[str] = set()

    def _passes_semantic_threshold(rec: Any) -> bool:
        if not isinstance(rec, dict):
            return False
        if "score" not in rec or rec.get("score") is None:
            return True
        try:
            return float(rec.get("score", 0.0) or 0.0) >= RAG_SCORE_THRESHOLD
        except (TypeError, ValueError):
            return True

    def _is_safe_semantic_ttp(rec: Dict[str, Any]) -> bool:
        tid = str(rec.get("technique_id") or rec.get("id") or "").strip().upper()
        if tid and tid in mitre_id_set:
            return True
        if not has_lsass_evidence:
            if tid == "T1003" or tid.startswith("T1003."):
                return False
            blob = " ".join(
                str(rec.get(k) or "") for k in ("name", "description", "detection", "mitigations")
            ).lower()
            if "lsass" in blob:
                return False
        return True

    def _is_safe_semantic_rule(rec: Dict[str, Any]) -> bool:
        rid = str(rec.get("rule_id") or rec.get("id") or "").strip()
        if rid and rid in rule_id_set:
            return True
        if not has_lsass_evidence:
            blob = " ".join(str(rec.get(k) or "") for k in ("description", "remediation")).lower()
            if "lsass" in blob:
                return False
        return True

    def _add_ttp_record(rec: Optional[Dict[str, Any]]) -> None:
        if not isinstance(rec, dict):
            return
        tid = str(rec.get("technique_id") or rec.get("id") or "").strip()
        if tid and tid in seen_ttp_ids:
            return
        if tid:
            seen_ttp_ids.add(tid)
        ttp_matches.append(rec)
        mit = str(rec.get("mitigations") or "").strip()
        if mit and mit not in mitigations:
            mitigations.append(mit)

    def _add_rule_record(rec: Optional[Dict[str, Any]]) -> None:
        if not isinstance(rec, dict):
            return
        rid = str(rec.get("rule_id") or rec.get("id") or "").strip()
        if rid and rid in seen_rule_ids:
            return
        if rid:
            seen_rule_ids.add(rid)
        rule_matches.append(rec)
        rem = str(rec.get("remediation") or "").strip()
        if rem and rem not in remediations:
            remediations.append(rem)

    query_mitre_fn = getattr(rag_kb, "query_mitre_technique", None) or getattr(rag_kb, "query_mitre", None)
    query_rule_fn = getattr(rag_kb, "query_wazuh_rule", None) or getattr(rag_kb, "query_wazuh_rules", None)

    try:
        for tid in mitre_ids:
            if hasattr(rag_kb, "get_mitre_technique"):
                exact_ttp = rag_kb.get_mitre_technique(tid)
                if exact_ttp:
                    _add_ttp_record(exact_ttp)
                    continue
            if callable(query_mitre_fn):
                for item in query_mitre_fn(tid, n_results=1):
                    if _passes_semantic_threshold(item):
                        _add_ttp_record(item)

        linked_rule_mitre_ids: List[str] = []
        for rid in rule_ids:
            if hasattr(rag_kb, "get_wazuh_rule"):
                exact_rule = rag_kb.get_wazuh_rule(rid)
                if exact_rule:
                    _add_rule_record(exact_rule)
                    for linked_tid in exact_rule.get("mitre_ids") or []:
                        lt = str(linked_tid).strip()
                        if lt and lt not in linked_rule_mitre_ids:
                            linked_rule_mitre_ids.append(lt)
                    continue
            if callable(query_rule_fn):
                for item in query_rule_fn(rid, n_results=1):
                    if _passes_semantic_threshold(item):
                        _add_rule_record(item)

        if not mitigations and linked_rule_mitre_ids and hasattr(rag_kb, "get_mitre_technique"):
            for ltid in linked_rule_mitre_ids:
                linked_ttp = rag_kb.get_mitre_technique(ltid)
                if linked_ttp and _is_safe_semantic_ttp(linked_ttp):
                    _add_ttp_record(linked_ttp)
    except Exception as exc:
        logger.debug(f"Lỗi khi tra cứu exact ID từ RAG Knowledge Base: {exc}")

    need_mitigations = not mitigations
    need_remediations = not remediations
    if need_mitigations or need_remediations:
        try:
            if hasattr(rag_kb, "retrieve_incident_knowledge"):
                rag_res = rag_kb.retrieve_incident_knowledge(
                    query_text=query_text,
                    mitre_ids=mitre_ids,
                    rule_ids=rule_ids,
                )
                if isinstance(rag_res, dict):
                    tech_items = (
                        rag_res.get("matched_techniques")
                        or rag_res.get("mitre_techniques")
                        or rag_res.get("ttp_matches")
                        or []
                    )
                    if need_mitigations:
                        for item in tech_items:
                            if _passes_semantic_threshold(item) and _is_safe_semantic_ttp(item):
                                _add_ttp_record(item)
                        if not mitigations:
                            mit_items = rag_res.get("nist_mitigations") or rag_res.get("mitigations") or []
                            for m in mit_items:
                                m_str = str(m).strip() if m else ""
                                if not m_str:
                                    continue
                                if not has_lsass_evidence and "lsass" in m_str.lower():
                                    continue
                                if m_str not in mitigations:
                                    mitigations.append(m_str)

                    rule_items = (
                        rag_res.get("matched_rules")
                        or rag_res.get("wazuh_rules")
                        or rag_res.get("rule_matches")
                        or []
                    )
                    if need_remediations:
                        for item in rule_items:
                            if _passes_semantic_threshold(item) and _is_safe_semantic_rule(item):
                                _add_rule_record(item)
                        if not remediations:
                            rem_items = rag_res.get("nist_remediations") or rag_res.get("remediations") or []
                            for r in rem_items:
                                r_str = str(r).strip() if r else ""
                                if not r_str:
                                    continue
                                if not has_lsass_evidence and "lsass" in r_str.lower():
                                    continue
                                if r_str not in remediations:
                                    remediations.append(r_str)
        except Exception as exc:
            logger.debug(f"retrieve_incident_knowledge fallback: {exc}")

    try:
        if query_text:
            if not mitigations and callable(query_mitre_fn):
                for item in query_mitre_fn(query_text, n_results=2):
                    if _passes_semantic_threshold(item) and _is_safe_semantic_ttp(item):
                        _add_ttp_record(item)
            if not remediations and callable(query_rule_fn):
                for item in query_rule_fn(query_text, n_results=2):
                    if _passes_semantic_threshold(item) and _is_safe_semantic_rule(item):
                        _add_rule_record(item)
    except Exception as exc:
        logger.debug(f"Lỗi khi truy vấn ngữ nghĩa RAG Knowledge Base: {exc}")

    return {
        "mitre_ids": mitre_ids,
        "rule_ids": rule_ids,
        "query_text": query_text,
        "ttp_matches": ttp_matches,
        "rule_matches": rule_matches,
        "mitigations": mitigations,
        "remediations": remediations,
    }


def build_strategy_prompt(
    state: IncidentState,
    rag_info: Dict[str, Any],
    proposed_actions: Optional[List[RecommendedAction]] = None,
    *,
    enable_security_guard: bool = True,
    playbooks: Optional[Any] = None,
    observed: Optional[Dict[str, Any]] = None,
) -> Tuple[str, List[Dict[str, str]], List[str], List[str]]:
    """Build the SecurityGuard-protected ResponseLLMStrategy synthesis prompt and return security flags."""
    obs = observed or collect_observed_grounding_entities(state)
    raw_remediations = [str(r).strip() for r in (rag_info.get("remediations") or []) if r and str(r).strip()]
    raw_mitigations = [str(m).strip() for m in (rag_info.get("mitigations") or []) if m and str(m).strip()]
    remediations = [sanitize_text_grounding(r, obs) for r in raw_remediations]
    mitigations = [sanitize_text_grounding(m, obs) for m in raw_mitigations]

    security_flags: List[Dict[str, str]] = []
    context = extract_response_context(state, playbooks=playbooks)
    hosts_raw = ", ".join(context.get("hosts", [])) or "N/A"
    ips_raw = ", ".join(context.get("external_ips", []) or context.get("source_ips", [])) or "N/A"
    ips_str = (
        sanitize_prompt_text(ips_raw, max_len=300)
        if enable_security_guard and ips_raw != "N/A"
        else ips_raw
    )
    procs_raw = ", ".join(context.get("processes", [])) or "N/A"
    users_raw = ", ".join(context.get("users", [])) or "N/A"

    hosts_str = wrap_response_untrusted(
        hosts_raw, "response.hosts", max_len=400, enable_security_guard=enable_security_guard, security_flags=security_flags
    )
    procs_str = wrap_response_untrusted(
        procs_raw, "response.processes", max_len=400, enable_security_guard=enable_security_guard, security_flags=security_flags
    )
    users_str = wrap_response_untrusted(
        users_raw, "response.users", max_len=400, enable_security_guard=enable_security_guard, security_flags=security_flags
    )

    triage_summary_raw = str(state.triage_result.summary) if state.triage_result and state.triage_result.summary else ""
    triage_summary_str = (
        wrap_response_untrusted(
            triage_summary_raw,
            "response.triage_summary",
            max_len=500,
            enable_security_guard=enable_security_guard,
            security_flags=security_flags,
        )
        if triage_summary_raw
        else "N/A"
    )

    attack_type = "UNKNOWN"
    if state.triage_result and state.triage_result.attack_type:
        attack_type = str(state.triage_result.attack_type)
    elif state.attack_type:
        attack_type = str(state.attack_type)
    elif state.rca_result and state.rca_result.confirmed_attack_type:
        attack_type = str(state.rca_result.confirmed_attack_type)
    if enable_security_guard and attack_type not in ("UNKNOWN", "N/A"):
        attack_type = sanitize_prompt_text(attack_type, max_len=200)

    rca_section = "Chưa có kết quả RCA chi tiết."
    if state.rca_result:
        pz_node = next((n for n in (state.rca_result.process_tree or []) if n.is_malicious_origin), None)
        pz_text = f"{pz_node.process_name} (PID {pz_node.process_id})" if pz_node else "N/A"
        rca_raw = state.rca_result.root_cause_summary or ""
        rca_wrapped = (
            wrap_response_untrusted(
                rca_raw,
                "response.rca_summary",
                max_len=600,
                enable_security_guard=enable_security_guard,
                security_flags=security_flags,
            )
            if rca_raw
            else "N/A"
        )
        rca_section = (
            f"- Initial Access Vector: {state.rca_result.initial_access_vector}\n"
            f"- Patient Zero: {pz_text}\n"
            f"- Tóm tắt RCA:\n{rca_wrapped}"
        )

    actions_for_prompt = proposed_actions if proposed_actions is not None else (state.recommended_actions or [])
    if actions_for_prompt:
        proposed_actions_str = "\n".join(
            f"- [{act.action_id}] {act.action_type.value} | target={act.target} "
            f"| priority={act.priority} | phase={act.phase.value if act.phase else 'N/A'} "
            f"| require_human_approval={act.require_human_approval}"
            for act in actions_for_prompt
        )
    else:
        proposed_actions_str = "Chưa có hành động đề xuất."

    feedback_section = ""
    if state.analyst_feedback and str(state.analyst_feedback).strip():
        wrapped_fb = wrap_response_untrusted(
            state.analyst_feedback,
            "response.analyst_feedback",
            max_len=600,
            enable_security_guard=enable_security_guard,
            security_flags=security_flags,
        )
        feedback_section = (
            f"\n\n=== PHẢN HỒI CHUYÊN VIÊN SOC (Lần thứ {state.reanalysis_count}) ===\n"
            f"{wrapped_fb}\n"
            "Lưu ý: Bắt buộc phản hồi trong `analyst_feedback_addressed` và cân nhắc "
            "`SUPPRESS_PER_FEEDBACK` hoặc `REPRIORITIZE` trong `action_adjustments` nếu hợp lý."
        )

    incident_summary = "\n".join(
        [
            f"- Mã sự cố (Incident ID): {state.incident_id}",
            f"- Loại tấn công (Attack Type): {attack_type}",
            f"- Tóm tắt Triage:\n{triage_summary_str}",
            f"- Máy trạm/Máy chủ mục tiêu (Target Hosts):\n{hosts_str}",
            f"- Địa chỉ IP tấn công/C2 (Attacker/C2 IPs): {ips_str}",
            f"- Tiến trình liên quan (Processes):\n{procs_str}",
            f"- Tài khoản ảnh hưởng (Compromised Users):\n{users_str}",
            "",
            "=== KẾT QUẢ ĐIỀU TRA RCA ===",
            rca_section,
        ]
    )

    mitre_ids = ", ".join(rag_info.get("mitre_ids", [])) or "N/A"
    rule_ids = ", ".join(rag_info.get("rule_ids", [])) or "N/A"
    mitigations_str = "; ".join(mitigations[:3]) if mitigations else "N/A"
    remediations_str = "; ".join(remediations[:3]) if remediations else "N/A"

    mitre_text = f"- Kỹ thuật MITRE ATT&CK: {mitre_ids}\n- Quy tắc cảnh báo Wazuh: {rule_ids}"
    rag_context = (
        f"- Biện pháp giảm thiểu MITRE (Mitigations): {mitigations_str}\n"
        f"- Hướng dẫn khắc phục Wazuh (Remediation): {remediations_str}"
    )
    actions_overview = f"{proposed_actions_str}{feedback_section}"
    guard_header = UNTRUSTED_LOG_SECURITY_HEADER if enable_security_guard else ""

    prompt = format_response_strategy_prompt(
        incident_summary=incident_summary,
        mitre_text=mitre_text,
        rag_context=rag_context,
        actions_overview=actions_overview,
        guard_header=guard_header,
    )
    return prompt, security_flags, remediations, mitigations


def synthesize_rag_response_strategy(
    state: IncidentState,
    *,
    rag_kb: Optional[Any] = None,
    rag_info: Optional[Dict[str, Any]] = None,
    proposed_actions: Optional[List[RecommendedAction]] = None,
    llm_provider: Optional[Any] = None,
    llm_enabled: bool = True,
    enable_security_guard: bool = True,
    system_prompt: Optional[str] = None,
    playbooks: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run the RAG augmentation + LLM strategy generation loop with grounding sanitization and fallback."""
    observed = collect_observed_grounding_entities(state)
    resolved_rag = rag_info if rag_info is not None else lookup_rag_remediation(rag_kb, state, observed)

    raw_remediations = [str(r).strip() for r in (resolved_rag.get("remediations") or []) if r and str(r).strip()]
    raw_mitigations = [str(m).strip() for m in (resolved_rag.get("mitigations") or []) if m and str(m).strip()]
    sanitized_remediations = [sanitize_text_grounding(r, observed) for r in raw_remediations]
    sanitized_mitigations = [sanitize_text_grounding(m, observed) for m in raw_mitigations]
    fallback_guidance = format_fallback_rag_guidance(sanitized_remediations, sanitized_mitigations, include_tag=True)

    def _sync_state_summary(summary_val: str) -> None:
        if hasattr(state, "response_strategy_summary"):
            state.response_strategy_summary = summary_val
        else:
            try:
                setattr(state, "response_strategy_summary", summary_val)
            except Exception:
                pass

    if not llm_enabled:
        _sync_state_summary(fallback_guidance)
        return {
            "strategy_summary": fallback_guidance,
            "llm_strategy": None,
            "security_flags": [],
            "rag_info": resolved_rag,
            "llm_provider": llm_provider,
        }

    active_provider = llm_provider if llm_provider is not None else build_default_llm_provider()
    if active_provider is None:
        _sync_state_summary(fallback_guidance)
        return {
            "strategy_summary": fallback_guidance,
            "llm_strategy": None,
            "security_flags": [],
            "rag_info": resolved_rag,
            "llm_provider": None,
        }

    prompt, security_flags, _, _ = build_strategy_prompt(
        state=state,
        rag_info=resolved_rag,
        proposed_actions=proposed_actions,
        enable_security_guard=enable_security_guard,
        playbooks=playbooks,
        observed=observed,
    )

    strategy_obj, used_real_llm, info = invoke_structured_llm(
        active_provider,
        prompt=prompt,
        schema_class=ResponseLLMStrategy,
        system_prompt=system_prompt or RESPONSE_AGENT_SYSTEM_PROMPT,
        incident_state=state,
        model_tier="reasoning",
        temperature=0.15,
        agent_name="ResponseAgent",
    )

    llm_strategy: Optional[ResponseLLMStrategy] = None
    if isinstance(strategy_obj, ResponseLLMStrategy) and used_real_llm:
        llm_strategy = strategy_obj
        summary_candidate = (strategy_obj.strategy_summary or strategy_obj.rationale or "").strip()
        strategy_summary = (
            sanitize_text_grounding(summary_candidate, observed) if summary_candidate else fallback_guidance
        )
    elif used_real_llm and isinstance(info, str) and info.strip():
        strategy_summary = sanitize_text_grounding(info.strip(), observed)
    else:
        strategy_summary = fallback_guidance

    _sync_state_summary(strategy_summary)
    return {
        "strategy_summary": strategy_summary,
        "llm_strategy": llm_strategy,
        "security_flags": security_flags,
        "rag_info": resolved_rag,
        "llm_provider": active_provider,
    }


__all__ = [
    "RAG_SCORE_THRESHOLD",
    "build_strategy_prompt",
    "lookup_rag_remediation",
    "resolve_default_rag_kb",
    "synthesize_rag_response_strategy",
]
