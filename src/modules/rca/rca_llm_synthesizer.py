# -*- coding: utf-8 -*-
"""RCA LLM cognitive synthesizer, RAG context builder, state analysis, and CTI correlation."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from design.modules.rca.attack_classifier_and_timeline import (
    RCA_LLM_COGNITIVE_HEADING,
    format_llm_narrative_section,
    format_rca_transition_message,
)
from src.lib.event_mitre_utils import extract_event_mitre_ids
from src.lib.llm_client import invoke_structured_llm
from src.lib.mitre_catalog import MITRE_TACTIC_ORDER
from src.lib.network_utils import is_private_ip
from src.lib.prompts import RCA_AGENT_SYSTEM_PROMPT
from src.lib.schemas import IncidentStatus, ProcessNode, RCALLMAnalysis
from src.lib.security_guard import UNTRUSTED_LOG_SECURITY_HEADER, wrap_untrusted_with_flags
from src.lib.state import IncidentState

from .attack_classifier_and_timeline import (
    analyze_rca_events,
    generate_root_cause_summary,
    infer_mitre_tactics,
)
from .process_tree_builder import LOLBINS, extract_decoded_command_maps

logger = logging.getLogger("RCAAgent")


def build_rag_context_snippet(
    state: IncidentState,
    initial_vector: str,
    process_tree: List[ProcessNode],
    *,
    rag_kb: Optional[Any] = None,
    enable_rag: bool = True,
) -> str:
    """Query up to 3 MITRE TTPs and 2 OTRF knowledge docs from RAG (capped at 650 chars)."""
    if not enable_rag or rag_kb is None:
        return ""

    parts: List[str] = []
    seen_tids: Set[str] = set()

    mitre_ids: List[str] = []
    if state.threat_intel and state.threat_intel.mitre_techniques:
        mitre_ids.extend(str(m).strip().upper() for m in state.threat_intel.mitre_techniques if str(m).strip())
    for m in extract_event_mitre_ids(state.parsed_events):
        if m not in mitre_ids:
            mitre_ids.append(m)

    try:
        if hasattr(rag_kb, "get_mitre_technique"):
            for tid in mitre_ids[:3]:
                rec = rag_kb.get_mitre_technique(tid)
                if isinstance(rec, dict):
                    t_id = str(rec.get("technique_id") or rec.get("id") or tid)
                    if t_id not in seen_tids:
                        seen_tids.add(t_id)
                        name = rec.get("name", "")
                        tactic = rec.get("tactic", "")
                        desc = str(rec.get("description", ""))[:110]
                        parts.append(f"TTP {t_id} ({name} | {tactic}): {desc}")

        query_terms = [initial_vector] + [n.process_name for n in process_tree[:4]]
        query_text = " ".join(q for q in query_terms if q and "Unknown" not in q).strip()

        if query_text and len(seen_tids) < 3 and hasattr(rag_kb, "query_mitre_technique"):
            for rec in rag_kb.query_mitre_technique(query_text, n_results=3):
                if not isinstance(rec, dict):
                    continue
                t_id = str(rec.get("technique_id") or rec.get("id") or "")
                if t_id and t_id not in seen_tids:
                    seen_tids.add(t_id)
                    name = rec.get("name", "")
                    tactic = rec.get("tactic", "")
                    desc = str(rec.get("description", ""))[:90]
                    parts.append(f"TTP {t_id} ({name} | {tactic}): {desc}")
                if len(seen_tids) >= 3:
                    break

        if query_text and hasattr(rag_kb, "query_knowledge_docs"):
            for doc in rag_kb.query_knowledge_docs(query_text, n_results=2):
                if not isinstance(doc, dict):
                    continue
                title = doc.get("title") or doc.get("doc_id") or doc.get("id") or "OTRF Doc"
                summary_txt = str(doc.get("description") or doc.get("adversary_view") or doc.get("summary") or "")[:110]
                parts.append(f"Doc [{title}]: {summary_txt}")
    except Exception as exc:
        logger.debug(f"Không thể truy vấn RAG cho RCAAgent: {exc}")

    if not parts:
        return ""

    combined = "\n".join(parts)
    if len(combined) > 650:
        combined = combined[:647].rstrip() + "..."
    return combined


def merge_llm_analysis_into_state(state: IncidentState, analysis: RCALLMAnalysis) -> str:
    """Safely merge `RCALLMAnalysis` tactics/refinements into `state.rca_result` and format narrative."""
    valid_tactics_map: Dict[str, str] = {t.lower(): t for t in MITRE_TACTIC_ORDER}

    if state.rca_result:
        merged_tactics = set(state.rca_result.mitre_tactics or [])
        for raw_tac in analysis.mitre_tactics_inferred or []:
            canon = valid_tactics_map.get(str(raw_tac).strip().lower())
            if canon:
                merged_tactics.add(canon)
        if merged_tactics:
            state.rca_result.mitre_tactics = [t for t in MITRE_TACTIC_ORDER if t in merged_tactics]

        has_feedback = bool(state.analyst_feedback and str(state.analyst_feedback).strip())

        det_vec = (state.rca_result.initial_access_vector or "").strip()
        det_vec_lower = det_vec.lower()
        is_generic_vec = (
            not det_vec
            or "unknown" in det_vec_lower
            or "insufficient" in det_vec_lower
            or det_vec
            in {
                "Spearphishing / Untrusted Execution",
                "Untrusted Local Process Execution",
                "Suspicious Script / PowerShell Execution",
                "Suspicious Binary Drop / LOLBin Execution",
            }
        )
        if analysis.refined_initial_access_vector and analysis.refined_initial_access_vector.strip():
            refined_vec = analysis.refined_initial_access_vector.strip()
            refined_low = refined_vec.lower()
            tree_names = " ".join(
                getattr(n, "process_name", "") or ""
                for n in (getattr(state.rca_result, "process_tree", None) or [])
            ).lower()
            has_office_macro_evidence = any(
                tok in tree_names
                for tok in ("winword", "excel", "powerpnt", "outlook")
            ) or any(
                any(
                    tok in f"{getattr(ev, 'process_name', '') or ''} {getattr(ev, 'parent_process', '') or ''} {getattr(ev, 'command_line', '') or ''}".lower()
                    for tok in ("winword", "excel", "powerpnt", "outlook", ".docm", ".xlsm", ".pptm", "t1566")
                )
                for ev in (state.parsed_events or [])
            )
            hallucinated_macro = (
                any(tok in refined_low for tok in ("office", "macro", "winword", "excel", "spearphishing"))
                and not has_office_macro_evidence
            )
            if (is_generic_vec or has_feedback) and not hallucinated_macro:
                state.rca_result.initial_access_vector = refined_vec

        det_type = (state.rca_result.confirmed_attack_type or "").strip()
        det_type_lower = det_type.lower()
        is_generic_type = (
            not det_type
            or "unknown" in det_type_lower
            or "insufficient" in det_type_lower
            or "unclassified" in det_type_lower
            or "host system & process anomaly" in det_type_lower
        )
        if analysis.refined_attack_type and analysis.refined_attack_type.strip():
            if is_generic_type or has_feedback:
                refined_type = analysis.refined_attack_type.strip()
                state.rca_result.confirmed_attack_type = refined_type
                state.attack_type = refined_type

    narrative_parts: List[str] = []
    if analysis.cognitive_narrative and analysis.cognitive_narrative.strip():
        narrative_parts.append(analysis.cognitive_narrative.strip())
    if analysis.defense_evasion_techniques:
        narrative_parts.append(
            f"- Kỹ thuật lẩn tránh (Defense Evasion): {', '.join(analysis.defense_evasion_techniques)}"
        )
    if analysis.child_process_purposes:
        narrative_parts.append(f"- Mục đích tiến trình con: {'; '.join(analysis.child_process_purposes)}")
    if analysis.attacker_objective and analysis.attacker_objective.strip():
        narrative_parts.append(f"- Động cơ / Mục tiêu tấn công: {analysis.attacker_objective.strip()}")
    if analysis.analyst_feedback_addressed and analysis.analyst_feedback_addressed.strip():
        narrative_parts.append(f"- Phản hồi chuyên viên SOC: {analysis.analyst_feedback_addressed.strip()}")
    if analysis.evidence_citations:
        narrative_parts.append(f"- Bằng chứng trích dẫn: {', '.join(analysis.evidence_citations)}")

    return "\n".join(narrative_parts).strip()


def generate_llm_root_cause_narrative(
    state: IncidentState,
    process_tree: List[ProcessNode],
    initial_vector: str,
    *,
    llm_provider: Any = None,
    llm_enabled: bool = True,
    system_prompt: Optional[str] = None,
    rag_kb: Optional[Any] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
    security_flags_out: Optional[List[Dict[str, str]]] = None,
) -> Optional[str]:
    """Generate reasoning-tier LLM narrative over process lineage, decoded commands, CTI, and RAG."""
    if not llm_enabled or llm_provider is None:
        return None

    security_flags: List[Dict[str, str]] = []
    try:
        pid_to_decoded, cmd_to_decoded, proc_to_decoded = extract_decoded_command_maps(state.parsed_events)
        tree_summary_lines: List[str] = []
        detected_lolbins: List[str] = []

        for node in process_tree:
            p_name_lower = node.process_name.lower()
            is_lolbin = p_name_lower in LOLBINS
            if is_lolbin and node.process_name not in detected_lolbins:
                detected_lolbins.append(node.process_name)

            origin_flag = " [PATIENT ZERO / GỐC MÃ ĐỘC]" if node.is_malicious_origin else ""
            lolbin_flag = " [LOLBIN]" if is_lolbin else ""
            parent_str = f"Parent PID: {node.parent_id}" if node.parent_id else "Parent: ROOT / UNKNOWN"

            wrapped_cmd = wrap_untrusted_with_flags(
                node.command_line,
                field_name=f"process_tree.{node.process_id}.command_line",
                max_len=800,
                enable_security_guard=enable_security_guard,
                include_notice=False,
                security_flags=security_flags,
            )

            decoded_cmd = (
                pid_to_decoded.get(node.process_id)
                or cmd_to_decoded.get(node.command_line)
                or proc_to_decoded.get(p_name_lower)
            )

            node_block = (
                f"- PID {node.process_id} ({node.process_name}){origin_flag}{lolbin_flag} | {parent_str}\n"
                f"  Command:\n{wrapped_cmd}"
            )
            if decoded_cmd:
                wrapped_decoded = wrap_untrusted_with_flags(
                    decoded_cmd,
                    field_name=f"process_tree.{node.process_id}.decoded_command",
                    max_len=800,
                    enable_security_guard=enable_security_guard,
                    include_notice=False,
                    security_flags=security_flags,
                )
                node_block += f"\n  Decoded Command:\n{wrapped_decoded}"

                if state.rca_result and state.rca_result.high_fidelity_tree:
                    for hf_node in state.rca_result.high_fidelity_tree:
                        if hf_node.process_id == node.process_id and not hf_node.deobfuscated_command:
                            hf_node.deobfuscated_command = decoded_cmd

            tree_summary_lines.append(node_block)

        tree_str = "\n".join(tree_summary_lines) if tree_summary_lines else "Không ghi nhận tiến trình trong cây."
        lolbins_str = ", ".join(detected_lolbins) if detected_lolbins else "Không phát hiện LOLBin phổ biến"

        cti_section = ""
        if state.threat_intel:
            iocs = state.threat_intel.extracted_iocs or state.threat_intel.indicators or []
            sorted_iocs = sorted(
                [i for i in iocs if i.is_malicious],
                key=lambda x: (x.reputation_score or 0),
                reverse=True,
            )[:6]
            ioc_strs = [
                f"{i.ioc_type}:{i.value} (score={i.reputation_score}, src={i.context_source or 'CTI'})"
                for i in sorted_iocs
            ]
            actors_str = ", ".join(state.threat_intel.related_threat_actors[:5]) or "Chưa ghi nhận"
            mitre_str = ", ".join(state.threat_intel.mitre_techniques[:10]) or "Chưa ghi nhận"
            cti_summary_wrapped = (
                wrap_untrusted_with_flags(
                    state.threat_intel.enrichment_summary,
                    field_name="threat_intel.enrichment_summary",
                    max_len=500,
                    enable_security_guard=enable_security_guard,
                    include_notice=False,
                    security_flags=security_flags,
                )
                if state.threat_intel.enrichment_summary
                else "N/A"
            )
            cti_section = (
                f"\n### BỐI CẢNH TÌNH BÁO MỐI ĐE DỌA (CTI):\n"
                f"- Top IoCs độc hại: {', '.join(ioc_strs) if ioc_strs else 'Không có'}\n"
                f"- Threat Actors liên quan: {actors_str}\n"
                f"- MITRE Techniques từ CTI: {mitre_str}\n"
                f"- Tóm tắt CTI:\n{cti_summary_wrapped}\n"
            )

        rag_snippet = build_rag_context_snippet(
            state,
            initial_vector,
            process_tree,
            rag_kb=rag_kb,
            enable_rag=enable_rag,
        )
        rag_section = f"\n### TRI THỨC NỀN RAG (MITRE TTP & PLAYBOOKS):\n{rag_snippet}\n" if rag_snippet else ""

        feedback_section = ""
        if state.analyst_feedback and str(state.analyst_feedback).strip():
            wrapped_feedback = wrap_untrusted_with_flags(
                state.analyst_feedback,
                field_name="analyst_feedback",
                max_len=600,
                enable_security_guard=enable_security_guard,
                include_notice=False,
                security_flags=security_flags,
            )
            feedback_section = (
                f"\n### PHẢN HỒI ĐIỀU TRA LẠI TỪ CHUYÊN VIÊN SOC (Lần thứ {state.reanalysis_count}):\n"
                f"{wrapped_feedback}\n"
                f"Yêu cầu bắt buộc: Giải đáp trực tiếp các nghi vấn/chỉ dẫn của chuyên viên trong `analyst_feedback_addressed`.\n"
            )

        if security_flags_out is not None:
            security_flags_out.extend(security_flags)

        guard_header = f"{UNTRUSTED_LOG_SECURITY_HEADER}\n\n" if enable_security_guard else ""
        prompt = (
            f"Bạn là chuyên gia điều tra số SOC Tier 3 / DFIR Investigator. Hãy phân tích chuyên sâu cây tiến trình Sysmon sau đây:\n\n"
            f"{guard_header}"
            f"### BỐI CẢNH SỰ CỐ:\n"
            f"- Mã sự cố: {state.incident_id}\n"
            f"- Phương thức xâm nhập ban đầu (Initial Access Vector): {initial_vector}\n"
            f"- Danh sách LOLBins phát hiện được: {lolbins_str}\n\n"
            f"### CÂY TIẾN TRÌNH SYSMON (PROCESS LINEAGE):\n"
            f"{tree_str}\n"
            f"{cti_section}"
            f"{rag_section}"
            f"{feedback_section}\n"
            f"### YÊU CẦU PHÂN TÍCH CHUYÊN SÂU:\n"
            f"1. Kỹ thuật lẩn tránh (Defense Evasion): Kẻ tấn công áp dụng kỹ thuật lẩn tránh nào (mã hóa câu lệnh base64, lợi dụng LOLBins hệ thống, quy trình con ngụy trang, vô hiệu hóa cơ chế phòng vệ)?\n"
            f"2. Mục đích của các tiến trình con: Vai trò và mục tiêu cụ thể của từng tiến trình trong cây (tải payload từ C2, trinh sát mạng/hệ thống, leo thang đặc quyền, duy trì quyền truy cập)?\n"
            f"3. Động cơ và bản chất cuộc tấn công: Mục đích cuối cùng của kẻ tấn công là gì (gián điệp mạng, triển khai ransomware, đánh cắp thông tin định danh, thiết lập bàn đạp lây lan)?\n\n"
            f"Hãy phản hồi bằng JSON chuẩn schema RCALLMAnalysis bám sát bằng chứng đã cung cấp.\n"
            f"Quy tắc chống bịa đặt: TUYỆT ĐỐI KHÔNG tự suy diễn 'Office Macro', 'WINWORD.EXE', 'EXCEL.EXE' hay 'Spearphishing tài liệu' nếu không xuất hiện trực tiếp trong cây tiến trình hoặc bằng chứng log."
        )

        structured_obj, used_real_llm, info = invoke_structured_llm(
            llm_provider,
            prompt=prompt,
            schema_class=RCALLMAnalysis,
            system_prompt=system_prompt or RCA_AGENT_SYSTEM_PROMPT,
            incident_state=state,
            model_tier="reasoning",
            temperature=0.15,
            agent_name="RCAAgent",
        )

        narrative: Optional[str] = None
        if isinstance(structured_obj, RCALLMAnalysis) and used_real_llm:
            narrative = merge_llm_analysis_into_state(state, structured_obj)
        elif used_real_llm and isinstance(info, str) and info.strip():
            narrative = info.strip()
        else:
            return None

        if not narrative:
            return None

        if state.rca_result:
            base_summary = state.rca_result.root_cause_summary or ""
            if RCA_LLM_COGNITIVE_HEADING in base_summary:
                base_summary = base_summary.split(RCA_LLM_COGNITIVE_HEADING)[0].rstrip()
            state.rca_result.root_cause_summary = format_llm_narrative_section(base_summary, narrative)

        return narrative
    except Exception as e:
        logger.warning(f"Lỗi khi thực thi LLM Root Cause Narrative: {e}")
        return None


def analyze_rca_state(
    state: IncidentState,
    *,
    run_llm: bool = True,
    llm_provider: Any = None,
    llm_enabled: bool = True,
    system_prompt: Optional[str] = None,
    rag_kb: Optional[Any] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
) -> Tuple[IncidentState, List[Dict[str, str]]]:
    """Execute RCA on `IncidentState`, run optional LLM synthesis, and record state transition."""
    logger.info(f"[{state.incident_id}] Thực thi phân tích RCA trên IncidentState (run_llm={run_llm})...")
    security_flags: List[Dict[str, str]] = []

    rca_output = analyze_rca_events(
        events=state.parsed_events,
        threat_intel=state.threat_intel,
        rag_kb=rag_kb,
        enable_rag=enable_rag,
    )
    state.rca_result = rca_output
    if rca_output.confirmed_attack_type:
        state.attack_type = rca_output.confirmed_attack_type

    llm_analysis: Optional[str] = None
    if run_llm and llm_enabled and llm_provider is not None:
        llm_analysis = generate_llm_root_cause_narrative(
            state=state,
            process_tree=rca_output.process_tree,
            initial_vector=rca_output.initial_access_vector,
            llm_provider=llm_provider,
            llm_enabled=llm_enabled,
            system_prompt=system_prompt,
            rag_kb=rag_kb,
            enable_rag=enable_rag,
            enable_security_guard=enable_security_guard,
            security_flags_out=security_flags,
        )

    patient_zero_name = "Unknown"
    for node in rca_output.process_tree:
        if node.is_malicious_origin:
            patient_zero_name = f"{node.process_name} (PID: {node.process_id})"
            break

    transition_metadata: Dict[str, Any] = {
        "confirmed_attack_type": rca_output.confirmed_attack_type,
        "attack_scope": rca_output.attack_scope,
        "initial_access_vector": rca_output.initial_access_vector,
        "patient_zero": patient_zero_name,
        "process_tree_depth": len(rca_output.process_tree),
        "tactics_count": len(rca_output.mitre_tactics),
        "timeline_count": len(rca_output.attack_timeline),
        "llm_executed": bool(llm_analysis is not None),
    }
    if security_flags:
        transition_metadata["security_guard_flags"] = list(security_flags)

    state.record_transition(
        node="rca",
        to_status=IncidentStatus.INVESTIGATING,
        message=format_rca_transition_message(
            process_count=len(rca_output.process_tree),
            timeline_count=len(rca_output.attack_timeline),
            has_llm_narrative=bool(llm_analysis is not None),
        ),
        metadata=transition_metadata,
    )
    return state, security_flags


def correlate_rca_with_threat_intel(
    state: IncidentState,
    *,
    run_llm: bool = True,
    llm_provider: Any = None,
    llm_enabled: bool = True,
    system_prompt: Optional[str] = None,
    rag_kb: Optional[Any] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
) -> Tuple[IncidentState, List[Dict[str, str]]]:
    """Fan-in join phase: merge CTI into RCA tactics/summary/scope and run LLM synthesis once."""
    if state.rca_result is None:
        return analyze_rca_state(
            state,
            run_llm=run_llm,
            llm_provider=llm_provider,
            llm_enabled=llm_enabled,
            system_prompt=system_prompt,
            rag_kb=rag_kb,
            enable_rag=enable_rag,
            enable_security_guard=enable_security_guard,
        )

    security_flags: List[Dict[str, str]] = []
    rca_res = state.rca_result
    patient_zero = next((n for n in rca_res.process_tree if n.is_malicious_origin), None)

    rebuilt_tactics = infer_mitre_tactics(
        state.parsed_events,
        rca_res.initial_access_vector,
        state.threat_intel,
        rag_kb=rag_kb,
        enable_rag=enable_rag,
    )
    merged_tactics_set = set(rebuilt_tactics) | {
        t for t in (rca_res.mitre_tactics or []) if t in MITRE_TACTIC_ORDER
    }
    rca_res.mitre_tactics = [t for t in MITRE_TACTIC_ORDER if t in merged_tactics_set]

    rca_res.root_cause_summary = generate_root_cause_summary(
        initial_vector=rca_res.initial_access_vector,
        patient_zero=patient_zero,
        process_tree=rca_res.process_tree,
        tactics=rca_res.mitre_tactics,
        timeline=rca_res.attack_timeline,
        threat_intel=state.threat_intel,
    )

    if state.threat_intel and rca_res.confirmed_attack_type != "Normal Administrative Activity (Benign)":
        iocs = state.threat_intel.extracted_iocs or state.threat_intel.indicators or []
        malicious_ext_ips = sorted({
            ioc.value
            for ioc in iocs
            if ioc.is_malicious
            and ioc.ioc_type.upper() == "IP"
            and ioc.value
            and not is_private_ip(ioc.value, allow_doc_test_nets=True, invalid_as_private=True)
        })
        current_scope = rca_res.attack_scope or ""
        missing_ips = [ip for ip in malicious_ext_ips if ip not in current_scope]
        if missing_ips:
            extra_scope = f"Kết nối C2 ngoại lai (CTI) {', '.join(missing_ips)}"
            rca_res.attack_scope = f"{current_scope} | {extra_scope}" if current_scope else extra_scope

    if rca_res.confirmed_attack_type:
        state.attack_type = rca_res.confirmed_attack_type

    llm_analysis: Optional[str] = None
    if run_llm and llm_enabled and llm_provider is not None:
        llm_analysis = generate_llm_root_cause_narrative(
            state=state,
            process_tree=rca_res.process_tree,
            initial_vector=rca_res.initial_access_vector,
            llm_provider=llm_provider,
            llm_enabled=llm_enabled,
            system_prompt=system_prompt,
            rag_kb=rag_kb,
            enable_rag=enable_rag,
            enable_security_guard=enable_security_guard,
            security_flags_out=security_flags,
        )

    corr_metadata: Dict[str, Any] = {
        "confirmed_attack_type": rca_res.confirmed_attack_type,
        "initial_access_vector": rca_res.initial_access_vector,
        "tactics_count": len(rca_res.mitre_tactics),
        "cti_correlated": state.threat_intel is not None,
        "llm_executed": bool(llm_analysis is not None),
    }
    if security_flags:
        corr_metadata["security_guard_flags"] = list(security_flags)

    state.record_transition(
        node="rca_correlation",
        to_status=IncidentStatus.INVESTIGATING,
        message=(
            f"Đối chiếu RCA + Threat Intel hoàn tất: "
            f"MITRE Tactics={len(rca_res.mitre_tactics)}, "
            f"Attack Type={rca_res.confirmed_attack_type}."
        ),
        metadata=corr_metadata,
    )
    return state, security_flags


__all__ = [
    "build_rag_context_snippet",
    "merge_llm_analysis_into_state",
    "generate_llm_root_cause_narrative",
    "analyze_rca_state",
    "correlate_rca_with_threat_intel",
]
