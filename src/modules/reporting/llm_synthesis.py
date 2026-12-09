# -*- coding: utf-8 -*-
"""LLM Executive Advisory synthesis, SecurityGuard prompt isolation, and Grounding validator."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from design.modules.reporting.llm_synthesis import (
    DEFAULT_ADVISORY_HEADING,
    render_llm_reporting_prompt_sections,
    render_synthesis_advisory_md,
)
from src.lib.llm_client import invoke_structured_llm
from src.lib.network_utils import is_public_ipv4 as lib_is_public_ipv4
from src.lib.prompts import REPORTING_AGENT_SYSTEM_PROMPT
from src.lib.schemas import ActionType, ReportingLLMSynthesis
from src.lib.security_guard import (
    UNTRUSTED_LOG_SECURITY_HEADER,
    sanitize_prompt_text,
    wrap_untrusted_field as lib_wrap_untrusted_field,
)
from src.lib.state import IncidentState
from src.lib.text_utils import IPV4_RE, LSASS_RE, MITRE_CODE_RE
from src.modules.reporting.evidence_ioc_mitre import extract_mitre_mapping, extract_scope
from src.modules.reporting.metrics_impact import (
    collect_evidence_text,
    get_rca,
    get_triage,
)

logger = logging.getLogger("ReportingAgent")

CURRENCY_RE = re.compile(
    r"(?:\d[\d\.,]*\s*(?:vnđ|vnd|triệu|tỷ|usd|\$)|(?:\$|usd)\s*\d[\d\.,]*)",
    re.IGNORECASE,
)

__all__ = [
    "CURRENCY_RE",
    "build_llm_reporting_prompt",
    "collect_allowed_entities",
    "extract_synthesis_texts",
    "format_synthesis_advisory",
    "generate_llm_executive_summary",
    "is_public_ipv4",
    "is_zero_currency_token",
    "synthesize_with_llm",
    "validate_llm_grounding",
    "wrap_untrusted_field",
]


def is_public_ipv4(ip_str: str) -> bool:
    """Kiểm tra chuỗi IPv4 có phải địa chỉ công cộng (không thuộc dải private/loopback/reserved)."""
    return lib_is_public_ipv4(ip_str, allow_doc_test_nets=True)


def extract_synthesis_texts(synthesis: Any) -> List[str]:
    """Trích xuất toàn bộ đoạn văn bản từ ReportingLLMSynthesis / dict / chuỗi thô."""
    parts: List[str] = []

    def _walk(val: Any) -> None:
        if val is None:
            return
        if isinstance(val, str):
            stripped = val.strip()
            if stripped:
                parts.append(stripped)
        elif isinstance(val, dict):
            for v in val.values():
                _walk(v)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _walk(item)
        elif hasattr(val, "model_dump"):
            _walk(val.model_dump())

    _walk(synthesis)
    return parts


def collect_allowed_entities(
    state: Optional[IncidentState],
    rag_kb: Optional[Any] = None,
) -> Dict[str, Set[str]]:
    """
    Thu thập tập thực thể được phép (IPs, MITRE IDs, Hosts, PIDs) trực tiếp từ IncidentState
    và tri thức RAG gắn với sự cố nếu có.
    """
    allowed_ips: Set[str] = set()
    allowed_mitre_ids: Set[str] = set()
    allowed_hosts: Set[str] = set()
    allowed_pids: Set[str] = set()

    def _scan_ips_and_mitre(text: Optional[str]) -> None:
        if not text:
            return
        s = str(text)
        for ip in IPV4_RE.findall(s):
            allowed_ips.add(ip)
        for mid in MITRE_CODE_RE.findall(s):
            upper_mid = mid.upper()
            allowed_mitre_ids.add(upper_mid)
            if "." in upper_mid:
                allowed_mitre_ids.add(upper_mid.split(".")[0])

    def _walk_any(val: Any) -> None:
        if val is None:
            return
        if isinstance(val, str):
            _scan_ips_and_mitre(val)
        elif isinstance(val, dict):
            for v in val.values():
                _walk_any(v)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _walk_any(item)
        elif hasattr(val, "model_dump"):
            _walk_any(val.model_dump())

    if state is not None:
        for ev in state.parsed_events:
            if ev.host_name and ev.host_name.upper() not in {"UNKNOWN", "UNKNOWN-HOST", ""}:
                allowed_hosts.add(ev.host_name.strip())
            if ev.source_ip:
                _scan_ips_and_mitre(ev.source_ip)
            if ev.dest_ip:
                _scan_ips_and_mitre(ev.dest_ip)
            _scan_ips_and_mitre(ev.command_line)
            _scan_ips_and_mitre(ev.parent_command_line)
            raw_attrs = ev.raw_attributes or {}
            _walk_any(raw_attrs)
            for pid_key in ("process_id", "pid", "parent_pid", "ppid"):
                pid_val = raw_attrs.get(pid_key)
                if pid_val is not None and str(pid_val).strip():
                    allowed_pids.add(str(pid_val).strip())

        for rlog in state.raw_logs:
            _scan_ips_and_mitre(rlog.raw_payload)

        triage = get_triage(state)
        if triage is not None:
            _scan_ips_and_mitre(getattr(triage, "summary", None))
            _scan_ips_and_mitre(getattr(triage, "attack_type", None))
            _walk_any(getattr(triage, "primary_mitre_tactics", None))

        if state.threat_intel:
            for ioc in state.threat_intel.extracted_iocs or []:
                _scan_ips_and_mitre(ioc.value)
                _walk_any(ioc.details)
            for tid in state.threat_intel.mitre_techniques or []:
                _scan_ips_and_mitre(tid)
            _scan_ips_and_mitre(state.threat_intel.enrichment_summary)

        rca = get_rca(state)
        if rca is not None:
            _scan_ips_and_mitre(getattr(rca, "initial_access_vector", None))
            _scan_ips_and_mitre(getattr(rca, "root_cause_summary", None))
            _scan_ips_and_mitre(getattr(rca, "confirmed_attack_type", None))
            _walk_any(getattr(rca, "attack_timeline", None))
            _walk_any(getattr(rca, "mitre_tactics", None))
            for node in getattr(rca, "process_tree", None) or []:
                if getattr(node, "process_id", None):
                    allowed_pids.add(str(node.process_id).strip())
                if getattr(node, "parent_id", None):
                    allowed_pids.add(str(node.parent_id).strip())
                if getattr(node, "host_name", None):
                    allowed_hosts.add(str(node.host_name).strip())
                _scan_ips_and_mitre(getattr(node, "command_line", None))
            for hnode in getattr(rca, "high_fidelity_tree", None) or []:
                if getattr(hnode, "process_id", None):
                    allowed_pids.add(str(hnode.process_id).strip())
                if getattr(hnode, "parent_id", None):
                    allowed_pids.add(str(hnode.parent_id).strip())
                if getattr(hnode, "host_name", None):
                    allowed_hosts.add(str(hnode.host_name).strip())
                _scan_ips_and_mitre(getattr(hnode, "command_line", None))
                _walk_any(getattr(hnode, "mitre_techniques", None))

        for act in state.recommended_actions:
            _scan_ips_and_mitre(act.target)
            _scan_ips_and_mitre(act.description)
            _walk_any(act.parameters)
            act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
            if act_type == ActionType.ISOLATE_HOST.value and act.target:
                allowed_hosts.add(str(act.target).strip())
            elif act_type == ActionType.KILL_PROCESS.value and act.target:
                allowed_pids.add(str(act.target).strip())

        _scan_ips_and_mitre(getattr(state, "response_strategy_summary", None))
        _scan_ips_and_mitre(getattr(state, "analyst_feedback", None))
        _walk_any(getattr(state, "checkpoints", None))

        for inferred_tid in extract_mitre_mapping(state):
            _scan_ips_and_mitre(inferred_tid)

    if rag_kb is not None:
        extra_rag_ids = getattr(rag_kb, "known_mitre_ids", None)
        if extra_rag_ids:
            _walk_any(extra_rag_ids)

    return {
        "ips": allowed_ips,
        "mitre_ids": allowed_mitre_ids,
        "hosts": allowed_hosts,
        "pids": allowed_pids,
    }


def is_zero_currency_token(text: str, token: str, start_idx: int) -> bool:
    """
    Kiểm tra cụm tiền tệ khớp có biểu diễn giá trị bằng 0 rõ ràng hay không
    (vd: '0 USD', '0 VNĐ', '0 VND', '$0', '0.00 USD', '0,00 VNĐ', '0 đồng').
    """
    num_match = re.search(r"\d[\d\.,]*", token)
    if not num_match:
        return False
    digits_only = re.sub(r"[.,]", "", num_match.group(0))
    if not digits_only or any(ch != "0" for ch in digits_only):
        return False
    prefix = text[:start_idx]
    if re.search(r"[1-9]\d*\s+$", prefix):
        return False
    return True


def validate_llm_grounding(
    synthesis: Any,
    state: Optional[IncidentState],
    rag_kb: Optional[Any] = None,
) -> Tuple[bool, List[str]]:
    """
    Kiểm chứng chống bịa đặt (Grounding Validator) cho đầu ra LLM của Reporting Agent.
    Từ chối tiền tệ != 0 chưa có trong bằng chứng, IPv4 công cộng ngoài state,
    MITRE ID ngoài state/RAG, và từ khóa lsass khi thiếu bằng chứng lsass/T1003.
    """
    if synthesis is None:
        return False, ["empty_synthesis"]

    texts = extract_synthesis_texts(synthesis)
    if not texts:
        return False, ["empty_synthesis"]

    synthesis_text = "\n".join(texts)
    entities = collect_allowed_entities(state, rag_kb=rag_kb)
    allowed_ips = entities["ips"]
    allowed_mitre_ids = entities["mitre_ids"]

    state_evidence_text = collect_evidence_text(None, state)
    norm_state_evidence = re.sub(r"\s+", " ", state_evidence_text).strip().lower()

    violations: List[str] = []

    for match in CURRENCY_RE.finditer(synthesis_text):
        token = match.group(0).strip()
        if is_zero_currency_token(synthesis_text, token, match.start()):
            continue
        norm_token = re.sub(r"\s+", " ", token).lower()
        if norm_token and norm_token not in norm_state_evidence:
            violations.append(f"hallucinated_currency:{token}")

    for ip in IPV4_RE.findall(synthesis_text):
        if is_public_ipv4(ip) and ip not in allowed_ips:
            violations.append(f"hallucinated_ip:{ip}")

    for tid in MITRE_CODE_RE.findall(synthesis_text):
        norm_tid = tid.upper()
        if norm_tid not in allowed_mitre_ids:
            violations.append(f"hallucinated_mitre:{norm_tid}")

    has_lsass_evidence = (
        "lsass" in state_evidence_text
        or "T1003" in allowed_mitre_ids
        or "T1003.001" in allowed_mitre_ids
    )
    if not has_lsass_evidence and LSASS_RE.search(synthesis_text):
        violations.append("hallucinated_lsass:lsass")

    return len(violations) == 0, violations


def wrap_untrusted_field(
    text: Optional[str],
    field_name: str,
    max_len: int = 1000,
    security_flags: Optional[List[Dict[str, str]]] = None,
    include_notice: bool = False,
    *,
    enable_security_guard: bool = True,
) -> str:
    """Kiểm tra và bọc dữ liệu chưa tin cậy qua SecurityGuard nếu enable_security_guard=True."""
    if not enable_security_guard and max_len <= 0:
        raw = "" if text is None else str(text)
        stripped = raw.strip().lower()
        if not stripped or stripped in {"n/a", "na", "none", "null", "unknown", "-"}:
            return ""
        return raw
    return lib_wrap_untrusted_field(
        text,
        field_name=field_name,
        max_len=max_len,
        enable_security_guard=enable_security_guard,
        include_notice=include_notice,
        security_flags=security_flags,
        empty_placeholder="",
        treat_empty_tokens=True,
    )


def build_llm_reporting_prompt(
    state: IncidentState,
    base_summary: str,
    attack_type: str,
    severity: str,
    *,
    enable_security_guard: bool = True,
    rag_kb: Optional[Any] = None,
) -> Tuple[str, List[Dict[str, str]]]:
    """Xây dựng prompt Reporting có cô lập SecurityGuard gọn nhẹ (1 header chung + thẻ cô lập compact)."""
    security_flags: List[Dict[str, str]] = []
    hosts, users = extract_scope(state)

    raw_hosts = sorted(
        {
            ev.host_name.strip()
            for ev in state.parsed_events
            if ev.host_name
            and ev.host_name.strip().lower()
            not in {"unknown", "unknown-host", "n/a", "na", "none", "null", ""}
        }
    )
    raw_users = sorted(
        {
            ev.user_name.strip()
            for ev in state.parsed_events
            if ev.user_name
            and ev.user_name.strip().lower()
            not in {"unknown", "unknown-user", "n/a", "na", "none", "null", ""}
        }
    )

    if raw_hosts:
        raw_hosts_str = ", ".join(raw_hosts)
        hosts_display = (
            wrap_untrusted_field(
                raw_hosts_str,
                field_name="parsed_events.host_name",
                max_len=300,
                security_flags=security_flags,
                include_notice=False,
                enable_security_guard=enable_security_guard,
            )
            if enable_security_guard
            else raw_hosts_str
        )
    else:
        hosts_display = ", ".join(hosts) if hosts else "Chưa xác định"

    if raw_users:
        raw_users_str = ", ".join(raw_users)
        users_display = (
            wrap_untrusted_field(
                raw_users_str,
                field_name="parsed_events.user_name",
                max_len=300,
                security_flags=security_flags,
                include_notice=False,
                enable_security_guard=enable_security_guard,
            )
            if enable_security_guard
            else raw_users_str
        )
    else:
        users_display = ", ".join(users) if users else "Chưa xác định"

    triage = get_triage(state)
    rca = get_rca(state)

    triage_summary_block = (
        wrap_untrusted_field(
            getattr(triage, "summary", None),
            field_name="triage_result.summary",
            max_len=800,
            security_flags=security_flags,
            include_notice=False,
            enable_security_guard=enable_security_guard,
        )
        if triage is not None
        else ""
    )

    rca_vector_block = (
        wrap_untrusted_field(
            getattr(rca, "initial_access_vector", None),
            field_name="rca_result.initial_access_vector",
            max_len=500,
            security_flags=security_flags,
            include_notice=False,
            enable_security_guard=enable_security_guard,
        )
        if rca is not None
        else ""
    )
    rca_summary_block = (
        wrap_untrusted_field(
            getattr(rca, "root_cause_summary", None),
            field_name="rca_result.root_cause_summary",
            max_len=800,
            security_flags=security_flags,
            include_notice=False,
            enable_security_guard=enable_security_guard,
        )
        if rca is not None
        else ""
    )

    cmd_blocks: List[str] = []
    for idx, ev in enumerate(state.parsed_events[:10]):
        wrapped_cmd = wrap_untrusted_field(
            ev.command_line,
            field_name=f"parsed_events[{idx}].command_line",
            max_len=800,
            security_flags=security_flags,
            include_notice=False,
            enable_security_guard=enable_security_guard,
        )
        if wrapped_cmd:
            cmd_blocks.append(wrapped_cmd)

        raw_attrs = ev.raw_attributes if isinstance(ev.raw_attributes, dict) else {}
        decoded_cmd = raw_attrs.get("decoded_command") or getattr(ev, "decoded_command", None)
        if decoded_cmd:
            wrapped_decoded = wrap_untrusted_field(
                str(decoded_cmd),
                field_name=f"parsed_events[{idx}].decoded_command",
                max_len=800,
                security_flags=security_flags,
                include_notice=False,
                enable_security_guard=enable_security_guard,
            )
            if wrapped_decoded:
                cmd_blocks.append(f"[Decoded Command]\n{wrapped_decoded}")

        wrapped_parent = wrap_untrusted_field(
            ev.parent_command_line,
            field_name=f"parsed_events[{idx}].parent_command_line",
            max_len=800,
            security_flags=security_flags,
            include_notice=False,
            enable_security_guard=enable_security_guard,
        )
        if wrapped_parent:
            cmd_blocks.append(wrapped_parent)

    if rca is not None:
        for idx, node in enumerate((getattr(rca, "process_tree", None) or [])[:10]):
            wrapped_node_cmd = wrap_untrusted_field(
                getattr(node, "command_line", None),
                field_name=f"rca_result.process_tree[{idx}].command_line",
                max_len=800,
                security_flags=security_flags,
                include_notice=False,
                enable_security_guard=enable_security_guard,
            )
            if wrapped_node_cmd:
                cmd_blocks.append(wrapped_node_cmd)
            deobf_cmd = getattr(node, "deobfuscated_command", None)
            if deobf_cmd:
                wrapped_deobf = wrap_untrusted_field(
                    str(deobf_cmd),
                    field_name=f"rca_result.process_tree[{idx}].deobfuscated_command",
                    max_len=800,
                    security_flags=security_flags,
                    include_notice=False,
                    enable_security_guard=enable_security_guard,
                )
                if wrapped_deobf:
                    cmd_blocks.append(f"[Decoded Command]\n{wrapped_deobf}")

    raw_log_blocks: List[str] = []
    for idx, rlog in enumerate(state.raw_logs[:5]):
        wrapped_raw = wrap_untrusted_field(
            rlog.raw_payload,
            field_name=f"raw_logs[{idx}].raw_payload",
            max_len=800,
            security_flags=security_flags,
            include_notice=False,
            enable_security_guard=enable_security_guard,
        )
        if wrapped_raw:
            raw_log_blocks.append(wrapped_raw)

    feedback_block = wrap_untrusted_field(
        getattr(state, "analyst_feedback", None),
        field_name="analyst_feedback",
        max_len=600,
        security_flags=security_flags,
        include_notice=False,
        enable_security_guard=enable_security_guard,
    )

    safe_base_block = (
        wrap_untrusted_field(
            base_summary,
            field_name="base_summary",
            max_len=1500,
            security_flags=None,
            include_notice=False,
            enable_security_guard=True,
        )
        if enable_security_guard
        else base_summary
    )

    entities = collect_allowed_entities(state, rag_kb=rag_kb)
    allowed_ips_str = ", ".join(sorted(entities["ips"])) or "Không có"
    allowed_mitre_str = ", ".join(sorted(entities["mitre_ids"])) or "Không có"

    safe_incident_id = (
        sanitize_prompt_text(state.incident_id, max_len=128)
        if enable_security_guard
        else state.incident_id
    )
    safe_attack_type = (
        sanitize_prompt_text(attack_type, max_len=200)
        if enable_security_guard
        else attack_type
    )

    normalized_lines = [
        f"- Mã sự cố: {safe_incident_id}",
        f"- Mức độ nghiêm trọng: {severity}",
        f"- Loại tấn công: {safe_attack_type}",
        f"- Tập IP được phép trích dẫn: {allowed_ips_str}",
        f"- Tập MITRE ATT&CK được phép trích dẫn: {allowed_mitre_str}",
    ]

    untrusted_sections: List[str] = [
        f"- Máy trạm/Máy chủ bị ảnh hưởng: {hosts_display}",
        f"- Tài khoản người dùng liên quan: {users_display}",
    ]
    if safe_base_block:
        untrusted_sections.append(f"- Tóm tắt hiện trạng kỹ thuật:\n{safe_base_block}")
    if triage_summary_block:
        untrusted_sections.append(f"- Tóm tắt Triage (Untrusted Data):\n{triage_summary_block}")
    if rca_vector_block:
        untrusted_sections.append(f"- Vector xâm nhập RCA (Untrusted Data):\n{rca_vector_block}")
    if rca_summary_block:
        untrusted_sections.append(f"- Tóm tắt RCA (Untrusted Data):\n{rca_summary_block}")
    if cmd_blocks:
        untrusted_sections.append(
            "- Chuỗi dòng lệnh quan sát được (Untrusted Data):\n" + "\n".join(cmd_blocks)
        )
    if raw_log_blocks:
        untrusted_sections.append(
            "- Nhật ký thô trích lục (Untrusted Data):\n" + "\n".join(raw_log_blocks)
        )
    if feedback_block:
        untrusted_sections.append(f"- Phản hồi Chuyên viên SOC (Untrusted Data):\n{feedback_block}")

    prompt = render_llm_reporting_prompt_sections(
        normalized_lines=normalized_lines,
        untrusted_sections=untrusted_sections,
        guard_header=UNTRUSTED_LOG_SECURITY_HEADER if enable_security_guard else "",
    )
    return prompt, security_flags


def format_synthesis_advisory(
    base_summary: str,
    synthesis: ReportingLLMSynthesis,
) -> str:
    """Định dạng phần LLM Executive Advisory từ ReportingLLMSynthesis đã qua grounding."""
    advisory_parts: List[str] = []
    if synthesis.executive_advisory and synthesis.executive_advisory.strip():
        advisory_parts.append(synthesis.executive_advisory.strip())
    if synthesis.business_impact_assessment and synthesis.business_impact_assessment.strip():
        advisory_parts.append(
            f"Đánh giá tác động nghiệp vụ: {synthesis.business_impact_assessment.strip()}"
        )
    if synthesis.strategic_lessons_learned:
        lessons_lines = [
            f"- {str(item).strip()}"
            for item in synthesis.strategic_lessons_learned
            if str(item).strip()
        ]
        if lessons_lines:
            advisory_parts.append("Strategic Lessons Learned:\n" + "\n".join(lessons_lines))

    advisory_body = "\n".join(advisory_parts).strip()
    return render_synthesis_advisory_md(
        base_summary,
        advisory_body=advisory_body,
        heading=DEFAULT_ADVISORY_HEADING,
    )


def synthesize_with_llm(
    state: IncidentState,
    base_summary: str,
    attack_type: str,
    severity: str,
    *,
    llm_provider: Optional[Any] = None,
    llm_enabled: bool = True,
    enable_security_guard: bool = True,
    rag_kb: Optional[Any] = None,
    system_prompt: str = REPORTING_AGENT_SYSTEM_PROMPT,
) -> Tuple[str, Optional[ReportingLLMSynthesis], bool, List[str], List[Dict[str, str]]]:
    """
    Gọi LLM theo contract invoke_structured_llm(..., schema_class=ReportingLLMSynthesis)
    kèm SecurityGuard và Grounding Validator.
    """
    if not llm_enabled or llm_provider is None:
        return base_summary, None, False, [], []

    prompt, security_flags = build_llm_reporting_prompt(
        state=state,
        base_summary=base_summary,
        attack_type=attack_type,
        severity=severity,
        enable_security_guard=enable_security_guard,
        rag_kb=rag_kb,
    )

    synthesis_obj, used_real_llm, info = invoke_structured_llm(
        llm_provider,
        prompt,
        ReportingLLMSynthesis,
        system_prompt=system_prompt,
        incident_state=state,
        model_tier="reasoning",
        temperature=0.15,
        max_tokens=3072,
        agent_name="ReportingAgent",
    )

    provider_last = getattr(llm_provider, "last_used_provider", None)
    if not used_real_llm and provider_last in ("deterministic", "none"):
        return base_summary, None, False, [], security_flags

    if synthesis_obj is not None:
        candidate: Optional[ReportingLLMSynthesis] = None
        if isinstance(synthesis_obj, ReportingLLMSynthesis):
            candidate = synthesis_obj
        elif isinstance(synthesis_obj, dict):
            try:
                candidate = ReportingLLMSynthesis.model_validate(synthesis_obj)
            except Exception as exc:
                logger.warning(f"Không thể validate ReportingLLMSynthesis: {exc}")
                return base_summary, None, False, ["invalid_synthesis_schema"], security_flags

        if candidate is not None:
            is_grounded, violations = validate_llm_grounding(candidate, state, rag_kb=rag_kb)
            if not is_grounded:
                logger.warning(
                    f"[{state.incident_id}] Reporting LLM output rejected by Grounding Validator: {violations}"
                )
                return base_summary, None, False, violations, security_flags

            return format_synthesis_advisory(base_summary, candidate), candidate, True, [], security_flags

    if used_real_llm and isinstance(info, str) and info.strip():
        raw_text = info.strip()
        if raw_text.startswith("{"):
            try:
                parsed_dict = json.loads(raw_text)
                candidate = ReportingLLMSynthesis.model_validate(parsed_dict)
                is_grounded, violations = validate_llm_grounding(candidate, state, rag_kb=rag_kb)
                if not is_grounded:
                    logger.warning(
                        f"[{state.incident_id}] Reporting JSON output rejected by Grounding Validator: {violations}"
                    )
                    return base_summary, None, False, violations, security_flags
                return (
                    format_synthesis_advisory(base_summary, candidate),
                    candidate,
                    True,
                    [],
                    security_flags,
                )
            except Exception:
                pass

        is_grounded, violations = validate_llm_grounding(raw_text, state, rag_kb=rag_kb)
        if not is_grounded:
            logger.warning(
                f"[{state.incident_id}] Reporting raw LLM output rejected by Grounding Validator: {violations}"
            )
            return base_summary, None, False, violations, security_flags

        return (
            render_synthesis_advisory_md(
                base_summary,
                advisory_body=raw_text,
                heading=DEFAULT_ADVISORY_HEADING,
            ),
            None,
            True,
            [],
            security_flags,
        )

    return base_summary, None, False, [], security_flags


def generate_llm_executive_summary(
    state: IncidentState,
    base_summary: str,
    attack_type: str,
    severity: str,
    *,
    llm_provider: Optional[Any] = None,
    llm_enabled: bool = True,
    enable_security_guard: bool = True,
    rag_kb: Optional[Any] = None,
    system_prompt: str = REPORTING_AGENT_SYSTEM_PROMPT,
) -> str:
    """Wrapper trả về chỉ exec_summary từ synthesize_with_llm."""
    exec_summary, _, _, _, _ = synthesize_with_llm(
        state=state,
        base_summary=base_summary,
        attack_type=attack_type,
        severity=severity,
        llm_provider=llm_provider,
        llm_enabled=llm_enabled,
        enable_security_guard=enable_security_guard,
        rag_kb=rag_kb,
        system_prompt=system_prompt,
    )
    return exec_summary
