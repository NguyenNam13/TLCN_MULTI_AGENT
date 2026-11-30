# -*- coding: utf-8 -*-
"""
src/modules/copilot/intent_and_context.py
Copilot schemas, NLU intent classification (8 intents), action ID extraction,
incident context serialization (< 800 tokens), and budgeted RAG context retrieval.
"""

from __future__ import annotations

import json
import re
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from pydantic import BaseModel, Field

from design.modules.copilot.conversation_loop import format_rag_reference_block
from src.lib.security_guard import (
    detect_prompt_injection,
    sanitize_prompt_text,
    wrap_untrusted_log,
)
from src.lib.state import IncidentState

RAG_CONTEXT_MAX_CHARS = 700

_MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_WAZUH_RULE_RE = re.compile(r"\b(?:rule|luật)\s*#?\s*(\d{4,6})\b", re.IGNORECASE)
_RAG_TRIGGER_KEYWORDS_RE = re.compile(
    r"(?:mitre|att&ck|mitigation|remediation|giảm\s*thiểu|khắc\s*phục|"
    r"playbook|otrf|cách\s*phát\s*hiện|chặn\s*như\s*thế\s*nào)",
    re.IGNORECASE,
)


class CopilotIntent(str, Enum):
    """Danh mục Ý định (Intent) của chuyên viên SOC khi tương tác với Copilot."""

    EXPLAIN_RCA = "EXPLAIN_RCA"
    LOOKUP_IOC = "LOOKUP_IOC"
    EXECUTIVE_SUMMARY = "EXECUTIVE_SUMMARY"
    APPROVE_ACTION = "APPROVE_ACTION"
    REJECT_ACTION = "REJECT_ACTION"
    ROLLBACK_ACTION = "ROLLBACK_ACTION"
    GENERAL_QUERY = "GENERAL_QUERY"
    SECURITY_ALERT = "SECURITY_ALERT"


class CopilotResponse(BaseModel):
    """Mô hình phản hồi chuẩn từ SOCCopilotEngine."""

    intent: str = Field(..., description="Mã định danh intent nhận diện được")
    response: str = Field(..., description="Nội dung văn bản phản hồi cho chuyên viên")
    state: IncidentState = Field(..., description="Trạng thái sự cố đã được đồng bộ")
    action_taken: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Chi tiết quyết định HITL vừa thực thi nếu có",
    )
    raw_stream: Optional[Any] = Field(
        default=None,
        description="Generator stream tokens nếu gọi ở chế độ streaming",
    )
    tool_calls_executed: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Danh sách các lượt gọi công cụ OpenAI Tool Calling đã thực thi",
    )

    def __getitem__(self, item: str) -> Any:
        return getattr(self, item)

    @property
    def response_text(self) -> str:
        return self.response

    @property
    def executed_action(self) -> Optional[Dict[str, Any]]:
        return self.action_taken


def serialize_incident_context(state: IncidentState) -> str:
    """Nén thông tin IncidentState thành chuỗi súc tích chuẩn kỹ thuật (< 2800 ký tự / < 800 tokens)."""
    lines: List[str] = [
        f"=== INCIDENT CONTEXT: {state.incident_id} ===",
        f"- Status: {state.status.value}",
    ]
    if state.attack_type:
        lines.append(f"- Attack Type: {state.attack_type}")

    if state.triage_result:
        sev = (
            state.triage_result.severity.value
            if hasattr(state.triage_result.severity, "value")
            else str(state.triage_result.severity)
        )
        lines.append(f"- Severity: {sev} (Confidence: {state.triage_result.confidence_score:.2f})")
        if state.triage_result.summary:
            clean_sum = state.triage_result.summary.strip().replace("\n", " ")[:200]
            lines.append(f"- Triage Summary: {clean_sum}")

    if state.rca_result:
        lines.append(f"- Initial Access: {state.rca_result.initial_access_vector}")
        if state.rca_result.mitre_tactics:
            lines.append(f"- MITRE Tactics: {', '.join(state.rca_result.mitre_tactics[:3])}")

        malicious_nodes = [
            p for p in state.rca_result.process_tree if getattr(p, "is_malicious_origin", False)
        ]
        if malicious_nodes:
            p = malicious_nodes[0]
            is_inj, inj_reason = detect_prompt_injection(p.command_line)
            if is_inj:
                lines.append(
                    f"- ⚠️ SECURITY GUARD: Phát hiện dấu hiệu Indirect Prompt Injection trong tiến trình ({inj_reason})"
                )
            lines.append(f"- Root Process: [{p.process_id}] {p.process_name} (Cmd: {p.command_line[:80]})")
        elif state.rca_result.process_tree:
            p = state.rca_result.process_tree[0]
            is_inj, inj_reason = detect_prompt_injection(p.command_line)
            if is_inj:
                lines.append(
                    f"- ⚠️ SECURITY GUARD: Phát hiện dấu hiệu Indirect Prompt Injection trong tiến trình ({inj_reason})"
                )
            lines.append(f"- Key Process: [{p.process_id}] {p.process_name}")

        if state.rca_result.root_cause_summary:
            clean_rca = state.rca_result.root_cause_summary.strip().replace("\n", " ")[:250]
            lines.append(f"- RCA Summary: {clean_rca}")

    raw_iocs = (
        getattr(state.threat_intel, "extracted_iocs", None)
        or getattr(state.threat_intel, "indicators", None)
        if state.threat_intel
        else None
    )
    if raw_iocs:
        mal_iocs = [i for i in raw_iocs if getattr(i, "is_malicious", False)]
        target_iocs = mal_iocs if mal_iocs else raw_iocs
        ioc_strs: List[str] = []
        for ioc in target_iocs[:4]:
            ioc_type = ioc.ioc_type.value if hasattr(ioc.ioc_type, "value") else str(ioc.ioc_type)
            ioc_strs.append(f"{ioc_type}:{ioc.value}(rep:{ioc.reputation_score})")
        lines.append(f"- Top IoCs: {', '.join(ioc_strs)}")

    if state.recommended_actions:
        act_strs: List[str] = []
        for act in state.recommended_actions[:4]:
            act_id = act.action_id or "ACT-???"
            act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
            appr_str = (
                "Approved"
                if act.is_approved is True
                else ("Rejected" if act.is_approved is False else "Pending")
            )
            act_strs.append(f"[{act_id}] {act_type}->{act.target} ({appr_str})")
        lines.append(f"- Actions: {'; '.join(act_strs)}")

    if state.raw_logs:
        raw_log_parts: List[str] = []
        for r_log in state.raw_logs[:2]:
            raw_data = getattr(r_log, "raw_data", None)
            content = (
                getattr(r_log, "raw_payload", None)
                or getattr(r_log, "full_log", None)
                or (json.dumps(raw_data, ensure_ascii=False) if raw_data else "")
            )
            if content:
                is_inj, inj_reason = detect_prompt_injection(content)
                if is_inj:
                    lines.append(
                        f"- ⚠️ SECURITY GUARD: Phát hiện dấu hiệu Indirect Prompt Injection trong Raw Log ({inj_reason})"
                    )
                raw_log_parts.append(wrap_untrusted_log(content[:250]))
        if raw_log_parts:
            lines.append("- Untrusted Raw Logs (Isolated Evidence):")
            lines.extend(raw_log_parts)

    context_text = "\n".join(lines)
    if len(context_text) > 2800:
        context_text = context_text[:2750] + "\n... [Context truncated to < 800 tokens]"
    return context_text


def is_inquiry_question(msg: str) -> bool:
    """Nhận diện câu hỏi điều tra / nghi vấn trạng thái để không kích hoạt nhầm HITL."""
    m = (msg or "").strip().lower()
    if not m:
        return False
    if m.endswith("?") or m.endswith("？"):
        return True
    if re.search(
        r"(?:chưa\s+(?:được\s+)?(?:duyệt|phê\s*duyệt|approve|chấp\s*thuận|thực\s*thi)|"
        r"(?:đã|có)\s+(?:được\s+)?(?:duyệt|phê\s*duyệt|approve|thực\s*thi)\s+(?:chưa|không)|"
        r"có\s+nên\s+(?:duyệt|phê\s*duyệt|approve|từ\s*chối|reject|rollback|hoàn\s*tác|thực\s*thi)|"
        r"nên\s+hay\s+không|"
        r"trạng\s+thái\s+(?:duyệt|phê\s*duyệt|hành\s+động)|"
        r"(?:tại\s+sao|vì\s+sao|như\s+thế\s+nào|ra\s+sao|bằng\s+cách\s+nào|làm\s+sao|khi\s+nào|ở\s+đâu|bao\s+nhiêu)\b|"
        r"\b(?:là\s+gì|lệnh\s+gì|cái\s+gì|những\s+gì|gì\s+vậy|tiến\s+trình\s+nào|hành\s+động\s+nào)\b|"
        r"\b(?:giải\s+thích|mô\s+tả|cho\s+(?:tôi|mình)\s+(?:biết|xem)|quy\s+trình\s+thực\s+thi|cách\s+thực\s+thi|được\s+thực\s+thi)\b|"
        r"\b(?:what|why|how|when|where|which|explain|describe|should\s+we|can\s+we)\b)",
        m,
    ):
        return True
    return False


_is_inquiry_question = is_inquiry_question


def classify_intent(user_message: str) -> CopilotIntent:
    """Nhận diện ý định của câu lệnh từ chuyên viên SOC bằng biểu thức chính quy an toàn."""
    msg = (user_message or "").strip().lower()
    if not is_inquiry_question(msg):
        has_rollback_word = re.search(
            r"\b(rollback|roll\s*back|hoàn\s*tác|gỡ\s*cô\s*lập|bỏ\s*chặn)\b",
            msg,
        )
        has_rollback_negation = re.search(
            r"\b(không|đừng|chớ|cấm|hủy)\s+(?:được\s+)?(?:rollback|roll\s*back|hoàn\s*tác)\b",
            msg,
        )
        if has_rollback_word and not has_rollback_negation:
            return CopilotIntent.ROLLBACK_ACTION

        is_negated_or_rejection = (
            re.search(
                r"\b(từ chối|reject|bác bỏ|hủy bỏ|deny|không đồng ý|không chấp thuận)\b",
                msg,
            )
            or re.search(
                r"(?:không\s+nên|tuyệt\s+đối\s+không|không\s+được|không\s+cho\s+phép|cấm|đừng|chớ|ngăn\s+chặn|hạn\s+chế|không)\s+"
                r"(?:được\s+|phép\s+)?(?:duyệt|phê\s*duyệt|approve|chấp\s*thuận|đồng\s*ý|accept|thực\s*thi)",
                msg,
            )
        )
        if is_negated_or_rejection:
            return CopilotIntent.REJECT_ACTION

        has_approval_word = (
            re.search(
                r"\b(?:duyệt|phê\s*duyệt|approve|chấp\s*thuận|đồng\s*ý|accept|"
                r"thực\s+thi\s+(?:các\s+)?(?:hành\s+động|action|ngay|tất\s+cả|toàn\s+bộ|kế\s+hoạch|phản\s+ứng|lệnh\s+can\s+thiệp|ACT-[A-Za-z0-9]+))\b",
                msg,
            )
            or re.search(
                r"^(?:hãy\s+|vui\s+lòng\s+)?thực\s+thi(?:\s+(?:ngay|luôn|đi))?\s*$",
                msg,
            )
        )
        has_negation_word = re.search(
            r"\b(không|cấm|đừng|chớ|chưa|hủy|từ chối|bác bỏ)\b",
            msg,
        )
        if has_approval_word and not has_negation_word:
            return CopilotIntent.APPROVE_ACTION

    if re.search(
        r"\b(rca|nguyên nhân|root cause|tiến trình|process tree|cây tiến trình|lineage|chuỗi tấn công|tại sao|nguồn gốc|initial access|timeline)\b",
        msg,
    ):
        return CopilotIntent.EXPLAIN_RCA

    if re.search(
        r"\b(ioc|ip|domain|hash|sha256|md5|virustotal|abuseipdb|reputation|chỉ số|độc hại)\b",
        msg,
    ):
        return CopilotIntent.LOOKUP_IOC

    if re.search(
        r"\b(tóm tắt|summary|tổng quan|executive|báo cáo|tình hình|overview)\b",
        msg,
    ):
        return CopilotIntent.EXECUTIVE_SUMMARY

    return CopilotIntent.GENERAL_QUERY


def extract_action_id(message: str) -> Optional[str]:
    """Trích xuất mã Action ID dạng ACT-XXX hoặc số thứ tự an toàn từ tin nhắn."""
    match = re.search(r"\bACT-[A-Za-z0-9]+\b", message, re.IGNORECASE)
    if match:
        return match.group(0).upper()

    num_match = re.search(
        r"(?:\b(?:action|hành động)\s*#?([0-9]+)(?!\.)\b|"
        r"#([0-9]+)(?!\.)\b|"
        r"^\s*(?:duyệt|phê\s*duyệt|approve|từ\s*chối|reject|rollback|hoàn\s*tác)\s+#?([0-9]+)(?!\.)\b)",
        message,
        re.IGNORECASE,
    )
    if num_match:
        raw_num = num_match.group(1) or num_match.group(2) or num_match.group(3)
        if raw_num:
            return f"ACT-{int(raw_num):03d}"

    return None


_extract_action_id = extract_action_id


def retrieve_copilot_rag_context(
    user_message: str,
    state: Optional[IncidentState] = None,
    intent: Optional[CopilotIntent] = None,
    *,
    rag_kb: Optional[Any] = None,
    rag_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
) -> str:
    """Truy xuất tri thức RAG tham chiếu (MITRE / Wazuh / Playbooks) với ngân sách <= 700 ký tự."""
    if not enable_rag:
        return ""

    kb = rag_kb if rag_kb is not None else (rag_getter() if callable(rag_getter) else None)
    if kb is None:
        return ""

    msg = (user_message or "").strip()
    if not msg:
        return ""

    eff_intent = intent if intent is not None else classify_intent(msg)
    mitre_ids = list(dict.fromkeys(m.upper() for m in _MITRE_ID_RE.findall(msg)))
    rule_ids = list(dict.fromkeys(_WAZUH_RULE_RE.findall(msg)))
    has_kw = bool(_RAG_TRIGGER_KEYWORDS_RE.search(msg))
    intent_trigger = eff_intent in {
        CopilotIntent.EXPLAIN_RCA,
        CopilotIntent.LOOKUP_IOC,
        CopilotIntent.GENERAL_QUERY,
    }
    if not (mitre_ids or rule_ids or has_kw or intent_trigger):
        return ""

    snippets: List[str] = []
    seen_keys: set[str] = set()

    def _clean_text(val: Any, limit: int = 180) -> str:
        txt = str(val or "").replace("\n", " ").strip()
        if enable_security_guard:
            return sanitize_prompt_text(txt, max_len=limit)
        return txt[:limit]

    if hasattr(kb, "get_mitre_technique"):
        for tid in mitre_ids[:2]:
            try:
                info = kb.get_mitre_technique(tid)
                if isinstance(info, dict) and info:
                    key = f"mitre:{tid}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        name = _clean_text(info.get("name", tid), 80)
                        mitig = _clean_text(
                            info.get("mitigations") or info.get("detection") or info.get("description", ""),
                            180,
                        )
                        snippets.append(f"- [{tid}] {name}: {mitig}")
            except Exception:
                continue

    if hasattr(kb, "get_wazuh_rule"):
        for rid in rule_ids[:2]:
            try:
                r_info = kb.get_wazuh_rule(rid)
                if isinstance(r_info, dict) and r_info:
                    key = f"rule:{rid}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        desc = _clean_text(r_info.get("description", ""), 110)
                        rem = _clean_text(r_info.get("remediation", ""), 120)
                        snippets.append(f"- [Rule {rid}] {desc} | Fix: {rem}")
            except Exception:
                continue

    if len(snippets) < 2:
        query_parts = [msg]
        if state is not None and getattr(state, "attack_type", None):
            query_parts.append(str(state.attack_type))
        query_text = _clean_text(" ".join(query_parts), 250)
        results: List[Dict[str, Any]] = []
        try:
            if hasattr(kb, "query_collection"):
                results = kb.query_collection("all", query_text, n_results=3) or []
            elif hasattr(kb, "query_mitre_technique"):
                results = kb.query_mitre_technique(query_text, n_results=2) or []
        except Exception:
            results = []

        for rec in results:
            if not isinstance(rec, dict):
                continue
            col = str(rec.get("source_collection") or "rag")
            rec_id = str(
                rec.get("technique_id")
                or rec.get("rule_id")
                or rec.get("doc_id")
                or rec.get("id")
                or rec.get("title")
                or ""
            ).strip()
            key = f"{col}:{rec_id}" if rec_id else f"{col}:{len(snippets)}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            label = rec_id or col
            summary_piece = _clean_text(
                rec.get("mitigations")
                or rec.get("remediation")
                or rec.get("description")
                or rec.get("document", ""),
                170,
            )
            if summary_piece:
                snippets.append(f"- [{label}] {summary_piece}")
            if len(snippets) >= 3:
                break

    if not snippets:
        return ""
    return format_rag_reference_block(snippets, max_chars=RAG_CONTEXT_MAX_CHARS)


__all__ = [
    "RAG_CONTEXT_MAX_CHARS",
    "_MITRE_ID_RE",
    "_WAZUH_RULE_RE",
    "_RAG_TRIGGER_KEYWORDS_RE",
    "CopilotIntent",
    "CopilotResponse",
    "serialize_incident_context",
    "is_inquiry_question",
    "_is_inquiry_question",
    "classify_intent",
    "extract_action_id",
    "_extract_action_id",
    "retrieve_copilot_rag_context",
]
