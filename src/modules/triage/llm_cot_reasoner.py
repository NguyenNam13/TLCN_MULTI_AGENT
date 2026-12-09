# -*- coding: utf-8 -*-
"""Model B: Deterministic 4-step Chain-of-Thought baseline and structured LLM CoT reasoner."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from design.modules.triage.consensus_engine import format_cot_conclusion, format_cot_risk_rationale
from src.lib.event_mitre_utils import safe_int
from src.lib.llm_client import (
    extract_call_telemetry,
    invoke_structured_llm,
    parse_llm_json_to_model,
    resolve_llm_provider,
)
from src.lib.pipeline_utils import build_default_llm_provider
from src.lib.prompts import TRIAGE_AGENT_SYSTEM_PROMPT
from src.lib.schemas import AttackCategory, ParsedEvent, SeverityLevel, TriageLLMResult
from src.lib.security_guard import (
    UNTRUSTED_LOG_SECURITY_HEADER,
    sanitize_compact_field,
    wrap_compact_untrusted,
)
from src.lib.state import IncidentState

from .fast_routing_and_guard import (
    build_event_search_blob,
    has_suspicious_or_injection_signal,
    is_eligible_for_fast_triage,
    is_known_operational_benign_event,
    is_routine_wazuh_benign_event,
    is_safe_local_evtx_logon,
    is_suspicious_external_ip,
    scan_events_for_prompt_injection,
)
from .heuristic_evaluator import evaluate_heuristic
from .mitre_ioc_classifier import classify_attack_category_and_type, parse_attack_category

logger = logging.getLogger("TriageAgent")


def _format_event_list_attr(raw_val: Any, enable_security_guard: bool, item_max_len: int = 64) -> List[str]:
    """Sanitize a list/scalar attribute from `raw_attributes` for compact prompt embedding."""
    if isinstance(raw_val, (list, tuple, set)):
        return [
            sanitize_compact_field(item, max_len=item_max_len, enable_security_guard=enable_security_guard)
            for item in raw_val
            if item is not None and str(item).strip()
        ]
    if raw_val:
        return [sanitize_compact_field(raw_val, max_len=120, enable_security_guard=enable_security_guard)]
    return []


def build_triage_cot_prompt(events: List[ParsedEvent], *, enable_security_guard: bool = True) -> str:
    """Build compact SecurityGuard-protected CoT prompt over up to 10 parsed events."""
    event_summaries: List[str] = []
    for idx, e in enumerate(events[:10], 1):
        raw_attrs = e.raw_attributes or {}
        rule_lvl = sanitize_compact_field(raw_attrs.get("wazuh_rule_level", "N/A"), max_len=32, enable_security_guard=enable_security_guard)
        groups = _format_event_list_attr(raw_attrs.get("wazuh_groups", []), enable_security_guard)
        mitre = _format_event_list_attr(raw_attrs.get("wazuh_mitre_ids", []), enable_security_guard)

        src_type = sanitize_compact_field(e.source_type, max_len=100, enable_security_guard=enable_security_guard)
        evt_id = sanitize_compact_field(e.event_id, max_len=100, enable_security_guard=enable_security_guard)
        host_name = sanitize_compact_field(e.host_name or "N/A", max_len=100, enable_security_guard=enable_security_guard)
        user_name = sanitize_compact_field(e.user_name or "N/A", max_len=100, enable_security_guard=enable_security_guard)
        proc_name = sanitize_compact_field(e.process_name or "N/A", max_len=150, enable_security_guard=enable_security_guard)
        proc_path = sanitize_compact_field(e.process_path or "N/A", max_len=200, enable_security_guard=enable_security_guard)
        parent_proc = sanitize_compact_field(e.parent_process or "N/A", max_len=150, enable_security_guard=enable_security_guard)
        src_ip = (
            sanitize_compact_field(e.source_ip, max_len=64, enable_security_guard=enable_security_guard)
            if e.source_ip is not None
            else "None"
        )
        dst_ip = (
            sanitize_compact_field(e.dest_ip, max_len=64, enable_security_guard=enable_security_guard)
            if e.dest_ip is not None
            else "None"
        )

        cmd_line = wrap_compact_untrusted(e.command_line, max_len=300, enable_security_guard=enable_security_guard)
        decoded_cmd_txt = wrap_compact_untrusted(raw_attrs.get("decoded_command"), max_len=300, enable_security_guard=enable_security_guard)
        rule_desc = wrap_compact_untrusted(raw_attrs.get("wazuh_rule_description"), max_len=250, enable_security_guard=enable_security_guard)
        parent_cmd_txt = wrap_compact_untrusted(
            e.parent_command_line or raw_attrs.get("parent_command_line"),
            max_len=250,
            enable_security_guard=enable_security_guard,
        )
        full_log_txt = wrap_compact_untrusted(raw_attrs.get("full_log"), max_len=250, enable_security_guard=enable_security_guard)

        event_summaries.append(
            " | ".join([
                f"Event #{idx}: Source={src_type}, EventID={evt_id}",
                f"Host={host_name}, User={user_name}",
                f"Process={proc_name} (Path: {proc_path})",
                f"CommandLine={cmd_line}",
                f"DecodedCommand={decoded_cmd_txt}",
                f"ParentProcess={parent_proc} (ParentCommandLine={parent_cmd_txt})",
                f"Net: {src_ip}:{e.source_port} -> {dst_ip}:{e.dest_port}",
                f"Rule: Level={rule_lvl}, Desc={rule_desc}, Groups={groups}, MITRE={mitre}",
                f"FullLog={full_log_txt}",
            ])
        )

    events_text = "\n".join(event_summaries)
    security_header = f"{UNTRUSTED_LOG_SECURITY_HEADER}\n\n" if enable_security_guard else ""
    return (
        f"Bạn là chuyên viên SOC Tier 1 cao cấp. Hãy thẩm định các sự kiện an ninh mạng sau:\n\n"
        f"{security_header}"
        f"{events_text}\n\n"
        f"Thực hiện suy luận Chain-of-Thought (CoT) 4 bước:\n"
        f"1. Observation: Liệt kê các hành vi, tiến trình, câu lệnh giải mã (DecodedCommand), kết nối mạng bất thường.\n"
        f"2. Contextualization: Đánh giá bối cảnh quản trị hay dấu hiệu xâm nhập.\n"
        f"3. Risk Scoring: Chấm điểm rủi ro từ 0 đến 100 và xác định mức (LOW, MEDIUM, HIGH, CRITICAL).\n"
        f"4. Conclusion: Kết luận is_incident (true/false), phân loại loại tấn công "
        f"(attack_category: MALWARE, CREDENTIAL_ACCESS, RECONNAISSANCE, WEB_ATTACK, "
        f"PRIVILEGE_ESCALATION, LATERAL_MOVEMENT, BENIGN, UNKNOWN), attack_type và primary_mitre_tactics.\n\n"
        f"HÃY TRẢ VỀ DUY NHẤT MỘT ĐỐI TƯỢNG JSON theo schema TriageLLMResult:\n"
        f"{{\n"
        f'  "is_incident": true,\n'
        f'  "confidence_score": 0.95,\n'
        f'  "severity": "HIGH",\n'
        f'  "score": 80.0,\n'
        f'  "attack_category": "MALWARE",\n'
        f'  "attack_type": "Tên loại tấn công",\n'
        f'  "primary_mitre_tactics": ["Execution", "Defense Evasion"],\n'
        f'  "cot_steps": {{\n'
        f'    "observation": "...",\n'
        f'    "contextualization": "...",\n'
        f'    "risk_scoring": "...",\n'
        f'    "conclusion": "..."\n'
        f'  }},\n'
        f'  "rationale": "Tóm tắt lý do kết luận"\n'
        f"}}"
    )


def call_llm_for_triage(
    events: List[ParsedEvent],
    heuristic_context: Dict[str, Any],
    *,
    llm_provider: Any = None,
    llm_enabled: bool = True,
    system_prompt: Optional[str] = None,
    enable_security_guard: bool = True,
    incident_state: Optional[IncidentState] = None,
) -> Optional[Dict[str, Any]]:
    """Invoke structured LLM (`TriageLLMResult`, fast tier) with SecurityGuard and JSON fallback parsing."""
    if not llm_enabled:
        heuristic_context["fallback_reason"] = "llm_disabled"
        return None

    try:
        guard_result = scan_events_for_prompt_injection(
            events,
            underlying_severity=heuristic_context.get("severity"),
            enable_security_guard=enable_security_guard,
        )
        if guard_result is not None:
            return guard_result

        active_provider = resolve_llm_provider(llm_provider, build_default_llm_provider)
        prompt = build_triage_cot_prompt(events, enable_security_guard=enable_security_guard)

        llm_obj, used_real_llm, info = invoke_structured_llm(
            active_provider,
            prompt,
            TriageLLMResult,
            system_prompt=system_prompt or TRIAGE_AGENT_SYSTEM_PROMPT,
            incident_state=incident_state,
            model_tier="fast",
            temperature=0.1,
            max_tokens=1500,
            agent_name="TriageAgent",
        )

        tel = extract_call_telemetry(active_provider, info=info)
        if not used_real_llm:
            heuristic_context["llm_called"] = False
            heuristic_context["fallback_reason"] = tel["fallback_reason"]
            heuristic_context["provider_used"] = str(
                getattr(active_provider, "last_used_provider", None) or "deterministic"
            )
            heuristic_context["tokens_used"] = 0
            return None

        provider_used = tel["provider_used"]
        tokens_used = tel["tokens_used"]

        if isinstance(llm_obj, TriageLLMResult):
            cot_dict = (
                llm_obj.cot_steps.model_dump()
                if hasattr(llm_obj.cot_steps, "model_dump")
                else dict(llm_obj.cot_steps)
            )
            return {
                "model": "Model-B-LLM-CoT",
                "is_incident": bool(llm_obj.is_incident),
                "confidence_score": max(0.0, min(1.0, float(llm_obj.confidence_score))),
                "severity": llm_obj.severity,
                "score": max(0.0, min(100.0, float(llm_obj.score))),
                "attack_category": llm_obj.attack_category,
                "attack_type": llm_obj.attack_type,
                "primary_mitre_tactics": list(llm_obj.primary_mitre_tactics or []),
                "cot_steps": cot_dict,
                "rationale": str(llm_obj.rationale or cot_dict.get("conclusion", "Phân tích suy luận từ LLM.")),
                "llm_called": True,
                "fallback_reason": None,
                "provider_used": provider_used,
                "tokens_used": tokens_used,
            }

        if llm_obj is None and isinstance(info, str) and info.strip():
            parsed = parse_llm_json_to_model(info, dict)
            if not isinstance(parsed, dict) or "is_incident" not in parsed:
                heuristic_context["llm_called"] = False
                heuristic_context["fallback_reason"] = "invalid_llm_json"
                return None

            sev_val = str(parsed.get("severity", "MEDIUM")).upper()
            try:
                severity = SeverityLevel(sev_val)
            except Exception:
                severity = SeverityLevel.MEDIUM

            clamped_conf = max(0.0, min(1.0, float(parsed.get("confidence_score", 0.85))))
            clamped_score = max(0.0, min(100.0, float(parsed.get("score", 50.0))))
            parsed_cat = parse_attack_category(parsed.get("attack_category"))
            tactics = parsed.get("primary_mitre_tactics") or []
            if not isinstance(tactics, list):
                tactics = []

            cot_raw = parsed.get("cot_steps", {})
            conclusion_fb = cot_raw.get("conclusion", "Phân tích suy luận từ LLM.") if isinstance(cot_raw, dict) else "Phân tích suy luận từ LLM."
            return {
                "model": "Model-B-LLM-CoT",
                "is_incident": bool(parsed.get("is_incident", False)),
                "confidence_score": clamped_conf,
                "severity": severity,
                "score": clamped_score,
                "attack_category": parsed_cat,
                "attack_type": parsed.get("attack_type"),
                "primary_mitre_tactics": [str(t) for t in tactics if t],
                "cot_steps": cot_raw if isinstance(cot_raw, dict) else {},
                "rationale": str(parsed.get("rationale") or conclusion_fb),
                "llm_called": True,
                "fallback_reason": None,
                "provider_used": provider_used,
                "tokens_used": tokens_used,
            }

        heuristic_context["llm_called"] = False
        heuristic_context["fallback_reason"] = "empty_llm_response"
        return None
    except Exception as ex:
        logger.debug(f"[TriageAgent] LLM analysis fallback: {ex}")
        heuristic_context["llm_called"] = False
        heuristic_context["fallback_reason"] = f"error:{type(ex).__name__}"
        return None


def evaluate_llm_cot(
    events: List[ParsedEvent],
    *,
    incident_state: Optional[IncidentState] = None,
    llm_provider: Any = None,
    llm_enabled: bool = True,
    system_prompt: Optional[str] = None,
    enable_tiered_routing: bool = True,
    fast_triage_max_level: int = 7,
    enable_security_guard: bool = True,
    skip_llm_on_clear_patterns: bool = False,
    skip_llm_explicit: bool = False,
    trained_profiles: Optional[Dict[str, Any]] = None,
    tools: Optional[Any] = None,
) -> Dict[str, Any]:
    """Model B: 4-step CoT baseline with Tiered Routing, SecurityGuard short-circuit, and live LLM call."""
    if not events:
        return {
            "model": "Model-B-LLM-CoT",
            "is_incident": False,
            "confidence_score": 0.5,
            "severity": SeverityLevel.LOW,
            "score": 0.0,
            "cot_steps": {},
            "rationale": "Không có sự kiện để suy luận CoT.",
            "llm_called": False,
            "fallback_reason": "no_events",
            "provider_used": "deterministic",
            "tokens_used": 0,
        }

    observations: List[str] = []
    max_level = 0
    has_powershell = False
    has_decoded_cmd = False
    has_external_conn = False
    has_scan = False
    has_auth_anomaly = False
    is_routine_session = False
    all_operational_benign = bool(events)

    for evt in events:
        raw_attrs = evt.raw_attributes or {}
        lvl = safe_int(raw_attrs.get("wazuh_rule_level"), 0) or 0
        if lvl > max_level:
            max_level = lvl
        desc = str(raw_attrs.get("wazuh_rule_description") or "")
        desc_lower = desc.lower()
        cmd_lower = (evt.command_line or "").lower()
        rule_id_str = str(raw_attrs.get("wazuh_rule_id") or "").strip()
        evt_blob = build_event_search_blob(evt)
        is_demo_backup_60602 = (
            rule_id_str == "60602"
            and "it_backup_agent" in evt_blob
            and not has_suspicious_or_injection_signal(
                evt, enable_security_guard=enable_security_guard, tools=tools
            )
        )
        is_op_benign = is_known_operational_benign_event(
            evt,
            enable_security_guard=enable_security_guard,
            tools=tools,
        ) or is_demo_backup_60602
        if not is_op_benign:
            all_operational_benign = False

        if (
            is_routine_wazuh_benign_event(
                evt,
                fast_triage_max_level=fast_triage_max_level,
                enable_security_guard=enable_security_guard,
                tools=tools,
            )
            or is_safe_local_evtx_logon(evt)
            or is_op_benign
        ):
            is_routine_session = True
            observations.append(
                f"Ghi nhận sự kiện vận hành/phiên hợp lệ (Rule {rule_id_str or 'N/A'}) trên máy trạm {evt.host_name}."
            )

        if evt.process_name and "powershell" in evt.process_name.lower():
            has_powershell = True
            observations.append(f"Tiến trình powershell.exe thực thi lệnh trên host {evt.host_name}.")

        if "decoded_command" in raw_attrs or "encoded_payload" in raw_attrs or "-enc" in cmd_lower:
            has_decoded_cmd = True
            observations.append(f"Lệnh PowerShell mã hóa/obfuscation: {raw_attrs.get('decoded_command') or evt.command_line}")

        if is_suspicious_external_ip(evt.dest_ip, tools=tools):
            has_external_conn = True
            observations.append(f"Kết nối ra địa chỉ IP công cộng ngoại lai: {evt.dest_ip}:{evt.dest_port}")

        if any(term in desc_lower for term in ("scan", "sweep", "icmp", "syn packet", "banner grabbing")):
            has_scan = True
            observations.append(f"Phát hiện dấu hiệu rà quét mạng: {desc}")

        if any(term in desc_lower for term in ("logon failure", "failed logins", "unusual external ip", "credential")):
            has_auth_anomaly = True
            observations.append(f"Bất thường trong xác thực: {desc}")

    has_anomaly_flag = (
        has_powershell
        or has_decoded_cmd
        or has_external_conn
        or has_scan
        or has_auth_anomaly
        or (max_level >= 7 and not all_operational_benign)
    )
    heuristic_probe: Optional[Dict[str, Any]] = None
    if not (is_routine_session and not has_anomaly_flag):
        heuristic_probe = evaluate_heuristic(
            events,
            trained_profiles=trained_profiles,
            fast_triage_max_level=fast_triage_max_level,
            enable_security_guard=enable_security_guard,
            tools=tools,
        )
        if heuristic_probe.get("is_incident") and heuristic_probe.get("reasons"):
            observations.extend(heuristic_probe["reasons"][:3])

    obs_summary = " | ".join(observations) if observations else "Quan sát log hệ thống bình thường."

    context_notes: List[str] = []
    if is_routine_session and not has_anomaly_flag:
        context_notes.append(
            "Bối cảnh vận hành chuẩn: Người dùng nội bộ thao tác tương tác qua giao diện chuẩn trong giờ làm việc. "
            "Không xuất hiện câu lệnh lạ hoặc kết nối ra ngoài."
        )
    else:
        if has_decoded_cmd:
            context_notes.append(
                "Bối cảnh kỹ thuật cho thấy kẻ tấn công đang che giấu mã độc (Defense Evasion) bằng Base64 "
                "và cố gắng nạp script từ xa vào bộ nhớ (Fileless In-Memory Execution)."
            )
        if has_external_conn:
            context_notes.append(
                "Địa chỉ IP đích không thuộc dải IP nội bộ doanh nghiệp hay các dịch vụ đám mây tin cậy, "
                "đây là dấu hiệu điển hình của máy chủ C2 / Data Exfiltration."
            )
        if has_scan:
            context_notes.append(
                "Mẫu hình quét dải IP nội bộ và các cổng dịch vụ then chốt thể hiện giai đoạn trinh sát "
                "(Reconnaissance) chuẩn bị cho xâm nhập sâu."
            )
        if has_auth_anomaly:
            context_notes.append(
                "Các lần đăng nhập thất bại liên tiếp trước khi có đăng nhập thành công từ IP lạ "
                "chỉ ra chiến dịch Password Spraying chiếm quyền tài khoản miền."
            )
        if heuristic_probe and heuristic_probe.get("is_incident"):
            context_notes.append(heuristic_probe.get("rationale", ""))
        if not context_notes:
            context_notes.append("Không có chỉ báo chữ ký tấn công hoặc ngoại lệ rõ ràng trong chế độ fallback ngoại tuyến.")

    ctx_summary = " ".join(context_notes)
    heuristic_is_threat = bool(heuristic_probe and heuristic_probe.get("is_incident"))

    if is_routine_session and not has_anomaly_flag and not heuristic_is_threat:
        risk_score, sev, is_inc, conf = 10.0, SeverityLevel.LOW, False, 0.95
    elif max_level >= 12 or (has_powershell and has_decoded_cmd and has_external_conn):
        is_inc, risk_score, sev, conf = True, 95.0, SeverityLevel.CRITICAL, 0.95
    elif max_level >= 10 or has_auth_anomaly:
        is_inc, risk_score, sev, conf = True, 80.0, SeverityLevel.HIGH, 0.95
    elif max_level >= 7 or has_scan:
        is_inc, risk_score, sev, conf = True, 65.0, SeverityLevel.MEDIUM, 0.85
    elif has_powershell or has_decoded_cmd or has_external_conn or heuristic_is_threat:
        is_inc = True
        h_score = float(heuristic_probe.get("score", 50.0) or 50.0) if heuristic_probe else 50.0
        risk_score = max(50.0, min(95.0, h_score))
        if risk_score >= 80.0:
            sev, conf = SeverityLevel.CRITICAL, 0.95
        elif risk_score >= 60.0:
            sev, conf = SeverityLevel.HIGH, 0.85
        else:
            sev, conf = SeverityLevel.MEDIUM, 0.85
    else:
        is_inc, risk_score, sev, conf = False, 15.0, SeverityLevel.LOW, 0.60

    tier_label = "fast_heuristic" if (not is_inc and risk_score <= 10.0) else "deterministic_cot"
    risk_rationale = format_cot_risk_rationale(tier_label, risk_score, sev.value, max_level=max_level)
    conclusion_text = format_cot_conclusion(is_inc, conf, sev.value)

    if is_inc:
        det_cat, det_type, det_tactics = classify_attack_category_and_type(events)
    else:
        det_cat, det_type, det_tactics = AttackCategory.BENIGN, "Normal Administrative Activity (Benign)", []

    fast_result: Dict[str, Any] = {
        "model": "Model-B-LLM-CoT",
        "is_incident": is_inc,
        "confidence_score": conf,
        "severity": sev,
        "score": risk_score,
        "attack_category": det_cat,
        "attack_type": det_type,
        "primary_mitre_tactics": det_tactics,
        "cot_steps": {
            "observation": obs_summary,
            "contextualization": ctx_summary,
            "risk_scoring": risk_rationale,
            "conclusion": conclusion_text,
        },
        "rationale": f"[CoT 4-Step Analysis] {conclusion_text} {risk_rationale}",
        "llm_called": False,
        "fallback_reason": None,
        "provider_used": "deterministic",
        "tokens_used": 0,
    }

    if enable_tiered_routing and is_eligible_for_fast_triage(
        events,
        fast_triage_max_level=fast_triage_max_level,
        enable_security_guard=enable_security_guard,
        trained_profiles=trained_profiles,
        tools=tools,
    ):
        fast_result["fallback_reason"] = "tiered_fast_heuristic"
        return fast_result

    guard_result = scan_events_for_prompt_injection(
        events,
        underlying_severity=sev,
        enable_security_guard=enable_security_guard,
    )
    if guard_result is not None:
        return guard_result

    is_clear_pattern = (
        (is_routine_session and not (has_powershell or has_decoded_cmd or has_external_conn or has_scan or has_auth_anomaly))
        or (has_powershell and has_decoded_cmd and has_external_conn)
        or (has_auth_anomaly and max_level >= 10)
        or (has_scan and max_level >= 7)
    )

    if not llm_enabled:
        fast_result["fallback_reason"] = "llm_disabled"
        return fast_result

    effective_skip_clear = skip_llm_on_clear_patterns if (skip_llm_explicit or llm_provider is None) else False
    if is_clear_pattern and effective_skip_clear:
        fast_result["fallback_reason"] = "clear_pattern_skipped"
        return fast_result

    llm_result = call_llm_for_triage(
        events,
        fast_result,
        llm_provider=llm_provider,
        llm_enabled=llm_enabled,
        system_prompt=system_prompt,
        enable_security_guard=enable_security_guard,
        incident_state=incident_state,
    )
    if llm_result is not None:
        return llm_result

    if not fast_result.get("fallback_reason"):
        fast_result["fallback_reason"] = "llm_fallback_deterministic"
    return fast_result


__all__ = [
    "build_triage_cot_prompt",
    "call_llm_for_triage",
    "evaluate_llm_cot",
]
