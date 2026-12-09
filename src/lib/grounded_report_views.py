# -*- coding: utf-8 -*-
"""Các hàm trích xuất dữ liệu báo cáo bám sát bằng chứng (Grounded) từ IncidentState."""

from typing import Any, Dict, List, Tuple

from src.lib.schemas import IncidentStatus
from src.lib.time_utils import format_duration_vi
from src.lib.ui_formatters import get_incident_timing_summary_pure, safe_attr_get


_ANALYSIS_STATUS_LABELS: Dict[str, str] = {
    "NEW": "Mới tiếp nhận cảnh báo (NEW)",
    "TRIAGED": "Đã phân loại sơ bộ (TRIAGED)",
    "INVESTIGATING": "Đang điều tra & phân tích (INVESTIGATING)",
    "AWAITING_APPROVAL": "Chờ chuyên viên SOC thẩm định khuyến nghị (AWAITING_APPROVAL)",
    "CONTAINED": "Đã duyệt phương án khuyến nghị — Chờ đội SOC xử lý",
    "CLOSED_FALSE_POSITIVE": "Đã xác minh Dương tính giả (False Positive)",
    "RESOLVED": "Hoàn tất phân tích & Đã xuất báo cáo — Chờ đội SOC xử lý",
}


def extract_grounded_operational_metrics(state: Any) -> Dict[str, Any]:
    """Trích xuất chỉ số vận hành thực đo (MTTA/MTTC/MTTR/SLA/Timing) từ IncidentState."""
    timing = get_incident_timing_summary_pure(state)
    report = safe_attr_get(state, "final_report", None)
    op = safe_attr_get(report, "operational_metrics", None)

    if op is not None:
        mtta_raw = safe_attr_get(op, "mtta_display", None)
        mttc_raw = safe_attr_get(op, "mttc_display", None)
        mttr_raw = safe_attr_get(op, "mttr_display", None)
        sla_raw = safe_attr_get(op, "sla_status", None)
        prop_raw = safe_attr_get(op, "response_proposal_display", None)
        ex_raw = safe_attr_get(op, "executed_actions_count", None)

        mtta_secs = safe_attr_get(op, "mtta_seconds", None)
        mttc_secs = safe_attr_get(op, "mttc_seconds", None)
        mttr_secs = safe_attr_get(op, "mttr_seconds", None)

        mtta = (
            str(mtta_raw)
            if isinstance(mtta_raw, str) and mtta_raw
            else (
                format_duration_vi(mtta_secs)
                if isinstance(mtta_secs, (int, float))
                else str(timing.get("mtta_display") or "N/A (Chưa đo)")
            )
        )
        mttc = (
            str(mttc_raw)
            if isinstance(mttc_raw, str) and mttc_raw
            else (
                format_duration_vi(mttc_secs)
                if isinstance(mttc_secs, (int, float))
                else str(timing.get("mttc_display") or "N/A (Chưa đo)")
            )
        )
        mttr = (
            str(mttr_raw)
            if isinstance(mttr_raw, str) and mttr_raw
            else (
                format_duration_vi(mttr_secs)
                if isinstance(mttr_secs, (int, float))
                else str(timing.get("mttr_display") or "N/A (Chưa đo)")
            )
        )
        sla = (
            str(sla_raw)
            if isinstance(sla_raw, str) and sla_raw
            else str(timing.get("sla_status") or "Chưa đánh giá")
        )
        prop_disp = (
            str(prop_raw)
            if isinstance(prop_raw, str) and prop_raw
            else str(timing.get("response_proposal_display") or "N/A (Chưa đo)")
        )
        executed_cnt = (
            int(ex_raw)
            if isinstance(ex_raw, int) and not isinstance(ex_raw, bool)
            else int(timing.get("executed_actions_count") or 0)
        )

        return {
            "mtta": mtta,
            "mttc": mttc,
            "mttr": mttr,
            "sla": sla,
            "received_at": safe_attr_get(op, "received_at", None) or timing.get("received_at"),
            "triaged_at": safe_attr_get(op, "triaged_at", None) or timing.get("triaged_at"),
            "responded_at": safe_attr_get(op, "responded_at", None) or timing.get("responded_at"),
            "resolved_at": safe_attr_get(op, "resolved_at", None) or timing.get("resolved_at"),
            "response_proposal_display": prop_disp,
            "executed_actions_count": executed_cnt,
        }

    is_fp = getattr(state, "status", None) == IncidentStatus.CLOSED_FALSE_POSITIVE
    mtta = str(timing.get("mtta_display") or "N/A (Chưa đo)")
    mttc = (
        "N/A (Dương tính giả - không cần cô lập)"
        if is_fp and timing.get("mttc_seconds") is None
        else str(timing.get("mttc_display") or "N/A (Chưa đo)")
    )
    mttr = str(timing.get("mttr_display") or "N/A (Chưa đo)")
    sla = str(timing.get("sla_status") or "Đang chờ hoàn tất xử lý")
    return {
        "mtta": mtta,
        "mttc": mttc,
        "mttr": mttr,
        "sla": sla,
        "received_at": timing.get("received_at"),
        "triaged_at": timing.get("triaged_at"),
        "responded_at": timing.get("responded_at"),
        "resolved_at": timing.get("resolved_at"),
        "response_proposal_display": str(timing.get("response_proposal_display") or "N/A (Chưa đo)"),
        "executed_actions_count": int(timing.get("executed_actions_count") or 0),
    }


def extract_grounded_five_whys(state: Any) -> Tuple[bool, List[str]]:
    """Trích xuất chuỗi 5-Whys gắn chặt với bằng chứng thật từ IncidentReport/IncidentState."""
    report = safe_attr_get(state, "final_report", None)
    deep_rca = safe_attr_get(report, "deep_rca_breakdown", None)
    if deep_rca is not None:
        applicable = bool(safe_attr_get(deep_rca, "applicable", True))
        whys = safe_attr_get(deep_rca, "five_whys", None)
        if isinstance(whys, list) and whys:
            return applicable, [str(w) for w in whys]
        if not applicable:
            return False, []

    if state.triage_result and not state.triage_result.is_incident:
        return False, []
    if not state.rca_result and not state.parsed_events and not state.triage_result:
        return False, []

    events = state.parsed_events or []
    hosts = sorted({e.host_name for e in events if e.host_name and e.host_name != "UNKNOWN-HOST"})
    procs = sorted({e.process_name for e in events if e.process_name})
    cmds = [
        str(e.raw_attributes.get("decoded_command") or e.command_line or "").strip()
        for e in events
        if (e.command_line or e.raw_attributes.get("decoded_command"))
    ]
    ext_ips = sorted(
        {
            ip
            for e in events
            for ip in (e.source_ip, e.dest_ip)
            if ip and not ip.startswith(("127.", "10.", "192.168."))
        }
    )
    ports = sorted({str(e.dest_port) for e in events if e.dest_port})
    mitre_list = (
        list(getattr(state.threat_intel, "mitre_techniques", []) or []) if state.threat_intel else []
    )
    init_vec = (
        state.rca_result.initial_access_vector if state.rca_result else "Chưa xác định (chờ RCA)"
    )
    rca_sum = (
        state.rca_result.root_cause_summary
        if state.rca_result
        else (state.triage_result.summary if state.triage_result else "Đang thu thập bằng chứng")
    )

    host_str = ", ".join(hosts) if hosts else "chưa định danh host"
    proc_str = ", ".join(procs) if procs else "không có tiến trình cụ thể"
    cmd_preview = cmds[0][:140] if cmds else "không ghi nhận dòng lệnh cụ thể"
    net_str = (
        f"IP {', '.join(ext_ips)}" + (f" (cổng {', '.join(ports)})" if ports else "")
        if ext_ips
        else "không ghi nhận kết nối IP công khai"
    )
    mitre_str = ", ".join(mitre_list) if mitre_list else "chưa ánh xạ kỹ thuật MITRE"

    return True, [
        f"**Why 1 (Triệu chứng ghi nhận):** Hệ thống ghi nhận cảnh báo `{state.attack_type or 'Security Incident'}` trên `{host_str}` với tiến trình `{proc_str}`.",
        f"**Why 2 (Cơ chế thực thi / Truy cập):** Hoạt động khởi phát theo vector `{init_vec}` kèm dấu vết: `{cmd_preview}`.",
        f"**Why 3 (Kênh mạng & Tương tác):** Giao tiếp mạng quan sát được: {net_str}.",
        f"**Why 4 (Kỹ thuật & Điểm yếu kiểm soát):** Dấu vết kỹ thuật ánh xạ `{mitre_str}` chưa bị chặn tự động tại lớp kiểm soát phòng vệ ban đầu.",
        f"**Why 5 (Nguyên nhân gốc rễ - Root Cause):** {rca_sum}",
    ]


def extract_grounded_ishikawa(state: Any) -> Tuple[bool, List[Dict[str, str]]]:
    """Trích xuất các nhánh Ishikawa gắn với bằng chứng thật (hỗ trợ cả branch/category)."""
    report = safe_attr_get(state, "final_report", None)
    deep_rca = safe_attr_get(report, "deep_rca_breakdown", None)
    if deep_rca is not None:
        applicable = bool(safe_attr_get(deep_rca, "applicable", True))
        factors = safe_attr_get(deep_rca, "ishikawa_factors", None)
        if isinstance(factors, list) and factors:
            normalized: List[Dict[str, str]] = []
            for idx, factor in enumerate(factors):
                branch_val = str(
                    safe_attr_get(factor, "branch", None)
                    or safe_attr_get(factor, "category", None)
                    or safe_attr_get(factor, "group", None)
                    or ""
                ).strip()
                finding_val = str(
                    safe_attr_get(factor, "finding", None)
                    or safe_attr_get(factor, "detail", None)
                    or safe_attr_get(factor, "description", None)
                    or safe_attr_get(factor, "cause", None)
                    or ""
                ).strip()
                cm_val = str(
                    safe_attr_get(factor, "countermeasure", None)
                    or safe_attr_get(factor, "remediation", None)
                    or ""
                ).strip()
                if branch_val or finding_val or cm_val:
                    lbl = branch_val or f"Nhóm {idx + 1}"
                    txt = finding_val or "Không ghi nhận."
                    normalized.append(
                        {
                            "branch": lbl,
                            "finding": txt,
                            "countermeasure": cm_val,
                            "category": lbl,
                            "detail": txt,
                        }
                    )
            if normalized:
                return applicable, normalized
        if not applicable:
            return False, []

    if state.triage_result and not state.triage_result.is_incident:
        return False, []
    if not state.rca_result and not state.parsed_events and not state.triage_result:
        return False, []

    events = state.parsed_events or []
    users = sorted({e.user_name for e in events if e.user_name and e.user_name != "UNKNOWN-USER"})
    hosts = sorted({e.host_name for e in events if e.host_name and e.host_name != "UNKNOWN-HOST"})
    procs = sorted({e.process_name for e in events if e.process_name})
    ext_ips = sorted(
        {
            ip
            for e in events
            for ip in (e.source_ip, e.dest_ip)
            if ip and not ip.startswith(("127.", "10.", "192.168."))
        }
    )
    mitre_list = (
        list(getattr(state.threat_intel, "mitre_techniques", []) or []) if state.threat_intel else []
    )
    init_vec = state.rca_result.initial_access_vector if state.rca_result else "Chưa xác định"
    rule_levels = [
        int(e.raw_attributes.get("wazuh_rule_level", 0))
        for e in events
        if e.raw_attributes.get("wazuh_rule_level") is not None
    ]
    max_lvl = max(rule_levels) if rule_levels else 0

    raw_items = [
        (
            "👤 1. Con người (People)",
            f"Tài khoản liên quan: {', '.join(users) if users else 'Chưa ghi nhận tài khoản cụ thể'}. Vector ban đầu: {init_vec}.",
            "Rà soát quyền tài khoản liên quan và nâng cao nhận thức an toàn thông tin.",
        ),
        (
            "📋 2. Quy trình (Process)",
            f"Trạng thái phân tích: {_ANALYSIS_STATUS_LABELS.get(state.status.value, state.status.value)}. Số hành động khuyến nghị: {len(state.recommended_actions)}.",
            "Chuẩn hóa quy trình phân tích, xuất báo cáo và thẩm định HITL cho đội SOC.",
        ),
        (
            "💻 3. Công nghệ (Technology)",
            f"Thiết bị/Agent: {', '.join(hosts) if hosts else 'N/A'}. Tiến trình quan sát: {', '.join(procs) if procs else 'Không có'}.",
            "Siết chặt kiểm soát thực thi tiến trình (EDR/Sysmon/AppLocker) trên thiết bị ảnh hưởng.",
        ),
        (
            "🌐 4. Môi trường Mạng (Environment)",
            f"IP ngoại vi liên quan: {', '.join(ext_ips) if ext_ips else 'Không phát hiện lưu lượng IP ngoại vi'}.",
            "Chặn IP độc hại tại tường lửa biên và phân tách lưu lượng mạng bất thường.",
        ),
        (
            "📜 5. Chính sách Quản trị (Policy)",
            f"Kỹ thuật MITRE ghi nhận: {', '.join(mitre_list) if mitre_list else 'Chưa có ánh xạ MITRE'}. Cần rà soát kiểm soát phòng ngừa tương ứng.",
            "Cập nhật chính sách phòng ngừa theo khung kiểm soát MITRE ATT&CK tương ứng.",
        ),
        (
            "📡 6. Giám sát & SOC (Monitoring)",
            f"Đã thu thập {len(events)} sự kiện từ {len(state.raw_logs)} logs thô (Wazuh Rule Level cao nhất: {max_lvl}).",
            "Duy trì giám sát liên tục qua Wazuh SIEM và đối soát IoC tự động.",
        ),
    ]
    return True, [
        {
            "branch": branch,
            "finding": finding_txt,
            "countermeasure": countermeasure,
            "category": branch,
            "detail": finding_txt,
        }
        for branch, finding_txt, countermeasure in raw_items
    ]


def extract_grounded_impact(state: Any) -> Dict[str, Any]:
    """Đánh giá tác động CIA và tuân thủ Nghị định 13/2023/NĐ-CP bám sát bằng chứng."""
    report = safe_attr_get(state, "final_report", None)
    impact = safe_attr_get(report, "impact_assessment", None)
    if impact is not None:
        conf = safe_attr_get(impact, "confidentiality", None)
        integ = safe_attr_get(impact, "integrity", None)
        avail = safe_attr_get(impact, "availability", None)
        return {
            "c_level": str(safe_attr_get(conf, "level", "Chưa đánh giá")),
            "c_text": str(safe_attr_get(conf, "assessment", "")),
            "i_level": str(safe_attr_get(integ, "level", "Chưa đánh giá")),
            "i_text": str(safe_attr_get(integ, "assessment", "")),
            "a_level": str(safe_attr_get(avail, "level", "Chưa đánh giá")),
            "a_text": str(safe_attr_get(avail, "assessment", "")),
            "compliance_note": str(safe_attr_get(impact, "compliance_note", "")),
            "financial_note": str(safe_attr_get(impact, "financial_impact_note", "")),
            "sla_note": str(safe_attr_get(impact, "operational_sla_note", "")),
        }

    is_benign = bool(state.triage_result and not state.triage_result.is_incident)
    if is_benign:
        return {
            "c_level": "KHÔNG (None)",
            "c_text": "Hoạt động được phân loại False Positive / Bình thường, không ghi nhận rò rỉ dữ liệu.",
            "i_level": "KHÔNG (None)",
            "i_text": "Không phát hiện thay đổi trái phép đối với hệ thống hoặc tệp tin.",
            "a_level": "KHÔNG (None)",
            "a_text": "Không có gián đoạn dịch vụ hoặc cô lập máy trạm.",
            "compliance_note": "Không phát hiện dữ liệu cá nhân (PII) bị lộ lọt — chưa kích hoạt nghĩa vụ thông báo A05 theo Nghị định 13/2023/NĐ-CP.",
            "financial_note": "Không ghi nhận thiệt hại tài chính (False Positive).",
            "sla_note": "Đã đóng sự cố sớm theo luồng short-circuit.",
        }

    corpus = " ".join(
        [
            str(state.attack_type or ""),
            str(state.triage_result.summary if state.triage_result else ""),
            str(state.rca_result.root_cause_summary if state.rca_result else ""),
            " ".join(str(e.command_line or "") for e in state.parsed_events),
        ]
    ).lower()
    mitres = (
        " ".join(getattr(state.threat_intel, "mitre_techniques", []) or []).upper()
        if state.threat_intel
        else ""
    )
    mal_iocs = (
        [
            i
            for i in (getattr(state.threat_intel, "extracted_iocs", []) or [])
            if getattr(i, "is_malicious", False)
        ]
        if state.threat_intel
        else []
    )

    has_cred_or_exfil = (
        any(k in corpus for k in ("mimikatz", "lsass", "credential", "password", "exfil", "pii", "token"))
        or "T1003" in mitres
    )
    has_c2 = bool(mal_iocs) or "T1071" in mitres
    has_exec_or_persist = any(e.process_name or e.file_hash for e in state.parsed_events) or any(
        t in mitres for t in ("T1059", "T1053", "T1105")
    )
    has_ransomware = any(t in mitres for t in ("T1486", "T1490")) or "ransomware" in corpus
    isolated = any(
        str(getattr(a.action_type, "value", a.action_type)) == "ISOLATE_HOST"
        and str((getattr(a, "parameters", None) or {}).get("execution_status") or "").upper() == "EXECUTED"
        and not bool((getattr(a, "parameters", None) or {}).get("advisory_only", False))
        for a in state.recommended_actions
    )

    c_level = (
        "CAO"
        if (has_cred_or_exfil or has_c2)
        else ("TRUNG BÌNH" if state.triage_result else "CHƯA ĐÁNH GIÁ")
    )
    c_text = (
        f"Ghi nhận dấu hiệu truy cập thông tin xác thực/C2 ({len(mal_iocs)} IoC độc hại)."
        if (has_cred_or_exfil or has_c2)
        else "Chưa ghi nhận bằng chứng trích xuất hoặc rò rỉ dữ liệu ra ngoài."
    )
    i_level = "CAO" if has_ransomware else ("TRUNG BÌNH" if has_exec_or_persist else "THẤP")
    i_text = (
        "Ghi nhận hành vi mã hóa/thay đổi tệp hàng loạt hoặc phá hủy bản sao lưu trên endpoint."
        if has_ransomware
        else (
            "Phát hiện tiến trình hoặc tạo tệp thực thi đáng ngờ trên endpoint cần kiểm tra toàn vẹn."
            if has_exec_or_persist
            else "Chưa ghi nhận dấu hiệu sửa đổi tệp hệ thống hoặc thiết lập persistence."
        )
    )
    a_level = "CAO" if has_ransomware else ("TRUNG BÌNH" if isolated else "THẤP")
    a_text = (
        "Máy trạm đã được thực thi cô lập để xử lý sự cố."
        if isolated
        else (
            "Phát hiện dấu hiệu mã hóa dữ liệu/vô hiệu hóa khôi phục (T1486/T1490) đe dọa tính sẵn sàng dữ liệu."
            if has_ransomware
            else "Chưa thực thi cô lập máy trạm (chế độ Advisory-Only); dịch vụ hiện chưa bị ngắt bởi hành động phản ứng."
        )
    )
    compliance_note = (
        "Phát hiện chỉ dấu liên quan đến tài khoản/thông tin xác thực — cần rà soát khả năng lộ lọt dữ liệu cá nhân (PII) để xem xét nghĩa vụ báo cáo A05 theo Nghị định 13/2023/NĐ-CP."
        if has_cred_or_exfil
        else "Không phát hiện dữ liệu cá nhân (PII) bị lộ lọt trong bằng chứng hiện có — chưa kích hoạt nghĩa vụ báo cáo A05 theo Nghị định 13/2023/NĐ-CP."
    )
    return {
        "c_level": c_level,
        "c_text": c_text,
        "i_level": i_level,
        "i_text": i_text,
        "a_level": a_level,
        "a_text": a_text,
        "compliance_note": compliance_note,
        "financial_note": "Chưa ước tính thiệt hại tài chính trực tiếp (cần đánh giá bổ sung nếu phát sinh downtime thực tế).",
        "sla_note": extract_grounded_operational_metrics(state)["sla"],
    }


def extract_grounded_verification_gate(state: Any) -> List[Dict[str, Any]]:
    """Tạo danh sách Cổng Kiểm định An toàn phản ánh trung thực trạng thái từ state/report."""
    report = safe_attr_get(state, "final_report", None)
    raw_gate = safe_attr_get(report, "verification_gate", None) or safe_attr_get(
        report, "verification_checklist", None
    )
    if isinstance(raw_gate, list) and raw_gate:
        items: List[Dict[str, Any]] = []
        for idx, entry in enumerate(raw_gate):
            label = str(safe_attr_get(entry, "label", "") or f"Hạng mục kiểm định #{idx + 1}")
            checked = bool(safe_attr_get(entry, "checked", False))
            detail = str(safe_attr_get(entry, "detail", "") or "")
            items.append({"label": label, "checked": checked, "detail": detail})
        return items

    is_fp = state.status == IncidentStatus.CLOSED_FALSE_POSITIVE
    actions = state.recommended_actions or []
    req_actions = [a for a in actions if a.require_human_approval]
    all_hitl_approved = bool(req_actions) and all(a.is_approved is True for a in req_actions)
    has_rejected = any(a.is_approved is False for a in actions)

    return [
        {
            "label": "Phân loại & Thẩm định Rủi ro (Triage)",
            "checked": state.triage_result is not None,
            "detail": (
                state.triage_result.summary[:120]
                if state.triage_result
                else "Chưa chạy Triage Agent."
            ),
        },
        {
            "label": "Đối soát Tình báo IoC & Ánh xạ MITRE (CTI)",
            "checked": (state.threat_intel is not None) or is_fp,
            "detail": (
                "Đóng sớm do False Positive."
                if is_fp
                else (
                    f"Đã đối soát {len(state.threat_intel.extracted_iocs)} IoC."
                    if state.threat_intel
                    else "Chưa chạy Threat Intel Agent."
                )
            ),
        },
        {
            "label": "Truy vết Nguyên nhân Gốc rễ (RCA)",
            "checked": (state.rca_result is not None) or is_fp,
            "detail": (
                "Không yêu cầu RCA do False Positive."
                if is_fp
                else (
                    state.rca_result.initial_access_vector
                    if state.rca_result
                    else "Chưa chạy RCA Agent."
                )
            ),
        },
        {
            "label": "Thẩm định & Kiểm soát An toàn (HITL / Advisory Gate)",
            "checked": is_fp or (bool(actions) and all_hitl_approved and not has_rejected),
            "detail": (
                "Không cần hành động ngăn chặn."
                if is_fp
                else (
                    "Gói khuyến nghị đã qua kiểm soát an toàn — sẵn sàng bàn giao SOC thực thi thủ công."
                    if all_hitl_approved
                    else "Còn hành động khuyến nghị đang chờ SOC rà soát hoặc đã bị thu hồi."
                )
            ),
        },
        {
            "label": "Xuất bản & Lưu trữ Hồ sơ Sự cố (Reporting)",
            "checked": (state.final_report is not None) or (state.status == IncidentStatus.RESOLVED),
            "detail": (
                f"Đã xuất bản báo cáo {state.final_report.report_id}."
                if state.final_report
                else "Chưa xuất bản báo cáo NIST SP 800-61."
            ),
        },
    ]


__all__ = [
    "extract_grounded_operational_metrics",
    "extract_grounded_five_whys",
    "extract_grounded_ishikawa",
    "extract_grounded_impact",
    "extract_grounded_verification_gate",
]
