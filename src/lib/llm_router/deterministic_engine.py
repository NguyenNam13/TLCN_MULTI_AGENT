# -*- coding: utf-8 -*-
"""Động cơ suy luận Deterministic CoT ngoại tuyến tự chứa hoàn toàn (0 import design/)."""

import json
from typing import Any, Dict, Iterator, Optional, Union

from src.lib.config import get_wazuh_ova_ip, get_webhook_port


_DETECTION_STATUS_LABELS: Dict[str, str] = {
    "NEW": "Mới tiếp nhận cảnh báo (NEW)",
    "TRIAGED": "Đã phân loại sơ bộ (TRIAGED)",
    "INVESTIGATING": "Đang điều tra & phân tích (INVESTIGATING)",
    "AWAITING_APPROVAL": "Chờ chuyên viên SOC thẩm định khuyến nghị (AWAITING_APPROVAL)",
    "CONTAINED": "Đã duyệt phương án khuyến nghị — Chờ đội SOC xử lý",
    "CLOSED_FALSE_POSITIVE": "Đã xác minh Dương tính giả (False Positive)",
    "RESOLVED": "Hoàn tất phân tích & Đã xuất báo cáo — Chờ đội SOC xử lý",
}


def build_deterministic_text(prompt: str, state: Optional[Any]) -> str:
    """Xây dựng nội dung phản hồi markdown CoT dựa trên quy tắc từ IncidentState."""
    prompt_lower = prompt.lower()
    if "yêu cầu của chuyên viên soc" in prompt_lower:
        user_part = prompt_lower.split("yêu cầu của chuyên viên soc")[-1]
    else:
        user_part = prompt_lower

    is_ioc = "(lookup_ioc)" in prompt_lower or any(
        k in user_part for k in ["ioc", "ip", "hash", "domain", "virustotal", "cti", "độc hại"]
    )
    is_summary = "(executive_summary)" in prompt_lower or any(
        k in user_part for k in ["tóm tắt", "summary", "tổng quan", "executive", "báo cáo"]
    )
    is_rca = "(explain_rca)" in prompt_lower or any(
        k in user_part for k in ["rca", "nguyên nhân", "root cause", "tiến trình", "process tree", "tại sao"]
    )
    is_action = any(k in user_part for k in ["hành động", "action", "phản ứng", "containment"])

    inc_id = getattr(state, "incident_id", "INC-UNKNOWN") if state else "INC-LOCAL"
    status = getattr(state, "status", None)
    status_val = status.value if hasattr(status, "value") else str(status or "UNKNOWN")
    status_label = _DETECTION_STATUS_LABELS.get(str(status_val).upper().split(".")[-1], status_val)
    attack_type = getattr(state, "attack_type", None) or "Chưa phân loại"

    triage = getattr(state, "triage_result", None)
    severity = getattr(triage, "severity", None)
    severity_val = severity.value if hasattr(severity, "value") else str(severity or "Chưa phân loại")
    triage_summary = (
        getattr(triage, "summary", "Chưa có phát hiện bất thường")
        if triage
        else "Chưa có phát hiện bất thường"
    )

    rca = getattr(state, "rca_result", None)
    threat_intel = getattr(state, "threat_intel", None)
    actions = getattr(state, "recommended_actions", []) or []

    has_logs = bool(getattr(state, "raw_logs", None) or getattr(state, "parsed_events", None))
    is_live_empty = (not has_logs) and (
        "LIVE" in str(inc_id).upper() or status_val in ("IncidentStatus.NEW", "NEW")
    )

    if is_live_empty and not (triage or rca or threat_intel):
        wazuh_ip = get_wazuh_ova_ip()
        webhook_port = get_webhook_port()
        return (
            f"### [Deterministic CoT] Trạng thái Trực tiếp Wazuh OVA: Chưa nhận được Cảnh báo\n\n"
            f"- **Mã phiên sự cố:** `{inc_id}`\n"
            f"- **Trạng thái:** `Đang trực tuyến (Live Webhook Mode)`\n"
            f"- **Nhật ký nhận được:** `0 log`\n\n"
            f"ℹ️ **Hệ thống đang túc trực tại endpoint `:{webhook_port}/api/v1/wazuh-alert` "
            f"nhưng máy chủ Wazuh OVA ({wazuh_ip}) chưa gửi bất kỳ cảnh báo nào sang.**\n\n"
            f"**Cách thực hiện tiếp theo:**\n"
            f"1. Tạo sự kiện an ninh trên Agent Wazuh để Wazuh Manager quét và tự động đẩy cảnh báo qua Webhook.\n"
            f"2. Hoặc nếu muốn kiểm thử quy trình điều tra ngay, hãy chọn "
            f"**'📁 2. Kịch bản kiểm nghiệm mẫu (Offline Replay Datasets)'** ở menu bên trái."
        )

    if is_ioc:
        iocs = (
            getattr(threat_intel, "extracted_iocs", None) or getattr(threat_intel, "indicators", [])
            if threat_intel
            else []
        )
        if iocs:
            ioc_lines = []
            for item in iocs[:5]:
                ioc_type = getattr(item, "ioc_type", "IoC")
                ioc_type_val = ioc_type.value if hasattr(ioc_type, "value") else str(ioc_type)
                val = getattr(item, "value", "")
                score = getattr(item, "reputation_score", 85)
                mal = "ĐỘC HẠI" if getattr(item, "is_malicious", True) else "Bình thường"
                ioc_lines.append(
                    f"- **[{ioc_type_val}]** `{val}` | Điểm độc hại: **{score}/100** ({mal})"
                )
            return (
                f"### [Deterministic CoT] Tra cứu Chỉ số Tình báo Mối đe dọa (CTI & IoC)\n\n"
                f"Hệ thống đã thu thập và đối soát các chỉ số IoC của sự cố **{inc_id}**:\n\n"
                + "\n".join(ioc_lines)
                + "\n\n**Khuyến nghị phản ứng:** Chặn lập tức các IP/Domain trên Gateway Firewall "
                "và phong tỏa Hash trên toàn bộ Endpoint EDR."
            )
        return (
            f"### [Deterministic CoT] Tra cứu Chỉ số Tình báo Mối đe dọa (CTI & IoC) - {inc_id}\n\n"
            f"ℹ️ **Không phát hiện IoC độc hại:** Sự cố hiện tại chưa ghi nhận địa chỉ IP, "
            f"Domain hay Hash tệp độc hại nào cần xử lý."
        )

    if is_summary:
        if not triage:
            return (
                f"### [Deterministic CoT] Tóm tắt Sự cố ({inc_id})\n\n"
                f"- **Mức độ nghiêm trọng:** `Chưa phân loại`\n"
                f"- **Trạng thái phân tích:** `{status_label}`\n"
                f"- **Tình trạng:** Sự cố mới được tiếp nhận và chưa chạy qua bước phân loại sơ bộ (Triage Agent).\n\n"
                f"**Đề xuất hành động:** Vui lòng nhấn **'🚀 Chạy Hết'** để hệ thống Multi-Agent thực thi phân tích."
            )

        pending_count = len([a for a in actions if getattr(a, "is_approved", None) is None])
        approved_count = len([a for a in actions if getattr(a, "is_approved", False) is True])
        return (
            f"### [Deterministic CoT] Tóm tắt Sự cố ({inc_id})\n\n"
            f"- **Mức độ nghiêm trọng:** `{severity_val}`\n"
            f"- **Trạng thái phân tích:** `{status_label}`\n"
            f"- **Loại hình tấn công:** {attack_type}\n"
            f"- **Tóm tắt phát hiện:** {triage_summary}\n\n"
            f"**Tình trạng khuyến nghị ứng phó:**\n"
            f"- Đã thẩm định: **{approved_count}** khuyến nghị\n"
            f"- Đang chờ thẩm định HITL: **{pending_count}** khuyến nghị\n\n"
            f"**Đề xuất hành động tiếp theo:** Chuyên viên SOC cần hoàn tất thẩm định các hành động "
            f"khuyến nghị và chuyển đội SOC triển khai xử lý thủ công."
        )

    if is_rca:
        if not rca:
            return (
                f"### [Deterministic CoT] Phân tích Nguyên nhân Gốc rễ (RCA) - {inc_id}\n\n"
                f"⚠️ **Chưa có dữ liệu RCA:** Sự cố `{inc_id}` hiện chưa hoàn tất phân tích nguyên nhân "
                f"gốc rễ hoặc chưa có log tiến trình Sysmon.\n\n"
                f"**Chỉ dẫn:** Vui lòng nhấn nút **'🚀 Chạy Hết'** hoặc **'⏭️ Từng bước'** "
                f"trên thanh thao tác bên trái để kích hoạt các Agent phân tích cây tiến trình và chuỗi tấn công."
            )

        initial_vector = getattr(rca, "initial_access_vector", "Chưa xác định")
        rca_summary = getattr(rca, "root_cause_summary", "Chưa có tóm tắt nguyên nhân gốc rễ")
        tactics = getattr(rca, "mitre_tactics", [])
        process_tree = getattr(rca, "process_tree", []) or []

        if process_tree:
            tree_str = "\n".join(
                [
                    f"  - [{p.process_id}] {p.process_name} (Lệnh: `{p.command_line[:60]}...`)"
                    f"{' [MÃ ĐỘC GỐC]' if getattr(p, 'is_malicious_origin', False) else ''}"
                    for p in process_tree[:5]
                ]
            )
        else:
            tree_str = "  - Không phát hiện tiến trình độc hại nào trong cây tiến trình."

        tactics_str = ", ".join(tactics) if isinstance(tactics, list) and tactics else "Chưa có"
        return (
            f"### [Deterministic CoT] Phân tích Nguyên nhân Gốc rễ (RCA) - {inc_id}\n\n"
            f"**1. Phương thức xâm nhập ban đầu (Initial Access):**\n"
            f"- Nhận diện: **{initial_vector}**\n\n"
            f"**2. Cây tiến trình điều tra (Process Lineage):**\n"
            f"{tree_str}\n\n"
            f"**3. Suy luận kỹ thuật (Root Cause Summary):**\n"
            f"{rca_summary}\n\n"
            f"**4. Chiến thuật MITRE ATT&CK liên quan:**\n"
            f"- {tactics_str}\n\n"
            f"**5. Đánh giá chuyên viên:** Tiến trình gốc cần được giám sát và xử lý theo quy trình ứng phó sự cố."
        )

    if is_action:
        if actions:
            action_items = []
            for act in actions:
                act_id = getattr(act, "action_id", "ACT-XXX")
                act_type = getattr(act, "action_type", "")
                act_type_val = act_type.value if hasattr(act_type, "value") else str(act_type)
                target = getattr(act, "target", "")
                appr = getattr(act, "is_approved", None)
                status_badge = (
                    "ĐÃ DUYỆT" if appr is True else ("TỪ CHỐI" if appr is False else "CHỜ DUYỆT")
                )
                action_items.append(
                    f"- **{act_id}**: `{act_type_val}` đối tượng `{target}` -> [{status_badge}]"
                )
            action_str = "\n".join(action_items)
        else:
            action_str = "- Không có hành động nào được ghi nhận."

        return (
            f"### [Deterministic CoT] Danh mục Hành động Ứng phó ({inc_id})\n\n"
            f"{action_str}\n\n"
            f"Chuyên viên có thể nhập: `duyệt [Mã Action]` hoặc `duyệt tất cả` để Trợ lý SOC thực thi."
        )

    if not triage:
        return (
            f"### [Deterministic CoT] Tổng quan Sự cố - {inc_id}\n\n"
            f"- **Trạng thái phân tích:** `{status_label}`\n"
            f"- **Tình trạng:** Sự cố mới tiếp nhận, chưa có kết quả phân loại từ các Agent.\n"
            f"- **Chỉ dẫn:** Nhấn **'🚀 Chạy Hết'** trên menu bên trái để kích hoạt tiến trình điều tra tự động."
        )

    return (
        f"### [Deterministic CoT] Phân tích Hỗ trợ Điều tra - {inc_id}\n\n"
        f"- **Trạng thái phân tích:** `{status_label}` | **Mức độ:** `{severity_val}`\n"
        f"- **Tóm lược:** {triage_summary}\n"
        f"- **Chỉ dẫn:** Chuyên viên có thể hỏi sâu về:\n"
        f"  1. *Nguyên nhân gốc rễ và cây tiến trình (RCA)*\n"
        f"  2. *Danh mục IoC độc hại và độ nguy hiểm (CTI)*\n"
        f"  3. *Tóm tắt sự cố*\n"
        f"  4. *Phê duyệt hoặc từ chối hành động ứng phó (HITL Approve/Reject)*"
    )


def deterministic_cot_generate(
    prompt: str,
    system_prompt: str,
    stream: bool = False,
    incident_state: Optional[Any] = None,
    response_format: Optional[Dict[str, Any]] = None,
) -> Union[str, Iterator[str]]:
    """Tạo phản hồi CoT ngoại tuyến (text hoặc stream từng từ) không phụ thuộc API."""
    del system_prompt
    if response_format and isinstance(response_format, dict) and "json" in str(response_format).lower():
        inc_id = getattr(incident_state, "incident_id", "INC-LOCAL") if incident_state else "INC-LOCAL"
        status = getattr(incident_state, "status", None)
        status_val = status.value if hasattr(status, "value") else str(status or "NEW")
        triage = getattr(incident_state, "triage_result", None)
        sev = getattr(triage, "severity", None)
        sev_val = sev.value if hasattr(sev, "value") else str(sev or "MEDIUM")
        summary = (
            getattr(triage, "summary", "Phát hiện sự cố từ Deterministic Fallback Engine")
            if triage
            else "Phát hiện sự cố từ Deterministic Fallback Engine"
        )
        attack_type = (
            getattr(incident_state, "attack_type", "Chưa phân loại")
            if incident_state
            else "Chưa phân loại"
        )
        json_payload = {
            "incident_id": inc_id,
            "status": status_val,
            "severity": sev_val,
            "is_incident": True,
            "attack_type": attack_type,
            "summary": summary,
            "mode": "deterministic_fallback",
        }
        text = json.dumps(json_payload, ensure_ascii=False, indent=2)
    else:
        text = build_deterministic_text(prompt, incident_state)

    if not stream:
        return text

    def _chunk_generator() -> Iterator[str]:
        words = text.split(" ")
        for idx, word in enumerate(words):
            yield word + (" " if idx < len(words) - 1 else "")

    return _chunk_generator()
