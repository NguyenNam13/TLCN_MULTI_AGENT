"""DFIR root-cause summary, chronological timeline, and LLM cognitive narrative templates."""

from __future__ import annotations

from typing import Any, Optional, Sequence

RCA_REPORT_TITLE = "[BÁO CÁO PHÂN TÍCH NGUYÊN NHÂN GỐC RỄ - SOC TIER 3 / DFIR]"
RCA_LLM_COGNITIVE_HEADING = "### 🧠 Phân tích Nhận thức Chuyên sâu (LLM Cognitive Narrative):"


def format_timeline_action_desc(kind: str, **kwargs: Any) -> str:
    """Format one chronological timeline action description from event metadata."""
    proc_name = str(kwargs.get("proc_name") or "unknown")
    cmd_part = str(kwargs.get("cmd_part") or "")
    rule_desc = str(kwargs.get("rule_desc") or kwargs.get("description") or "Không có mô tả")
    src_ip = str(kwargs.get("src_ip") or "unknown")
    dst_ip = str(kwargs.get("dst_ip") or "unknown")
    dst_port = str(kwargs.get("dst_port") or "?")
    file_path = str(kwargs.get("file_path") or "unknown")
    user_name = str(kwargs.get("user_name") or "unknown")
    pid = str(kwargs.get("pid") or "?")
    ppid = str(kwargs.get("ppid") or "?")

    if kind == "network":
        return (
            f"Tiến trình {proc_name} thiết lập kết nối mạng từ {src_ip} tới "
            f"{dst_ip}:{dst_port} ({rule_desc})"
        )
    if kind == "file":
        return f"Tiến trình {proc_name} thao tác tệp tin '{file_path}' ({rule_desc})"
    if kind == "auth":
        return f"Hoạt động xác thực / đặc quyền liên quan tài khoản '{user_name}' ({rule_desc})"
    if kind == "process":
        cmd_suffix = f" | CommandLine: {cmd_part}" if cmd_part else ""
        return f"Khởi chạy tiến trình {proc_name} (PID={pid}, PPID={ppid}){cmd_suffix}"
    return f"Sự kiện cảnh báo: {rule_desc}"


def format_timeline_entry(
    ts_utc_str: str,
    ts_ict_str: str,
    proc_name: str,
    action_desc: str,
) -> str:
    """Format a dual-timezone UTC + ICT chronological timeline entry line."""
    return f"- [{ts_utc_str} | {ts_ict_str}] [{proc_name}] {action_desc}"


def format_root_cause_summary(
    initial_vector: str,
    patient_zero_info: str,
    tree_flow: str,
    process_count: int,
    tactics_str: str,
    c2_info: str,
    timeline_count: int,
    patient_zero_name: Optional[str] = None,
) -> str:
    """Assemble the 6-section Tier-3 DFIR root-cause analysis report."""
    pz_suffix = f" (Tiến trình gốc: {patient_zero_name})" if patient_zero_name else ""
    sections = [
        RCA_REPORT_TITLE,
        f"1. Vector khởi phát (Initial Access Vector): {initial_vector}",
        f"2. Điểm bùng phát đầu tiên (Patient Zero): {patient_zero_info}{pz_suffix}",
        f"3. Chuỗi cây tiến trình (Process Execution Tree - {process_count} tiến trình):\n   {tree_flow}",
        f"4. Chiến thuật & Chuỗi xâm nhập (MITRE Tactics): {tactics_str}",
        f"5. Hạ tầng kết nối ngoài / C2 (External Endpoints): {c2_info}",
        f"6. Dòng thời gian tái dựng (Timeline Events): Đã tương quan {timeline_count} mốc thời gian UTC/ICT.",
    ]
    return "\n".join(sections)


def format_rca_narrative_bullets(
    root_cause_summary_text: str = "",
    initial_vector: str = "",
    attack_chain: Sequence[str] = (),
    dwell_time_estimate: str = "",
    confidence_level: Optional[float] = None,
) -> str:
    """Format structured bullet points merged from RCA LLM cognitive analysis."""
    bullets: list[str] = []
    if root_cause_summary_text:
        bullets.append(f"- **Tóm tắt nguyên nhân gốc rễ:** {root_cause_summary_text}")
    if initial_vector:
        bullets.append(f"- **Vector xâm nhập ban đầu:** {initial_vector}")
    if attack_chain:
        bullets.append(f"- **Chuỗi tấn công:** {' → '.join(attack_chain)}")
    if dwell_time_estimate:
        bullets.append(f"- **Ước lượng thời gian lưu trú (Dwell Time):** {dwell_time_estimate}")
    if confidence_level is not None:
        bullets.append(f"- **Độ tin cậy phân tích RCA:** {confidence_level:.1%}")
    return "\n".join(bullets)


def format_llm_narrative_section(base_summary: str, narrative: str) -> str:
    """Append the LLM cognitive narrative heading and body under the deterministic RCA summary."""
    cleaned_narrative = (narrative or "").strip()
    if not cleaned_narrative:
        return base_summary
    base = (base_summary or "").rstrip()
    return f"{base}\n\n{RCA_LLM_COGNITIVE_HEADING}\n{cleaned_narrative}"


def format_rca_transition_message(
    process_count: int,
    timeline_count: int,
    has_llm_narrative: bool = False,
) -> str:
    """Format the concise pipeline transition message after RCA completes."""
    mode = "DFIR + LLM Cognitive" if has_llm_narrative else "Deterministic DFIR"
    return (
        f"[RCA] Hoàn tất phân tích nguyên nhân gốc rễ ({mode}): "
        f"{process_count} tiến trình, {timeline_count} mốc timeline."
    )
