"""Threat Intelligence presentation templates for CTI enrichment summaries and prompts."""

from __future__ import annotations

from typing import Optional, Sequence, Union


def format_enrichment_summary(
    is_malicious: bool,
    malicious_count: int,
    total_iocs: int,
    threat_score: Union[int, float],
    threat_actors: Sequence[str],
    mitre_count: int,
    llm_assessment: Optional[str] = None,
) -> str:
    """Format the CTI enrichment summary banner covering IoCs, threat actors, and MITRE count."""
    status_label = "PHÁT HIỆN CHỈ DẤU ĐỘC HẠI" if is_malicious else "CHƯA GHI NHẬN IOC ĐỘC HẠI RÕ RÀNG"
    actors_text = ", ".join(threat_actors) if threat_actors else "Chưa định danh nhóm tấn công cụ thể"
    lines = [
        f"[CTI Enrichment] Trạng thái: {status_label}",
        f"• IoC độc hại / Tổng IoC: {malicious_count}/{total_iocs} (Threat Score: {int(round(float(threat_score)))}/100)",
        f"• Nhóm đe dọa liên quan: {actors_text}",
        f"• Kỹ thuật MITRE ATT&CK ánh xạ: {mitre_count}",
    ]
    if llm_assessment:
        lines.append(f"• Đánh giá nhận thức CTI (LLM): {llm_assessment.strip()}")
    return "\n".join(lines)


def format_cti_transition_message(
    total_iocs: int,
    malicious_count: int,
    threat_score: Union[int, float],
) -> str:
    """Format the concise pipeline transition message after Threat Intel enrichment completes."""
    return (
        f"[Threat Intel] Đã làm giàu {total_iocs} IoC "
        f"({malicious_count} độc hại, Threat Score={int(round(float(threat_score)))}/100)."
    )


def format_cti_llm_prompt_layout(
    header_block: str,
    det_mitre_hint: str,
    ioc_hint: str,
    rag_hint: str,
    safe_behavior: str,
) -> str:
    """Assemble the structured Vietnamese/English prompt section layout for CTI LLM analysis."""
    return "\n".join(
        [
            "Bạn là chuyên gia Threat Intelligence (CTI Tier 3) trong hệ thống SOC.",
            "Hãy phân tích mối đe dọa dựa trên ngữ cảnh đã kiểm chứng dưới đây và trả về JSON hợp lệ.",
            "",
            "=== THÔNG TIN SỰ CỐ ===",
            header_block,
            "",
            "=== HÀNH VI & CHỮ KÝ PHÁT HIỆN ===",
            safe_behavior,
            "",
            "=== KỸ THUẬT MITRE DETERMINISTIC ===",
            det_mitre_hint,
            "",
            "=== CHỈ DẤU IOC ĐÃ TRA CỨU ===",
            ioc_hint,
            "",
            "=== TRI THỨC THAM CHIẾU (RAG CTI/MITRE) ===",
            rag_hint,
        ]
    )
