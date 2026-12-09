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
    score_int = int(round(float(threat_score)))
    if malicious_count > 0:
        status_label = "PHÁT HIỆN CHỈ DẤU ĐỘC HẠI"
        ioc_line = f"• IoC độc hại / Tổng IoC: {malicious_count}/{total_iocs} (Threat Score: {score_int}/100)"
    elif total_iocs > 0 and is_malicious:
        status_label = "CHƯA GHI NHẬN IOC TRÊN FEED CÔNG CỘNG (CẢNH BÁO THEO HÀNH VI)"
        ioc_line = f"• IoC đã kiểm tra: {total_iocs} (0 khớp blacklist công cộng; đối chiếu ngữ cảnh nội bộ)"
    elif total_iocs == 0 and is_malicious:
        status_label = "KHÔNG CÓ IOC MẠNG — PHÁT HIỆN THEO HÀNH VI ENDPOINT (MITRE ATT&CK)"
        ioc_line = "• IoC mạng/hash bên ngoài: 0 (Sự cố hành vi nội bộ Endpoint — đánh giá theo MITRE ATT&CK)"
    else:
        status_label = "CHƯA GHI NHẬN IOC ĐỘC HẠI RÕ RÀNG"
        ioc_line = f"• IoC độc hại / Tổng IoC: {malicious_count}/{total_iocs} (Threat Score: {score_int}/100)"

    actors_text = ", ".join(threat_actors) if threat_actors else "Chưa định danh nhóm tấn công cụ thể"
    lines = [
        f"[CTI Enrichment] Trạng thái: {status_label}",
        ioc_line,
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
