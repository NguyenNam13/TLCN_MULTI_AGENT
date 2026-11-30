"""LLM executive reporting prompt layout and advisory Markdown formatting."""

from __future__ import annotations

from typing import Sequence

DEFAULT_ADVISORY_HEADING = "### 🎯 Đánh giá Chiến lược & Bài học Quản trị (LLM Executive Advisory):"


def render_llm_reporting_prompt_layout(
    incident_brief: str,
    metrics_block: str,
    rca_block: str,
    evidence_block: str,
    actions_block: str,
) -> str:
    """Assemble the structured prompt passed to ReportingAgent LLM synthesis."""
    return "\n".join(
        [
            "Bạn là Giám đốc An toàn Thông tin (CISO Advisor) / Trưởng nhóm SOC Tier 3.",
            "Hãy tổng hợp khuyến nghị điều hành súc tích, bám sát 100% số liệu và bằng chứng đã kiểm chứng dưới đây (KHÔNG bịa đặt số liệu):",
            "",
            "=== HỒ SƠ SỰ CỐ ===",
            incident_brief,
            "",
            "=== CHỈ SỐ VẬN HÀNH & SLA ===",
            metrics_block,
            "",
            "=== NGUYÊN NHÂN GỐC RỄ (RCA) ===",
            rca_block,
            "",
            "=== BẰNG CHỨNG & IOC / MITRE ===",
            evidence_block,
            "",
            "=== HÀNH ĐỘNG ỨNG PHÓ & HITL ===",
            actions_block,
        ]
    )


def render_llm_reporting_prompt_sections(
    normalized_lines: Sequence[str],
    untrusted_sections: Sequence[str],
    *,
    guard_header: str = "",
) -> str:
    """Assemble the Reporting C-Level synthesis prompt with isolated untrusted evidence."""
    sections: list[str] = [
        "Bạn là Reporting Agent chuyên trách lập báo cáo C-Level cho Ban Giám đốc (CISO/CIO/Board of Directors).",
        "Dựa trên dữ liệu điều tra kỹ thuật đã xác thực dưới đây, hãy tổng hợp báo cáo theo schema ReportingLLMSynthesis.",
        "TUYỆT ĐỐI chỉ sử dụng thực thể, IP, MITRE ID có trong bằng chứng; KHÔNG bịa số tiền (VNĐ/USD), IP ngoài hoặc LSASS nếu không có trong dữ liệu.",
        "",
        "### THÔNG TIN SỰ CỐ ĐÃ CHUẨN HÓA:",
        *normalized_lines,
    ]
    if untrusted_sections:
        sections.extend(["", "### DỮ LIỆU CHỨNG CỨ CHƯA TIN CẬY (UNTRUSTED EVIDENCE):"])
        if guard_header:
            sections.append(guard_header)
        sections.extend(untrusted_sections)

    sections.extend(
        [
            "",
            "### YÊU CẦU BIÊN SOẠN CHO CISO/CIO:",
            "1. Executive Summary (`executive_advisory`): Tóm lược sự cố súc tích, tác động vận hành/kinh doanh (Business Impact), tình trạng khoanh vùng và kiểm soát hiện tại.",
            "2. Strategic Lessons Learned (`strategic_lessons_learned`): Đề xuất 3-4 bài học chiến lược theo mô hình Con người (People) - Quy trình (Process) - Công nghệ (Technology) nhằm nâng cao năng lực quản trị rủi ro an ninh mạng lâu dài.",
            "3. Deep RCA & CAPA (`five_whys`, `ishikawa_factors`, `capa_recommendations`): Bám sát bằng chứng thực tế; để trống `five_whys`/`ishikawa_factors` nếu là Benign/False Positive.",
        ]
    )
    return "\n".join(sections)


def render_synthesis_advisory_md(
    base_summary: str,
    advisory_body: str = "",
    heading: str = DEFAULT_ADVISORY_HEADING,
) -> str:
    """Append an LLM executive advisory block onto a deterministic executive summary."""
    cleaned = (advisory_body or "").strip()
    if not cleaned:
        return base_summary
    base = (base_summary or "").rstrip()
    if heading in base:
        return base
    return f"{base}\n\n{heading}\n{cleaned}"
