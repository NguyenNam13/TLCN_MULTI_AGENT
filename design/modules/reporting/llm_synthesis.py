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
            "1. Executive Summary (`executive_advisory`): Câu đầu tiên PHẢI nêu thẳng hành vi/bằng chứng kích hoạt đặc thù của sự cố này (Wazuh Rule, tiến trình, tệp tin hoặc IP cụ thể), tránh mở đầu chung chung; sau đó tóm lược tác động vận hành/kinh doanh và tình trạng kiểm soát hiện tại (tối đa 3-4 câu súc tích).",
            "2. Strategic Lessons Learned (`strategic_lessons_learned`): Đề xuất tối đa 3 bài học chiến lược ngắn gọn gắn với điểm yếu kỹ thuật vừa phát hiện theo mô hình Con người (People) - Quy trình (Process) - Công nghệ (Technology).",
            "3. Deep RCA & CAPA (`five_whys`, `ishikawa_factors`, `capa_recommendations`): Mỗi hạng mục viết súc tích, gắn trực tiếp thực thể quan sát được (tối đa 4 bước `five_whys`, 3 nhánh `ishikawa_factors`, 3-4 mục `capa_recommendations`); để trống `five_whys`/`ishikawa_factors` nếu là Benign/False Positive.",
        ]
    )
    return "\n".join(sections)


def render_synthesis_advisory_md(
    base_summary: str,
    advisory_body: str = "",
    heading: str = DEFAULT_ADVISORY_HEADING,
) -> str:
    """Place LLM executive advisory FIRST (inverted pyramid), followed by trigger/base summary."""
    cleaned = (advisory_body or "").strip()
    if not cleaned:
        return base_summary
    base = (base_summary or "").strip()
    if heading in base:
        return base
    if not base:
        return f"{heading}\n{cleaned}"
    return f"{heading}\n{cleaned}\n\n### 📌 Hồ sơ & Dấu hiệu Kích hoạt:\n{base}"
