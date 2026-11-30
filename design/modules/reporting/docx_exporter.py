"""DOCX styling and table layout renderer for official HCMUTE SOC reports."""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor

from design.tokens.colors import DOCX_CRIMSON_RGB, DOCX_NAVY_RGB
from design.tokens.spacing import (
    DOCX_DIVIDER_CHAR,
    DOCX_DIVIDER_REPEAT,
    DOCX_PAGE_MARGINS_INCHES,
)
from design.tokens.status_labels import (
    DEFAULT_DOCX_DEPARTMENT_NAME,
    DEFAULT_DOCX_ORGANIZATION_NAME,
    DEFAULT_DOCX_SUBTITLE,
)
from design.tokens.typography import DOCX_FONT_SIZES


def _navy_color() -> RGBColor:
    return RGBColor(*DOCX_NAVY_RGB)


def _crimson_color() -> RGBColor:
    return RGBColor(*DOCX_CRIMSON_RGB)


def _render_styled_table(
    doc: Any,
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
) -> Any:
    """Create a Light Grid Accent 1 Word table with bold header labels."""
    table = doc.add_table(rows=1, cols=len(headers))
    try:
        table.style = "Light Grid Accent 1"
    except KeyError:
        table.style = "Table Grid"

    hdr_cells = table.rows[0].cells
    for idx, label in enumerate(headers):
        hdr_cells[idx].text = str(label)
        for paragraph in hdr_cells[idx].paragraphs:
            for run in paragraph.runs:
                run.bold = True

    for row_vals in rows:
        row_cells = table.add_row().cells
        for idx, val in enumerate(row_vals):
            row_cells[idx].text = str(val)
    return table


def apply_docx_page_layout(doc: Any) -> None:
    """Configure 1-inch page margins across all document sections."""
    for section in doc.sections:
        section.top_margin = Inches(DOCX_PAGE_MARGINS_INCHES["top"])
        section.bottom_margin = Inches(DOCX_PAGE_MARGINS_INCHES["bottom"])
        section.left_margin = Inches(DOCX_PAGE_MARGINS_INCHES["left"])
        section.right_margin = Inches(DOCX_PAGE_MARGINS_INCHES["right"])


def render_docx_header(
    doc: Any,
    org_name: str = DEFAULT_DOCX_ORGANIZATION_NAME,
    dept_name: str = DEFAULT_DOCX_DEPARTMENT_NAME,
    subtitle: str = DEFAULT_DOCX_SUBTITLE,
) -> None:
    """Render centered Navy university/organization banner block at top of DOCX."""
    p_org = doc.add_paragraph()
    p_org.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_org = p_org.add_run(org_name)
    r_org.bold = True
    r_org.font.size = Pt(DOCX_FONT_SIZES["org_pt"])
    r_org.font.color.rgb = _navy_color()

    p_dept = doc.add_paragraph()
    p_dept.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_dept = p_dept.add_run(dept_name)
    r_dept.bold = True
    r_dept.font.size = Pt(DOCX_FONT_SIZES["dept_pt"])
    r_dept.font.color.rgb = _navy_color()

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_sub = p_sub.add_run(subtitle)
    r_sub.italic = True
    r_sub.font.size = Pt(DOCX_FONT_SIZES["subtitle_pt"])


def render_docx_title(doc: Any, title: str) -> None:
    """Render Crimson 18pt main incident title followed by a decorative divider."""
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_title = p_title.add_run(title)
    r_title.bold = True
    r_title.font.size = Pt(DOCX_FONT_SIZES["title_pt"])
    r_title.font.color.rgb = _crimson_color()

    p_div = doc.add_paragraph()
    p_div.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_div = p_div.add_run(DOCX_DIVIDER_CHAR * DOCX_DIVIDER_REPEAT)
    r_div.font.color.rgb = _navy_color()


def render_docx_metadata(
    doc: Any,
    metadata_rows: Sequence[Tuple[str, str]],
) -> Any:
    """Render a clean 2-column metadata summary table."""
    if not metadata_rows:
        return None
    formatted_rows = [(str(k), str(v)) for k, v in metadata_rows]
    return _render_styled_table(doc, ["Thông số Hồ sơ", "Giá trị Ghi nhận"], formatted_rows)


def render_docx_heading(doc: Any, text: str, level: int = 1) -> Any:
    """Add a styled Navy heading at the requested outline level."""
    heading = doc.add_heading(str(text), level=level)
    for run in heading.runs:
        run.font.color.rgb = _navy_color()
    return heading


def render_docx_ioc_table(doc: Any, iocs: Sequence[Dict[str, Any]]) -> Any:
    """Render the IoC findings table into the DOCX document."""
    if not iocs:
        return doc.add_paragraph("Không ghi nhận chỉ dấu IoC đáng kể.")
    rows = []
    for item in iocs:
        rows.append(
            [
                str(item.get("ioc_type", item.get("type", "N/A"))),
                str(item.get("value", "N/A")),
                str(item.get("risk_score", item.get("threat_score", 0))),
                "Có (Malicious)" if item.get("is_malicious", False) else "Không / Chưa rõ",
            ]
        )
    return _render_styled_table(doc, ["Loại", "Giá trị", "Điểm nguy cơ", "Độc hại"], rows)


def _map_docx_nist_phase(phase_raw: Any) -> str:
    norm = str(phase_raw or "").strip().upper()
    if "CONTAIN" in norm:
        return "Khoanh vùng (Containment)"
    if "ERADICAT" in norm:
        return "Triệt tiêu (Eradication)"
    if "RECOVER" in norm:
        return "Khôi phục (Recovery)"
    if "DETECT" in norm or "TRIAGE" in norm:
        return "Phát hiện & Phân tích"
    return "Ứng phó (Response)"


def render_docx_action_table(
    doc: Any,
    actions: Sequence[Dict[str, Any]],
    status_resolver: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Any:
    """Render the response action plan table with NIST phase and advisory recommendation columns."""
    if not actions:
        return doc.add_paragraph("Không có hành động ứng phó nào được đề xuất.")
    rows = []
    for act in actions:
        resolved_status = (
            status_resolver(act)
            if status_resolver is not None
            else str(act.get("status_display") or act.get("status") or "Đề xuất cho SOC (Chưa thực thi)")
        )
        phase_disp = act.get("phase_display") or _map_docx_nist_phase(act.get("phase"))
        rows.append(
            [
                str(act.get("action_type", "N/A")),
                str(act.get("target", "N/A")),
                str(act.get("priority", "N/A")),
                phase_disp,
                resolved_status,
            ]
        )
    return _render_styled_table(
        doc,
        ["Loại hành động", "Mục tiêu", "Độ ưu tiên", "Giai đoạn (NIST)", "Trạng thái khuyến nghị"],
        rows,
    )


def render_docx_footer(doc: Any, created_str: str) -> None:
    """Render the NĐ 13/2023/NĐ-CP compliance footer and report generation timestamp."""
    doc.add_paragraph()
    p_div = doc.add_paragraph()
    p_div.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_div = p_div.add_run(DOCX_DIVIDER_CHAR * DOCX_DIVIDER_REPEAT)
    r_div.font.color.rgb = _navy_color()

    p_footer = doc.add_paragraph()
    p_footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_note = p_footer.add_run(
        "Tài liệu nội bộ (CONFIDENTIAL) — Tuân thủ quy trình bảo vệ dữ liệu theo Nghị định 13/2023/NĐ-CP.\n"
        f"Thời điểm tạo báo cáo: {created_str}"
    )
    r_note.italic = True
    r_note.font.size = Pt(DOCX_FONT_SIZES["subtitle_pt"])
