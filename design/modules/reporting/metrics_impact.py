"""Operational SLA metrics, CIA Triad impact text, and regulatory compliance labels."""

from __future__ import annotations

from typing import Dict, Optional

from design.tokens.status_labels import (
    DEFAULT_ORGANIZATION_NAME,
    SLA_THRESHOLD_SECONDS,
    STATUS_DISPLAY_MAP,
    UNASSESSED_CONFIDENCE_LABEL,
    UNMEASURED_METRIC_LABEL,
    UNMEASURED_SHORT_LABEL,
)

__all__ = [
    "DEFAULT_ORGANIZATION_NAME",
    "SLA_THRESHOLD_SECONDS",
    "STATUS_DISPLAY_MAP",
    "UNASSESSED_CONFIDENCE_LABEL",
    "UNMEASURED_METRIC_LABEL",
    "UNMEASURED_SHORT_LABEL",
    "format_cia_assessment_texts",
    "format_compliance_note_text",
    "format_sla_status_text",
    "resolve_status_display",
]


def resolve_status_display(status_value: str) -> str:
    """Resolve an IncidentStatus string code into its bilingual display label."""
    key = str(status_value or "").upper().split(".")[-1]
    return STATUS_DISPLAY_MAP.get(key, key or "UNKNOWN")


def format_sla_status_text(
    sla_met: Optional[bool],
    mttr_seconds: Optional[float],
    threshold_seconds: float = SLA_THRESHOLD_SECONDS,
    *,
    mttr_display: Optional[str] = None,
) -> str:
    """Format the SLA target evaluation line against the 4-hour incident containment threshold."""
    if sla_met is None or mttr_seconds is None:
        return UNMEASURED_METRIC_LABEL
    hours_limit = threshold_seconds / 3600.0
    measured = mttr_display or f"{mttr_seconds:.1f}s"
    if sla_met:
        return f"Đạt ngưỡng tham chiếu {hours_limit:.0f} giờ (MTTR thực đo: {measured})"
    return f"Vượt ngưỡng tham chiếu {hours_limit:.0f} giờ (MTTR thực đo: {measured})"


def format_cia_assessment_texts(
    attack_cat: str,
    is_fp: bool,
    severity_str: str,
) -> Dict[str, Dict[str, str]]:
    """Build Vietnamese CIA Triad impact level and explanatory text templates."""
    if is_fp:
        return {
            "confidentiality": {
                "level": "Không ảnh hưởng (None)",
                "note": "Cảnh báo được xác nhận là dương tính giả; không ghi nhận rò rỉ dữ liệu.",
            },
            "integrity": {
                "level": "Không ảnh hưởng (None)",
                "note": "Không có thay đổi trái phép đối với tệp hệ thống hoặc cấu hình.",
            },
            "availability": {
                "level": "Không ảnh hưởng (None)",
                "note": "Dịch vụ và tài nguyên mạng hoạt động bình thường.",
            },
        }

    cat = str(attack_cat or "").upper()
    sev = str(severity_str or "MEDIUM").upper()

    if "RANSOMWARE" in cat or "IMPACT" in cat:
        return {
            "confidentiality": {
                "level": "Cao (High)",
                "note": "Nguy cơ trích xuất dữ liệu trước khi mã hóa (double extortion).",
            },
            "integrity": {
                "level": "Nghiêm trọng (Critical)",
                "note": "Tệp dữ liệu và bản sao dự phòng có nguy cơ bị mã hóa/phá hủy.",
            },
            "availability": {
                "level": "Nghiêm trọng (Critical)",
                "note": "Gián đoạn trực tiếp hoạt động hệ thống và dịch vụ nghiệp vụ.",
            },
        }

    if "CREDENTIAL" in cat or "PHISHING" in cat or "PRIVILEGE" in cat:
        return {
            "confidentiality": {
                "level": "Cao (High)",
                "note": "Rủi ro lộ lọt thông tin xác thực, token phiên và dữ liệu nhạy cảm.",
            },
            "integrity": {
                "level": "Trung bình – Cao (Medium-High)",
                "note": "Kẻ tấn công có thể lợi dụng quyền hợp lệ để chỉnh sửa cấu hình/dữ liệu.",
            },
            "availability": {
                "level": "Thấp – Trung bình (Low-Medium)",
                "note": "Ảnh hưởng cục bộ khi thu hồi phiên và đặt lại thông tin đăng nhập.",
            },
        }

    default_level = "Cao (High)" if sev in {"CRITICAL", "HIGH"} else "Trung bình (Medium)"
    return {
        "confidentiality": {
            "level": default_level,
            "note": "Cần rà soát lưu lượng ra ngoài và truy cập dữ liệu liên quan đến IoC đã ghi nhận.",
        },
        "integrity": {
            "level": default_level,
            "note": "Cần kiểm tra tiến trình bất thường, tệp thực thi mới và dấu vết tồn lưu.",
        },
        "availability": {
            "level": "Thấp – Trung bình (Low-Medium)",
            "note": "Có thể phát sinh gián đoạn cục bộ trong quá trình cô lập và khắc phục.",
        },
    }


def format_compliance_note_text(
    severity_str: str = "MEDIUM",
    is_fp: bool = False,
    *,
    has_pii_or_exfil: Optional[bool] = None,
) -> str:
    """Format legal/regulatory reporting compliance guidance (NĐ 13/2023/NĐ-CP & Cục A05)."""
    if is_fp or has_pii_or_exfil is False:
        return (
            "Không phát hiện dữ liệu cá nhân (PII) bị lộ lọt — chưa kích hoạt nghĩa vụ báo cáo A05 NĐ 13/2023."
        )
    if has_pii_or_exfil is True:
        return (
            "Phát hiện dấu hiệu liên quan đến trích xuất/xâm phạm dữ liệu — cần đánh giá phạm vi dữ liệu cá nhân "
            "để thực hiện nghĩa vụ thông báo theo Nghị định 13/2023/NĐ-CP (Cục A05 trong 72 giờ nếu xác định lộ lọt PII)."
        )
    sev = str(severity_str or "MEDIUM").upper()
    if sev in {"CRITICAL", "HIGH"}:
        return (
            "Khuyến nghị đánh giá tác động dữ liệu cá nhân trong vòng 72 giờ theo Nghị định 13/2023/NĐ-CP "
            "(Điều 23) và phối hợp ứng cứu sự cố theo Thông tư 20/2017/TT-BTTTT nếu xác nhận có thất thoát dữ liệu."
        )
    return (
        "Lưu trữ hồ sơ nhật ký điều tra tối thiểu 12 tháng phục vụ kiểm toán nội bộ và đối chiếu "
        "tuân thủ Nghị định 13/2023/NĐ-CP."
    )
