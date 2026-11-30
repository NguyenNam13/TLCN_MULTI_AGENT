# -*- coding: utf-8 -*-
"""Standardized Vietnamese & bilingual status labels, RBAC labels, and organization constants."""

from typing import Dict

# Organization & Reporting metadata labels
DEFAULT_ORGANIZATION_NAME = "Hệ thống Điều tra An ninh Mạng HCMUTE"
DEFAULT_DOCX_ORGANIZATION_NAME = "TRƯỜNG ĐẠI HỌC SƯ PHẠM KỸ THUẬT TP. HỒ CHÍ MINH (HCMUTE)"
DEFAULT_DOCX_DEPARTMENT_NAME = "KHOA CÔNG NGHỆ THÔNG TIN - BỘ MÔN AN TOÀN THÔNG TIN"
DEFAULT_DOCX_SUBTITLE = "BÁO CÁO ĐIỀU TRA SỰ CỐ AN NINH MẠNG (SOC MULTI-AGENT)"
DEFAULT_SMTP_SENDER_NAME = "HCMUTE SOC Multi-Agent System"

# Metric & fallback labels
UNMEASURED_METRIC_LABEL = "Chưa đo lường (thiếu dữ liệu mốc thời gian)"
UNMEASURED_SHORT_LABEL = "N/A (Chưa đo)"
UNASSESSED_CONFIDENCE_LABEL = "Chưa đánh giá (thiếu Triage)"
SLA_THRESHOLD_SECONDS = 14400.0

# Duration unit display labels (Vietnamese)
DURATION_UNIT_LABELS: Dict[str, str] = {
    "ms": "ms",
    "seconds": "giây",
    "minutes": "phút",
    "hours": "giờ",
}

# IncidentStatus display map (string keys keep design/ decoupled from src.lib.schemas)
STATUS_DISPLAY_MAP: Dict[str, str] = {
    "NEW": "Mới tiếp nhận cảnh báo (NEW)",
    "TRIAGED": "Đã phân loại sơ bộ (TRIAGED)",
    "INVESTIGATING": "Đang điều tra & phân tích (INVESTIGATING)",
    "AWAITING_APPROVAL": "Chờ chuyên viên SOC thẩm định khuyến nghị (AWAITING_APPROVAL)",
    "CONTAINED": "Đã duyệt phương án khuyến nghị — Chờ đội SOC xử lý",
    "CLOSED_FALSE_POSITIVE": "Đã xác minh Dương tính giả (False Positive)",
    "RESOLVED": "Hoàn tất phân tích & Đã xuất báo cáo — Chờ đội SOC xử lý",
}

# RBAC Role labels & standard warning strings
RBAC_ROLE_LABELS: Dict[str, Dict[str, str]] = {
    "SOC Analyst (Tier 1/2)": {
        "title": "Phân tích viên Tier 1/2 (SOC Analyst)",
        "desc": "Khóa quyền duyệt hành động rủi ro cao (Cô lập/Diệt tiến trình).",
        "hitl_desc": "Phân tích viên Tier 1/2: Bị giới hạn các hành động rủi ro cao (Cần Manager duyệt)",
    },
    "SOC Manager (Incident Commander)": {
        "title": "Incident Commander (SOC Manager)",
        "desc": "Toàn quyền phê duyệt các biện pháp ngăn chặn khẩn cấp.",
        "hitl_desc": "Toàn quyền Incident Commander: Được duyệt ISOLATE_HOST & KILL_PROCESS",
    },
}

RBAC_HIGH_RISK_WARNING = (
    "Yêu cầu vai trò SOC Manager để phê duyệt hành động có rủi ro cao (Cô lập máy / Diệt tiến trình)"
)
RBAC_BATCH_LOCK_WARNING = (
    "Yêu cầu vai trò SOC Manager để duyệt tất cả do danh sách có hành động rủi ro cao (Cô lập máy / Diệt tiến trình)"
)
WHITELIST_GUARD_BATCH_WARNING = (
    "Process Whitelist Guard: Danh sách chứa hành động KILL_PROCESS nhắm vào tiến trình hệ thống trọng yếu."
)

# Severity display map for KPI metrics
SEVERITY_DISPLAY_MAP: Dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNKNOWN": "UNKNOWN",
}

# Email delivery badge labels
EMAIL_STATUS_LABELS: Dict[str, str] = {
    "SENT": "Đã gửi Gmail",
    "QUEUED_OUTBOX": "Outbox (.eml)",
    "FAILED": "Gửi lỗi",
    "SKIPPED_UNCONFIGURED": "Chưa cấu hình SMTP",
    "DEFAULT": "Chưa gửi",
}

# Graph node status badges
NODE_STATUS_BADGES: Dict[str, str] = {
    "COMPLETED": "Hoàn thành",
    "ACTIVE": "Đang phân tích",
    "HITL_ACTIVE": "Chờ phê duyệt HITL",
    "PENDING": "Chờ thực thi",
    "SKIPPED": "Bỏ qua (FP)",
}

# HITL action approval status badges
HITL_APPROVAL_BADGES: Dict[str, str] = {
    "ROLLED_BACK": "ĐÃ HOÀN TÁC (ROLLED BACK)",
    "APPROVED": "ĐÃ PHÊ DUYỆT (APPROVED)",
    "REJECTED": "ĐÃ TỪ CHỐI (REJECTED)",
    "PENDING": "CHỜ DUYỆT (PENDING)",
}
