"""Deep RCA breakdown (5-Whys, Ishikawa), containment verification gate, and CAPA templates."""

from __future__ import annotations

from typing import Any, Dict, List


def build_five_whys_templates(case_type: str, **ctx: Any) -> List[str]:
    """Build 5-Whys Vietnamese analysis items parameterized by incident context."""
    proc = str(ctx.get("proc_name") or "tiến trình nghi vấn")
    vector = str(ctx.get("vector") or "kênh xâm nhập ban đầu")
    user = str(ctx.get("user") or "tài khoản liên quan")
    host = str(ctx.get("host") or "máy trạm bị ảnh hưởng")
    kind = str(case_type or "default").lower()

    if kind == "ransomware":
        return [
            f"Why 1: Dữ liệu/tiến trình trên '{host}' có dấu hiệu mã hóa và thao tác bất thường từ '{proc}'.",
            f"Why 2: Payload mã độc được kích hoạt thông qua {vector}.",
            f"Why 3: Quyền thực thi của tài khoản '{user}' đủ khả năng ghi đè vùng dữ liệu quan trọng.",
            "Why 4: Cơ chế kiểm soát thực thi ứng dụng (AppLocker/EDR Policy) chưa chặn kịp nhị phân lạ.",
            "Why 5: Thiếu phân tách mạng nghiêm ngặt và cảnh báo sớm hành vi xóa shadow copy.",
        ]
    if kind in {"phishing", "credential", "privilege_escalation"}:
        return [
            f"Why 1: Tài khoản '{user}' phát sinh phiên đăng nhập hoặc thao tác đặc quyền bất thường trên '{host}'.",
            f"Why 2: Kẻ tấn công tiếp cận được thông tin xác thực hoặc token qua {vector}.",
            "Why 3: Chính sách xác thực chưa cưỡng bức MFA chống giả mạo hoặc giới hạn theo ngữ cảnh.",
            "Why 4: Thiếu giám sát bất thường đối với thay đổi vai trò/sudo và hành vi leo thang.",
            "Why 5: Quy trình kiểm toán quyền tối thiểu (Least Privilege) chưa được rà soát định kỳ.",
        ]
    if kind in {"web", "web_attack"}:
        return [
            f"Why 1: Dịch vụ web trên '{host}' xuất hiện tiến trình con bất thường '{proc}'.",
            f"Why 2: Yêu cầu HTTP độc hại khai thác lỗ hổng đầu vào qua {vector}.",
            "Why 3: Cấu hình WAF hoặc quy tắc kiểm tra dữ liệu đầu vào chưa lọc triệt để payload.",
            "Why 4: Tiến trình dịch vụ web đang chạy với quyền hệ thống rộng hơn mức cần thiết.",
            "Why 5: Chu kỳ rà quét lỗ hổng và áp dụng bản vá định kỳ chưa bao phủ thành phần này.",
        ]
    return [
        f"Why 1: Phát hiện hoạt động bất thường liên quan tiến trình '{proc}' trên '{host}'.",
        f"Why 2: Tác nhân khởi phát bắt nguồn từ {vector}.",
        f"Why 3: Tài khoản '{user}' hoặc chính sách máy trạm cho phép kích hoạt chuỗi thực thi này.",
        "Why 4: Lớp phòng ngừa điểm cuối chưa chặn hoàn toàn trước thời điểm cảnh báo.",
        "Why 5: Cần gia cố giám sát hành vi (EDR/SIEM rules) và tối ưu hóa quy tắc phản ứng sớm.",
    ]


def build_ishikawa_templates(case_type: str) -> Dict[str, str]:
    """Return 4-pillar Ishikawa (Fishbone) root-cause breakdown descriptions."""
    kind = str(case_type or "default").lower()
    tech_focus = (
        "Cần siết chặt chính sách WAF, vá lỗ hổng và cô lập phân vùng dịch vụ."
        if "web" in kind
        else "Cần tăng cường quy tắc phát hiện hành vi EDR/Wazuh và kiểm soát thực thi tiến trình."
    )
    return {
        "Con người (People)": "Nâng cao nhận thức nhận diện kỹ thuật xâm nhập và phản xạ báo cáo sớm cho SOC.",
        "Quy trình (Process)": "Chuẩn hóa quy trình cấp quyền tối thiểu, duyệt thay đổi và diễn tập ứng cứu NIST SP 800-61.",
        "Công nghệ (Technology)": tech_focus,
        "Môi trường / Hạ tầng (Environment)": "Tăng cường phân đoạn mạng (Zero Trust), tách vùng quản trị và sao lưu bất biến.",
    }


def format_verification_gate_labels(
    verified: bool,
    checked_count: int = 0,
    passed_count: int = 0,
    failed_count: int = 0,
    *,
    advisory_only: bool = False,
) -> Dict[str, str]:
    """Return standardized badges and descriptions for the containment verification gate."""
    if verified:
        return {
            "badge": "✅ ĐÃ XÁC MINH NGĂN CHẶN (CONTAINMENT VERIFIED)",
            "summary": (
                f"Đã kiểm tra {checked_count} hạng mục ứng phó: {passed_count} đạt, {failed_count} lỗi."
            ),
        }
    if advisory_only:
        return {
            "badge": "✅ ADVISORY READY (3/3 CỔNG HỆ THỐNG ĐẠT — BÀN GIAO SOC)",
            "summary": (
                f"Hệ thống đã hoàn tất {passed_count}/3 cổng phát hiện, thẩm định & đóng gói kịch bản; "
                "Gate 4 bàn giao đội SOC xác minh thực địa."
            ),
        }
    return {
        "badge": "⏳ CHƯA HOÀN TẤT XÁC MINH (PENDING VERIFICATION)",
        "summary": (
            f"Ghi nhận {checked_count} kiểm tra ({passed_count} đạt, {failed_count} chưa đạt/đang chờ phê duyệt)."
        ),
    }


def format_capa_raci_templates(
    case_type: str,
    owner_team: str = "SOC Tier 2/3 & IT Infra",
) -> List[Dict[str, str]]:
    """Build structured Corrective & Preventive Action (CAPA) RACI table rows."""
    kind = str(case_type or "default").lower()
    specific_preventive = (
        "Bật MFA kháng phishing (FIDO2/WebAuthn) và rà soát Conditional Access."
        if kind in {"phishing", "credential", "privilege_escalation"}
        else "Cập nhật chữ ký Wazuh/Sigma, bật AppLocker/EDR blocking và rà quét persistence toàn diện."
    )
    return [
        {
            "id": "CAPA-01",
            "action": "Xác minh cô lập, dọn dẹp triệt để IoC và đóng cửa ngõ xâm nhập ban đầu.",
            "priority": "P1 (Ngắn hạn 0–24h)",
            "owner": owner_team,
            "raci": "R: SOC Analyst | A: SOC Manager | C: IT Infra | I: CISO",
            "timeline": "24 giờ",
        },
        {
            "id": "CAPA-02",
            "action": specific_preventive,
            "priority": "P2 (Trung hạn 3–7 ngày)",
            "owner": "IT Security Engineering",
            "raci": "R: SecOps | A: IT Security Lead | C: System Owner | I: SOC Manager",
            "timeline": "7 ngày",
        },
        {
            "id": "CAPA-03",
            "action": "Cập nhật Playbook ứng cứu, bổ sung test hồi quy phát hiện và đào tạo lại người dùng.",
            "priority": "P3 (Dài hạn 14–30 ngày)",
            "owner": "SOC & GRC",
            "raci": "R: Tier 3 DFIR | A: CISO | C: HR/Compliance | I: Ban Giám đốc",
            "timeline": "30 ngày",
        },
    ]
