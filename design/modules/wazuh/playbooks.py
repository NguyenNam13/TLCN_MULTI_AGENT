"""Vietnamese NIST SP 800-61 playbook templates for Wazuh active-response bundles."""

from __future__ import annotations

from typing import Any, Dict

BUNDLE_TEMPLATES: Dict[str, Dict[str, str]] = {
    "ISOLATE_HOST": {
        "instructions": (
            "Thực thi cô lập mạng đối với máy chủ '{target}' qua Wazuh Active Response "
            "(host-isolate) hoặc ngắt VLAN quản trị để chặn di chuyển ngang và kết nối C2."
        ),
        "warning_message": (
            "⚠️ Hành động mức độ cao: Cô lập '{target}' sẽ ngắt toàn bộ phiên làm việc từ xa "
            "và kết nối ứng dụng trên máy trạm này."
        ),
    },
    "BLOCK_IP": {
        "instructions": (
            "Chặn hai chiều địa chỉ IP '{target}' trên firewall biên và Wazuh firewall-drop "
            "(tạm thời giữ log đối chiếu IoC trong 24–72 giờ)."
        ),
        "warning_message": (
            "ℹ️ Kiểm tra kỹ IP '{target}' không trùng với dải IP nội bộ/DNS/gateway thiết yếu trước khi chặn."
        ),
    },
    "KILL_PROCESS": {
        "instructions": (
            "Thu thập thông số dòng lệnh, hash tệp thực thi và kết nối mạng đang mở của tiến trình "
            "'{target}' trước khi buộc dừng tiến trình."
        ),
        "warning_message": (
            "⚠️ Buộc dừng tiến trình '{target}' có thể làm mất dữ liệu tạm trong RAM nếu chưa dump."
        ),
        "critical_warning_message": (
            "⚠️ CẢNH BÁO NGHIÊM TRỌNG: '{target}' có thể là tiến trình hệ thống trọng yếu. "
            "Xác minh đường dẫn thực thi và chữ ký số trước khi thực thi!"
        ),
    },
    "REVOKE_USER": {
        "instructions": (
            "Thu hồi toàn bộ token/Kerberos TGT/SSH session đang hoạt động của tài khoản '{target}' "
            "và rà soát lịch sử đăng nhập 24 giờ gần nhất."
        ),
        "warning_message": (
            "ℹ️ Người dùng '{target}' sẽ bị đăng xuất khỏi mọi phiên hiện tại."
        ),
    },
    "RESET_PASSWORD": {
        "instructions": (
            "Đặt lại mật khẩu mạnh ngẫu nhiên, hủy khóa MFA cũ và ép đăng ký lại MFA cho '{target}'."
        ),
        "warning_message": (
            "⚠️ Yêu cầu thông báo qua kênh liên lạc ngoài băng (out-of-band) cho người dùng '{target}'."
        ),
    },
    "PATCH_SYSTEM": {
        "instructions": (
            "Áp dụng bản vá bảo mật, cập nhật cấu hình hardening và khởi chạy rà soát lại hệ thống trên '{target}'."
        ),
        "warning_message": (
            "ℹ️ Cần sao lưu cấu hình (snapshot/backup) trước khi áp dụng bản vá trên '{target}'."
        ),
    },
}

PLAYBOOK_TEMPLATES: Dict[str, Dict[str, str]] = {
    "malware": {
        "kill": "[Malware Playbook] Buộc dừng tiến trình mã độc '{target}' và thu thập mẫu tệp thực thi phục vụ phân tích.",
        "block": "[Malware Playbook] Chặn IP máy chủ phát tán/C2 '{target}' trên firewall và Wazuh.",
        "isolate": "[Malware Playbook] Cô lập máy trạm nhiễm mã độc '{target}' khỏi mạng nội bộ để ngăn lây lan.",
        "patch": "[Malware Playbook] Quét toàn bộ hệ thống và dọn dẹp persistence trên '{target}'.",
    },
    "phishing": {
        "revoke": "[Phishing Playbook] Thu hồi phiên đăng nhập đang hoạt động của tài khoản bị xâm phạm '{target}'.",
        "reset": "[Phishing Playbook] Buộc đặt lại mật khẩu và kích hoạt lại MFA cho '{target}'.",
        "block": "[Phishing Playbook] Chặn IP/hạ tầng nguồn phát tán phishing '{target}'.",
        "patch": "[Phishing Playbook] Rà soát quy tắc chuyển tiếp email (inbox rules) và nhật ký OAuth cho '{target}'.",
    },
    "web_attack": {
        "block": "[Web Attack Playbook] Chặn IP nguồn tấn công web '{target}' tại WAF/Firewall.",
        "isolate": "[Web Attack Playbook] Cô lập máy chủ web '{target}' để kiểm tra web shell và lỗ hổng bị khai thác.",
        "kill": "[Web Attack Playbook] Dừng tiến trình worker/shell bất thường '{target}' phát sinh từ dịch vụ web.",
        "patch": "[Web Attack Playbook] Vá lỗ hổng ứng dụng web, xoay vòng khóa bí mật và gia cố cấu hình trên '{target}'.",
    },
    "reconnaissance": {
        "block": "[Reconnaissance Playbook] Chặn IP rà quét/dò tìm '{target}' nhằm giảm nhiễu và ngăn bước trinh sát tiếp theo.",
        "patch": "[Reconnaissance Playbook] Rà soát bề mặt tấn công, đóng các cổng dịch vụ không cần thiết trên '{target}'.",
    },
    "privilege_escalation": {
        "revoke": "[Privilege Escalation Playbook] Thu hồi ngay phiên đặc quyền và token quản trị của '{target}'.",
        "reset": "[Privilege Escalation Playbook] Đặt lại thông tin xác thực và kiểm tra quyền sudo/ACL cho '{target}'.",
        "kill": "[Privilege Escalation Playbook] Dừng tiến trình leo thang đặc quyền trái phép '{target}'.",
        "isolate": "[Privilege Escalation Playbook] Cô lập máy chủ '{target}' để kiểm tra rootkit/suid và nhật ký kiểm toán.",
    },
    "ransomware": {
        "isolate": "[Ransomware Emergency Playbook] CÔ LẬP KHẨN CẤP máy trạm/máy chủ '{target}' ngay lập tức để chặn mã hóa lan rộng!",
        "kill": "[Ransomware Emergency Playbook] Buộc dừng tiến trình có hành vi mã hóa/xóa shadow copy '{target}'.",
        "block": "[Ransomware Emergency Playbook] Chặn khẩn cấp IP C2/SMB liên quan '{target}'.",
        "revoke": "[Ransomware Emergency Playbook] Thu hồi tức thời phiên tài khoản '{target}' nghi bị lợi dụng phát tán ransomware.",
        "patch": "[Ransomware Emergency Playbook] Kiểm tra tính toàn vẹn bản sao lưu ngoại tuyến trước khi khôi phục '{target}'.",
    },
    "brute_force": {
        "block": "[Advisory — Brute-Force] Đề xuất chặn hai chiều IP nguồn tấn công '{target}' trên Router biên / Firewall (không thực thi tự động).",
        "harden": "[Advisory — Brute-Force] Kiểm tra Event 4624 xem có phiên đăng nhập thành công bất thường, rà soát Account Lockout Policy và giới hạn truy cập cổng dịch vụ quản trị trên '{target}'.",
    },
}


def format_bundle_texts(
    action_type_str: str,
    target: str,
    is_critical: bool = False,
) -> Dict[str, str]:
    """Return formatted instruction and warning strings for a script bundle."""
    normalized = str(action_type_str or "").upper()
    tpl = BUNDLE_TEMPLATES.get(
        normalized,
        {
            "instructions": f"Thực thi biện pháp ứng phó {normalized} lên mục tiêu '{target}'.",
            "warning_message": f"⚠️ Xác minh mục tiêu '{target}' trước khi triển khai.",
        },
    )
    warning_key = "critical_warning_message" if is_critical and "critical_warning_message" in tpl else "warning_message"
    return {
        "instructions": tpl["instructions"].format(target=target),
        "warning_message": tpl[warning_key].format(target=target),
    }


def format_playbook_action_description(
    playbook_key: str,
    role_key: str,
    **kwargs: Any,
) -> str:
    """Format a localized NIST SP 800-61 playbook step description."""
    target = str(kwargs.get("target") or "unknown")
    playbook = PLAYBOOK_TEMPLATES.get(playbook_key, {})
    template = playbook.get(role_key)
    if template is not None:
        return template.format(target=target)
    return f"[{playbook_key.title()} Playbook] Thực thi bước '{role_key}' đối với '{target}'."
