"""Presentation templates for ResponseAgent action descriptions and LLM strategy prompts."""

from __future__ import annotations

from typing import Any, Sequence

GENERIC_PROC_DESCRIPTIONS: Sequence[str] = (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "bash",
    "sh",
    "zsh",
    "python",
    "python3",
    "curl",
    "wget",
    "nc",
    "ncat",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
)


def format_feedback_kill_description(process_name: str) -> str:
    """Format the KILL_PROCESS description generated from HITL feedback cycles."""
    return (
        f"Tiêu diệt tiến trình độc hại {process_name} thay thế cho phương án cô lập host."
    )


def format_user_containment_description(action_kind: str, user: str) -> str:
    """Format containment/eradication descriptions for compromised user accounts."""
    normalized = str(action_kind or "").upper()
    if normalized == "REVOKE_USER":
        return f"Thu hồi toàn bộ phiên đăng nhập đang hoạt động của người dùng {user}."
    if normalized == "RESET_PASSWORD":
        return f"Buộc đặt lại mật khẩu và cấu hình lại xác thực đa yếu tố (MFA) cho {user}."
    return f"Thực hiện biện pháp bảo vệ tài khoản đối với người dùng {user}."


def format_action_description(kind: str, target: str, **ctx: Any) -> str:
    """Format standardized Vietnamese descriptions for scenario-specific response actions."""
    host = str(ctx.get("host") or target)
    pid = str(ctx.get("pid") or "")
    agent_id = str(ctx.get("agent_id") or "")
    command = str(ctx.get("command") or "")
    mapping = {
        "web_kill": f"Tiêu diệt tiến trình shell độc hại {target} sinh ra từ dịch vụ Web trên {host}.",
        "web_patch": f"Vá lỗ hổng ứng dụng Web (SQLi/RCE/XSS) và rà soát Web Shell trên máy chủ {target}.",
        "web_block_extra": f"Chặn địa chỉ IP tấn công Web phụ trợ {target} trên WAF/Firewall.",
        "recon_kill": f"Tiêu diệt tiến trình dò quét nội bộ {target} trên {host or 'WORKSTATION-01'}.",
        "recon_harden": f"Đóng các cổng dịch vụ không cần thiết và rà soát cấu hình Firewall trên {target}.",
        "malware_isolate": f"Cô lập máy trạm {target} khỏi mạng nội bộ để ngăn chặn lây lan.",
        "malware_isolate_lateral": f"Cô lập máy trạm {target} khỏi mạng nội bộ để ngăn chặn lây lan ngang.",
        "malware_kill_critical": f"CẢNH BÁO: Tiến trình {target} là tiến trình hệ thống trọng yếu. Đề xuất cô lập máy trạm thay vì tiêu diệt.",
        "malware_kill": f"Tiêu diệt tiến trình độc hại {target} đang chạy trên máy trạm.",
        "malware_kill_pid": f"Tiêu diệt tiến trình độc hại liên quan {target} (PID: {pid}).",
        "malware_block": f"Chặn địa chỉ IP C2 {target} trên Firewall và Web Proxy.",
        "malware_block_extra": f"Chặn địa chỉ IP C2 phụ trợ {target} trên Firewall và Web Proxy.",
        "phish_block_local": f"Chặn IP {target} đã sử dụng tài khoản đăng nhập trái phép.",
        "wazuh_ar": f"Wazuh Active Response [{command}] trên Agent ID {agent_id} (Target: {target}).",
    }
    return mapping.get(kind, f"Thực thi biện pháp ứng phó ({kind}) đối với {target}.")


def format_customized_description(base_desc: str, custom_rationale: str) -> str:
    """Append an LLM-tailored operational rationale suffix to a base action description."""
    cleaned_base = (base_desc or "").strip()
    cleaned_rationale = (custom_rationale or "").strip()
    if not cleaned_rationale:
        return cleaned_base
    if not cleaned_base:
        return cleaned_rationale
    return f"{cleaned_base} | {cleaned_rationale}"


def format_response_transition_message(action_count: int) -> str:
    """Format the pipeline transition message emitted when ResponseAgent finishes."""
    return f"Đã đề xuất {action_count} hành động ứng phó theo chuẩn NIST SP 800-61."


def format_response_strategy_prompt(
    incident_summary: str,
    mitre_text: str,
    rag_context: str,
    actions_overview: str,
    *,
    guard_header: str = "",
) -> str:
    """Format the structured prompt layout used by LLM RAG response synthesis."""
    blocks = [
        "Bạn là Incident Commander đang điều phối phản ứng sự cố an ninh mạng theo chuẩn NIST SP 800-61.",
        "Dựa trên ngữ cảnh sự cố, danh sách hành động đề xuất hiện tại và tri thức an ninh mạng từ RAG Knowledge Base (MITRE ATT&CK & Wazuh Rules),",
        "hãy xây dựng chiến lược phản ứng chuẩn JSON schema ResponseLLMStrategy (Custom Mitigation Rationale & Operational Guidance):",
        "",
    ]
    if guard_header:
        blocks.extend([guard_header.strip(), ""])
    blocks.extend(
        [
            "=== NGỮ CẢNH SỰ CỐ & RCA ===",
            incident_summary,
            "",
            "=== KỸ THUẬT MITRE ATT&CK ===",
            mitre_text,
            "",
            "=== TRI THỨC RAG TRUY XUẤT (RETRIEVED KNOWLEDGE) ===",
            rag_context,
            "",
            "=== DANH SÁCH HÀNH ĐỘNG ĐỀ XUẤT HIỆN TẠI (PROPOSED ACTIONS) ===",
            actions_overview,
            "",
            "=== YÊU CẦU ĐẦU RA ===",
            "Hãy tổng hợp phản hồi theo schema ResponseLLMStrategy gồm:",
            "1. `rationale`, `containment_guidance`, `eradication_recovery_guidance`, `operational_safety_notes`.",
            "2. `action_adjustments` (tối đa 3 điều chỉnh hợp lệ lên các hành động hiện có, không hạ phê duyệt rủi ro cao, không diệt tiến trình hệ thống).",
            "3. `strategy_summary`: Tóm tắt súc tích 2-4 câu chỉ đạo tác chiến.",
        ]
    )
    return "\n".join(blocks)
