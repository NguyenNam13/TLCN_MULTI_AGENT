# -*- coding: utf-8 -*-
"""Deep RCA (5-Whys/Ishikawa), Integrity Verification Gate, and CAPA builders."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from design.modules.reporting.rca_verification_capa import (
    format_verification_gate_labels,
)
from src.lib.schemas import (
    AttackCategory,
    CAPAItem,
    DeepRCABreakdown,
    IncidentReport,
    IncidentStatus,
    VerificationGateItem,
)
from src.lib.state import IncidentState
from src.modules.reporting.evidence_ioc_mitre import extract_trigger_snapshot
from src.modules.reporting.metrics_impact import (
    collect_evidence_text,
    get_actions,
    get_rca,
    get_triage,
    has_macro_evidence,
    has_pii_or_exfil_indicator,
    has_powershell_evidence,
    is_action_executed,
    is_action_rolled_back,
    is_benign_context,
)

__all__ = [
    "build_capa_plan",
    "build_deep_rca_breakdown",
    "build_verification_gate",
    "coerce_capa_plan",
    "coerce_deep_rca",
    "coerce_verification_gate",
    "extract_finding_field",
    "summarize_verification_gate",
]


def _extract_llm_cognitive_narrative(rca_summary: str) -> str:
    """Pull concise LLM cognitive narrative out of rca_summary if present so 7.1 avoids repeating 2.2."""
    raw = str(rca_summary or "").strip()
    if not raw:
        return ""
    marker = "LLM Cognitive Narrative"
    if marker in raw:
        idx = raw.find(marker)
        tail = raw[idx:]
        lines = tail.splitlines()
        body = "\n".join(lines[1:]).strip() if len(lines) > 1 else tail
        return re.sub(r"\s+", " ", body).strip()
    return raw


def _build_gate4_pending_detail(
    attack_type: str,
    snap: Dict[str, Any],
    is_benign: bool,
) -> str:
    """Contextualize Gate 4 post-incident verification guidance per attack type (Option 8B)."""
    if is_benign:
        return "Không yêu cầu kiểm chứng khôi phục do sự kiện đã xác minh Dương tính giả (Benign); chỉ cần theo dõi rule tuning."
    host = snap.get("host") or "endpoint bị ảnh hưởng"
    proc = snap.get("process") or "tiến trình nghi vấn"
    target_file = snap.get("target_file") or "tệp thực thi/tạo mới"
    raw_ext_ips = [str(ip).strip() for ip in (snap.get("external_ips") or []) if str(ip).strip()]
    ext_ips = ", ".join(raw_ext_ips)
    atype = (attack_type or "").lower()

    if "credential dumping" in atype or "sam" in atype or "lsass" in atype:
        return f"Chưa có bằng chứng xác minh đã xóa tệp dump (`{target_file}`), xoay vòng mật khẩu tài khoản cục bộ/đặc quyền và rà soát log đăng nhập bất thường trên `{host}`."
    if "ransomware" in atype or "encryption" in atype:
        return f"Chưa có bằng chứng xác minh đã dừng tiến trình mã hóa (`{proc}`), kiểm tra tính toàn vẹn bản sao lưu ngoại tuyến và rà soát tệp bị sửa đổi trên `{host}`."
    if "binary drop" in atype or "staging" in atype:
        return f"Chưa có bằng chứng xác minh cách ly/xóa tệp `{target_file}`, đối chiếu hash và quét lại tiến trình `{proc}` trên `{host}`."
    if "powershell" in atype or "c2" in atype or "reverse shell" in atype or "malware" in atype:
        if ext_ips:
            return f"Chưa có bằng chứng xác minh ngắt kết nối tới `{ext_ips}`, rà soát Scheduled Task/Run key và kiểm tra PowerShell Script Block/AMSI log trên `{host}`."
        return f"Chưa có bằng chứng xác minh nguồn thực thi script, rà soát Scheduled Task/Run key và kiểm tra PowerShell Script Block/AMSI log trên `{host}`."
    if "brute" in atype or "password spray" in atype or "scanning" in atype:
        ip_part = f"nguồn `{ext_ips}`" if ext_ips else "IP nguồn đáng ngờ"
        return f"Chưa có bằng chứng xác minh hiệu lực rule chặn {ip_part} và giám sát nhật ký xác thực/kết nối mới trên `{host}`."
    rule_tag = f"Rule {snap['rule_id']} / " if snap.get("rule_id") else ""
    return f"Chưa có bằng chứng kiểm tra hậu khắc phục ({rule_tag}tiến trình `{proc}`) và rà soát baseline trên `{host}`."


def extract_finding_field(detailed_findings: str, prefix: str) -> Optional[str]:
    """Trích xuất giá trị một dòng trường từ detailed_findings khi thiếu state."""
    if not detailed_findings:
        return None
    for line in detailed_findings.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            val = stripped[len(prefix) :].strip().strip("*").strip()
            if val:
                return val
    return None


def build_deep_rca_breakdown(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> DeepRCABreakdown:
    """
    Trích xuất phân tích nguyên nhân gốc rễ 3 tầng, chuỗi 5 Whys và Ishikawa
    gắn chặt với state.rca / report.detailed_findings / MITRE mapping.
    Tuyệt đối không bịa Office Macro khi sự cố không liên quan đến Macro.
    """
    is_benign = is_benign_context(report, state)
    triage = get_triage(state)
    rca = get_rca(state)

    if is_benign:
        triage_note = (
            getattr(triage, "summary", None)
            or report.executive_summary
            or "Hoạt động hợp lệ bình thường."
        )
        return DeepRCABreakdown(
            applicable=False,
            proximate_cause=(
                "Không ghi nhận hành vi tấn công — sự kiện được xác minh là hoạt động hợp lệ "
                "(Benign / False Positive)."
            ),
            contributing_factors=(
                "Ngưỡng quy tắc phát hiện cần tinh chỉnh ngoại lệ (rule tuning) cho tác vụ hợp lệ."
            ),
            root_cause=triage_note.strip().splitlines()[0],
            five_whys=[],
            ishikawa_factors=[],
        )

    initial_vector = (
        getattr(rca, "initial_access_vector", None)
        or extract_finding_field(report.detailed_findings, "- Vector xâm nhập:")
        or "Chưa xác định"
    )
    rca_summary_raw = (
        getattr(rca, "root_cause_summary", None)
        or extract_finding_field(report.detailed_findings, "- Tóm tắt nguyên nhân gốc rễ:")
        or ""
    )
    rca_summary = _extract_llm_cognitive_narrative(rca_summary_raw) or rca_summary_raw

    snap = extract_trigger_snapshot(state, report)
    proc_hint = f"`{snap['process']}`" if snap.get("process") else "tiến trình nghi vấn"
    host_hint = f"`{snap['host']}`" if snap.get("host") else "endpoint bị ảnh hưởng"
    file_hint = f"`{snap['target_file']}`" if snap.get("target_file") else "tệp tin mục tiêu"
    rule_hint = f"Rule `{snap['rule_id']}`" if snap.get("rule_id") else "cảnh báo SIEM"
    rule_desc_hint = snap.get("rule_description") or ""
    atype_lower = str(report.attack_type or "").lower()

    text = collect_evidence_text(report, state)
    mitre_codes = {m.upper() for m in (report.mitre_attack_matrix_mapping or [])}
    attack_cat = str(report.attack_category or "").upper()
    has_macro = has_macro_evidence(state, report)
    has_powershell = has_powershell_evidence(state, report)
    has_cred_dump = (
        "credential dumping" in atype_lower
        or any(k in text for k in ("reg save", "hklm\\sam", "hklm\\system", "sam dump", "mimikatz", "sekurlsa", "comsvcs.dll", "ntdsutil"))
        or any(m.startswith("T1003") for m in mitre_codes)
    )
    has_cred_brute = (
        not has_cred_dump
        and (
            attack_cat == AttackCategory.CREDENTIAL_ACCESS.value
            or any(m.startswith("T1110") for m in mitre_codes)
            or any(k in text for k in ("ssh", "brute", "password spray", "4625", "failed password"))
        )
    )
    has_ransomware = (
        "ransomware" in atype_lower
        or any(k in text for k in ("ransomware", "ransom", ".locked", "vssadmin delete", "wbadmin delete", "cipher /w"))
        or any(m.startswith(("T1486", "T1490")) for m in mitre_codes)
    )
    has_binary_drop = (
        not has_powershell
        and not has_macro
        and not has_ransomware
        and (
            "binary drop" in atype_lower
            or any(k in text for k in ("file created", "filecreate", "dropped", "executable file", "sdiagnhost"))
            or bool(snap.get("target_file"))
        )
    )
    has_network_only = (
        not has_macro
        and not has_powershell
        and not has_cred_brute
        and not has_cred_dump
        and not has_ransomware
        and not has_binary_drop
        and (
            attack_cat == AttackCategory.RECONNAISSANCE.value
            or any(
                m.startswith("T1071") or m.startswith("T1046") or m.startswith("T1595")
                for m in mitre_codes
            )
            or any(k in text for k in ("zeek", "port scan", "network", "dest_ip"))
        )
    )

    # Case 0A: OS Credential Dumping (SAM vs LSASS)
    if has_cred_dump:
        text_no_cat = text.replace("sam/lsass", "")
        is_lsass_dump = (
            any(k in text_no_cat for k in ("lsass", "mimikatz", "sekurlsa", "comsvcs.dll", "procdump"))
            or "T1003.001" in mitre_codes
        )
        is_sam_only = (
            any(k in text_no_cat for k in ("reg save", "hklm\\sam", "hklm\\system", "hklm\\security", "sam dump", "sam.bak", "sam.hive"))
            or "T1003.002" in mitre_codes
        ) and not is_lsass_dump
        cmd_snip = f" (`{snap['command_line']}`)" if snap.get("command_line") else ""
        if is_sam_only:
            proximate = f"Tiến trình {proc_hint} trên {host_hint} thực hiện sao lưu/trích xuất Registry Hive SAM/SYSTEM{cmd_snip}."
            contributing = (
                "Endpoint chưa triển khai Windows LAPS / phân tách quyền Local Administrator, chưa bảo vệ Registry ACL/VSS và chưa chặn hành vi chạy reg.exe save hive SAM/SYSTEM."
            )
            root_cause = (
                rca_summary
                if rca_summary and "Chưa có dữ liệu" not in rca_summary
                else f"Thiếu kiểm soát đặc quyền quản trị cục bộ (LAPS/Local Admin) và giám sát lệnh reg.exe save SAM/SYSTEM qua {rule_hint} trên {host_hint}."
            )
            five_whys = [
                f"Why 1: Phát hiện {proc_hint} trích xuất Registry Hive SAM/SYSTEM qua {rule_hint}{cmd_snip}.",
                "Why 2: Tài khoản thực thi có đặc quyền Local Administrator / Backup Operators đọc được hive SAM/SYSTEM.",
                "Why 3: Endpoint chưa triển khai Windows LAPS và chính sách AppLocker/WDAC hạn chế reg.exe save.",
                f"Why 4 (Root Cause): {root_cause}",
            ]
            ishikawa = [
                {
                    "branch": "Quy trình (Process)",
                    "finding": "Thiếu kiểm soát quyền Local Administrator cục bộ và chưa xoay vòng mật khẩu theo Windows LAPS.",
                    "countermeasure": "Thu hồi đặc quyền cục bộ thừa, xóa tệp dump và xoay vòng mật khẩu tài khoản cục bộ ngay sau cảnh báo T1003.002.",
                },
                {
                    "branch": "Công nghệ (Technology)",
                    "finding": "Chưa áp dụng bảo vệ Registry ACL/VSS và chưa chặn hành vi reg save SAM/SYSTEM.",
                    "countermeasure": "Triển khai Windows LAPS, siết Registry ACL, bảo vệ Volume Shadow Copy (VSS) và giám sát Sysmon Event 1 lệnh reg.exe save.",
                },
            ]
        else:
            proximate = f"Tiến trình {proc_hint} trên {host_hint} thực hiện trích xuất bộ nhớ tiến trình LSASS/thông tin xác thực{cmd_snip}."
            contributing = (
                "Endpoint chưa bật LSA Protection (RunAsPPL), Credential Guard hoặc chưa hạn chế tiến trình mở handle đọc bộ nhớ LSASS."
            )
            root_cause = (
                rca_summary
                if rca_summary and "Chưa có dữ liệu" not in rca_summary
                else f"Thiếu bảo vệ bộ nhớ LSASS (RunAsPPL/Credential Guard) và giám sát {rule_hint} trên {host_hint}."
            )
            five_whys = [
                f"Why 1: Phát hiện {proc_hint} trích xuất thông tin xác thực qua {rule_hint}{cmd_snip}.",
                "Why 2: Tài khoản/tiến trình tại thời điểm sự cố có quyền SeDebugPrivilege truy cập bộ nhớ LSASS.",
                "Why 3: Endpoint chưa cưỡng bức LSA Protection (RunAsPPL) hoặc ASR rule chặn dump LSASS.",
                f"Why 4 (Root Cause): {root_cause}",
            ]
            ishikawa = [
                {
                    "branch": "Quy trình (Process)",
                    "finding": "Thiếu kiểm soát chặt chẽ quyền quản trị cục bộ và SeDebugPrivilege.",
                    "countermeasure": "Thu hồi đặc quyền cục bộ thừa và xoay vòng mật khẩu ngay sau cảnh báo T1003.001.",
                },
                {
                    "branch": "Công nghệ (Technology)",
                    "finding": "Chưa bật Credential Guard / LSA Protection (RunAsPPL) bảo vệ bộ nhớ LSASS.",
                    "countermeasure": "Kích hoạt RunAsPPL, Credential Guard, ASR Credential Stealing rules và cảnh báo Sysmon Event 10 truy cập LSASS.",
                },
            ]
    # Case 0B: Ransomware / Destructive Encryption
    elif has_ransomware:
        proximate = f"Tiến trình {proc_hint} trên {host_hint} thực hiện hành vi mã hóa dữ liệu hoặc xóa bản sao dự phòng ({file_hint})."
        contributing = "Thiếu lớp bảo vệ thư mục trọng yếu (Controlled Folder Access) và chưa cô lập quyền thay đổi Volume Shadow Copy (VSS)."
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else f"Mã độc phá hoại/tống tiền được thực thi trên {host_hint} mà chưa bị chính sách EDR chặn từ đầu."
        )
        five_whys = [
            f"Why 1: Ghi nhận dấu hiệu mã hóa tệp/phá hoại bản sao lưu tại {host_hint} ({rule_hint}).",
            "Why 2: Tiến trình độc hại có quyền ghi hàng loạt lên thư mục dữ liệu hoặc gọi tiện ích quản trị VSS.",
            "Why 3: Thiếu Controlled Folder Access và cô lập hành vi xóa Shadow Copy.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Thiếu cơ chế chống sửa đổi hàng loạt tệp tin và bảo vệ VSS.",
                "countermeasure": "Bật Controlled Folder Access, WDAC và chặn hành vi vssadmin/wbadmin trái phép.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Dữ liệu trên endpoint chưa tách khỏi quyền ghi liên tục hoặc thiếu backup bất biến.",
                "countermeasure": "Duy trì Immutable Backup ngoại tuyến và kiểm tra phục hồi định kỳ.",
            },
        ]
    # Case 1: Credential Brute-Force / SSH
    elif has_cred_brute:
        proximate = (
            f"Chuỗi nỗ lực xác thực/đăng nhập bất thường ({initial_vector})."
            if initial_vector and "Chưa xác định" not in initial_vector
            else "Ghi nhận chuỗi thử đăng nhập/dò mật khẩu liên tiếp từ nguồn đáng ngờ."
        )
        contributing = (
            "Dịch vụ xác thực mở truy cập chưa giới hạn tốc độ thử sai (rate-limiting/fail2ban) "
            "hoặc chưa bắt buộc xác thực khóa công khai / MFA."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu chính sách kiểm soát nguồn truy cập xác thực, khóa tài khoản tự động và xác thực đa yếu tố."
        )
        five_whys = [
            f"Why 1: Hệ thống ghi nhận cảnh báo dò quét/xâm nhập xác thực ({initial_vector}).",
            "Why 2: Nguồn ngoài có thể gửi liên tiếp yêu cầu đăng nhập vào dịch vụ xác thực.",
            "Why 3: Cơ chế chặn IP tự động theo ngưỡng thất bại chưa chặn kịp thời từ vòng đầu.",
            "Why 4: Dịch vụ quản trị/xác thực chưa giới hạn theo danh sách IP tin cậy (allowlist) hoặc VPN.",
            f"Why 5 (Root Cause): {root_cause}",
        ]
        ishikawa: List[Dict[str, str]] = [
            {
                "branch": "Con người (People)",
                "finding": "Rủi ro sử dụng mật khẩu yếu hoặc tái sử dụng mật khẩu quản trị.",
                "countermeasure": "Áp dụng chính sách mật khẩu mạnh và đào tạo quản lý thông tin xác thực.",
            },
            {
                "branch": "Quy trình (Process)",
                "finding": "Chưa chuẩn hóa quy trình rà soát định kỳ danh sách IP truy cập dịch vụ xác thực.",
                "countermeasure": "Thiết lập quy trình cảnh báo và chặn tự động theo ngưỡng đăng nhập thất bại.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Thiếu cơ chế rate-limit / fail2ban hoặc MFA cho cổng xác thực.",
                "countermeasure": "Bật SSH key-only / MFA và tích hợp chặn IP tự động qua tường lửa.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Cổng dịch vụ xác thực tiếp xúc trực tiếp với vùng mạng không tin cậy.",
                "countermeasure": "Đưa truy cập quản trị ra sau VPN hoặc giới hạn ACL theo IP nguồn.",
            },
        ]
    # Case 2: Network / Zeek C2 / Port Scan (không có Macro/PowerShell)
    elif has_network_only:
        ioc_vals = (
            ", ".join(f"`{i.value}`" for i in (report.ioc_table or [])[:3])
            or "địa chỉ IP/cổng bất thường"
        )
        proximate = (
            f"Phát hiện lưu lượng hoặc kết nối mạng bất thường liên quan tới {ioc_vals} ({initial_vector})."
            if "Chưa xác định" not in initial_vector
            else f"Phát hiện lưu lượng hoặc kết nối mạng bất thường liên quan tới {ioc_vals}."
        )
        contributing = (
            "Chính sách tường lửa biên/phân đoạn mạng chưa lọc chặt kết nối bất thường theo danh sách uy tín CTI."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu kiểm soát lọc lưu lượng mạng ra/vào theo baseline và đối chiếu chặn tự động IoC."
        )
        five_whys = [
            f"Why 1: Cảm biến mạng/Zeek ghi nhận bất thường tới {ioc_vals}.",
            "Why 2: Lưu lượng tới đích/cổng này chưa bị từ chối ở tầng tường lửa biên.",
            "Why 3: Quy tắc kiểm soát egress/ingress chưa đồng bộ danh sách IoC tình báo mối đe dọa.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Quy trình (Process)",
                "finding": "Chưa có quy trình đối chiếu định kỳ lưu lượng mạng với CTI.",
                "countermeasure": "Tự động hóa đối chiếu IoC mạng và kích hoạt playbook chặn IP khi vượt ngưỡng.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Chính sách firewall/IDS chưa chặn chủ động kết nối bất thường.",
                "countermeasure": "Bổ sung rule chặn IP/cổng không cần thiết trên tường lửa và Zeek/Suricata.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Phân tách vùng mạng giữa phân hệ nội bộ và biên ngoài chưa chặt chẽ.",
                "countermeasure": "Áp dụng phân vùng VLAN và kiểm soát egress theo nguyên tắc tối thiểu.",
            },
        ]
    # Case 3: PowerShell / Script KHÔNG có Office Macro
    elif has_powershell and not has_macro:
        proximate = (
            f"Thực thi tiến trình PowerShell đáng ngờ ({initial_vector})."
            if "Chưa xác định" not in initial_vector
            else "Thực thi lệnh PowerShell đáng ngờ trên máy trạm/máy chủ."
        )
        contributing = (
            "Endpoint chưa áp dụng PowerShell Constrained Language Mode hoặc chưa chặn tham số bypass/encoded."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu chính sách kiểm soát thực thi script PowerShell và giám sát hành vi tiến trình."
        )
        five_whys = [
            f"Why 1: Phát hiện tiến trình PowerShell thực thi lệnh đáng ngờ ({proximate}).",
            "Why 2: Hệ thống cho phép thực thi script với tham số nới lỏng chính sách.",
            "Why 3: Chính sách kiểm soát ứng dụng/script (AppLocker/WDAC/CLM) chưa hạn chế nguồn chạy.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Quy trình (Process)",
                "finding": "Thiếu kiểm soát ngoại lệ khi vận hành script quản trị PowerShell.",
                "countermeasure": "Áp dụng ký số script nội bộ và rà soát cảnh báo tham số `-enc`/`Bypass`.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "PowerShell chưa chạy ở chế độ Constrained Language Mode và thiếu kiểm soát EDR.",
                "countermeasure": "Bật Script Block Logging, AMSI và chính sách AppLocker/CLM trên endpoint.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Quyền thực thi script và kết nối mạng từ tiến trình shell chưa bị giới hạn.",
                "countermeasure": "Tách quyền quản trị và kiểm soát kết nối egress từ tiến trình thông dịch.",
            },
        ]
    # Case 4: Office Macro / Spearphishing (CHỈ khi có bằng chứng thật)
    elif has_macro:
        proximate = (
            f"Kích hoạt thực thi từ tài liệu/tệp đính kèm ({initial_vector})."
            if "Chưa xác định" not in initial_vector
            else "Kích hoạt macro/script từ tài liệu văn phòng đáng ngờ."
        )
        contributing = (
            "Cơ chế kiểm soát macro từ nguồn ngoài chưa bị vô hiệu hóa triệt để hoặc tệp đính kèm chưa qua sandbox."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu chính sách chặn macro tài liệu từ Internet và thiếu lớp kiểm tra tệp đính kèm email."
        )
        five_whys = [
            f"Why 1: Tiến trình ứng dụng văn phòng/tệp đính kèm khởi chạy chuỗi thực thi ({initial_vector}).",
            "Why 2: Tài liệu chứa macro hoặc kịch bản nhúng được phép kích hoạt trên máy trạm.",
            "Why 3: Chính sách Group Policy/ASR chặn tiến trình con từ ứng dụng Office chưa được bật cưỡng bức.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Con người (People)",
                "finding": "Người dùng mở tệp tài liệu/đính kèm nghi vấn từ nguồn ngoài.",
                "countermeasure": "Đào tạo nhận diện phishing và quy trình báo cáo email nghi ngờ.",
            },
            {
                "branch": "Quy trình (Process)",
                "finding": "Quy trình xử lý tài liệu đính kèm từ bên ngoài chưa qua bước kiểm duyệt an toàn.",
                "countermeasure": "Chuẩn hóa quy trình kiểm tra tệp đính kèm và phản ứng nhanh khi phát sinh cảnh báo.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Thiếu Attack Surface Reduction (ASR) chặn Office tạo tiến trình con / chặn macro.",
                "countermeasure": "Bật chính sách chặn macro từ Internet và sandboxing cổng email.",
            },
        ]
    # Case 4B: Suspicious Binary Drop / Staging
    elif has_binary_drop:
        proximate = (
            f"Tiến trình {proc_hint} tạo/thả tệp thực thi đáng ngờ ({file_hint}) trên {host_hint} ({rule_hint})."
        )
        contributing = (
            "Endpoint chưa chặn việc tạo hoặc thực thi nhị phân chưa ký số từ các tiến trình tiện ích hệ thống/thư mục tạm."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else f"Thiếu quy tắc AppLocker/WDAC kiểm soát tệp thực thi mới tạo tại {file_hint} trên {host_hint}."
        )
        five_whys = [
            f"Why 1: {rule_hint} phát hiện {proc_hint} thả tệp {file_hint} trên {host_hint}.",
            "Why 2: Thư mục đích/nhị phân mới chưa bị chính sách kiểm soát ứng dụng ngăn chặn.",
            "Why 3: Thiếu WDAC/AppLocker hạn chế tệp thực thi không ký số từ tiến trình tiện ích.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Quy trình (Process)",
                "finding": "Thiếu cơ chế cách ly/xác minh chữ ký số tự động khi có tệp nhị phân mới phát sinh.",
                "countermeasure": "Bật kiểm tra hash & quarantine tệp thực thi mới ngoài danh mục cho phép.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Chưa bật AppLocker/WDAC và ASR chặn LOLBin thả tệp thực thi.",
                "countermeasure": "Áp dụng WDAC Allowlist và giám sát Sysmon Event ID 11 liên tục.",
            },
        ]
    # Case 5: Sự cố hệ thống/tiến trình cụ thể hoặc dữ liệu tối giản
    else:
        has_concrete_rca = bool(
            (rca and initial_vector and "Chưa xác định" not in initial_vector)
            or snap.get("rule_id")
            or snap.get("process")
        )
        desc_part = f" — {rule_desc_hint}" if rule_desc_hint else ""
        proximate = (
            f"Ghi nhận {rule_hint}{desc_part} liên quan tiến trình {proc_hint} trên {host_hint} ({initial_vector})."
            if has_concrete_rca
            else "Ghi nhận cảnh báo an ninh cần thu thập thêm dữ liệu điều tra trực tiếp."
        )
        contributing = (
            f"Cấu hình giám sát/kiểm soát hành vi đối với {proc_hint} trên {host_hint} cần rà soát sâu hơn để loại trừ sai lệch baseline."
            if has_concrete_rca
            else "Dữ liệu nhật ký hiện có chưa cung cấp đủ ngữ cảnh về lỗ hổng hoặc điểm yếu cấu hình cụ thể."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else f"Phát sinh bất thường từ {proc_hint} qua {rule_hint}; cần đối chiếu thêm telemetry tiến trình trên {host_hint}."
        )
        five_whys = (
            [
                f"Why 1: {rule_hint} kích hoạt trên {host_hint} với tiến trình {proc_hint} ({initial_vector}).",
                f"Why 2 (Root Cause): {root_cause}",
            ]
            if has_concrete_rca
            else []
        )
        ishikawa = (
            [
                {
                    "branch": "Công nghệ (Technology)",
                    "finding": f"Hành vi của {proc_hint} vượt ngoài baseline bình thường ({rule_hint}).",
                    "countermeasure": f"Rà soát log hệ thống và tinh chỉnh chính sách kiểm soát cho {proc_hint} trên {host_hint}.",
                }
            ]
            if has_concrete_rca
            else []
        )

    return DeepRCABreakdown(
        applicable=True,
        proximate_cause=proximate,
        contributing_factors=contributing,
        root_cause=root_cause,
        five_whys=five_whys,
        ishikawa_factors=ishikawa,
    )


def build_verification_gate(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[VerificationGateItem]:
    """
    Xây dựng Cổng kiểm định an toàn (Integrity Verification Gate) trung thực:
    CHỈ đánh dấu checked=True ([x]) khi có bằng chứng xác thực trong state/report.
    """
    is_benign = is_benign_context(report, state)
    triage = get_triage(state)
    actions = get_actions(report, state)
    executed_actions = [a for a in actions if is_action_executed(a, state, report)]
    pending_actions = [a for a in actions if a.is_approved is None]
    rejected_actions = [
        a for a in actions if a.is_approved is False and not is_action_rolled_back(a)
    ]
    rolled_back_actions = [a for a in actions if is_action_rolled_back(a)]
    mitre_list = list(report.mitre_attack_matrix_mapping or [])

    # Gate 1: Phân loại & ánh xạ kỹ thuật
    if is_benign:
        gate1_checked = bool(
            triage is not None
            or report.is_incident is False
            or (state is not None and state.status == IncidentStatus.CLOSED_FALSE_POSITIVE)
        )
        gate1_detail = (
            "Đã xác minh phân loại sự kiện lành tính / dương tính giả (không ghi nhận kỹ thuật tấn công)."
            if gate1_checked
            else "Chưa có xác nhận phân loại từ Triage."
        )
    else:
        gate1_checked = len(mitre_list) > 0
        gate1_detail = (
            f"Đã đối chiếu và ánh xạ {len(mitre_list)} kỹ thuật MITRE ATT&CK ({', '.join(mitre_list[:4])})."
            if gate1_checked
            else "Chưa có mã kỹ thuật MITRE ATT&CK được xác thực trong báo cáo."
        )

    # Gate 2: Thẩm định & Kiểm soát an toàn (HITL / Safety Guard)
    hitl_history_approved = bool(
        state is not None
        and any(
            str(h.node).lower() == "hitl_approval" and (h.metadata or {}).get("approved") is True
            for h in (state.history or [])
        )
    )
    is_advisory_handoff = (
        bool(actions)
        and not pending_actions
        and not executed_actions
        and not rolled_back_actions
        and not rejected_actions
        and any(
            isinstance(getattr(a, "parameters", None), dict)
            and (
                a.parameters.get("advisory_only") is True
                or str(a.parameters.get("execution_status", "")).strip().upper() == "ADVISORY_ONLY"
            )
            for a in actions
        )
    )
    has_human_review = bool(
        state is not None
        and any(
            isinstance(getattr(h, "metadata", None), dict)
            and (
                h.metadata.get("human_reviewed") is True
                or (
                    h.metadata.get("approved_all") is True
                    and str(h.metadata.get("analyst_id", "")).strip() not in {"", "safety_guard_auto"}
                )
            )
            for h in (state.history or [])
        )
    )
    if state is not None:
        if state.analyst_approved is False:
            gate2_checked = False
            gate2_detail = "Chuyên viên SOC đã từ chối hoặc yêu cầu điều chỉnh kế hoạch khuyến nghị."
        elif pending_actions:
            gate2_checked = False
            gate2_detail = f"Còn {len(pending_actions)} khuyến nghị đang chờ chuyên viên thẩm định HITL."
        elif (state.analyst_approved is True or hitl_history_approved) and (
            not actions or any(a.is_approved is True for a in actions)
        ):
            gate2_checked = True
            approved_cnt = sum(1 for a in actions if a.is_approved is True)
            if is_advisory_handoff and not has_human_review:
                gate2_detail = (
                    f"Safety Guard đã kiểm tra an toàn & đóng gói {approved_cnt}/{len(actions)} "
                    "khuyến nghị bàn giao SOC (Advisory-Only)."
                )
            else:
                gate2_detail = (
                    f"Đã ghi nhận thẩm định HITL cho {approved_cnt}/{len(actions)} khuyến nghị."
                    if actions
                    else "Đã ghi nhận xác nhận HITL từ chuyên viên SOC."
                )
        else:
            gate2_checked = False
            gate2_detail = "Chưa ghi nhận xác nhận thẩm định HITL từ chuyên viên SOC."
    else:
        if actions and all(a.is_approved is True for a in actions) and not rolled_back_actions:
            gate2_checked = True
            gate2_detail = f"Tất cả {len(actions)} khuyến nghị trong kế hoạch đã qua kiểm tra an toàn."
        elif pending_actions:
            gate2_checked = False
            gate2_detail = f"Còn {len(pending_actions)} khuyến nghị chưa được thẩm định (Chờ duyệt)."
        elif rolled_back_actions or rejected_actions:
            gate2_checked = False
            gate2_detail = "Kế hoạch có khuyến nghị bị từ chối hoặc đã thu hồi."
        else:
            gate2_checked = False
            gate2_detail = "Chưa có bằng chứng thẩm định HITL trong dữ liệu báo cáo."

    # Gate 3: Đóng gói Khuyến nghị (Advisory-Only) hoặc Thực thi ngăn chặn
    gate3_label = (
        "Đóng gói Khuyến nghị & Kịch bản SOC Handoff (Advisory-Only)"
        if is_advisory_handoff
        else "Thực thi hành động ngăn chặn (Containment Execution)"
    )
    if is_benign and not actions:
        gate3_checked = False
        gate3_detail = "Không áp dụng biện pháp cô lập (sự kiện được phân loại Benign / False Positive)."
    elif executed_actions and not pending_actions:
        gate3_checked = True
        gate3_detail = f"Đã hoàn tất thực thi {len(executed_actions)}/{len(actions)} hành động ứng phó."
    elif is_advisory_handoff:
        gate3_checked = True
        gate3_detail = (
            f"Đã đóng gói {len(actions)}/{len(actions)} khuyến nghị & kịch bản tham khảo "
            "(Advisory-Only — Bàn giao đội SOC triển khai thủ công trên hạ tầng)."
        )
    elif pending_actions:
        gate3_checked = False
        top_act = pending_actions[0]
        top_type = top_act.action_type.value if hasattr(top_act.action_type, "value") else str(top_act.action_type)
        gate3_detail = (
            f"Chưa hoàn tất: còn {len(pending_actions)} hành động đang chờ duyệt/chưa xử lý "
            f"(ưu tiên `{top_type}` trên `{top_act.target}`)."
        )
    elif rolled_back_actions:
        gate3_checked = False
        gate3_detail = f"Đã thu hồi/hoàn tác {len(rolled_back_actions)} đề xuất; chưa duy trì trạng thái cô lập."
    elif actions:
        gate3_checked = False
        top_act = actions[0]
        top_type = top_act.action_type.value if hasattr(top_act.action_type, "value") else str(top_act.action_type)
        gate3_detail = (
            f"Các hành động đề xuất (vd: `{top_type}` -> `{top_act.target}`) chưa có xác nhận đã thực thi (EXECUTED)."
        )
    else:
        gate3_checked = False
        gate3_detail = "Chưa có hành động ngăn chặn nào được đề xuất hoặc thực thi."

    # Gate 4: Kiểm chứng hậu khắc phục / Toàn vẹn sau khôi phục
    snap = extract_trigger_snapshot(state, report)
    has_explicit_post_verify = False
    if state is not None:
        checkpoints = state.checkpoints or {}
        if "post_incident_verified" in checkpoints or "verification" in checkpoints:
            has_explicit_post_verify = True
        elif any(
            (h.metadata or {}).get("rollback_reason") == "RECOVERY_COMPLETE"
            or (h.metadata or {}).get("post_incident_verified") is True
            for h in (state.history or [])
        ):
            has_explicit_post_verify = True
        elif any(a.parameters and a.parameters.get("verified") is True for a in actions):
            has_explicit_post_verify = True

    if has_explicit_post_verify:
        gate4_checked = True
        gate4_detail = "Đã ghi nhận xác minh khôi phục/kiểm tra hậu xử lý trong IncidentState."
    else:
        gate4_checked = False
        pending_g4 = _build_gate4_pending_detail(
            str(report.attack_type or ""),
            snap,
            is_benign,
        )
        gate4_detail = (
            f"[Ngoài phạm vi tự động — Bàn giao SOC] {pending_g4}"
            if is_advisory_handoff
            else pending_g4
        )

    return [
        VerificationGateItem(
            label="Phân loại & Ánh xạ kỹ thuật (Triage / MITRE ATT&CK)",
            checked=gate1_checked,
            detail=gate1_detail,
        ),
        VerificationGateItem(
            label="Thẩm định & Kiểm soát an toàn (HITL / Safety Guard)",
            checked=gate2_checked,
            detail=gate2_detail,
        ),
        VerificationGateItem(
            label=gate3_label,
            checked=gate3_checked,
            detail=gate3_detail,
        ),
        VerificationGateItem(
            label="Kiểm chứng hậu khắc phục & Giám sát khôi phục",
            checked=gate4_checked,
            detail=gate4_detail,
        ),
    ]


def summarize_verification_gate(items: List[VerificationGateItem]) -> Dict[str, str]:
    """Tạo nhãn tóm tắt trạng thái Verification Gate qua module design."""
    total = len(items)
    passed = sum(1 for item in items if item.checked)
    failed = total - passed
    is_adv = (
        total >= 4
        and items[0].checked
        and items[1].checked
        and items[2].checked
        and not items[3].checked
        and "Bàn giao SOC" in (items[3].detail or "")
    )
    return format_verification_gate_labels(
        verified=(total > 0 and failed == 0),
        checked_count=total,
        passed_count=passed,
        failed_count=failed,
        advisory_only=is_adv,
    )


def build_capa_plan(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[CAPAItem]:
    """
    Xây dựng kế hoạch hành động khắc phục & phòng ngừa (CAPA) gắn trực tiếp với
    action_plan, MITRE ATT&CK mapping, IoC và RCA thực tế của sự cố.
    """
    is_benign = is_benign_context(report, state)
    if is_benign:
        return [
            CAPAItem(
                code="CAPA-01",
                item=f"Tinh chỉnh luật phát hiện và danh sách ngoại lệ cho sự kiện hợp lệ ({report.report_id})",
                category="Quy trình / Detection",
                priority="P3",
                raci="R: SOC Tier 1/2 | A: SOC Manager | C: System Owner | I: IT Ops",
                timeline="Trong chu kỳ tuning kế tiếp",
                kpi="Giảm cảnh báo dương tính giả lặp lại cho cùng mẫu hành vi",
            )
        ]

    items: List[CAPAItem] = []
    idx = 1

    def add_item(
        item_desc: str,
        category: str,
        priority: str,
        raci: str,
        timeline: str,
        kpi: str,
    ) -> None:
        nonlocal idx
        items.append(
            CAPAItem(
                code=f"CAPA-{idx:02d}",
                item=item_desc,
                category=category,
                priority=priority,
                raci=raci,
                timeline=timeline,
                kpi=kpi,
            )
        )
        idx += 1

    actions = get_actions(report, state)
    for act in actions[:4]:
        act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
        is_exec = is_action_executed(act, state, report)
        if is_action_rolled_back(act):
            status_note = "Đã hoàn tác — cần phương án thay thế phù hợp"
        elif is_exec:
            status_note = "Đã thực thi — cần duy trì kiểm tra hiệu lực"
        elif act.is_approved is False:
            status_note = "Đã bị từ chối — rà soát phương án thay thế"
        else:
            status_note = "Chờ phê duyệt / hoàn tất thực thi"
        add_item(
            item_desc=f"[{act_type}] Mục tiêu `{act.target}`: {act.description} ({status_note})",
            category="Khắc phục (Corrective)",
            priority=f"P{min(max(1, int(act.priority)), 3)}",
            raci="R: SecOps | A: SOC Manager | C: Infra/System Owner | I: CISO",
            timeline="Ngay lập tức / 24h" if act.priority == 1 else "Trong 72 giờ",
            kpi=f"Xác minh trạng thái hành động `{act_type}` trên `{act.target}`",
        )

    mitre_codes = {m.upper() for m in (report.mitre_attack_matrix_mapping or [])}
    text = collect_evidence_text(report, state)
    snap = extract_trigger_snapshot(state, report)
    atype_lower = str(report.attack_type or "").lower()
    mal_iocs = [i for i in (report.ioc_table or []) if i.is_malicious]

    if (
        "credential dumping" in atype_lower
        or any(m.startswith("T1003") for m in mitre_codes)
        or any(k in text for k in ("reg save", "hklm\\sam", "hklm\\system", "sam dump", "mimikatz", "lsass"))
    ):
        text_no_cat = text.replace("sam/lsass", "")
        is_lsass_dump = (
            any(k in text_no_cat for k in ("lsass", "mimikatz", "sekurlsa", "comsvcs.dll", "procdump"))
            or "T1003.001" in mitre_codes
        )
        is_sam_only = (
            any(k in text_no_cat for k in ("reg save", "hklm\\sam", "hklm\\system", "hklm\\security", "sam dump", "sam.bak", "sam.hive"))
            or "T1003.002" in mitre_codes
        ) and not is_lsass_dump
        if is_sam_only:
            add_item(
                item_desc="Triển khai Windows LAPS, giới hạn quyền Local Administrator, siết Registry ACL/VSS và giám sát lệnh reg.exe save truy cập hive SAM/SYSTEM trên endpoint",
                category="Xác thực & Endpoint",
                priority="P1",
                raci="R: Endpoint Eng | A: CISO | C: SecOps | I: IT Ops",
                timeline="1 tuần",
                kpi="100% endpoint triển khai Windows LAPS, thu hồi Local Admin thừa và giám sát reg.exe save SAM/SYSTEM",
            )
        else:
            add_item(
                item_desc="Bật LSA Protection (RunAsPPL), Credential Guard và giám sát tiến trình mở handle truy cập bộ nhớ lsass.exe trên endpoint",
                category="Xác thực & Endpoint",
                priority="P1",
                raci="R: Endpoint Eng | A: CISO | C: SecOps | I: IT Ops",
                timeline="1 tuần",
                kpi="100% endpoint trọng yếu bật RunAsPPL và giám sát Sysmon Event 10 truy cập LSASS",
            )

    if (
        "ransomware" in atype_lower
        or any(m.startswith(("T1486", "T1490")) for m in mitre_codes)
        or any(k in text for k in ("ransomware", "ransom", ".locked", "vssadmin delete", "wbadmin delete"))
    ):
        add_item(
            item_desc="Triển khai sao lưu bất biến ngoại tuyến (Immutable Backup), bật Controlled Folder Access và bảo vệ Volume Shadow Copy (VSS)",
            category="Khôi phục & Endpoint",
            priority="P1",
            raci="R: Infra/Endpoint Eng | A: CISO | C: SecOps | I: IT Ops",
            timeline="1 tuần",
            kpi="100% dữ liệu trọng yếu có backup ngoại tuyến kiểm thử phục hồi thành công",
        )

    if (
        "binary drop" in atype_lower
        or bool(snap.get("target_file"))
        or any(k in text for k in ("file created", "filecreate", "dropped", "executable file", "sdiagnhost"))
    ) and not has_powershell_evidence(state, report):
        tf_hint = f" (`{snap['target_file']}`)" if snap.get("target_file") else ""
        add_item(
            item_desc=f"Áp dụng AppLocker/WDAC chặn thực thi tệp nhị phân chưa ký số từ thư mục Temp/AppData/Public{tf_hint} và giám sát Sysmon Event ID 11",
            category="Công nghệ (Preventive)",
            priority="P1",
            raci="R: Endpoint Eng | A: CISO | C: SecOps | I: IT Ops",
            timeline="1-2 tuần",
            kpi="Chặn 100% tệp thực thi không ký số chạy từ thư mục người dùng/tạm",
        )

    if any(m.startswith("T1059.001") for m in mitre_codes) or has_powershell_evidence(state, report):
        add_item(
            item_desc="Bật PowerShell Script Block Logging, AMSI và giới hạn PowerShell Constrained Language Mode",
            category="Công nghệ (Preventive)",
            priority="P1",
            raci="R: Endpoint Eng | A: CISO | C: SecOps | I: IT Ops",
            timeline="1-2 tuần",
            kpi="100% máy trạm bật log thực thi script và chặn lệnh không ký số",
        )

    if any(m.startswith("T1110") or m.startswith("T1078") for m in mitre_codes) or any(
        k in text for k in ("ssh", "brute", "password spray", "credential")
    ):
        add_item(
            item_desc="Áp dụng khóa xác thực SSH / MFA và cơ chế giới hạn thử đăng nhập sai (fail2ban / account lockout)",
            category="Xác thực & Truy cập",
            priority="P1",
            raci="R: SysAdmin | A: Head of Infra | C: SecOps | I: CISO",
            timeline="1 tuần",
            kpi="Chặn tự động nguồn brute-force và phủ MFA 100% tài khoản quản trị",
        )

    if mal_iocs or any(
        m.startswith("T1071") or m.startswith("T1046") or m.startswith("T1595")
        for m in mitre_codes
    ):
        ioc_hint = (
            ", ".join(f"`{i.value}`" for i in mal_iocs[:3]) if mal_iocs else "IoC mạng liên quan"
        )
        add_item(
            item_desc=f"Đồng bộ chặn {ioc_hint} trên tường lửa biên/IDS và rà soát luật kiểm soát lưu lượng egress/ingress",
            category="Mạng (Preventive)",
            priority="P1" if mal_iocs else "P2",
            raci="R: NetOps | A: Head of Infra | C: SecOps | I: CISO",
            timeline="1 tuần",
            kpi="100% IoC mạng xác nhận độc hại được đồng bộ vào chính sách chặn",
        )

    if has_macro_evidence(state, report):
        add_item(
            item_desc="Cấu hình chặn Office Macro từ Internet (GPO/ASR) và tăng cường lọc tệp đính kèm cổng Email",
            category="Email & Endpoint",
            priority="P1",
            raci="R: Messaging/Endpoint Admin | A: CISO | C: SecOps | I: Toàn thể CBNV",
            timeline="1-2 tuần",
            kpi="Chặn 100% macro chưa ký từ nguồn ngoài",
        )

    if has_pii_or_exfil_indicator(report, state):
        add_item(
            item_desc="Đánh giá phạm vi dữ liệu cá nhân và lập hồ sơ tuân thủ theo Nghị định 13/2023/NĐ-CP (Cục A05)",
            category="Pháp lý & Tuân thủ",
            priority="P1",
            raci="R: Legal / DPO | A: CISO | C: IR Lead | I: Ban Giám đốc",
            timeline="Trong 72 giờ",
            kpi="Hoàn tất đánh giá và lưu hồ sơ báo cáo đúng hạn nếu xác định lộ lọt PII",
        )

    if not items:
        add_item(
            item_desc=f"Hoàn tất thu thập log bổ sung và xác định hành động khắc phục cho `{report.report_id}`",
            category="Điều tra (Investigation)",
            priority="P2",
            raci="R: SOC Analyst | A: SOC Manager | C: System Owner | I: IT Ops",
            timeline="Trong 48 giờ",
            kpi="Đóng đầy đủ nguyên nhân và biện pháp phòng ngừa cho sự cố",
        )

    return items


def coerce_deep_rca(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> DeepRCABreakdown:
    """Chuẩn hóa DeepRCABreakdown từ report hoặc tái tính từ state."""
    if report.deep_rca_breakdown is not None and state is None:
        if isinstance(report.deep_rca_breakdown, DeepRCABreakdown):
            return report.deep_rca_breakdown
        return DeepRCABreakdown.model_validate(report.deep_rca_breakdown)
    if report.deep_rca_breakdown is not None and isinstance(report.deep_rca_breakdown, DeepRCABreakdown):
        return report.deep_rca_breakdown
    return build_deep_rca_breakdown(report, state)


def coerce_verification_gate(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[VerificationGateItem]:
    """Chuẩn hóa danh sách VerificationGateItem từ report hoặc tái tính từ state."""
    raw_gate = report.verification_gate or report.verification_checklist
    if raw_gate and (state is None or all(isinstance(x, VerificationGateItem) for x in raw_gate)):
        return [
            x if isinstance(x, VerificationGateItem) else VerificationGateItem.model_validate(x)
            for x in raw_gate
        ]
    return build_verification_gate(report, state)


def coerce_capa_plan(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[CAPAItem]:
    """Chuẩn hóa danh sách CAPAItem từ report hoặc tái tính từ state."""
    raw_capa = report.capa_plan
    if raw_capa is not None and state is None:
        if isinstance(raw_capa, list):
            return [x if isinstance(x, CAPAItem) else CAPAItem.model_validate(x) for x in raw_capa]
        if isinstance(raw_capa, dict):
            raw_items = raw_capa.get("items") or []
            if isinstance(raw_items, list):
                return [x if isinstance(x, CAPAItem) else CAPAItem.model_validate(x) for x in raw_items]
    if isinstance(raw_capa, list) and all(isinstance(x, CAPAItem) for x in raw_capa):
        return raw_capa
    return build_capa_plan(report, state)
