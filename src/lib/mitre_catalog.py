# -*- coding: utf-8 -*-
"""Canonical MITRE ATT&CK, Wazuh rule protection, and workflow node catalogs."""

from typing import Dict, List, Set, Tuple

# Protected MITRE techniques that must never be overwritten by external doc ingestion.
CORE_PROTECTED_MITRE_IDS: Set[str] = {
    "T1059.001",
    "T1566.002",
    "T1078.002",
    "T1046",
    "T1018",
    "T1056.002",
    "T1087",
    "T1087.002",
}

# Protected Wazuh detection rules (e.g. 92211 SQLi/PS, 60106) preserved during KB sync.
CORE_PROTECTED_WAZUH_RULE_IDS: Set[str] = {
    "60106",
    "92211",
    "92215",
    "5710",
    "5712",
    "5715",
    "60100",
    "60105",
    "60115",
    "100002",
    "31103",
    "31168",
    "5402",
    "100501",
    "201001",
}

MITRE_TACTIC_ID_MAP: Dict[str, str] = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
    "TA0042": "Resource Development",
    "TA0043": "Reconnaissance",
}

MITRE_TACTIC_ORDER: List[str] = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# Unified MITRE technique prefix -> primary tactic mapping shared across agents/orchestrator.
MITRE_PREFIX_TACTIC_MAP: Dict[str, str] = {
    "T1190": "Initial Access",
    "T1566": "Initial Access",
    "T1078": "Initial Access",
    "T1059": "Execution",
    "T1204": "Execution",
    "T1053": "Persistence",
    "T1547": "Persistence",
    "T1505": "Persistence",
    "T1197": "Persistence",
    "T1548": "Privilege Escalation",
    "T1134": "Privilege Escalation",
    "T1068": "Privilege Escalation",
    "T1027": "Defense Evasion",
    "T1218": "Defense Evasion",
    "T1112": "Defense Evasion",
    "T1562": "Defense Evasion",
    "T1110": "Credential Access",
    "T1003": "Credential Access",
    "T1555": "Credential Access",
    "T1046": "Discovery",
    "T1018": "Discovery",
    "T1087": "Discovery",
    "T1033": "Discovery",
    "T1082": "Discovery",
    "T1595": "Reconnaissance",
    "T1021": "Lateral Movement",
    "T1550": "Lateral Movement",
    "T1570": "Lateral Movement",
    "T1047": "Lateral Movement",
    "T1071": "Command and Control",
    "T1105": "Command and Control",
    "T1041": "Exfiltration",
    "T1048": "Exfiltration",
    "T1567": "Exfiltration",
    "T1486": "Impact",
    "T1490": "Impact",
}

MITRE_TECHNIQUE_METADATA: Dict[str, Dict[str, str]] = {
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Lạm dụng PowerShell để thực thi các script độc hại, tải payload và tránh né giải pháp bảo mật.",
    },
    "T1059.003": {
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "description": "Thực thi câu lệnh hệ thống qua cmd.exe và batch script tự động.",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Sử dụng trình thông dịch dòng lệnh để thực thi mã tùy ý trên hệ thống nạn nhân.",
    },
    "T1053.005": {
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence / Privilege Escalation",
        "description": "Tạo tác vụ Windows Scheduled Task bằng schtasks.exe nhằm duy trì quyền truy cập lâu dài.",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Dò quét cổng (SYN/TCP Connect) để nhận diện các dịch vụ mạng đang mở trong hạ tầng.",
    },
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Gửi email lừa đảo chứa tệp đính kèm độc hại (Macro Office, ISO, ZIP) để xâm nhập ban đầu.",
    },
    "T1566.002": {
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Dẫn dụ nạn nhân nhấp vào liên kết độc hại nhằm đánh cắp thông tin xác thực hoặc tải malware.",
    },
    "T1003.001": {
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "description": "Trích xuất vé Kerberos, NTLM hash và mật khẩu dạng rõ từ không gian bộ nhớ tiến trình lsass.exe.",
    },
    "T1110.003": {
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "description": "Thử một số ít mật khẩu phổ biến trên danh sách lớn tài khoản người dùng để tránh bị khóa tài khoản.",
    },
    "T1078.002": {
        "name": "Valid Accounts: Domain Accounts",
        "tactic": "Defense Evasion / Initial Access",
        "description": "Lạm dụng tài khoản hợp lệ trong Active Directory để vượt qua các cơ chế kiểm soát truy cập.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Tải các công cụ tấn công hoặc mã độc bổ sung từ máy chủ chỉ huy (C2) về máy nạn nhân.",
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Giao tiếp giữa máy nạn nhân và máy chủ C2 qua giao thức HTTP/HTTPS nhằm che giấu trong lưu lượng web.",
    },
    "T1218.011": {
        "name": "System Binary Proxy Execution: Rundll32",
        "tactic": "Defense Evasion",
        "description": "Lạm dụng tệp nhị phân hợp lệ của hệ điều hành rundll32.exe để thực thi thư viện DLL độc hại.",
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Làm rối mã lệnh, mã hóa chuỗi Base64 hoặc nén payload để tránh né chữ ký tĩnh của AV/EDR.",
    },
    "T1490": {
        "name": "Inhibit System Recovery",
        "tactic": "Impact",
        "description": "Xóa bản sao lưu Volume Shadow Copies và tệp khôi phục hệ thống để ngăn chặn nạn nhân phục hồi.",
    },
}

DEFAULT_WORKFLOW_NODES: List[Tuple[str, str, str]] = [
    ("ingestion", "Ingestion Agent", "Tiếp nhận log thô & chuẩn hóa ParsedEvent"),
    ("triage", "Triage Agent", "Phân loại True/False Positive & Severity"),
    ("enrichment", "Threat Intel Agent", "Trích xuất IoC & làm giàu dữ liệu CTI"),
    ("rca", "RCA Agent", "Tái hiện cây tiến trình Sysmon & nguyên nhân gốc"),
    ("response", "Response Agent", "Đề xuất kế hoạch phản ứng NIST SP 800-61"),
    ("hitl_approval", "HITL Approval", "Can thiệp phê duyệt của Chuyên viên SOC"),
    ("reporting", "Reporting Agent", "Xuất bản báo cáo điều tra sự cố toàn diện"),
]

__all__ = [
    "CORE_PROTECTED_MITRE_IDS",
    "CORE_PROTECTED_WAZUH_RULE_IDS",
    "MITRE_TACTIC_ID_MAP",
    "MITRE_TACTIC_ORDER",
    "MITRE_PREFIX_TACTIC_MAP",
    "MITRE_TECHNIQUE_METADATA",
    "DEFAULT_WORKFLOW_NODES",
]
