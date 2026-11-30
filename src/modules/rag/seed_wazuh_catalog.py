# -*- coding: utf-8 -*-
"""Canonical 19 bilingual Wazuh / Suricata / Linux detection rule seeds."""

from __future__ import annotations

from typing import Any, Callable, Dict, List

from src.lib.mitre_catalog import CORE_PROTECTED_WAZUH_RULE_IDS

WAZUH_SEED_CATALOG: List[Dict[str, Any]] = [
    {
        "rule_id": "60106",
        "level": 8,
        "description": (
            "Windows Event - PowerShell execution with encoded/suspicious command "
            "(Phát hiện PowerShell thực thi lệnh mã hóa Base64 hoặc tải script từ xa)"
        ),
        "mitre_ids": ["T1059.001", "T1027"],
        "remediation": (
            "Immediately isolate the infected host from the network. Kill the running powershell.exe "
            "process and extract full command-line arguments. Review PowerShell Script Block logs "
            "(Event ID 4104) to analyze decoded script contents. Scan system memory for injected payloads."
        ),
    },
    {
        "rule_id": "92211",
        "level": 10,
        "description": (
            "Web attack - SQL Injection attempt detected via HTTP query or POST body "
            "(Tấn công SQL Injection vào ứng dụng web thông qua tham số HTTP)"
        ),
        "mitre_ids": ["T1190"],
        "remediation": (
            "Add attacker IP address to perimeter firewall or WAF ban list immediately. Sanitize and "
            "parameterize all SQL queries within the vulnerable web application codebase. Inspect "
            "database query logs to verify if data exfiltration or table modification occurred."
        ),
    },
    {
        "rule_id": "5710",
        "level": 5,
        "description": (
            "SSH insecure connection attempt - Unauthorized host or failed login attempt "
            "(Đăng nhập SSH thất bại từ địa chỉ không xác thực)"
        ),
        "mitre_ids": ["T1110"],
        "remediation": (
            "Check source IP reputation against threat intelligence feeds. Verify whether the attempt was "
            "an authorized user typo. If repetitive, trigger Wazuh Active Response to ban source IP for "
            "1 hour."
        ),
    },
    {
        "rule_id": "5715",
        "level": 3,
        "description": "SSH authentication succeeded (Đăng nhập SSH thành công vào hệ thống Linux)",
        "mitre_ids": ["T1078.002", "T1078"],
        "remediation": (
            "Validate source IP and username against approved administrative maintenance rosters. Enforce "
            "SSH key-based authentication and disable root password logins over SSH."
        ),
    },
    {
        "rule_id": "60115",
        "level": 10,
        "description": (
            "Windows Event - A scheduled task was created via schtasks or API "
            "(Tạo scheduled task mới trên hệ điều hành Windows)"
        ),
        "mitre_ids": ["T1053.005"],
        "remediation": (
            "Inspect Windows Security Event 4698 to identify Task Name, Action executable path, and user "
            "creator account. If unauthorized, delete the scheduled task immediately using schtasks "
            "/delete /tn <TaskName> /f and inspect binary payload."
        ),
    },
    {
        "rule_id": "92215",
        "level": 8,
        "description": "Web attack - Cross-Site Scripting (XSS) attempt detected (Tấn công XSS vào máy chủ web)",
        "mitre_ids": ["T1059.007", "T1190"],
        "remediation": (
            "Sanitize user inputs and enforce context-aware HTML entity encoding. Implement Content "
            "Security Policy (CSP) headers on the web server to restrict script execution contexts."
        ),
    },
    {
        "rule_id": "100002",
        "level": 12,
        "description": (
            "Custom Sysmon - Cobalt Strike Beacon / Suspicious process spawned from MS Word "
            "(Tiến trình lạ powershell/cmd sinh ra từ Microsoft Word nghi vấn macro độc hại)"
        ),
        "mitre_ids": ["T1566.002", "T1059.001"],
        "remediation": (
            "Trigger emergency host network isolation. Dump memory of spawned child process for reverse "
            "engineering. Block associated C2 IP and domain on edge firewalls. Invalidate compromised "
            "user session tokens and reset Active Directory password."
        ),
    },
    {
        "rule_id": "5501",
        "level": 3,
        "description": "PAM: Login session opened (Phiên đăng nhập người dùng mở trên hệ điều hành)",
        "mitre_ids": ["T1078"],
        "remediation": (
            "Correlate with VPN connection logs and physical badge access records. Monitor user activity "
            "for suspicious privilege escalation commands (sudo su, chmod +s)."
        ),
    },
    {
        "rule_id": "5502",
        "level": 3,
        "description": "PAM: Login session closed (Phiên đăng nhập người dùng kết thúc)",
        "mitre_ids": ["T1078"],
        "remediation": "Record session duration and calculate baseline behavioral profile for user activity auditing.",
    },
    {
        "rule_id": "5712",
        "level": 10,
        "description": (
            "SSH brute force attempt - Multiple failed logins from same source "
            "(Tấn công brute force SSH hàng loạt từ một địa chỉ IP)"
        ),
        "mitre_ids": ["T1110"],
        "remediation": (
            "Execute Wazuh Active Response firewall-drop script to block the offending IP address for 24 "
            "hours. Enforce fail2ban and mandate MFA for SSH remote access."
        ),
    },
    {
        "rule_id": "60105",
        "level": 5,
        "description": (
            "Windows logon failure - Multiple failed logins for domain account "
            "(Đăng nhập thất bại liên tiếp nghi vấn password spraying)"
        ),
        "mitre_ids": ["T1110.003"],
        "remediation": (
            "Audit authentication logs for source IP address. If rate exceeds policy threshold, trigger "
            "temporary account lockout or block source IP at perimeter firewall."
        ),
    },
    {
        "rule_id": "92213",
        "level": 10,
        "description": (
            "Sysmon - Event 3: Suspicious network connection initiated by PowerShell to external C2 "
            "(PowerShell kết nối mạng ra IP máy chủ điều khiển C2 bên ngoài)"
        ),
        "mitre_ids": ["T1071.001"],
        "remediation": (
            "Immediately isolate endpoint from network. Terminate the offending PowerShell process. "
            "Block external destination IP and port on perimeter firewall and inspect DNS queries."
        ),
    },
    {
        "rule_id": "92218",
        "level": 8,
        "description": (
            "Sysmon - Event 1: Persistence established via schtasks.exe registration "
            "(Duy trì quyền truy cập qua Scheduled Task schtasks)"
        ),
        "mitre_ids": ["T1053.005"],
        "remediation": (
            "Inspect task action path in Task Scheduler. Delete rogue scheduled task and remove binary "
            "payload from disk. Audit registry run keys."
        ),
    },
    {
        "rule_id": "60100",
        "level": 3,
        "description": (
            "Windows logon success - routine user interactive session during business hours "
            "(Đăng nhập hợp lệ giờ hành chính - Benign Baseline)"
        ),
        "mitre_ids": ["T1078"],
        "remediation": "Routine benign user activity. No remediation action needed.",
    },
    {
        "rule_id": "31103",
        "level": 10,
        "description": (
            "Web Server SQL Injection / URI Attack detected in HTTP request "
            "(Phát hiện tấn công SQL Injection hoặc khai thác URI trên máy chủ Web)"
        ),
        "mitre_ids": ["T1190"],
        "remediation": (
            "Block offending source IP on WAF and perimeter firewall via Wazuh Active Response. Inspect "
            "web server access logs and database queries for unauthorized data extraction. Patch "
            "vulnerable web endpoints and enforce parameterized SQL statements."
        ),
    },
    {
        "rule_id": "31168",
        "level": 12,
        "description": (
            "Web Shell execution / Suspicious file upload detected on web server "
            "(Phát hiện tải lên và thực thi mã độc Web Shell trên máy chủ Web)"
        ),
        "mitre_ids": ["T1505.003", "T1059.004"],
        "remediation": (
            "Quarantine the web server host immediately. Delete the uploaded web shell file and terminate "
            "any child bash/sh processes spawned by www-data/nginx/apache. Audit file upload handlers "
            "and revoke compromised service credentials."
        ),
    },
    {
        "rule_id": "5402",
        "level": 9,
        "description": (
            "Linux Sudo privilege escalation to root "
            "(Người dùng Linux thực thi lệnh sudo leo thang đặc quyền lên root)"
        ),
        "mitre_ids": ["T1548.003"],
        "remediation": (
            "Verify if the sudo command execution was authorized. If unauthorized, terminate the user "
            "session, revoke sudo privileges in /etc/sudoers, lock the compromised Linux account, and "
            "audit root command history."
        ),
    },
    {
        "rule_id": "100501",
        "level": 14,
        "description": (
            "Ransomware Shadow Copy Deletion via vssadmin / wbadmin "
            "(Phát hiện hành vi xóa Volume Shadow Copies chuẩn bị mã hóa Ransomware)"
        ),
        "mitre_ids": ["T1490", "T1486"],
        "remediation": (
            "Execute immediate emergency host isolation from the network. Kill the vssadmin.exe/"
            "wbadmin.exe and parent ransomware processes. Preserve memory dump for forensics and "
            "restore affected volumes from offline immutable backups."
        ),
    },
    {
        "rule_id": "201001",
        "level": 11,
        "description": (
            "Suricata NIDS ET EXPLOIT / C2 Traffic Detected "
            "(Cảnh báo Suricata phát hiện lưu lượng khai thác lỗ hổng hoặc kết nối máy chủ điều khiển C2)"
        ),
        "mitre_ids": ["T1071.001", "T1190"],
        "remediation": (
            "Block external C2 / attacker IP address at perimeter firewall and IPS. Isolate internal "
            "source host, capture PCAP network traffic for deep packet inspection, and terminate "
            "suspicious outbound processes."
        ),
    },
]


def seed_wazuh_rules(add_rule_fn: Callable[..., Any]) -> int:
    """Seed all 19 canonical bilingual Wazuh/Suricata/Linux rules via `add_rule_fn`."""
    seeded = 0
    for rule in WAZUH_SEED_CATALOG:
        add_rule_fn(
            rule_id=rule["rule_id"],
            level=int(rule["level"]),
            description=rule["description"],
            mitre_ids=list(rule["mitre_ids"]),
            remediation=rule["remediation"],
        )
        seeded += 1
    return seeded


__all__ = ["CORE_PROTECTED_WAZUH_RULE_IDS", "WAZUH_SEED_CATALOG", "seed_wazuh_rules"]
