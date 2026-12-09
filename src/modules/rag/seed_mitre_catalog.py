# -*- coding: utf-8 -*-
"""Canonical 23 bilingual MITRE ATT&CK seed entries and idempotent seeder helper."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from src.lib.mitre_catalog import CORE_PROTECTED_MITRE_IDS

MITRE_SEED_CATALOG: List[Dict[str, str]] = [
    {
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": (
            "Adversaries may abuse PowerShell commands and scripts for executing malicious code, "
            "downloading payloads from remote command and control servers, and automating discovery or "
            "lateral movement. PowerShell is widely used for administrative tasks, making malicious usage "
            "easy to blend with benign activity. (Kẻ tấn công lạm dụng PowerShell để thực thi lệnh độc "
            "hại, tải script từ xa qua mạng, thực thi fileless và làm bàn đạp mở rộng tấn công)."
        ),
        "detection": (
            "Monitor process creation events for powershell.exe with flags like -enc, -EncodedCommand, "
            "-ExecutionPolicy Bypass, -NoProfile, -WindowStyle Hidden. Monitor Script Block Logging "
            "(Windows Event ID 4104) for suspicious cmdlets like IEX, DownloadString, Invoke-WebRequest, "
            "and Start-Process. Enable Antimalware Scan Interface (AMSI)."
        ),
        "mitigations": (
            "Enforce PowerShell Constrained Language Mode via AppLocker or Windows Defender Application "
            "Control (WDAC). Restrict PowerShell execution policies across group policies (GPO). Disable "
            "or uninstall PowerShell version 2.0 to prevent downgrade attacks."
        ),
    },
    {
        "technique_id": "T1078.002",
        "name": "Valid Accounts: Domain Accounts",
        "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "description": (
            "Adversaries may obtain and abuse credentials of existing domain accounts to gain access, "
            "maintain persistence, elevate privileges, and evade defense mechanisms. Compromised domain "
            "credentials allow attackers to mimic legitimate domain users and administrators. (Kẻ tấn "
            "công lừa đảo đánh cắp thông tin tài khoản miền domain, chiếm đoạt mật khẩu quản trị viên để "
            "đăng nhập và kiểm soát toàn bộ hệ thống)."
        ),
        "detection": (
            "Audit Windows Security Event ID 4624 (Successful logon) for unusual logon types (Type 3 "
            "network logon or Type 10 RemoteInteractive), anomalous logon hours, logins from unauthorized "
            "IP addresses, and sudden access spikes to sensitive servers. Monitor Kerberos Ticket-Granting "
            "Service requests (Event ID 4769) for abnormal Kerberoasting activity."
        ),
        "mitigations": (
            "Enforce Multi-Factor Authentication (MFA) for all domain logons and VPN access. Deploy "
            "Privileged Access Workstations (PAW) and tier-based administration. Enforce strong password "
            "complexity, implement LAPS (Local Administrator Password Solution), and rotate domain admin "
            "credentials regularly."
        ),
    },
    {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": (
            "Adversaries may attempt to get a listing of services and open ports running on remote hosts "
            "through port scanning and service probing. This allows attackers to identify vulnerable "
            "listening services, management ports like RDP/SSH/SMB, and network topology. (Hành vi quét "
            "cổng mạng, dò quét cổng dịch vụ mở SYN scan, xác định các cổng dịch vụ khả dụng trên hệ "
            "thống mạng nội bộ)."
        ),
        "detection": (
            "Detect rapid connection attempts from a single internal or external host across multiple "
            "destination IP addresses and ports within a short time window. Analyze Zeek conn.log, "
            "Suricata/Snort alerts, and firewall connection drops for SYN scan patterns."
        ),
        "mitigations": (
            "Segment internal network into discrete VLANs with micro-segmentation. Configure host-based "
            "firewalls to deny inbound traffic by default. Close all unnecessary listening ports and "
            "disable unneeded services."
        ),
    },
    {
        "technique_id": "T1027",
        "name": "Obfuscated/Encoded Files or Information",
        "tactic": "Defense Evasion",
        "description": (
            "Adversaries may attempt to make an executable or script difficult to discover or analyze by "
            "encrypting, encoding, compressing, or otherwise obfuscating its content and command-line "
            "arguments. Common methods include Base64 encoding, XOR obfuscation, string reversal, and "
            "variable substitution. (Mã hóa, làm rối chuỗi lệnh và che giấu file thực thi nhằm vượt qua "
            "phần mềm diệt virus và giải pháp EDR)."
        ),
        "detection": (
            "Audit process creation command lines for high-entropy strings, Base64 patterns, complex "
            "concatenation operators, and packed executables. Inspect script executions de-obfuscated "
            "dynamically by AMSI (Antimalware Scan Interface)."
        ),
        "mitigations": (
            "Deploy endpoint detection tools supporting behavioral analysis and runtime in-memory "
            "inspection. Restrict execution of unsigned scripts and binaries using WDAC or AppLocker."
        ),
    },
    {
        "technique_id": "T1053.005",
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Execution, Persistence, Privilege Escalation",
        "description": (
            "Adversaries may abuse the Windows Task Scheduler to register scheduled tasks that execute "
            "malicious binaries, scripts, or payloads at system startup or recurring intervals. (Tạo tác "
            "vụ lên lịch định kỳ bằng schtasks để duy trì quyền truy cập lâu dài trên hệ thống)."
        ),
        "detection": (
            "Monitor Windows Security Event ID 4698 (A scheduled task was created), Event ID 4702 "
            "(Scheduled task updated), and Sysmon Event ID 1 for executions of schtasks.exe with "
            "parameters /create, /change, or /run."
        ),
        "mitigations": (
            "Restrict permissions to create and modify scheduled tasks to local and domain administrators "
            "only. Regularly audit scheduled task entries in C:\\Windows\\System32\\Tasks and registry "
            "keys under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache."
        ),
    },
    {
        "technique_id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": (
            "Adversaries may communicate using application layer web protocols (HTTP, HTTPS) to disguise "
            "command and control (C2) traffic, exfiltrate data, and blend in with regular enterprise web "
            "browsing traffic. (Kênh điều khiển C2 qua giao thức web HTTP/HTTPS)."
        ),
        "detection": (
            "Analyze web proxy and firewall logs for periodic beaconing intervals, anomalous User-Agent "
            "strings, long URI queries, and direct connections to newly registered domains (NRDs) or "
            "dynamic DNS services. Inspect encrypted traffic via SSL/TLS decryption."
        ),
        "mitigations": (
            "Route all outbound HTTP/HTTPS traffic through an enterprise proxy with SSL inspection. Block "
            "uncategorized or malicious domains using DNS sinkholing and Threat Intelligence feeds."
        ),
    },
    {
        "technique_id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "description": (
            "Adversaries may send spearphishing emails containing malicious hyperlinks to lure targeted "
            "individuals into visiting credential harvesting login pages or downloading weaponized "
            "payloads. (Hình thức lừa đảo qua email chứa liên kết độc hại, dụ nạn nhân đăng nhập vào "
            "trang web giả mạo để lấy cắp mật khẩu tài khoản hoặc cài cắm mã độc)."
        ),
        "detection": (
            "Inspect inbound emails with secure email gateways (SEG) for domain spoofing, URL "
            "redirection, and brand impersonation. Monitor web browser process invocations initiated from "
            "mail client processes such as outlook.exe."
        ),
        "mitigations": (
            "Implement email authentication mechanisms including SPF, DKIM, and DMARC. Deploy web proxy "
            "URL sandboxing, mandate Multi-Factor Authentication (MFA), and conduct continuous "
            "anti-phishing user training."
        ),
    },
    {
        "technique_id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "description": (
            "Adversaries may leverage SMB file sharing and administrative network shares (C$, ADMIN$, "
            "IPC$) to transfer malicious files, execute commands remotely, and propagate laterally across "
            "domain workstations. (Lợi dụng chia sẻ tệp tin SMB và admin share để di chuyển ngang trong "
            "mạng nội bộ)."
        ),
        "detection": (
            "Monitor Windows Security Event ID 5140 (A network share object was accessed), Event ID 5145 "
            "(Detailed network share access), and Sysmon Event ID 3 for outbound TCP port 445 connections "
            "to internal hosts."
        ),
        "mitigations": (
            "Disable SMBv1 entirely. Block inbound TCP port 445 between internal workstation subnets using "
            "host firewalls. Use LAPS to prevent local administrator credential reuse across endpoints."
        ),
    },
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Adversaries may use brute force attacks (including password spraying, credential stuffing, "
            "and dictionary guessing) to guess passwords and systematically compromise user accounts. "
            "(Tấn công vét cạn mật khẩu dò tìm thông tin đăng nhập tự động qua SSH, RDP, Web)."
        ),
        "detection": (
            "Detect a surge of failed authentication attempts in a short timeframe (Windows Event ID "
            "4625, Linux sshd authentication failures, Wazuh rule 5710/5712). Monitor Event ID 4740 for "
            "multiple account lockout occurrences."
        ),
        "mitigations": (
            "Enforce strict account lockout thresholds after consecutive failed attempts. Mandate complex "
            "passwords, deploy rate limiting on login interfaces, and enforce Multi-Factor Authentication "
            "(MFA)."
        ),
    },
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": (
            "Adversaries may encrypt critical data and documents on local drives and shared network "
            "storage, interrupting operational workflows and demanding financial ransom for the decryption "
            "keys. (Mã độc tống tiền ransomware mã hóa tệp tin hàng loạt gây gián đoạn hệ thống)."
        ),
        "detection": (
            "Detect abnormal high-frequency file modifications and renames with new unknown file "
            "extensions. Monitor for process executions attempting to delete Volume Shadow Copies (e.g., "
            "vssadmin delete shadows, wbadmin). Check Sysmon Event 11 for rapid file creation of ransom "
            "notes."
        ),
        "mitigations": (
            "Maintain offline, immutable, and air-gapped backups. Implement EDR anti-ransomware "
            "behavioral monitoring to automatically terminate rogue encryption processes. Restrict write "
            "permissions on shared network drives."
        ),
    },
    {
        "technique_id": "T1056.002",
        "name": "Input Capture: GUI Input Capture",
        "tactic": "Credential Access, Collection",
        "description": (
            "Adversaries may mimic a legitimate dialog box, prompt, or capture graphical user interface "
            "inputs to obtain credentials from users. This includes prompting fake Windows logon dialogs, "
            "harvesting credentials via fake Office 365 or portal prompts. (Kẻ tấn công lừa đảo hiển "
            "thị cửa sổ nhập mật khẩu giả mạo GUI hoặc thu thập thông tin đăng nhập trực tiếp từ giao "
            "diện người dùng)."
        ),
        "detection": (
            "Detect unusual processes spawning credential prompt dialogs (e.g., PowerShell invoking "
            "Windows Forms or WPF credential prompts). Monitor for Credential UI APIs like "
            "CredUIPromptForWindowsCredentials. Inspect event logs for abnormal user authentication "
            "events occurring immediately after an untrusted process creation."
        ),
        "mitigations": (
            "Mandate Multi-Factor Authentication (MFA) with FIDO2/WebAuthn keys. Train users to recognize "
            "suspicious dialog boxes and never enter domain credentials into unexpected pop-ups. Enforce "
            "Credential Guard on Windows 10/11 enterprise systems."
        ),
    },
    {
        "technique_id": "T1018",
        "name": "Remote System Discovery",
        "tactic": "Discovery",
        "description": (
            "Adversaries may attempt to get a listing of other systems by IP address, hostname, or other "
            "logical identifiers on a network through ICMP ping sweeps, ARP broadcasts, or Active "
            "Directory computer queries. This reconnaissance enables adversaries to plan lateral movement "
            "paths. (Kỹ thuật dò quét và lập danh sách các máy chủ hoạt động trong mạng nội bộ thông qua "
            "ping sweep ICMP hoặc truy vấn Active Directory)."
        ),
        "detection": (
            "Monitor network traffic and firewall drop/pass logs for sudden high volumes of ICMP Echo "
            "Requests sent across subnets from a single source host within a brief timeframe. Audit "
            "command-line executions of net view, ping, arp -a, and Test-Connection in Sysmon Event ID 1."
        ),
        "mitigations": (
            "Configure internal network firewalls to block unnecessary ICMP sweeps between workstation "
            "subnets. Implement network segmentation and micro-segmentation to limit visibility across "
            "subnets."
        ),
    },
    {
        "technique_id": "T1087",
        "name": "Account Discovery",
        "tactic": "Discovery",
        "description": (
            "Adversaries may attempt to get a listing of local or domain accounts to determine which "
            "accounts exist on the system and which have elevated administrative privileges. This includes "
            "enumerating Active Directory users, domain administrators, and service accounts. (Dò quét và "
            "thu thập danh sách tài khoản người dùng, tài khoản quản trị miền Domain Admins nhằm phục vụ "
            "bước leo thang đặc quyền)."
        ),
        "detection": (
            "Monitor process command lines for tools like net user, net group, dsquery, Get-ADUser, and "
            "PowerView cmdlets. Monitor Windows Security Event ID 4661 (Handle to an object was "
            "requested) and Event 4798/4799 for abnormal domain group enumeration."
        ),
        "mitigations": (
            "Restrict permissions for standard domain users to query sensitive Active Directory objects "
            "and groups. Enable Active Directory auditing and deploy Honey Accounts (Decoy accounts) to "
            "detect unauthorized reconnaissance."
        ),
    },
    {
        "technique_id": "T1087.002",
        "name": "Account Discovery: Domain Account",
        "tactic": "Discovery",
        "description": (
            "Adversaries may attempt to get a listing of domain accounts to identify targeted "
            "individuals, privileged administrators, and service accounts in the Active Directory "
            "environment. (Thu thập thông tin tài khoản miền Active Directory để chọn mục tiêu tấn công "
            "và leo quyền)."
        ),
        "detection": (
            "Audit Windows Security Event ID 4672 (Special privileges assigned) and Event ID 4624 for "
            "unusual administrative logon sessions. Monitor network traffic to Domain Controllers on "
            "LDAP/LDAPS (ports 389/636) and RPC (port 135/445)."
        ),
        "mitigations": (
            "Implement Least Privilege Access. Restrict RPC and LDAP queries from non-administrative "
            "endpoints. Monitor Active Directory replication traffic."
        ),
    },
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": (
            "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to "
            "initially access a network. Weakness in the system can be a software bug, a temporary "
            "glitch, or a misconfiguration in web applications, databases, or APIs. (Tấn công khai thác "
            "lỗ hổng ứng dụng web công khai như SQL Injection, RCE, Command Injection, Path Traversal)."
        ),
        "detection": (
            "Monitor web server access and error logs (Apache, Nginx, IIS) and WAF/Suricata alerts for "
            "SQL injection payloads (UNION SELECT, OR 1=1), directory traversal sequences (../), and "
            "anomalous child processes spawned by web server daemons (w3wp.exe, www-data, httpd)."
        ),
        "mitigations": (
            "Deploy a Web Application Firewall (WAF) in front of public-facing services. Apply regular "
            "security patches, enforce input validation and parameterized queries, and isolate web tier "
            "hosts in a strictly segmented DMZ."
        ),
    },
    {
        "technique_id": "T1505.003",
        "name": "Server Software Component: Web Shell",
        "tactic": "Persistence",
        "description": (
            "Adversaries may backdoor web servers with web shells to establish persistent access to "
            "systems. A web shell is a malicious file uploaded to a web server directory that enables "
            "remote command execution over HTTP/HTTPS requests. (Cài cắm mã độc Web Shell PHP, ASPX, "
            "JSP lên máy chủ web để duy trì quyền điều khiển từ xa)."
        ),
        "detection": (
            "Monitor File Integrity Monitoring (FIM / Wazuh syscheck) for new or modified files in web "
            "root directories (/var/www/html, inetpub/wwwroot). Detect web server processes (www-data, "
            "nginx, apache2, w3wp.exe) spawning OS shells or system utilities (whoami, id, uname, cat)."
        ),
        "mitigations": (
            "Disable execution permissions on file upload directories. Enforce strict File Integrity "
            "Monitoring (FIM) and run web server services under minimal non-privileged service accounts."
        ),
    },
    {
        "technique_id": "T1059.004",
        "name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "description": (
            "Adversaries may abuse Unix shell commands and bash/sh interpreters to execute arbitrary "
            "commands, launch reverse shells, or automate post-exploitation tasks on Linux and macOS "
            "hosts. (Thực thi tập lệnh bash/sh độc hại trên máy chủ Linux)."
        ),
        "detection": (
            "Monitor auditd (EXECVE, SYSCALL), syslog, and Wazuh agent logs for suspicious /bin/bash or "
            "/bin/sh invocations, reverse shell one-liners (/dev/tcp, nc -e, bash -i), and cron/daemon "
            "child processes."
        ),
        "mitigations": (
            "Restrict shell access for service accounts (/usr/sbin/nologin). Implement SELinux or "
            "AppArmor mandatory access controls and audit command executions with Linux auditd."
        ),
    },
    {
        "technique_id": "T1548.003",
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "description": (
            "Adversaries may perform sudo caching and/or misconfigured sudoers policies to elevate "
            "privileges to root on Linux systems without re-authenticating or by exploiting GTFOBins "
            "binaries allowed via NOPASSWD. (Leo thang đặc quyền trái phép qua lỗ hổng cấu hình sudo "
            "trên Linux)."
        ),
        "detection": (
            "Monitor /var/log/auth.log and /var/log/secure (Wazuh rule 5402) for sudo invocations, "
            "unexpected user-to-root transitions, sudoers file modifications, and failed sudo attempts."
        ),
        "mitigations": (
            "Audit /etc/sudoers regularly to remove NOPASSWD entries and wildcard command allowances. Set "
            "timestamp_timeout=0 in sudo configuration and restrict sudo access to authorized admins."
        ),
    },
    {
        "technique_id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "description": (
            "Adversaries may attempt to access credential material stored in the process memory of the "
            "Local Security Authority Subsystem Service (LSASS) to harvest NTLM hashes and Kerberos "
            "tickets. (Trích xuất bộ nhớ tiến trình LSASS qua Sysmon Event 10, Mimikatz, ProcDump, "
            "comsvcs.dll để thu thập thông tin xác thực NTLM/Kerberos)."
        ),
        "detection": (
            "Monitor Sysmon Event ID 10 (ProcessAccess) targeting lsass.exe with suspicious "
            "GrantedAccess masks (0x1010, 0x1410, 0x1438, 0x1fffff). Detect executions of "
            "procdump.exe, rundll32.exe comsvcs.dll MiniDump, and sekurlsa::logonpasswords."
        ),
        "mitigations": (
            "Enable Windows Defender Credential Guard and LSA Protection (RunAsPPL). Restrict "
            "SeDebugPrivilege via Group Policy and block untrusted processes from opening handles to "
            "lsass.exe."
        ),
    },
    {
        "technique_id": "T1003.002",
        "name": "OS Credential Dumping: Security Account Manager",
        "tactic": "Credential Access",
        "description": (
            "Adversaries may attempt to extract credential material from the Security Account Manager "
            "(SAM) database either in the registry or on disk using reg.exe save HKLM\\SAM / HKLM\\SYSTEM "
            "or Volume Shadow Copy utilities. (Trích xuất hive SAM/SYSTEM để thu thập NTLM hash cục bộ)."
        ),
        "detection": (
            "Monitor process creation (Sysmon Event ID 1) for reg.exe save HKLM\\SAM, HKLM\\SYSTEM, "
            "HKLM\\SECURITY, esentutl.exe, or shadow copy access to \\Windows\\System32\\config\\SAM."
        ),
        "mitigations": (
            "Deploy Windows LAPS and enforce strong unique local administrator passwords. Restrict local "
            "administrator privileges, harden Registry ACLs, protect Volume Shadow Copies (VSS), and "
            "restrict reg.exe save via AppLocker/WDAC."
        ),
    },
    {
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": (
            "Adversaries may transfer tools or binary files from an external command and control system "
            "into a compromised environment to stage secondary utilities and malware binaries. (Tải công "
            "cụ tấn công, mã độc từ máy chủ C2 bên ngoài vào hệ thống nội bộ bằng certutil, curl, wget, "
            "bitsadmin)."
        ),
        "detection": (
            "Monitor process creation and network connection logs for living-off-the-land binaries "
            "(certutil.exe -urlcache -split -f, bitsadmin /transfer, curl, wget) making outbound "
            "HTTP/HTTPS requests and writing executable files to temp or public directories."
        ),
        "mitigations": (
            "Enforce application allowlisting (WDAC/AppLocker) to block unauthorized binaries downloaded "
            "to user-writable folders. Filter outbound connections at the proxy and firewall layers."
        ),
    },
    {
        "technique_id": "T1490",
        "name": "Inhibit System Recovery",
        "tactic": "Impact",
        "description": (
            "Adversaries may delete or remove built-in operating system data and turn off recovery "
            "features to prevent system restoration after a ransomware or destructive attack. (Xóa bản "
            "sao lưu hệ thống Volume Shadow Copies bằng vssadmin delete shadows, wbadmin, bcdedit để "
            "ngăn chặn khôi phục dữ liệu sau khi mã hóa Ransomware)."
        ),
        "detection": (
            "Monitor Sysmon Event ID 1 and Windows Security Event ID 4688 for command lines containing "
            "vssadmin.exe delete shadows /all /quiet, wmic shadowcopy delete, wbadmin delete catalog, or "
            "bcdedit /set recoveryenabled no."
        ),
        "mitigations": (
            "Maintain immutable offline backups isolated from domain credentials. Use EDR behavioral "
            "prevention rules to block unauthorized invocations of vssadmin.exe, wbadmin.exe, and "
            "bcdedit.exe."
        ),
    },
    {
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": (
            "Adversaries may steal data by exfiltrating it over an existing command and control channel "
            "rather than a separate channel. Stolen data is encoded and transmitted within normal C2 "
            "communications. (Rò rỉ và đánh cắp dữ liệu nhạy cảm ra ngoài qua kênh truyền điều khiển "
            "C2)."
        ),
        "detection": (
            "Analyze network flow telemetry (Zeek conn.log, Suricata eve.json, firewall logs) for large "
            "outbound byte transfers, persistent long-lived sessions, and high upload-to-download ratios "
            "to external C2 IP addresses."
        ),
        "mitigations": (
            "Deploy Data Loss Prevention (DLP) and egress network traffic inspection. Enforce strict "
            "egress firewall rules and terminate unauthorized outbound sessions."
        ),
    },
    {
        "technique_id": "T1070.001",
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "description": (
            "Adversaries may clear Windows Event Logs to hide the activity of an intrusion and impede "
            "forensic investigation. (Xóa nhật ký sự kiện Windows Security/System bằng wevtutil cl, "
            "Clear-EventLog, phát sinh Event ID 1102 và Event ID 104 nhằm xóa dấu vết điều tra)."
        ),
        "detection": (
            "Monitor Windows Security Event ID 1102 (The audit log was cleared) and System Event ID 104 "
            "(The Log file was cleared). Detect command-line executions of wevtutil.exe cl Security, "
            "wevtutil cl System, or Clear-EventLog."
        ),
        "mitigations": (
            "Forward all endpoint event logs in real time to a centralized, append-only SIEM "
            "(Wazuh/Splunk) so local log deletion cannot erase historical forensic telemetry."
        ),
    },
]


def seed_mitre_techniques(
    add_technique_fn: Callable[..., Any],
    *,
    force_overwrite: bool = False,
) -> int:
    """Seed all 23 canonical bilingual MITRE ATT&CK techniques via `add_technique_fn`."""
    seeded = 0
    for tech in MITRE_SEED_CATALOG:
        tid = tech["technique_id"]
        if force_overwrite or tid in CORE_PROTECTED_MITRE_IDS or tid:
            add_technique_fn(
                technique_id=tid,
                name=tech["name"],
                tactic=tech["tactic"],
                description=tech["description"],
                mitigations=tech["mitigations"],
                detection=tech["detection"],
            )
            seeded += 1
    return seeded


__all__ = ["CORE_PROTECTED_MITRE_IDS", "MITRE_SEED_CATALOG", "seed_mitre_techniques"]
