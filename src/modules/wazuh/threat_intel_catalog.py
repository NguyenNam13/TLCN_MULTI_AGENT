# -*- coding: utf-8 -*-
"""Offline/lab CTI catalog: known malicious/clean IPs, domains, URLs, hashes and MITRE attack patterns."""

from typing import Any, Dict, Set

KNOWN_MALICIOUS_IPS: Dict[str, Dict[str, Any]] = {
    "194.26.29.112": {
        "reputation_score": 92,
        "threat_actor": "Cobalt Strike Team / RedLine Stealer",
        "country": "RU",
        "isp": "BadHost Ltd",
        "categories": ["C2", "Botnet"],
    },
    "185.220.101.5": {
        "reputation_score": 88,
        "threat_actor": "Phishing-Group-04",
        "country": "NL",
        "isp": "Tor Exit Node",
        "categories": ["Phishing", "Proxy"],
    },
    "45.33.32.156": {
        "reputation_score": 95,
        "threat_actor": "Emotet Gang",
        "country": "US",
        "isp": "Linode LLC",
        "categories": ["C2", "Trojan"],
    },
    "103.203.57.18": {
        "reputation_score": 90,
        "threat_actor": "QakBot Infrastructure",
        "country": "VN",
        "isp": "Viettel Corp",
        "categories": ["C2", "Banking Trojan"],
    },
    "198.51.100.42": {
        "reputation_score": 85,
        "threat_actor": "Phishing-Kit-Operator",
        "country": "DE",
        "isp": "HostEurope",
        "categories": ["Phishing", "Credential Harvesting"],
    },
    "198.51.100.99": {
        "reputation_score": 78,
        "threat_actor": "Mirai Botnet Operator",
        "country": "BR",
        "isp": "Telecom Provider",
        "categories": ["Scanner", "Botnet"],
    },
}

KNOWN_CLEAN_IPS: Set[str] = {
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "208.67.222.222",
    "9.9.9.9",
    "13.107.21.200",
}

KNOWN_MALICIOUS_DOMAINS: Dict[str, Dict[str, Any]] = {
    "evil-malware-c2.com": {
        "reputation_score": 95,
        "threat_actor": "APT29 / Cozy Bear",
        "registrar": "NameCheap Inc",
        "categories": ["C2", "Malware Delivery"],
    },
    "phishing-bank-login.xyz": {
        "reputation_score": 90,
        "threat_actor": "Phishing-Group-04",
        "registrar": "Hostinger",
        "categories": ["Phishing", "Credential Harvesting"],
    },
    "update-microsoft-security.net": {
        "reputation_score": 88,
        "threat_actor": "Lazarus Group",
        "registrar": "Porkbun LLC",
        "categories": ["Impersonation", "Malware Delivery"],
    },
    "c2-stealer-service.top": {
        "reputation_score": 92,
        "threat_actor": "RedLine Stealer Team",
        "registrar": "RegRu",
        "categories": ["Stealer", "C2"],
    },
    "login-office365-verify.com": {
        "reputation_score": 89,
        "threat_actor": "Storm-0558",
        "registrar": "NameSilo",
        "categories": ["Phishing", "Credential Harvesting"],
    },
}

KNOWN_CLEAN_DOMAINS: Set[str] = {
    "google.com",
    "microsoft.com",
    "github.com",
    "cloudflare.com",
    "apple.com",
    "amazon.com",
}

KNOWN_MALICIOUS_URLS: Dict[str, Dict[str, Any]] = {
    "http://evil-malware-c2.com/payload.exe": {
        "reputation_score": 95,
        "threat_actor": "APT29 / Cozy Bear",
        "categories": ["Trojan-Downloader", "Payload Delivery"],
    },
    "https://phishing-bank-login.xyz/login.php": {
        "reputation_score": 90,
        "threat_actor": "Phishing-Group-04",
        "categories": ["Phishing Page", "Credential Harvesting"],
    },
    "http://update-microsoft-security.net/patch.ps1": {
        "reputation_score": 88,
        "threat_actor": "Lazarus Group",
        "categories": ["Malicious Script", "Execution"],
    },
    "http://194.26.29.112:8080/download/beacon.bin": {
        "reputation_score": 96,
        "threat_actor": "Cobalt Strike Team / RedLine Stealer",
        "categories": ["C2 Beacon", "Stager"],
    },
    "https://login-office365-verify.com/auth": {
        "reputation_score": 89,
        "threat_actor": "Storm-0558",
        "categories": ["Phishing", "OAuth Abuse"],
    },
}

KNOWN_CLEAN_URLS: Set[str] = {
    "https://www.google.com",
    "https://github.com",
    "https://microsoft.com",
    "https://www.cloudflare.com",
}

KNOWN_MALICIOUS_HASHES: Dict[str, Dict[str, Any]] = {
    # Mimikatz memory dumper (MD5)
    "e1112136104dd25e1f30d37f202f6f51": {
        "reputation_score": 98,
        "threat_actor": "Various APTs / Mimikatz",
        "hash_type": "MD5",
        "file_name": "mimikatz.exe",
        "categories": ["Credential Dumper", "HackTool"],
    },
    # RedLine Stealer executable (SHA256)
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "reputation_score": 94,
        "threat_actor": "RedLine Stealer Team",
        "hash_type": "SHA256",
        "file_name": "redline_payload.exe",
        "categories": ["InfoStealer", "Trojan"],
    },
    # WannaCry Ransomware sample (SHA256)
    "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa": {
        "reputation_score": 100,
        "threat_actor": "Lazarus Group",
        "hash_type": "SHA256",
        "file_name": "tasksche.exe",
        "categories": ["Ransomware", "Worm"],
    },
    # Cobalt Strike Stager Beacon DLL (MD5)
    "c3ab8ff13720e8ad9047dd39466b3c89": {
        "reputation_score": 95,
        "threat_actor": "Cobalt Strike Team / RedLine Stealer",
        "hash_type": "MD5",
        "file_name": "beacon.dll",
        "categories": ["C2", "Beacon"],
    },
    # Emotet payload dropper (SHA1)
    "7d0eb0b36c2a412b1d035650bf6998634fb685c4": {
        "reputation_score": 92,
        "threat_actor": "Emotet Gang",
        "hash_type": "SHA1",
        "file_name": "doc_payload.vbs",
        "categories": ["Dropper", "Trojan"],
    },
}

KNOWN_CLEAN_HASHES: Set[str] = {
    "d41d8cd98f00b204e9800998ecf8427e",  # MD5 empty
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1 empty
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256 empty
}


def _pattern(mitre_id: str, technique: str, tactic: str) -> Dict[str, str]:
    return {"mitre_id": mitre_id, "technique": technique, "tactic": tactic}


_T1059_001 = ("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution")
_T1059_003 = ("T1059.003", "Command and Scripting Interpreter: Windows Command Shell", "Execution")
_T1053_005 = ("T1053.005", "Scheduled Task/Job: Scheduled Task", "Persistence")
_T1046 = ("T1046", "Network Service Discovery", "Discovery")
_T1566_002 = ("T1566.002", "Phishing: Spearphishing Link", "Initial Access")
_T1490 = ("T1490", "Inhibit System Recovery", "Impact")
_T1071_001 = ("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control")

KNOWN_ATTACK_PATTERNS: Dict[str, Dict[str, str]] = {
    "powershell.exe": _pattern(*_T1059_001),
    "cmd.exe": _pattern(*_T1059_003),
    "scheduled_task": _pattern(*_T1053_005),
    "schtasks": _pattern(*_T1053_005),
    "port_scan_syn": _pattern(*_T1046),
    "port_scan": _pattern(*_T1046),
    "phishing_link": _pattern(*_T1566_002),
    "phishing": _pattern(*_T1566_002),
    "mimikatz": _pattern("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access"),
    "reg save": _pattern("T1003.002", "OS Credential Dumping: Security Account Manager", "Credential Access"),
    "hklm\\sam": _pattern("T1003.002", "OS Credential Dumping: Security Account Manager", "Credential Access"),
    "hklm\\system": _pattern("T1003.002", "OS Credential Dumping: Security Account Manager", "Credential Access"),
    "rundll32": _pattern("T1218.011", "System Binary Proxy Execution: Rundll32", "Defense Evasion"),
    "certutil": _pattern("T1105", "Ingress Tool Transfer", "Command and Control"),
    "whoami": _pattern("T1033", "System Owner/User Discovery", "Discovery"),
    "net user": _pattern("T1087.002", "Account Discovery: Domain Account", "Discovery"),
    "nltest": _pattern("T1018", "Remote System Discovery", "Discovery"),
    "vssadmin": _pattern(*_T1490),
    "wmic shadowcopy": _pattern(*_T1490),
    "reg add": _pattern("T1112", "Modify Registry", "Defense Evasion"),
    "bitsadmin": _pattern("T1197", "BITS Jobs", "Persistence"),
    "beacon": _pattern(*_T1071_001),
    "c2": _pattern(*_T1071_001),
}

__all__ = [
    "KNOWN_MALICIOUS_IPS",
    "KNOWN_CLEAN_IPS",
    "KNOWN_MALICIOUS_DOMAINS",
    "KNOWN_CLEAN_DOMAINS",
    "KNOWN_MALICIOUS_URLS",
    "KNOWN_CLEAN_URLS",
    "KNOWN_MALICIOUS_HASHES",
    "KNOWN_CLEAN_HASHES",
    "KNOWN_ATTACK_PATTERNS",
]
