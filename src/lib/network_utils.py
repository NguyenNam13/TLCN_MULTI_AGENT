# -*- coding: utf-8 -*-
"""
src/lib/network_utils.py
Unified IP classification (RFC1918 / RFC 5737 TEST-NET / IPv6), file hash parsing,
IoC validation/deduplication, and anti-hallucination IPv4 grounding helpers.
"""

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.lib.text_utils import IPV4_RE

# Standard private/reserved IPv4 blocks matching ReportingAgent & Orchestrator guards.
PRIVATE_IPV4_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)

RFC1918_OR_LOCAL_NETS: Tuple[ipaddress.IPv4Network, ...] = PRIVATE_IPV4_NETS[:6]

# RFC 5737 TEST-NET ranges commonly used in lab/Mordor/Wazuh attacker datasets.
DOC_TEST_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")
AZURE_WIRESERVER_IP = "168.63.129.16"
DEFAULT_CLEAN_IPS: frozenset[str] = frozenset(
    {
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "208.67.222.222",
        "9.9.9.9",
        "13.107.21.200",
    }
)

STRICT_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$"
)
_HASH_LENGTHS: Dict[str, int] = {"SHA256": 64, "SHA1": 40, "MD5": 32, "IMPHASH": 32}


def strip_ip_port(ip_str: Optional[str]) -> str:
    """Strip an optional `:port` suffix from IPv4 or bracketed `[IPv6]:port` addresses."""
    if not ip_str:
        return ""
    cleaned = str(ip_str).strip()
    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1 : cleaned.index("]")].strip()
    if cleaned.count(":") == 1:
        return cleaned.split(":", 1)[0].strip()
    return cleaned


def is_private_ip(
    ip: Optional[str],
    *,
    allow_doc_test_nets: bool = False,
    invalid_as_private: bool = False,
    empty_as_private: Optional[bool] = None,
) -> bool:
    """Return True if `ip` is private, loopback, link-local, multicast, or reserved.

    Setting `allow_doc_test_nets=True` keeps RFC 5737 TEST-NET ranges (192.0.2.0/24,
    198.51.100.0/24, 203.0.113.0/24) classified as non-private/external on Python 3.12+.
    """
    cleaned = strip_ip_port(ip)
    if not cleaned:
        return True if empty_as_private is None else bool(empty_as_private)

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return bool(invalid_as_private)

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if allow_doc_test_nets and any(ip_obj in net for net in DOC_TEST_NETS):
            return False
        if any(ip_obj in net for net in PRIVATE_IPV4_NETS):
            return True
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )

    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj in IPV6_ULA_NET
    )


def is_public_ipv4(ip_str: Optional[str], *, allow_doc_test_nets: bool = True) -> bool:
    """Return True if `ip_str` is a valid public (non-private/reserved) IPv4 address."""
    cleaned = strip_ip_port(ip_str)
    if not cleaned:
        return False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return False
    if not allow_doc_test_nets and any(ip_obj in net for net in DOC_TEST_NETS):
        return False
    return not any(ip_obj in net for net in PRIVATE_IPV4_NETS)


def is_external_ip(ip_str: Optional[str], *, allow_doc_test_nets: bool = True) -> bool:
    """Return True for valid non-internal IPv4 or routable IPv6 addresses."""
    cleaned = strip_ip_port(ip_str)
    if not cleaned:
        return False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address):
        return is_public_ipv4(cleaned, allow_doc_test_nets=allow_doc_test_nets)

    return not (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj in IPV6_ULA_NET
    )


def is_suspicious_external_ip(
    ip_str: Optional[str],
    *,
    known_malicious_ips: Optional[Iterable[str]] = None,
    known_clean_ips: Optional[Iterable[str]] = None,
    allow_doc_test_nets: bool = False,
) -> bool:
    """Determine whether an IP represents a candidate suspicious external address for triage/CTI."""
    cleaned = strip_ip_port(ip_str)
    if not cleaned:
        return False

    mal_set = {str(x).strip() for x in (known_malicious_ips or ())}
    if cleaned in mal_set:
        return True

    clean_set = set(known_clean_ips) if known_clean_ips is not None else set(DEFAULT_CLEAN_IPS)
    clean_set.add(AZURE_WIRESERVER_IP)
    if cleaned in clean_set:
        return False

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address) and allow_doc_test_nets:
        if any(ip_obj in net for net in DOC_TEST_NETS):
            return True

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return False
    return True


def is_trivial_hex_or_non_hash(token: Optional[str]) -> bool:
    """Reject trivial repeated-char strings or pure decimal numbers from hash consideration."""
    if not token:
        return True
    low = str(token).strip().lower()
    if not low:
        return True
    return len(set(low)) <= 2 or low.isdigit()


def parse_file_hash_tokens(
    raw_hash: Optional[str],
    *,
    include_imphash: bool = False,
) -> List[Tuple[str, str]]:
    """Parse single hashes or Sysmon `SHA256=...,MD5=...,IMPHASH=...` strings into `(type, value)`."""
    if not raw_hash:
        return []

    parsed: List[Tuple[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    parts = [p.strip() for p in re.split(r"[,;\s]+", str(raw_hash).strip()) if p.strip()]

    for part in parts:
        htype = ""
        hval = part
        if "=" in part:
            prefix, val = part.split("=", 1)
            htype = prefix.strip().upper()
            hval = val.strip()
        elif ":" in part:
            prefix, val = part.split(":", 1)
            if prefix.strip().upper() in _HASH_LENGTHS:
                htype = prefix.strip().upper()
                hval = val.strip()

        if not hval or not _HEX_RE.fullmatch(hval):
            continue

        if htype == "IMPHASH" and not include_imphash:
            continue

        if htype in _HASH_LENGTHS:
            if len(hval) != _HASH_LENGTHS[htype]:
                continue
        else:
            if len(hval) == 64:
                htype = "SHA256"
            elif len(hval) == 40:
                htype = "SHA1"
            elif len(hval) == 32:
                htype = "MD5"
            else:
                continue

        norm_key = (htype, hval.lower())
        if norm_key not in seen:
            seen.add(norm_key)
            parsed.append(norm_key)

    return parsed


def deduplicate_preliminary_iocs(iocs: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate raw preliminary IoC dicts by `(type, value.lower())` preserving order."""
    seen: Set[Tuple[str, str]] = set()
    deduped: List[Dict[str, Any]] = []
    for item in iocs:
        if not isinstance(item, dict):
            continue
        ioc_type = str(item.get("type", "") or item.get("ioc_type", "")).strip().upper()
        val = str(item.get("value", "")).strip()
        if not val:
            continue
        key = (ioc_type, val.lower())
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def deduplicate_ioc_items(iocs: Iterable[Any]) -> List[Any]:
    """Deduplicate IoCItem objects or dicts by `(ioc_type.upper(), value.lower())`."""
    seen: Set[Tuple[str, str]] = set()
    deduped: List[Any] = []
    for item in iocs:
        if isinstance(item, dict):
            ioc_type = str(item.get("ioc_type", "") or item.get("type", "")).strip().upper()
            val = str(item.get("value", "")).strip()
        else:
            ioc_type = str(getattr(item, "ioc_type", "") or "").strip().upper()
            val = str(getattr(item, "value", "") or "").strip()
        if not val:
            continue
        key = (ioc_type, val.lower())
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def collect_allowed_ipv4s(
    events: Iterable[Any],
    ioc_items: Optional[Iterable[Any]] = None,
) -> Set[str]:
    """Collect grounded IPv4 addresses present across parsed events and IoC items."""
    allowed: Set[str] = set()
    for evt in events or ():
        for fld in ("source_ip", "dest_ip", "command_line", "parent_command_line"):
            val = evt.get(fld) if isinstance(evt, dict) else getattr(evt, fld, None)
            if val:
                allowed.update(IPV4_RE.findall(str(val)))
        raw_attrs = evt.get("raw_attributes") if isinstance(evt, dict) else getattr(evt, "raw_attributes", None)
        if isinstance(raw_attrs, dict):
            for av in raw_attrs.values():
                if av:
                    allowed.update(IPV4_RE.findall(str(av)))

    for item in ioc_items or ():
        val = item.get("value") if isinstance(item, dict) else getattr(item, "value", None)
        if val:
            allowed.update(IPV4_RE.findall(str(val)))
    return allowed


def has_fabricated_external_ipv4(
    text: str,
    allowed_ips: Set[str],
    *,
    allow_doc_test_nets: bool = True,
) -> bool:
    """Return True if `text` introduces any external IPv4 absent from `allowed_ips`."""
    if not text:
        return False
    for ip in IPV4_RE.findall(text):
        if ip not in allowed_ips and is_public_ipv4(ip, allow_doc_test_nets=allow_doc_test_nets):
            return True
    return False


def detect_and_validate_ioc(chosen_type: str, raw_val: str) -> Tuple[bool, str, str, str]:
    """Validate and normalize Live CTI Hunter input: `(is_valid, normalized, kind, error_msg)`."""
    val = str(raw_val or "").strip()
    if not val:
        return False, "", "UNKNOWN", "Vui lòng nhập giá trị IoC (IP / Hash / Domain) để tra cứu."

    choice_l = str(chosen_type or "").strip().lower()
    if "ip" in choice_l:
        candidate = strip_ip_port(val)
        try:
            ip_obj = ipaddress.ip_address(candidate)
            return True, str(ip_obj), "IP", ""
        except ValueError:
            return (
                False,
                val,
                "UNKNOWN",
                "Địa chỉ IP không hợp lệ (ví dụ: 194.26.29.112 hoặc 2001:db8::1).",
            )

    if "hash" in choice_l:
        cleaned = re.sub(r"^(?:sha256|sha1|md5)\s*[:=]\s*", "", val, flags=re.IGNORECASE).strip()
        if _HEX_RE.fullmatch(cleaned) and len(cleaned) in (32, 40, 64):
            return True, cleaned.lower(), "HASH", ""
        return (
            False,
            val,
            "UNKNOWN",
            "Mã băm không hợp lệ (chỉ chấp nhận chuỗi Hex độ dài MD5=32, SHA1=40 hoặc SHA256=64).",
        )

    if "domain" in choice_l or "url" in choice_l:
        candidate = val
        if candidate.lower().startswith(("http://", "https://")):
            candidate = candidate.split("://", 1)[1].split("/", 1)[0]
        candidate = candidate.split(":", 1)[0].strip().rstrip(".")
        if _DOMAIN_RE.fullmatch(candidate):
            return True, candidate.lower(), "DOMAIN", ""
        return (
            False,
            val,
            "UNKNOWN",
            "Tên miền / URL không hợp lệ (ví dụ: evil-c2.example.com hoặc https://evil.com/payload).",
        )

    return False, val, "UNKNOWN", f"Loại IoC không được hỗ trợ: {chosen_type}"


__all__ = [
    "PRIVATE_IPV4_NETS",
    "RFC1918_OR_LOCAL_NETS",
    "DOC_TEST_NETS",
    "AZURE_WIRESERVER_IP",
    "DEFAULT_CLEAN_IPS",
    "IPV4_RE",
    "STRICT_IPV4_RE",
    "strip_ip_port",
    "is_private_ip",
    "is_public_ipv4",
    "is_external_ip",
    "is_suspicious_external_ip",
    "is_trivial_hex_or_non_hash",
    "parse_file_hash_tokens",
    "deduplicate_preliminary_iocs",
    "deduplicate_ioc_items",
    "collect_allowed_ipv4s",
    "has_fabricated_external_ipv4",
    "detect_and_validate_ioc",
]
