# -*- coding: utf-8 -*-
"""Cyber Threat Intelligence lookup client with thread-safe cache, private-IP guard, and live CTI APIs."""

import base64
import ipaddress
import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Union

from src.lib.config import (
    get_abuseipdb_api_key,
    get_cti_feed_availability,
    get_otx_api_key,
    get_project_root,
    get_virustotal_api_key,
)
from src.lib.network_utils import is_private_ip as lib_is_private_ip
from src.lib.schemas import IoCItem
from src.modules.wazuh.threat_intel_catalog import (
    KNOWN_ATTACK_PATTERNS,
    KNOWN_CLEAN_DOMAINS,
    KNOWN_CLEAN_HASHES,
    KNOWN_CLEAN_IPS,
    KNOWN_CLEAN_URLS,
    KNOWN_MALICIOUS_DOMAINS,
    KNOWN_MALICIOUS_HASHES,
    KNOWN_MALICIOUS_IPS,
    KNOWN_MALICIOUS_URLS,
)

_DOMAIN_PATTERN = re.compile(
    r"^(https?:\/\/)?([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(:\d+)?(\/.*)?$"
)
_USER_AGENT = "TLCN-MultiAgent-SOC"


class ThreatIntelTools:
    """CTI lookup, RFC 1918 private-IP filtering, and MITRE behavioral pattern matching tools."""

    _cache: Dict[str, IoCItem] = {}
    _cache_lock: threading.Lock = threading.Lock()

    # Keep catalog dicts/sets as mutable class attributes so RAG dynamic feeds can update them directly.
    KNOWN_MALICIOUS_IPS: Dict[str, Dict[str, Any]] = KNOWN_MALICIOUS_IPS
    KNOWN_CLEAN_IPS: Set[str] = KNOWN_CLEAN_IPS
    KNOWN_MALICIOUS_DOMAINS: Dict[str, Dict[str, Any]] = KNOWN_MALICIOUS_DOMAINS
    KNOWN_CLEAN_DOMAINS: Set[str] = KNOWN_CLEAN_DOMAINS
    KNOWN_MALICIOUS_URLS: Dict[str, Dict[str, Any]] = KNOWN_MALICIOUS_URLS
    KNOWN_CLEAN_URLS: Set[str] = KNOWN_CLEAN_URLS
    KNOWN_MALICIOUS_HASHES: Dict[str, Dict[str, Any]] = KNOWN_MALICIOUS_HASHES
    KNOWN_CLEAN_HASHES: Set[str] = KNOWN_CLEAN_HASHES
    KNOWN_ATTACK_PATTERNS: Dict[str, Dict[str, str]] = KNOWN_ATTACK_PATTERNS

    @staticmethod
    def is_private_ip(ip: Optional[str]) -> bool:
        """Return True for RFC 1918/loopback/link-local IPs while keeping RFC 5737 TEST-NETs external."""
        if ip is not None and not isinstance(ip, str):
            return False
        return lib_is_private_ip(
            ip,
            allow_doc_test_nets=True,
            invalid_as_private=False,
            empty_as_private=False,
        )

    @classmethod
    def _cache_key(cls, ioc_type: str, value: str) -> str:
        """Build a normalized cache key from IoC type and value."""
        return f"{ioc_type.strip().upper()}:{value.strip().lower()}"

    @classmethod
    def get_cached(cls, ioc_type: str, value: str) -> Optional[IoCItem]:
        """Return a deep copy of a cached `IoCItem`, or None on cache miss."""
        key = cls._cache_key(ioc_type, value)
        with cls._cache_lock:
            cached = cls._cache.get(key)
            if cached is not None:
                return cached.model_copy(deep=True)
            return None

    @classmethod
    def set_cache(cls, ioc_type: str, value: str, item: IoCItem) -> None:
        """Store a deep copy of `item` in the thread-safe in-memory cache."""
        key = cls._cache_key(ioc_type, value)
        with cls._cache_lock:
            cls._cache[key] = item.model_copy(deep=True)

    @classmethod
    def clear_cache(cls) -> None:
        """Clear all entries from the in-memory lookup cache."""
        with cls._cache_lock:
            cls._cache.clear()

    @classmethod
    def get_cache_size(cls) -> int:
        """Return the number of entries currently stored in the lookup cache."""
        with cls._cache_lock:
            return len(cls._cache)

    @classmethod
    def _store_if_requested(cls, cache_type: str, value: str, item: IoCItem, use_cache: bool) -> IoCItem:
        if use_cache:
            cls.set_cache(cache_type, value, item)
        return item

    @classmethod
    def _load_local_lab_watchlist(cls) -> Dict[str, Dict[str, Any]]:
        """Load transparent internal lab watchlist (disabled under pytest unless explicitly enabled)."""
        if os.getenv("PYTEST_CURRENT_TEST") and os.getenv("SOC_ENABLE_LOCAL_WATCHLIST") != "1":
            return {}
        if os.getenv("SOC_DISABLE_LOCAL_WATCHLIST") == "1":
            return {}
        watchlist_path = Path(get_project_root()) / "data" / "cti" / "local_lab_watchlist.json"
        if not watchlist_path.is_file():
            return {}
        try:
            loaded = json.loads(watchlist_path.read_text(encoding="utf-8"))
            return loaded if isinstance(loaded, dict) else {}
        except Exception:
            return {}

    @classmethod
    def _item_from_catalog(cls, ioc_type: str, value: str, info: Dict[str, Any]) -> IoCItem:
        rep_score = info.get("reputation_score", 0)
        return IoCItem(
            ioc_type=ioc_type,
            value=value,
            reputation_score=rep_score,
            is_malicious=rep_score >= 50,
            threat_actor=info.get("threat_actor"),
            details=info,
        )

    @classmethod
    def _item_from_live(cls, ioc_type: str, value: str, live_res: Dict[str, Any]) -> IoCItem:
        return IoCItem(
            ioc_type=ioc_type,
            value=value,
            reputation_score=live_res.get("reputation_score", 0),
            is_malicious=live_res.get("is_malicious", False),
            threat_actor=live_res.get("threat_actor"),
            details=live_res,
        )

    @classmethod
    def _query_virustotal_live(cls, resource_type: str, resource_val: str) -> Optional[Dict[str, Any]]:
        """Query VirusTotal v3 API when a VirusTotal API key is configured."""
        vt_key = get_virustotal_api_key()
        if not vt_key:
            return None

        url_b64 = base64.urlsafe_b64encode(resource_val.encode("utf-8")).decode("ascii").strip("=")
        endpoint_map = {
            "IP": f"https://www.virustotal.com/api/v3/ip_addresses/{resource_val}",
            "DOMAIN": f"https://www.virustotal.com/api/v3/domains/{resource_val}",
            "HASH": f"https://www.virustotal.com/api/v3/files/{resource_val}",
            "URL": f"https://www.virustotal.com/api/v3/urls/{url_b64}",
        }
        url = endpoint_map.get(resource_type.upper())
        if not url:
            return None

        req = urllib.request.Request(url, headers={"x-apikey": vt_key, "User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    attrs = data.get("data", {}).get("attributes", {})
                    stats = attrs.get("last_analysis_stats", {})
                    malicious = stats.get("malicious", 0)
                    total = sum(stats.values()) if stats else 1
                    rep_score = min(100, int((malicious / max(1, total)) * 100))
                    return {
                        "source": "VirusTotal",
                        "reputation_score": rep_score,
                        "is_malicious": rep_score >= 50 or malicious >= 3,
                        "malicious_votes": malicious,
                        "total_votes": total,
                        "categories": list(attrs.get("categories", {}).values())[:5],
                    }
        except Exception:
            return None
        return None

    @classmethod
    def _query_abuseipdb_live(cls, ip: str) -> Optional[Dict[str, Any]]:
        """Query AbuseIPDB v2 API for IP reputation when `ABUSEIPDB_API_KEY` is configured."""
        abuse_key = get_abuseipdb_api_key()
        if not abuse_key:
            return None

        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
        req = urllib.request.Request(
            url,
            headers={"Key": abuse_key, "Accept": "application/json", "User-Agent": _USER_AGENT},
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8")).get("data", {})
                    abuse_score = int(data.get("abuseConfidenceScore", 0))
                    return {
                        "source": "AbuseIPDB",
                        "reputation_score": abuse_score,
                        "is_malicious": abuse_score >= 50,
                        "country": data.get("countryCode"),
                        "isp": data.get("isp"),
                        "usage_type": data.get("usageType"),
                        "total_reports": data.get("totalReports", 0),
                    }
        except Exception:
            return None
        return None

    @classmethod
    def _query_otx_live(cls, resource_type: str, resource_val: str) -> Optional[Dict[str, Any]]:
        """Query AlienVault OTX API when `OTX_API_KEY` is configured."""
        otx_key = get_otx_api_key()
        if not otx_key:
            return None

        endpoint_map = {
            "IP": f"https://otx.alienvault.com/api/v1/indicators/IPv4/{urllib.parse.quote(resource_val)}/general",
            "DOMAIN": f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(resource_val)}/general",
            "HASH": f"https://otx.alienvault.com/api/v1/indicators/file/{urllib.parse.quote(resource_val)}/general",
        }
        url = endpoint_map.get(resource_type.upper())
        if not url:
            return None

        req = urllib.request.Request(url, headers={"X-OTX-API-KEY": otx_key, "User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    pulse_count = int(data.get("pulse_info", {}).get("count", 0))
                    rep_score = min(100, pulse_count * 15) if pulse_count > 0 else 0
                    return {
                        "source": "AlienVault OTX",
                        "reputation_score": rep_score,
                        "is_malicious": pulse_count >= 3 or rep_score >= 50,
                        "otx_pulses": pulse_count,
                    }
        except Exception:
            return None
        return None

    @classmethod
    def lookup_ip(cls, ip: str, use_cache: bool = True) -> IoCItem:
        """Lookup IP reputation across cache, RFC 1918 guard, local CTI catalog, and live feeds."""
        cleaned_ip = ip.strip() if ip else ""
        if not cleaned_ip:
            return IoCItem(
                ioc_type="IP",
                value="",
                reputation_score=0,
                is_malicious=False,
                details={"status": "empty_ip"},
            )

        try:
            ipaddress.ip_address(cleaned_ip)
        except ValueError:
            return IoCItem(
                ioc_type="IP",
                value=cleaned_ip,
                reputation_score=0,
                is_malicious=False,
                details={"status": "invalid_format", "error": f"'{cleaned_ip}' không phải địa chỉ IP hợp lệ"},
            )

        if use_cache:
            cached = cls.get_cached("IP", cleaned_ip)
            if cached is not None:
                return cached

        if cls.is_private_ip(cleaned_ip):
            res = IoCItem(
                ioc_type="IP",
                value=cleaned_ip,
                reputation_score=0,
                is_malicious=False,
                details={
                    "status": "private_ip_rfc1918",
                    "is_private": True,
                    "description": "Địa chỉ IP nội bộ RFC 1918 / Loopback. Bỏ qua tra cứu CTI bên ngoài.",
                },
            )
            return cls._store_if_requested("IP", cleaned_ip, res, use_cache)

        if cleaned_ip in cls.KNOWN_MALICIOUS_IPS:
            res = cls._item_from_catalog("IP", cleaned_ip, cls.KNOWN_MALICIOUS_IPS[cleaned_ip])
            return cls._store_if_requested("IP", cleaned_ip, res, use_cache)

        watchlist = cls._load_local_lab_watchlist()
        wl_ips = watchlist.get("ips") if isinstance(watchlist.get("ips"), dict) else {}
        if cleaned_ip in wl_ips and isinstance(wl_ips[cleaned_ip], dict):
            entry = dict(wl_ips[cleaned_ip])
            entry.setdefault("status", "local_lab_watchlist_match")
            entry.setdefault("source", "Local Lab Watchlist (Internal SOC Feed)")
            res = cls._item_from_catalog("IP", cleaned_ip, entry)
            return cls._store_if_requested("IP", cleaned_ip, res, use_cache)

        if cleaned_ip in cls.KNOWN_CLEAN_IPS:
            res = IoCItem(
                ioc_type="IP",
                value=cleaned_ip,
                reputation_score=0,
                is_malicious=False,
                details={"status": "known_clean_ip", "provider": "Whitelisted Public DNS / CDN"},
            )
            return cls._store_if_requested("IP", cleaned_ip, res, use_cache)

        live_res = (
            cls._query_abuseipdb_live(cleaned_ip)
            or cls._query_virustotal_live("IP", cleaned_ip)
            or cls._query_otx_live("IP", cleaned_ip)
        )
        if live_res is not None:
            return cls._store_if_requested("IP", cleaned_ip, cls._item_from_live("IP", cleaned_ip, live_res), use_cache)

        res = IoCItem(
            ioc_type="IP",
            value=cleaned_ip,
            reputation_score=0,
            is_malicious=False,
            details={"status": "clean_or_unknown"},
        )
        return cls._store_if_requested("IP", cleaned_ip, res, use_cache)

    @classmethod
    def lookup_domain(cls, domain: str, use_cache: bool = True) -> IoCItem:
        """Lookup domain reputation across cache, local CTI catalog, and live CTI APIs."""
        cleaned_domain = domain.strip().lower() if domain else ""
        if not cleaned_domain:
            return IoCItem(
                ioc_type="DOMAIN",
                value="",
                reputation_score=0,
                is_malicious=False,
                details={"status": "empty_domain"},
            )

        is_hex_hash = len(cleaned_domain) in (32, 40, 64) and all(c in "0123456789abcdef" for c in cleaned_domain)
        if is_hex_hash or not _DOMAIN_PATTERN.match(cleaned_domain):
            return IoCItem(
                ioc_type="DOMAIN",
                value=cleaned_domain,
                reputation_score=0,
                is_malicious=False,
                details={
                    "status": "invalid_format",
                    "error": f"'{cleaned_domain}' không phải định dạng tên miền hoặc URL hợp lệ",
                },
            )

        if use_cache:
            cached = cls.get_cached("DOMAIN", cleaned_domain)
            if cached is not None:
                return cached

        if cleaned_domain in cls.KNOWN_MALICIOUS_DOMAINS:
            res = cls._item_from_catalog("DOMAIN", cleaned_domain, cls.KNOWN_MALICIOUS_DOMAINS[cleaned_domain])
            return cls._store_if_requested("DOMAIN", cleaned_domain, res, use_cache)

        if cleaned_domain in cls.KNOWN_CLEAN_DOMAINS:
            res = IoCItem(
                ioc_type="DOMAIN",
                value=cleaned_domain,
                reputation_score=0,
                is_malicious=False,
                details={"status": "known_clean_domain"},
            )
            return cls._store_if_requested("DOMAIN", cleaned_domain, res, use_cache)

        live_res = cls._query_virustotal_live("DOMAIN", cleaned_domain) or cls._query_otx_live("DOMAIN", cleaned_domain)
        if live_res is not None:
            return cls._store_if_requested(
                "DOMAIN", cleaned_domain, cls._item_from_live("DOMAIN", cleaned_domain, live_res), use_cache
            )

        res = IoCItem(
            ioc_type="DOMAIN",
            value=cleaned_domain,
            reputation_score=0,
            is_malicious=False,
            details={"status": "clean_or_unknown"},
        )
        return cls._store_if_requested("DOMAIN", cleaned_domain, res, use_cache)

    @classmethod
    def lookup_url(cls, url: str, use_cache: bool = True) -> IoCItem:
        """Lookup URL reputation across cache, local CTI catalog, and VirusTotal live API."""
        cleaned_url = url.strip() if url else ""
        if not cleaned_url:
            return IoCItem(
                ioc_type="URL",
                value="",
                reputation_score=0,
                is_malicious=False,
                details={"status": "empty_url"},
            )

        if use_cache:
            cached = cls.get_cached("URL", cleaned_url)
            if cached is not None:
                return cached

        if cleaned_url in cls.KNOWN_MALICIOUS_URLS:
            res = cls._item_from_catalog("URL", cleaned_url, cls.KNOWN_MALICIOUS_URLS[cleaned_url])
            return cls._store_if_requested("URL", cleaned_url, res, use_cache)

        if cleaned_url in cls.KNOWN_CLEAN_URLS:
            res = IoCItem(
                ioc_type="URL",
                value=cleaned_url,
                reputation_score=0,
                is_malicious=False,
                details={"status": "known_clean_url"},
            )
            return cls._store_if_requested("URL", cleaned_url, res, use_cache)

        try:
            parsed_host = (urllib.parse.urlparse(cleaned_url).hostname or "").strip().lower()
        except Exception:
            parsed_host = ""
        if parsed_host:
            watchlist = cls._load_local_lab_watchlist()
            wl_ips = watchlist.get("ips") if isinstance(watchlist.get("ips"), dict) else {}
            host_info: Optional[Dict[str, Any]] = None
            if parsed_host in cls.KNOWN_MALICIOUS_IPS:
                host_info = dict(cls.KNOWN_MALICIOUS_IPS[parsed_host])
            elif parsed_host in cls.KNOWN_MALICIOUS_DOMAINS:
                host_info = dict(cls.KNOWN_MALICIOUS_DOMAINS[parsed_host])
            elif parsed_host in wl_ips and isinstance(wl_ips[parsed_host], dict):
                host_info = dict(wl_ips[parsed_host])
                host_info.setdefault("status", "local_lab_watchlist_match")
                host_info.setdefault("source", "Local Lab Watchlist (Internal SOC Feed)")
            if host_info is not None:
                host_info["inherited_from_host"] = parsed_host
                res = cls._item_from_catalog("URL", cleaned_url, host_info)
                return cls._store_if_requested("URL", cleaned_url, res, use_cache)

        live_res = cls._query_virustotal_live("URL", cleaned_url)
        if live_res is not None:
            return cls._store_if_requested(
                "URL", cleaned_url, cls._item_from_live("URL", cleaned_url, live_res), use_cache
            )

        res = IoCItem(
            ioc_type="URL",
            value=cleaned_url,
            reputation_score=0,
            is_malicious=False,
            details={"status": "clean_or_unknown"},
        )
        return cls._store_if_requested("URL", cleaned_url, res, use_cache)

    @classmethod
    def lookup_hash(cls, file_hash: str, use_cache: bool = True) -> IoCItem:
        """Lookup MD5, SHA1, or SHA256 file hash reputation across cache, catalog, and live APIs."""
        cleaned_hash = file_hash.strip().lower() if file_hash else ""
        for prefix in ("sha256=", "md5=", "sha1="):
            if cleaned_hash.startswith(prefix):
                cleaned_hash = cleaned_hash[len(prefix) :].strip()
                break

        if not cleaned_hash:
            return IoCItem(
                ioc_type="MD5",
                value="",
                reputation_score=0,
                is_malicious=False,
                details={"status": "empty_hash"},
            )

        if len(cleaned_hash) not in (32, 40, 64) or not all(c in "0123456789abcdef" for c in cleaned_hash):
            return IoCItem(
                ioc_type="HASH",
                value=cleaned_hash,
                reputation_score=0,
                is_malicious=False,
                details={
                    "status": "invalid_format",
                    "error": f"'{cleaned_hash}' không phải mã băm MD5, SHA1 hoặc SHA256 hợp lệ",
                },
            )

        h_type = "MD5" if len(cleaned_hash) == 32 else ("SHA1" if len(cleaned_hash) == 40 else "SHA256")

        if use_cache:
            cached = cls.get_cached(h_type, cleaned_hash)
            if cached is not None:
                return cached

        if cleaned_hash in cls.KNOWN_MALICIOUS_HASHES:
            info = cls.KNOWN_MALICIOUS_HASHES[cleaned_hash]
            res = cls._item_from_catalog(info.get("hash_type", h_type), cleaned_hash, info)
            return cls._store_if_requested(h_type, cleaned_hash, res, use_cache)

        if cleaned_hash in cls.KNOWN_CLEAN_HASHES:
            res = IoCItem(
                ioc_type=h_type,
                value=cleaned_hash,
                reputation_score=0,
                is_malicious=False,
                details={"status": "known_clean_hash"},
            )
            return cls._store_if_requested(h_type, cleaned_hash, res, use_cache)

        live_res = cls._query_virustotal_live("HASH", cleaned_hash) or cls._query_otx_live("HASH", cleaned_hash)
        if live_res is not None:
            return cls._store_if_requested(
                h_type, cleaned_hash, cls._item_from_live(h_type, cleaned_hash, live_res), use_cache
            )

        res = IoCItem(
            ioc_type=h_type,
            value=cleaned_hash,
            reputation_score=0,
            is_malicious=False,
            details={"status": "clean_or_unknown"},
        )
        return cls._store_if_requested(h_type, cleaned_hash, res, use_cache)

    @classmethod
    def match_mitre_technique(cls, keyword: str) -> List[Dict[str, str]]:
        """Map behavioral or process keywords to MITRE ATT&CK technique metadata."""
        if not keyword:
            return []
        results: List[Dict[str, str]] = []
        kw_lower = keyword.lower()
        seen_ids: Set[str] = set()
        for key, pattern in cls.KNOWN_ATTACK_PATTERNS.items():
            if key in kw_lower:
                m_id = pattern["mitre_id"]
                if m_id not in seen_ids:
                    seen_ids.add(m_id)
                    results.append(pattern)
        return results

    @classmethod
    def enrich_iocs(
        cls,
        iocs: Union[Dict[str, Sequence[str]], Sequence[str]],
        use_cache: bool = True,
    ) -> List[IoCItem]:
        """Batch-enrich extracted IoC collections (ips, domains, urls, hashes) sorted by risk."""
        items: List[IoCItem] = []
        if isinstance(iocs, dict):
            for ip in iocs.get("ips", ()):
                items.append(cls.lookup_ip(ip, use_cache=use_cache))
            for dom in iocs.get("domains", ()):
                items.append(cls.lookup_domain(dom, use_cache=use_cache))
            for url in iocs.get("urls", ()):
                items.append(cls.lookup_url(url, use_cache=use_cache))
            for file_hash in iocs.get("hashes", ()):
                items.append(cls.lookup_hash(file_hash, use_cache=use_cache))
        else:
            for raw_val in iocs or ():
                val = str(raw_val or "").strip()
                if not val:
                    continue
                low = val.lower()
                if low.startswith(("http://", "https://")):
                    items.append(cls.lookup_url(val, use_cache=use_cache))
                elif len(low) in (32, 40, 64) and all(c in "0123456789abcdef" for c in low):
                    items.append(cls.lookup_hash(val, use_cache=use_cache))
                else:
                    try:
                        ipaddress.ip_address(val)
                        items.append(cls.lookup_ip(val, use_cache=use_cache))
                    except ValueError:
                        items.append(cls.lookup_domain(val, use_cache=use_cache))

        items.sort(key=lambda item: (1 if item.is_malicious else 0, item.reputation_score or 0), reverse=True)
        return items

    @classmethod
    def get_stats(cls) -> Dict[str, Any]:
        """Return cache size, catalog entry counts, and configured live-CTI feed availability."""
        return {
            "cache_size": cls.get_cache_size(),
            "known_malicious_ips": len(cls.KNOWN_MALICIOUS_IPS),
            "known_clean_ips": len(cls.KNOWN_CLEAN_IPS),
            "known_malicious_domains": len(cls.KNOWN_MALICIOUS_DOMAINS),
            "known_clean_domains": len(cls.KNOWN_CLEAN_DOMAINS),
            "known_malicious_urls": len(cls.KNOWN_MALICIOUS_URLS),
            "known_clean_urls": len(cls.KNOWN_CLEAN_URLS),
            "known_malicious_hashes": len(cls.KNOWN_MALICIOUS_HASHES),
            "known_clean_hashes": len(cls.KNOWN_CLEAN_HASHES),
            "known_attack_patterns": len(cls.KNOWN_ATTACK_PATTERNS),
            "live_feeds": get_cti_feed_availability(),
        }


__all__ = ["ThreatIntelTools"]
