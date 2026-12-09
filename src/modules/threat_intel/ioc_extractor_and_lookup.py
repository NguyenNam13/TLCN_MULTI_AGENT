# -*- coding: utf-8 -*-
"""IoC extraction (with UUID/session anti-FP filtering), parallel CTI lookup, and threat scoring."""

from __future__ import annotations

import concurrent.futures
import importlib
import logging
import re
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.lib.network_utils import is_private_ip as lib_is_private_ip
from src.lib.network_utils import parse_file_hash_tokens
from src.lib.schemas import IoCItem, ParsedEvent
from src.lib.text_utils import IPV4_RE

logger = logging.getLogger("ThreatIntelAgent")

URL_REGEX = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(
    r"\b(?!(?:[a-zA-Z0-9-]+\.)+(?:exe|dll|ps1|bat|vbs|txt|json|csv|log|bin|tmp|xml|sys|drv|dat|md)\b)"
    r"(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|xyz|top|io|cc|ru|cn|biz|info|vn|edu|gov|de|nl|eu|uk)\b",
    re.IGNORECASE,
)
HEX_MD5_REGEX = re.compile(r"\b[a-fA-F0-9]{32}\b")
HEX_SHA256_REGEX = re.compile(r"\b[a-fA-F0-9]{64}\b")

_EXPLICIT_MD5_REGEX = re.compile(
    r"(?:md5|imphash|file_hash|hash)\s*[:=]\s*([a-fA-F0-9]{32})\b",
    re.IGNORECASE,
)
_UUID_OR_ID_PREFIX_REGEX = re.compile(
    r"(?:uuid|guid|session[_-]?id|trace[_-]?id|request[_-]?id|correlation[_-]?id|"
    r"transaction[_-]?id|activity[_-]?id|span[_-]?id|token[_-]?id|client[_-]?id|"
    r"tenant[_-]?id|account[_-]?id|logon[_-]?id|alert[_-]?id|event[_-]?id|sid|id)\s*[:=]\s*$",
    re.IGNORECASE,
)
_HASH_ATTR_KEY_REGEX = re.compile(r"(?:hash|md5|digest|checksum|imphash)", re.IGNORECASE)
_NON_HASH_ATTR_KEY_REGEX = re.compile(
    r"(?:^id$|_id$|uuid|guid|session|trace|request|correlation|transaction|"
    r"activity|span|nonce|token|raw_key|ingested_raw_keys)",
    re.IGNORECASE,
)


class _FallbackThreatIntelClient:
    """Minimal fallback client when `src.modules.wazuh.threat_intel_client` is not loaded."""

    @staticmethod
    def is_private_ip(ip: str) -> bool:
        return lib_is_private_ip(
            ip,
            allow_doc_test_nets=False,
            empty_as_private=False,
            invalid_as_private=False,
        )

    @staticmethod
    def lookup_ip(ip: str) -> IoCItem:
        return IoCItem(ioc_type="IP", value=ip, reputation_score=0, is_malicious=False, details={"status": "clean_or_unknown"})

    @staticmethod
    def lookup_domain(domain: str) -> IoCItem:
        return IoCItem(ioc_type="DOMAIN", value=domain, reputation_score=0, is_malicious=False, details={"status": "clean_or_unknown"})

    @staticmethod
    def lookup_url(url: str) -> IoCItem:
        return IoCItem(ioc_type="URL", value=url, reputation_score=0, is_malicious=False, details={"status": "clean_or_unknown"})

    @staticmethod
    def lookup_hash(file_hash: str) -> IoCItem:
        return IoCItem(ioc_type="HASH", value=file_hash, reputation_score=0, is_malicious=False, details={"status": "clean_or_unknown"})

    @staticmethod
    def match_mitre_technique(keyword: str) -> List[Dict[str, str]]:
        return []


def resolve_threat_intel_tools(tools: Optional[Any] = None) -> Any:
    """Resolve `ThreatIntelTools` via explicit parameter or lazy import from `src.modules.wazuh`."""
    if tools is not None:
        return tools
    try:
        mod = importlib.import_module("src.modules.wazuh.threat_intel_client")
        cls = getattr(mod, "ThreatIntelTools", None)
        if cls is not None:
            return cls
    except Exception:
        pass
    return _FallbackThreatIntelClient


def is_private_ip(ip: str, *, tools: Optional[Any] = None) -> bool:
    """Check whether `ip` is private/reserved via `tools.is_private_ip` or `src.lib.network_utils`."""
    client = resolve_threat_intel_tools(tools)
    return bool(client.is_private_ip(ip))


def extract_iocs(events: List[ParsedEvent], *, tools: Optional[Any] = None) -> Dict[str, List[str]]:
    """Extract deduplicated public IPs, domains, URLs, and file hashes (filtering UUID/session IDs)."""
    ips: Set[str] = set()
    domains: Set[str] = set()
    urls: Set[str] = set()
    hashes: Set[str] = set()
    client = resolve_threat_intel_tools(tools)

    for evt in events:
        for candidate_ip in (evt.source_ip, evt.dest_ip):
            if candidate_ip and not client.is_private_ip(candidate_ip):
                ips.add(candidate_ip.strip())

        text_corpus: List[str] = []
        explicit_hash_attr_texts: List[str] = []
        general_attr_texts: List[str] = []
        if evt.command_line:
            text_corpus.append(evt.command_line)
        if evt.process_path:
            text_corpus.append(evt.process_path)

        for k, v in evt.raw_attributes.items():
            key_str = str(k or "")
            is_non_hash_key = bool(_NON_HASH_ATTR_KEY_REGEX.search(key_str))
            is_hash_key = bool(_HASH_ATTR_KEY_REGEX.search(key_str)) and not is_non_hash_key
            str_items: List[str] = []
            if isinstance(v, str):
                str_items.append(v)
            elif isinstance(v, (list, tuple)):
                str_items.extend(item for item in v if isinstance(item, str))
            for s_val in str_items:
                text_corpus.append(s_val)
                if is_hash_key:
                    explicit_hash_attr_texts.append(s_val)
                elif not is_non_hash_key:
                    general_attr_texts.append(s_val)

        combined_text = " ".join(text_corpus)

        for match in IPV4_RE.findall(combined_text):
            if not client.is_private_ip(match):
                ips.add(match.strip())

        for raw_url in URL_REGEX.findall(combined_text):
            clean_url = raw_url.rstrip(".,;)\"'<>")
            if clean_url:
                urls.add(clean_url)
                try:
                    parsed_u = urllib.parse.urlparse(clean_url)
                    netloc = parsed_u.netloc.split(":")[0].strip().lower()
                    if netloc and not client.is_private_ip(netloc) and not IPV4_RE.fullmatch(netloc):
                        domains.add(netloc)
                except Exception:
                    pass

        for dom in DOMAIN_REGEX.findall(combined_text):
            clean_d = dom.strip().lower()
            if clean_d and not IPV4_RE.fullmatch(clean_d):
                domains.add(clean_d)

        if evt.file_hash:
            for _, h_low in parse_file_hash_tokens(evt.file_hash, include_imphash=False):
                hashes.add(h_low)

        for h_candidate in HEX_SHA256_REGEX.findall(combined_text):
            hashes.add(h_candidate.lower())

        def _add_md5_if_valid(cand: str) -> None:
            c_low = cand.lower()
            if not any(c_low in long_h for long_h in hashes if len(long_h) > 32):
                hashes.add(c_low)

        for h_txt in explicit_hash_attr_texts:
            for h_candidate in HEX_MD5_REGEX.findall(h_txt):
                _add_md5_if_valid(h_candidate)

        for g_txt in general_attr_texts:
            for h_candidate in _EXPLICIT_MD5_REGEX.findall(g_txt):
                _add_md5_if_valid(h_candidate)

        if evt.command_line:
            for h_candidate in _EXPLICIT_MD5_REGEX.findall(evt.command_line):
                _add_md5_if_valid(h_candidate)
            for m_md5 in HEX_MD5_REGEX.finditer(evt.command_line):
                cand = m_md5.group(0).lower()
                if cand.isdigit() or cand.isalpha():
                    continue
                prefix_slice = evt.command_line[max(0, m_md5.start() - 32) : m_md5.start()]
                if _UUID_OR_ID_PREFIX_REGEX.search(prefix_slice):
                    continue
                _add_md5_if_valid(cand)

    return {
        "ips": sorted(ips),
        "domains": sorted(domains),
        "urls": sorted(urls),
        "hashes": sorted(hashes),
    }


def lookup_iocs_parallel(
    iocs: Dict[str, List[str]],
    *,
    tools: Optional[Any] = None,
    max_workers: int = 4,
    enable_rag: bool = True,
    rag_kb_getter: Optional[Callable[[], Any]] = None,
) -> List[IoCItem]:
    """Lookup IoC reputation concurrently via CTI tools and exact-match RAG threat_feed."""
    client = resolve_threat_intel_tools(tools)
    results: List[IoCItem] = []
    tasks: List[Tuple[str, str, Callable[[str], IoCItem]]] = []

    for ip in iocs.get("ips", []):
        tasks.append(("IP", ip, client.lookup_ip))
    for domain in iocs.get("domains", []):
        tasks.append(("DOMAIN", domain, client.lookup_domain))
    for url in iocs.get("urls", []):
        tasks.append(("URL", url, client.lookup_url))
    for h in iocs.get("hashes", []):
        tasks.append(("HASH", h, client.lookup_hash))

    if not tasks:
        return results

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ioc = {
            executor.submit(func, val): (ioc_type, val)
            for ioc_type, val, func in tasks
        }
        for future in concurrent.futures.as_completed(future_to_ioc):
            ioc_type, val = future_to_ioc[future]
            try:
                res: IoCItem = future.result()
                if (
                    enable_rag
                    and callable(rag_kb_getter)
                    and isinstance(res.details, dict)
                    and res.details.get("status") == "clean_or_unknown"
                ):
                    kb = rag_kb_getter()
                    if kb is not None:
                        try:
                            feed_hits = kb.query_threat_feed(val, n_results=1)
                            for hit in feed_hits or []:
                                hit_val = str(hit.get("value") or hit.get("indicator") or "").strip()
                                if hit_val and hit_val.lower() == str(val).strip().lower():
                                    raw_rep = hit.get("reputation_score")
                                    if raw_rep is None and hit.get("confidence") is not None:
                                        raw_rep = round(float(hit.get("confidence")) * 100)
                                    rep = int(raw_rep if raw_rep is not None else (90 if hit.get("is_malicious", True) else 0))
                                    is_mal = bool(hit.get("is_malicious", rep >= 50)) or rep >= 50
                                    res.reputation_score = rep
                                    res.is_malicious = is_mal
                                    actor = hit.get("threat_actor") or hit.get("description") or hit.get("source")
                                    if actor and not res.threat_actor:
                                        res.threat_actor = str(actor)
                                    updated_details = dict(res.details)
                                    updated_details.update({
                                        "status": "rag_threat_feed_match",
                                        "source": hit.get("source", "RAGThreatFeed"),
                                        "description": hit.get("description", ""),
                                        "severity": hit.get("severity", "HIGH"),
                                        "mitre_ids": hit.get("mitre_ids", []),
                                        "rag_score": hit.get("score"),
                                    })
                                    res.details = updated_details
                                    break
                        except Exception as rag_ex:
                            logger.debug(f"[ThreatIntelAgent] Bỏ qua lỗi query_threat_feed cho {val}: {rag_ex}")
                if res.reputation_score is not None and res.reputation_score >= 50:
                    res.is_malicious = True
                results.append(res)
            except Exception as ex:
                results.append(
                    IoCItem(
                        ioc_type=ioc_type,
                        value=val,
                        reputation_score=0,
                        is_malicious=False,
                        details={"error": str(ex)},
                    )
                )

    results.sort(key=lambda x: (1 if x.is_malicious else 0, x.reputation_score or 0), reverse=True)
    return results


def compute_threat_score(ioc_items: List[IoCItem]) -> Tuple[int, bool]:
    """Compute composite Threat Score (0..100) and `is_malicious` flag (`score >= 50`)."""
    if not ioc_items:
        return 0, False

    malicious_items = [item for item in ioc_items if item.is_malicious or (item.reputation_score or 0) >= 50]
    if malicious_items:
        max_score = max(item.reputation_score or 0 for item in malicious_items)
        bonus = min(15, (len(malicious_items) - 1) * 5)
        return min(100, max_score + bonus), True

    clean_max = max((item.reputation_score or 0) for item in ioc_items)
    return clean_max, clean_max >= 50


__all__ = [
    "URL_REGEX",
    "DOMAIN_REGEX",
    "HEX_MD5_REGEX",
    "HEX_SHA256_REGEX",
    "resolve_threat_intel_tools",
    "is_private_ip",
    "extract_iocs",
    "lookup_iocs_parallel",
    "compute_threat_score",
]
