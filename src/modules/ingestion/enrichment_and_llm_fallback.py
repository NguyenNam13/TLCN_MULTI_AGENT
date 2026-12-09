# -*- coding: utf-8 -*-
"""Command deobfuscation, preliminary IoC extraction, and unstructured LLM fallback for ingestion."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from src.lib.deobfuscator import AdvancedPowerShellDeobfuscator, decode_base64_string
from src.lib.llm_client import invoke_structured_llm, is_live_llm_provider, parse_llm_json_to_model
from src.lib.network_utils import (
    deduplicate_preliminary_iocs,
    is_private_ip,
    parse_file_hash_tokens,
)
from src.lib.prompts import INGESTION_AGENT_SYSTEM_PROMPT
from src.lib.schemas import ParsedEvent
from src.lib.security_guard import (
    UNTRUSTED_LOG_SECURITY_HEADER,
    inspect_and_wrap_untrusted,
    sanitize_prompt_text,
)
from src.lib.state import IncidentState
from src.lib.text_utils import IPV4_RE

logger = logging.getLogger("DataIngestionAgent")

_CLI_ENC_REGEX = re.compile(
    r"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?",
    re.IGNORECASE,
)
_URL_REGEX = re.compile(r"https?://[a-zA-Z0-9_\-\.\:]+(?:/[^\s'\"]*)?")


def decode_base64_command(command_line: Optional[str]) -> Optional[str]:
    """Decode PowerShell Base64/obfuscated commands via multi-layer deobfuscator and regex fallback."""
    if not command_line:
        return None

    try:
        deob_res = AdvancedPowerShellDeobfuscator.deobfuscate(command_line)
        if deob_res.has_obfuscation and deob_res.deobfuscated_command.strip() != command_line.strip():
            return deob_res.deobfuscated_command
    except Exception:
        pass

    match = _CLI_ENC_REGEX.search(command_line)
    if not match:
        return None

    decoded_str, _, _ = decode_base64_string(match.group(1).strip())
    return decoded_str


def _preserve_hash_case(raw_hash: str, lower_val: str) -> str:
    """Recover original token casing from `raw_hash` when preserving preliminary hash IoCs."""
    for part in re.split(r"[,;\s]+", str(raw_hash).strip()):
        token = part.split("=", 1)[1].strip() if "=" in part else part.strip()
        if ":" in token:
            prefix, rest = token.split(":", 1)
            if prefix.strip().upper() in {"SHA256", "SHA1", "MD5", "IMPHASH"}:
                token = rest.strip()
        if token.lower() == lower_val:
            return token
    return lower_val


def extract_preliminary_iocs(
    event: ParsedEvent,
    decoded_cmd: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Extract and deduplicate preliminary IPs (with `is_public`), URLs, file hashes, and domains."""
    candidates: List[Dict[str, Any]] = []
    text_corpus = f"{event.command_line or ''} {decoded_cmd or ''}"

    ip_candidates = [event.source_ip, event.dest_ip] + IPV4_RE.findall(text_corpus)
    for ip_cand in ip_candidates:
        if not ip_cand:
            continue
        cleaned = str(ip_cand).strip().rstrip("/'\"")
        try:
            ipaddress.ip_address(cleaned)
        except ValueError:
            continue
        # Keep non-private/non-reserved classification consistent with Python 3.12+ rules.
        is_pub = not is_private_ip(cleaned, allow_doc_test_nets=True, invalid_as_private=True)
        candidates.append({"type": "IP", "value": cleaned, "is_public": is_pub})

    for url_match in _URL_REGEX.findall(text_corpus):
        val_clean = url_match.strip().rstrip("/'\"")
        if val_clean:
            candidates.append({"type": "URL", "value": val_clean})

    if event.file_hash:
        raw_hash_str = str(event.file_hash)
        for h_type, h_low in parse_file_hash_tokens(raw_hash_str, include_imphash=True):
            candidates.append({"type": h_type, "value": _preserve_hash_case(raw_hash_str, h_low)})

    try:
        deob_iocs = AdvancedPowerShellDeobfuscator.extract_iocs(text_corpus)
        for dom_item in deob_iocs.get("domains", []):
            dom_val = str(dom_item.get("value") or "").strip().rstrip("/'\"")
            if dom_val:
                candidates.append({"type": "DOMAIN", "value": dom_val})
    except Exception:
        pass

    return deduplicate_preliminary_iocs(candidates)


def enrich_event_command_and_iocs(event: ParsedEvent) -> ParsedEvent:
    """Deobfuscate command_line and merge preliminary IoCs into `event.raw_attributes`."""
    deob_res = AdvancedPowerShellDeobfuscator.deobfuscate(event.command_line)
    decoded_cmd: Optional[str] = None
    if deob_res.has_obfuscation and deob_res.deobfuscated_command.strip() != (event.command_line or "").strip():
        decoded_cmd = deob_res.deobfuscated_command
        event.raw_attributes["decoded_command"] = decoded_cmd
        event.raw_attributes["deobfuscation_result"] = deob_res.to_dict()
    else:
        decoded_cmd = decode_base64_command(event.command_line)
        if decoded_cmd:
            event.raw_attributes["decoded_command"] = decoded_cmd

    existing_prelim = event.raw_attributes.get("preliminary_iocs") or []
    preliminary_iocs = extract_preliminary_iocs(event, decoded_cmd)
    combined_prelim = deduplicate_preliminary_iocs(list(existing_prelim) + list(preliminary_iocs))
    if combined_prelim:
        event.raw_attributes["preliminary_iocs"] = combined_prelim

    event.raw_attributes.setdefault("parsed_by", "deterministic_parser")
    return event


def needs_llm_fallback(
    parsed_evt: ParsedEvent,
    raw_payload: Any,
    *,
    enable_llm_fallback: bool,
    llm_provider: Any,
    used_generic_or_error: bool = False,
) -> bool:
    """Determine whether an unstructured/generic parsed event requires fast-tier LLM parsing."""
    if not enable_llm_fallback or not is_live_llm_provider(llm_provider):
        return False

    if isinstance(raw_payload, dict):
        payload_str = json.dumps(raw_payload, ensure_ascii=False)
    else:
        payload_str = str(raw_payload or "")

    if len(payload_str.strip()) < 10:
        return False

    attrs = parsed_evt.raw_attributes or {}
    proc_val = str(parsed_evt.process_name or "").strip().lower()
    user_val = str(parsed_evt.user_name or "").strip().lower()
    proc_empty = (not proc_val) or (proc_val in {"generic_process", "unknown", "n/a"})
    src_empty = not parsed_evt.source_ip
    dst_empty = not parsed_evt.dest_ip
    user_empty = (not user_val) or (user_val in {"unknown-user", "unknown", "n/a"})
    rule_empty = not attrs.get("wazuh_rule_id")

    if not (proc_empty and src_empty and dst_empty and user_empty and rule_empty):
        return False

    src_type = str(parsed_evt.source_type or "").strip()
    return bool(used_generic_or_error or src_type in {"GenericLog", "UnparsedRaw", "Unknown", ""})


def parse_unstructured_with_llm(
    source: str,
    raw_payload: Any,
    *,
    llm_provider: Any,
    system_prompt: Optional[str] = None,
    enable_security_guard: bool = True,
    incident_state: Optional[IncidentState] = None,
) -> Tuple[Optional[ParsedEvent], bool, Optional[str]]:
    """Parse unstructured log text into `ParsedEvent` via LLM while preserving injection evidence."""
    if isinstance(raw_payload, dict):
        payload_str = json.dumps(raw_payload, ensure_ascii=False)
    else:
        payload_str = str(raw_payload or "")

    inj_detected = False
    inj_reason: Optional[str] = None
    safe_source = sanitize_prompt_text(source or "Unknown", max_len=120) or "Unknown"
    if enable_security_guard:
        wrapped_payload, inj_detected, inj_reason = inspect_and_wrap_untrusted(
            payload_str,
            field_name="ingestion_raw_payload",
            max_len=1500,
            include_notice=False,
        )
        prompt = (
            f"{UNTRUSTED_LOG_SECURITY_HEADER}\n\n"
            f"Hãy chuẩn hóa bản ghi log phi cấu trúc từ nguồn '{safe_source}' thành đối tượng JSON ParsedEvent.\n"
            f"Chỉ trích xuất các thực thể thực sự có trong log, để null nếu không xuất hiện.\n\n"
            f"Dữ liệu log thô:\n{wrapped_payload}"
        )
    else:
        wrapped_payload = payload_str[:1500]
        prompt = (
            f"Hãy chuẩn hóa bản ghi log phi cấu trúc từ nguồn '{safe_source}' thành đối tượng JSON ParsedEvent.\n"
            f"Chỉ trích xuất các thực thể thực sự có trong log, để null nếu không xuất hiện.\n\n"
            f"Dữ liệu log thô:\n{wrapped_payload}"
        )

    llm_evt, used_real_llm, info = invoke_structured_llm(
        llm_provider,
        prompt,
        ParsedEvent,
        system_prompt=system_prompt or INGESTION_AGENT_SYSTEM_PROMPT,
        incident_state=incident_state,
        model_tier="fast",
        temperature=0.0,
        max_tokens=1000,
        agent_name="IngestionAgent",
    )

    parsed_obj: Optional[ParsedEvent] = None
    if used_real_llm and isinstance(llm_evt, ParsedEvent):
        parsed_obj = llm_evt
    elif used_real_llm and llm_evt is None and isinstance(info, str) and info.strip():
        try:
            parsed_obj = parse_llm_json_to_model(info, ParsedEvent)
        except Exception:
            parsed_obj = None

    if parsed_obj is None:
        return None, inj_detected, inj_reason

    attrs = dict(parsed_obj.raw_attributes or {})
    attrs["parsed_by"] = "llm_fallback"
    attrs.setdefault("raw_payload", payload_str[:500])
    if inj_detected:
        attrs["prompt_injection_detected"] = True
        attrs["prompt_injection_reason"] = inj_reason or "Detected prompt injection"
    parsed_obj.raw_attributes = attrs
    return parsed_obj, inj_detected, inj_reason


__all__ = [
    "decode_base64_command",
    "extract_preliminary_iocs",
    "deduplicate_preliminary_iocs",
    "enrich_event_command_and_iocs",
    "needs_llm_fallback",
    "parse_unstructured_with_llm",
]
