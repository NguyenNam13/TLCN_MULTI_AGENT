# -*- coding: utf-8 -*-
"""
src/modules/webhook/webhook_auth.py
Webhook authentication (IP/CIDR whitelist, HMAC-SHA256, secret token),
payload validation, and early rule-level gating with zero import-time env reads.
"""

import hashlib
import hashlib
import hmac
import ipaddress
import json
import logging
from typing import Any, Dict, Optional, Sequence, Tuple, Union

from starlette.requests import Request

from src.lib.config import (
    DEFAULT_WAZUH_WEBHOOK_SECRET,
    get_wazuh_webhook_secret,
    is_strong_secret_required,
)

logger = logging.getLogger("WazuhWebhookAuth")

DEFAULT_SECRET = DEFAULT_WAZUH_WEBHOOK_SECRET


def compute_hmac_sha256(secret: str, payload: Union[bytes, str]) -> str:
    """Compute hex-encoded HMAC-SHA256 signature for `payload` using `secret`."""
    payload_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


def resolve_webhook_secret(secret_token: Optional[str] = None) -> str:
    """Resolve webhook secret lazily and enforce production strong-secret policy."""
    resolved = secret_token or get_wazuh_webhook_secret(default=DEFAULT_SECRET)
    if resolved == DEFAULT_SECRET:
        if is_strong_secret_required():
            raise ValueError(
                "WAZUH_WEBHOOK_SECRET must be set to a strong non-default secret in production mode"
            )
        logger.warning(
            "⚠️ WebhookService: Đang sử dụng secret token mặc định. "
            "Khuyến nghị cấu hình biến môi trường WAZUH_WEBHOOK_SECRET cho production."
        )
    return resolved


def is_ip_allowed(client_host: Optional[str], allowed_ips: Sequence[str]) -> bool:
    """Check whether `client_host` matches any exact IP or CIDR in `allowed_ips`."""
    if "*" in allowed_ips:
        return True
    if not client_host:
        return False
    if client_host in allowed_ips:
        return True
    try:
        client_ip_obj = ipaddress.ip_address(client_host)
        return any(
            client_ip_obj in ipaddress.ip_network(allowed, strict=False)
            for allowed in allowed_ips
            if "/" in allowed
        )
    except ValueError:
        return False


def extract_auth_credentials(request: Request) -> Tuple[Optional[str], Optional[str]]:
    """Extract HMAC signature header or secret token from incoming request headers."""
    sig_header = (
        request.headers.get("X-Wazuh-Signature-SHA256")
        or request.headers.get("X-Hub-Signature-256")
        or request.headers.get("X-Wazuh-Signature")
    )
    token = request.headers.get("X-Wazuh-Secret-Token") or request.headers.get("X-Wazuh-Secret")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
        elif auth_header.startswith("Token "):
            token = auth_header[6:].strip()
    return sig_header, token


def verify_auth(
    request: Request,
    *,
    secret_token: str,
    allowed_ips: Sequence[str],
    raw_body: Optional[bytes] = None,
) -> Tuple[bool, Optional[str]]:
    """Verify source IP/CIDR whitelist and HMAC-SHA256 signature or secret token."""
    client_host = request.client.host if request.client else None
    if not is_ip_allowed(client_host, allowed_ips):
        return False, f"Access denied: Untrusted Source IP ({client_host})"

    sig_header, token = extract_auth_credentials(request)
    if not sig_header and not token:
        return False, "Missing authentication token or signature in header"

    if sig_header:
        body_bytes = getattr(request, "_body", b"") if raw_body is None else raw_body
        if not isinstance(body_bytes, bytes):
            body_bytes = str(body_bytes).encode("utf-8")

        clean_sig = sig_header.strip()
        if clean_sig.lower().startswith("sha256="):
            clean_sig = clean_sig[7:].strip()

        expected_sig = compute_hmac_sha256(secret_token, body_bytes)
        if not hmac.compare_digest(clean_sig.lower(), expected_sig.lower()):
            return False, "Invalid HMAC-SHA256 signature"
        return True, None

    if token:
        if not hmac.compare_digest(token.encode("utf-8"), secret_token.encode("utf-8")):
            return False, "Invalid authentication token"
        return True, None

    return False, "Unauthorized request"


def parse_and_validate_alert_payload(
    body: bytes,
) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, Dict[str, Any]]]]:
    """Decode raw HTTP body, parse JSON, and unwrap optional `alert` envelope."""
    if not body:
        return None, (400, {"status": "error", "error": "Empty payload body"})

    try:
        raw_data = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError as err:
        return None, (400, {"status": "error", "error": f"Malformed JSON: {err}"})
    except Exception as err:
        return None, (400, {"status": "error", "error": f"Invalid request body: {err}"})

    alert_dict = raw_data.get("alert", raw_data) if isinstance(raw_data, dict) else raw_data
    if not isinstance(alert_dict, dict):
        return None, (422, {"status": "error", "error": "Alert payload must be a JSON object"})

    return alert_dict, None


def extract_alert_metadata(alert_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Extract rule_id, rule_level, agent_id, network/process/file correlation keys from Wazuh alert."""
    rule_data = alert_dict.get("rule")
    if not isinstance(rule_data, dict):
        rule_data = {}
    agent_data = alert_dict.get("agent")
    if not isinstance(agent_data, dict):
        agent_data = {}
    data_obj = alert_dict.get("data")
    if not isinstance(data_obj, dict):
        data_obj = {}
    win_obj = data_obj.get("win")
    if not isinstance(win_obj, dict):
        win_obj = {}
    win_sys = win_obj.get("system")
    if not isinstance(win_sys, dict):
        win_sys = {}
    win_ed = win_obj.get("eventdata")
    if not isinstance(win_ed, dict):
        win_ed = {}
    syscheck_obj = alert_dict.get("syscheck")
    if not isinstance(syscheck_obj, dict):
        syscheck_obj = {}

    rule_id = str(rule_data.get("id", "0"))
    try:
        rule_level = int(rule_data.get("level", 0))
    except (TypeError, ValueError):
        rule_level = 0
    agent_id = str(agent_data.get("id", "000"))

    src_ip = (
        data_obj.get("srcip")
        or alert_dict.get("srcip")
        or data_obj.get("src_ip")
        or win_ed.get("ipAddress")
        or win_ed.get("sourceIp")
    )
    dest_ip = (
        win_ed.get("destinationIp")
        or data_obj.get("dstip")
        or data_obj.get("dest_ip")
        or alert_dict.get("dstip")
    )
    dst_user = (
        data_obj.get("dstuser")
        or data_obj.get("srcuser")
        or alert_dict.get("dstuser")
        or win_ed.get("targetUserName")
        or win_ed.get("user")
    )
    win_event_id = win_sys.get("eventID") or data_obj.get("id")
    process_id = win_ed.get("processId") or win_sys.get("processID")
    parent_process_id = win_ed.get("parentProcessId")
    target_file = syscheck_obj.get("path") or win_ed.get("targetFilename")

    cmd_text = (
        win_ed.get("commandLine")
        or win_ed.get("scriptBlockText")
        or data_obj.get("command")
        or ""
    )
    cmd_hash = (
        hashlib.sha256(str(cmd_text).strip().encode("utf-8", errors="ignore")).hexdigest()[:12]
        if str(cmd_text).strip()
        else None
    )

    return {
        "rule_id": rule_id,
        "rule_level": rule_level,
        "agent_id": agent_id,
        "src_ip": str(src_ip).strip() if src_ip else None,
        "dest_ip": str(dest_ip).strip() if dest_ip else None,
        "dst_user": str(dst_user).strip() if dst_user else None,
        "win_event_id": str(win_event_id).strip() if win_event_id is not None else None,
        "process_id": str(process_id).strip() if process_id is not None else None,
        "parent_process_id": str(parent_process_id).strip() if parent_process_id is not None else None,
        "target_file": str(target_file).strip() if target_file else None,
        "cmd_hash": cmd_hash,
    }


def check_rule_level_gate(
    rule_id: str,
    rule_level: int,
    min_level: int,
) -> Optional[Dict[str, Any]]:
    """Return an ignored-alert payload when `rule_level < min_level`, else None."""
    if rule_level < min_level:
        return {
            "status": "ignored",
            "reason": f"Rule level {rule_level} is below threshold {min_level}",
            "rule_id": rule_id,
            "rule_level": rule_level,
            "action_taken": "DROPPED",
        }
    return None


__all__ = [
    "DEFAULT_SECRET",
    "compute_hmac_sha256",
    "resolve_webhook_secret",
    "is_ip_allowed",
    "extract_auth_credentials",
    "verify_auth",
    "parse_and_validate_alert_payload",
    "extract_alert_metadata",
    "check_rule_level_gate",
]
