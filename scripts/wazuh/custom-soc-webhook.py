#!/var/ossec/framework/python/bin/python3
# -*- coding: utf-8 -*-
"""
Wazuh Manager Custom Integration script -> TLCN_MULTI_AGENT Webhook (:8000).

Install on Wazuh OVA (192.168.65.161) at:
  /var/ossec/integrations/custom-soc-webhook.py
Ownership & permissions:
  sudo chown root:wazuh /var/ossec/integrations/custom-soc-webhook.py
  sudo chmod 750 /var/ossec/integrations/custom-soc-webhook.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional, Tuple

DEFAULT_HOOK_URL = "http://192.168.65.1:8000/api/v1/webhooks/wazuh"
DEFAULT_SECRET = "soc-demo-secret-2026"
DEFAULT_DEDUP_PATH = "/tmp/soc_webhook_dedup.json"
DEFAULT_LOG_PATH = "/var/ossec/logs/integrations.log"
DEDUP_WINDOW_SECONDS = 15.0
REQUEST_TIMEOUT_SECONDS = 10.0

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]


def _log_message(message: str, log_path: str = DEFAULT_LOG_PATH) -> None:
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} custom-soc-webhook: {message}\n"
    try:
        log_dir = os.path.dirname(log_path)
        if log_dir and os.path.isdir(log_dir):
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(line)
            return
    except OSError:
        pass
    sys.stderr.write(line)


def compute_hmac_sha256(secret: str, payload: bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 digest matching `webhook_auth.py`."""
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _extract_dedup_dimensions(alert: Dict[str, Any]) -> Tuple[str, str]:
    """Return `(source_tag, target_hash)` so Sysmon/PowerShell/FIM channels never suppress each other."""
    syscheck = alert.get("syscheck") if isinstance(alert.get("syscheck"), dict) else {}
    if syscheck and syscheck.get("path"):
        target = str(syscheck.get("path") or "").strip().lower()
        target_hash = hashlib.sha256(target.encode("utf-8", errors="ignore")).hexdigest()[:10] if target else "none"
        return "syscheck", target_hash

    data_obj = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    win_obj = data_obj.get("win") if isinstance(data_obj.get("win"), dict) else {}
    win_sys = win_obj.get("system") if isinstance(win_obj.get("system"), dict) else {}
    win_ed = win_obj.get("eventdata") if isinstance(win_obj.get("eventdata"), dict) else {}

    channel = str(win_sys.get("channel") or "").lower()
    eid = str(win_sys.get("eventID") or data_obj.get("id") or "").strip()
    if "sysmon" in channel:
        source_tag = f"sysmon_eid{eid or '0'}"
    elif "powershell" in channel:
        source_tag = f"ps_eid{eid or '0'}"
    elif "security" in channel:
        source_tag = f"sec_eid{eid or '0'}"
    elif channel:
        source_tag = f"win_eid{eid or '0'}"
    else:
        source_tag = "generic"

    target_raw = (
        win_ed.get("commandLine")
        or win_ed.get("scriptBlockText")
        or win_ed.get("targetFilename")
        or win_ed.get("destinationIp")
        or win_ed.get("ipAddress")
        or data_obj.get("srcip")
        or ""
    )
    target_str = str(target_raw).strip()
    target_hash = hashlib.sha256(target_str.encode("utf-8", errors="ignore")).hexdigest()[:10] if target_str else "none"
    return source_tag, target_hash


def should_skip_dedup(
    alert: Dict[str, Any],
    *,
    dedup_path: str = DEFAULT_DEDUP_PATH,
    window_seconds: float = DEDUP_WINDOW_SECONDS,
    now_ts: Optional[float] = None,
) -> bool:
    """Suppress burst duplicates per `(agent.id, rule.id, source_tag, target_hash)` within `window_seconds`."""
    if window_seconds <= 0:
        return False
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent_id = str(agent.get("id") or "000")
    rule_id = str(rule.get("id") or "0")
    source_tag, target_hash = _extract_dedup_dimensions(alert)
    dedup_key = f"{agent_id}:{rule_id}:{source_tag}:{target_hash}"
    current = time.time() if now_ts is None else float(now_ts)

    lock_path = f"{dedup_path}.lock"
    lock_fh = None
    try:
        if fcntl is not None:
            lock_fh = open(lock_path, "w", encoding="utf-8")
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)

        state: Dict[str, float] = {}
        if os.path.isfile(dedup_path):
            try:
                with open(dedup_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    state = {
                        str(k): float(v)
                        for k, v in loaded.items()
                        if isinstance(v, (int, float)) and (current - float(v)) < max(window_seconds * 4.0, 60.0)
                    }
            except Exception:
                state = {}

        last_sent = state.get(dedup_key)
        if last_sent is not None and (current - last_sent) < window_seconds:
            return True

        state[dedup_key] = current
        tmp_path = f"{dedup_path}.{os.getpid()}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp_path, dedup_path)
        return False
    except OSError as exc:
        _log_message(f"dedup state warning ({exc}); continuing dispatch")
        return False
    finally:
        if lock_fh is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                lock_fh.close()
            except OSError:
                pass


def build_webhook_request(
    alert: Dict[str, Any],
    *,
    hook_url: str,
    secret: str,
) -> tuple[urllib.request.Request, bytes]:
    """Build signed POST request with `X-Wazuh-Signature-SHA256` and `X-Wazuh-Secret-Token`."""
    body_bytes = json.dumps(alert, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    signature = compute_hmac_sha256(secret, body_bytes)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Wazuh-Signature-SHA256": f"sha256={signature}",
        "X-Wazuh-Secret-Token": secret,
        "User-Agent": "Wazuh-SOC-Integration/1.0",
    }
    req = urllib.request.Request(hook_url, data=body_bytes, headers=headers, method="POST")
    return req, body_bytes


def dispatch_alert_file(
    alert_file: str,
    secret: str = DEFAULT_SECRET,
    hook_url: str = DEFAULT_HOOK_URL,
    *,
    dedup_path: str = DEFAULT_DEDUP_PATH,
    window_seconds: float = DEDUP_WINDOW_SECONDS,
    opener: Optional[Callable[..., Any]] = None,
) -> int:
    """Read Wazuh alert JSON file, dedup bursts, sign HMAC, and POST to SOC Webhook."""
    with open(alert_file, "r", encoding="utf-8") as fh:
        raw_content = fh.read().strip()
    if not raw_content:
        _log_message(f"empty alert file skipped: {alert_file}")
        return 0

    alert = json.loads(raw_content)
    if not isinstance(alert, dict):
        _log_message("alert payload is not a JSON object; skipped")
        return 0

    if should_skip_dedup(alert, dedup_path=dedup_path, window_seconds=window_seconds):
        rule_id = (alert.get("rule") or {}).get("id", "0")
        agent_id = (alert.get("agent") or {}).get("id", "000")
        _log_message(f"suppressed duplicate burst alert agent={agent_id} rule={rule_id}")
        return 0

    req, _ = build_webhook_request(alert, hook_url=hook_url, secret=secret)
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            resp_preview = resp.read(256).decode("utf-8", errors="ignore")
            _log_message(f"dispatched OK http={status_code} url={hook_url} body={resp_preview}")
            return 0
    except urllib.error.HTTPError as exc:
        err_body = exc.read(256).decode("utf-8", errors="ignore")
        _log_message(f"HTTP error {exc.code} -> {hook_url}: {err_body}")
        return 1
    except Exception as exc:
        _log_message(f"dispatch failed -> {hook_url}: {exc}")
        return 1


def main(argv: Optional[list[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        _log_message("missing alert_file argument")
        return 1
    alert_file = args[0]
    secret = (args[1] if len(args) > 1 and args[1].strip() else os.getenv("WAZUH_WEBHOOK_SECRET", DEFAULT_SECRET))
    hook_url = (args[2] if len(args) > 2 and args[2].strip() else os.getenv("SOC_WEBHOOK_URL", DEFAULT_HOOK_URL))
    return dispatch_alert_file(alert_file, secret=secret, hook_url=hook_url)


if __name__ == "__main__":
    sys.exit(main())
