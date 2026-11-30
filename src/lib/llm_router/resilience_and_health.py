# -*- coding: utf-8 -*-
"""Circuit Breaker, Exponential Backoff Retry (429/503) và Health Check thực tế cho LLM Router."""

import hashlib
import logging
import random
import re
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

import requests

from src.lib.llm_client.config_and_models import derive_models_url, derive_ollama_tags_url
from src.lib.schemas import LLMHealthStatus

logger = logging.getLogger("HybridLLMProvider")

_KEY_MODEL_COOLDOWN_LOCK = threading.RLock()
_KEY_MODEL_COOLDOWN_UNTIL: Dict[Tuple[str, str, str], Tuple[float, str]] = {}


class QuotaExhaustedError(requests.RequestException):
    """Lỗi vượt quota / giới hạn tần suất (HTTP 429/503/409) kèm metadata để router xoay vòng."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 429,
        is_daily_quota: bool = False,
        retry_after_seconds: Optional[float] = None,
    ):
        super().__init__(message)
        self.status_code = int(status_code)
        self.is_daily_quota = bool(is_daily_quota)
        self.retry_after_seconds = retry_after_seconds
        self.raw_message = message


def key_fingerprint(api_key: Optional[str]) -> str:
    """Tạo mã băm ngắn 8 ký tự đại diện API key mà không làm lộ secret trong bộ nhớ/log."""
    return hashlib.sha256(str(api_key or "").encode("utf-8")).hexdigest()[:8]


def mark_key_model_cooldown(
    provider_key: str,
    api_key: Optional[str],
    model: str,
    ttl_seconds: float,
    reason: str = "",
) -> None:
    """Đưa cặp (provider, key, model) vào trạng thái cooldown trong ttl_seconds."""
    if ttl_seconds <= 0:
        return
    fp = key_fingerprint(api_key)
    entry_key = (str(provider_key or "omnirouter"), fp, str(model or ""))
    with _KEY_MODEL_COOLDOWN_LOCK:
        _KEY_MODEL_COOLDOWN_UNTIL[entry_key] = (time.monotonic() + float(ttl_seconds), reason)


def is_key_model_on_cooldown(
    provider_key: str,
    api_key: Optional[str],
    model: str,
) -> Tuple[bool, str]:
    """Kiểm tra cặp (provider, key, model) có đang bị cooldown hay đã hết hạn."""
    fp = key_fingerprint(api_key)
    entry_key = (str(provider_key or "omnirouter"), fp, str(model or ""))
    with _KEY_MODEL_COOLDOWN_LOCK:
        item = _KEY_MODEL_COOLDOWN_UNTIL.get(entry_key)
        if item is None:
            return False, ""
        deadline, reason = item
        if time.monotonic() < deadline:
            return True, reason
        _KEY_MODEL_COOLDOWN_UNTIL.pop(entry_key, None)
        return False, ""


def clear_key_model_cooldowns(provider_key: Optional[str] = None) -> None:
    """Xóa toàn bộ cooldown (key, model) hoặc theo một provider cụ thể."""
    with _KEY_MODEL_COOLDOWN_LOCK:
        if provider_key is None:
            _KEY_MODEL_COOLDOWN_UNTIL.clear()
        else:
            target = str(provider_key)
            for k in [key for key in _KEY_MODEL_COOLDOWN_UNTIL if key[0] == target]:
                _KEY_MODEL_COOLDOWN_UNTIL.pop(k, None)


def parse_retry_delay_seconds(response_text: str, headers: Any = None) -> Optional[float]:
    """Phân tích thời gian chờ từ header Retry-After hoặc thông điệp retryDelay của Google/OpenAI."""
    if isinstance(headers, dict) or hasattr(headers, "get"):
        try:
            ra = headers.get("Retry-After") or headers.get("retry-after")
            if ra is not None:
                return max(0.0, float(ra))
        except (TypeError, ValueError):
            pass

    txt = str(response_text or "")
    m_json = re.search(r'"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"', txt)
    if m_json:
        try:
            return max(0.0, float(m_json.group(1)))
        except ValueError:
            pass

    m_hms = re.search(
        r"retry\s+in\s+(?:(\d+)h)?\s*(?:(\d+)m)?\s*(\d+(?:\.\d+)?)s",
        txt,
        flags=re.IGNORECASE,
    )
    if m_hms:
        try:
            hrs = float(m_hms.group(1) or 0)
            mins = float(m_hms.group(2) or 0)
            secs = float(m_hms.group(3) or 0)
            return hrs * 3600.0 + mins * 60.0 + secs
        except ValueError:
            pass
    return None


def is_daily_quota_exhausted(status_code: int, response_text: str, headers: Any = None) -> bool:
    """Nhận diện HTTP 429 do hết quota ngày (RPD) để fail-fast thay vì retry vô ích."""
    if int(status_code) != 429:
        return False
    lower = str(response_text or "").lower()
    if any(tok in lower for tok in ("generaterequestsperday", "perday", "requests per day")):
        return True
    if "resource_exhausted" in lower:
        delay = parse_retry_delay_seconds(response_text, headers)
        if delay is not None and delay > 60.0:
            return True
    return False


def is_rate_limit_or_overload_error(exc: Exception) -> bool:
    """Nhận diện ngoại lệ thuộc nhóm HTTP 409/429/503 hoặc quá tải để xoay sang model/key khác."""
    if isinstance(exc, QuotaExhaustedError):
        return True
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "error code 429",
            "error code 503",
            "error code 409",
            "resource_exhausted",
            "rate limit",
            "too many requests",
            "high demand",
        )
    )


def is_connection_error(exc: Exception) -> bool:
    """Nhận diện lỗi kết nối/timeout mạng để kích hoạt Circuit Breaker và Failover."""
    if isinstance(
        exc,
        (requests.ConnectionError, ConnectionRefusedError, requests.Timeout, TimeoutError),
    ):
        return True
    if isinstance(exc, QuotaExhaustedError):
        return False
    if isinstance(exc, requests.RequestException):
        msg = str(exc).lower()
    elif isinstance(exc, OSError):
        return True
    else:
        msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "connection refused",
            "connectionerror",
            "failed to establish",
            "unreachable",
            "timed out",
            "timeout",
            "name or service not known",
            "nodename nor servname",
        )
    )


def compute_retry_delay(
    response: requests.Response,
    attempt: int,
    retry_base_delay: float = 0.8,
) -> float:
    """Tính thời gian backoff từ header Retry-After hoặc lũy thừa 2^attempt (tối đa 8s)."""
    retry_after = None
    headers = getattr(response, "headers", None)
    if isinstance(headers, dict) or hasattr(headers, "get"):
        try:
            retry_after = headers.get("Retry-After") or headers.get("retry-after")
        except Exception:
            retry_after = None
    if retry_after is not None and isinstance(retry_after, (int, float, str)):
        try:
            return min(8.0, max(0.0, float(retry_after)))
        except (TypeError, ValueError):
            pass
    jitter = random.uniform(0.0, 0.25)
    return min(8.0, retry_base_delay * (2 ** attempt) + jitter)


def post_with_retry(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_payload: Dict[str, Any],
    timeout: float,
    stream: bool,
    provider_label: str,
    max_retries: int = 2,
    retry_base_delay: float = 0.8,
    allow_status_codes: Tuple[int, ...] = (200,),
) -> requests.Response:
    """Gửi POST với exponential backoff CHỈ cho HTTP 409/429/503; không retry 500 hay ConnectionError."""
    attempts = max(1, 1 + int(max_retries))
    for attempt in range(attempts):
        post_kwargs: Dict[str, Any] = {
            "json": json_payload,
            "timeout": timeout,
            "stream": stream,
        }
        if headers is not None:
            post_kwargs["headers"] = headers

        response = requests.post(url, **post_kwargs)
        if response.status_code in allow_status_codes:
            return response

        resp_text = getattr(response, "text", "") or ""
        resp_headers = getattr(response, "headers", None)
        if response.status_code == 429 and is_daily_quota_exhausted(
            response.status_code, resp_text, resp_headers
        ):
            retry_after = parse_retry_delay_seconds(resp_text, resp_headers)
            raise QuotaExhaustedError(
                f"{provider_label} API returned error code {response.status_code}: {resp_text}",
                status_code=response.status_code,
                is_daily_quota=True,
                retry_after_seconds=retry_after,
            )

        if response.status_code in (409, 429, 503) and attempt < attempts - 1:
            delay = compute_retry_delay(response, attempt, retry_base_delay=retry_base_delay)
            logger.warning(
                f"{provider_label} returned HTTP {response.status_code}, retrying in {delay:.2f}s..."
            )
            time.sleep(delay)
            continue

        if response.status_code in (409, 429, 503):
            raise QuotaExhaustedError(
                f"{provider_label} API returned error code {response.status_code}: {resp_text}",
                status_code=response.status_code,
                is_daily_quota=False,
                retry_after_seconds=parse_retry_delay_seconds(resp_text, resp_headers),
            )

        raise requests.RequestException(
            f"{provider_label} API returned error code {response.status_code}: {resp_text}"
        )

    raise requests.RequestException(f"{provider_label} API failed after {attempts} attempts")


def reset_circuit_breaker(
    lock: threading.RLock,
    open_until: Dict[str, float],
    open_reason: Dict[str, str],
    provider_key: Optional[str] = None,
) -> None:
    """Đặt lại trạng thái Circuit Breaker cho một provider hoặc toàn bộ."""
    with lock:
        if provider_key is None:
            open_until.clear()
            open_reason.clear()
        else:
            open_until.pop(provider_key, None)
            open_reason.pop(provider_key, None)


def is_circuit_open(
    lock: threading.RLock,
    open_until: Dict[str, float],
    open_reason: Dict[str, str],
    provider_key: str,
    enable_fallback: bool,
) -> bool:
    """Kiểm tra Circuit Breaker của provider có đang mở (trong cửa sổ TTL) hay không."""
    if not enable_fallback:
        return False
    with lock:
        deadline = open_until.get(provider_key)
        if deadline is None:
            return False
        if time.monotonic() < deadline:
            return True
        open_until.pop(provider_key, None)
        open_reason.pop(provider_key, None)
        return False


def trip_circuit_breaker(
    lock: threading.RLock,
    open_until: Dict[str, float],
    open_reason: Dict[str, str],
    provider_key: str,
    reason: str = "",
    *,
    enable_fallback: bool = True,
    ttl: float = 20.0,
) -> None:
    """Mở Circuit Breaker cho provider khi phát hiện lỗi kết nối mạng trong TTL giây."""
    if not enable_fallback or ttl <= 0:
        return
    with lock:
        open_until[provider_key] = time.monotonic() + ttl
        if reason:
            open_reason[provider_key] = reason


def probe_omnirouter(
    *,
    endpoint: str,
    api_key: str,
    model: str,
    probe_timeout: float,
    on_reset: Callable[[str], None],
    on_trip: Callable[[str, str], None],
) -> Tuple[bool, Optional[float], Optional[str]]:
    """Kiểm tra kết nối thực tế tới OmniRouter/OpenRouter qua GET /models hoặc POST tối giản."""
    models_url = derive_models_url(endpoint)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    t0 = time.perf_counter()
    try:
        resp = requests.get(models_url, headers=headers, timeout=probe_timeout)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if resp.status_code == 200:
            on_reset("omnirouter")
            return True, latency_ms, None
        if resp.status_code in (404, 405):
            post_resp = requests.post(
                endpoint,
                headers=headers,
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                    "stream": False,
                },
                timeout=probe_timeout,
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if post_resp.status_code == 200:
                on_reset("omnirouter")
                return True, latency_ms, None
            return False, latency_ms, f"HTTP {post_resp.status_code}"
        return False, latency_ms, f"HTTP {resp.status_code}"
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if is_connection_error(exc):
            on_trip("omnirouter", str(exc))
        return False, latency_ms, str(exc)


def probe_ollama(
    *,
    ollama_url: str,
    probe_timeout: float,
    on_reset: Callable[[str], None],
    on_trip: Callable[[str, str], None],
) -> Tuple[bool, Optional[float], Optional[str]]:
    """Kiểm tra kết nối thực tế tới Local Ollama Server qua GET /api/tags."""
    tags_url = derive_ollama_tags_url(ollama_url)
    t0 = time.perf_counter()
    try:
        resp = requests.get(tags_url, timeout=probe_timeout)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if resp.status_code == 200:
            on_reset("ollama")
            return True, latency_ms, None
        return False, latency_ms, f"HTTP {resp.status_code}"
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if is_connection_error(exc):
            on_trip("ollama", str(exc))
        return False, latency_ms, str(exc)


def evaluate_health_status(
    *,
    mode: str,
    endpoint: str,
    model: str,
    ollama_url: str,
    ollama_model: str,
    enable_fallback: bool,
    dummy_key: bool,
    probe_timeout: float,
    probe_omni_fn: Callable[[float], Tuple[bool, Optional[float], Optional[str]]],
    probe_ollama_fn: Callable[[float], Tuple[bool, Optional[float], Optional[str]]],
) -> LLMHealthStatus:
    """Đánh giá trung thực sức khỏe kết nối theo provider_mode và tầng failover."""
    if mode == "deterministic":
        return LLMHealthStatus(
            connected=False,
            active_provider="deterministic",
            configured_mode=mode,
            endpoint="deterministic://local",
            model="Deterministic-CoT",
            latency_ms=0.0,
            using_dummy_key=dummy_key,
            detail="Chế độ Deterministic CoT ngoại tuyến (không kết nối API)",
            error=None,
        )

    if mode == "ollama":
        ok, lat, err = probe_ollama_fn(probe_timeout)
        if ok:
            return LLMHealthStatus(
                connected=True,
                active_provider="ollama",
                configured_mode=mode,
                endpoint=ollama_url,
                model=ollama_model,
                latency_ms=lat,
                using_dummy_key=dummy_key,
                detail=f"Kết nối Local Ollama thành công ({ollama_model})",
                error=None,
            )
        active = "deterministic" if enable_fallback else "none"
        return LLMHealthStatus(
            connected=False,
            active_provider=active,
            configured_mode=mode,
            endpoint=ollama_url,
            model=ollama_model,
            latency_ms=lat,
            using_dummy_key=dummy_key,
            detail=(
                f"Không thể kết nối Local Ollama ({err}); dùng Fallback Deterministic CoT"
                if enable_fallback
                else f"Không thể kết nối Local Ollama ({err})"
            ),
            error=err,
        )

    omni_name = mode if mode in ("openrouter", "gemini", "openai_compatible") else "omnirouter"
    omni_ok, omni_lat, omni_err = probe_omni_fn(probe_timeout)
    if omni_ok:
        return LLMHealthStatus(
            connected=True,
            active_provider=omni_name,
            configured_mode=mode,
            endpoint=endpoint,
            model=model,
            latency_ms=omni_lat,
            using_dummy_key=dummy_key,
            detail=f"Kết nối {omni_name} thành công ({model})",
            error=None,
        )

    if enable_fallback:
        ollama_ok, ollama_lat, ollama_err = probe_ollama_fn(probe_timeout)
        if ollama_ok:
            return LLMHealthStatus(
                connected=True,
                active_provider="ollama",
                configured_mode=mode,
                endpoint=ollama_url,
                model=ollama_model,
                latency_ms=ollama_lat,
                using_dummy_key=dummy_key,
                detail=f"{omni_name} ngoại tuyến ({omni_err}); đã chuyển sang Local Ollama ({ollama_model})",
                error=f"{omni_name}: {omni_err}",
            )
        combined_err = f"OmniRouter: {omni_err} | Ollama: {ollama_err}"
        return LLMHealthStatus(
            connected=False,
            active_provider="deterministic",
            configured_mode=mode,
            endpoint=endpoint,
            model=model,
            latency_ms=ollama_lat if ollama_lat is not None else omni_lat,
            using_dummy_key=dummy_key,
            detail="Mất kết nối LLM Gateway & Ollama; đang dùng Fallback Deterministic CoT",
            error=combined_err,
        )

    return LLMHealthStatus(
        connected=False,
        active_provider="none",
        configured_mode=mode,
        endpoint=endpoint,
        model=model,
        latency_ms=omni_lat,
        using_dummy_key=dummy_key,
        detail=f"Mất kết nối {omni_name} ({omni_err}) và đã tắt fallback",
        error=f"{omni_name}: {omni_err}",
    )
