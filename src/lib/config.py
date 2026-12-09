# -*- coding: utf-8 -*-
"""Centralized configuration and .env loader with zero import-time side-effects."""

import logging
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

logger = logging.getLogger("SOCConfig")

DEFAULT_MODEL = "AICODE"
DEFAULT_LLM_PROVIDER_MODE = "omnirouter"
DEFAULT_OMNIROUTER_ENDPOINT = "http://localhost:20128/v1/chat/completions"
DEFAULT_OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
DEFAULT_OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_OLLAMA_MODEL = "llama3:latest"
DEFAULT_OMNIROUTER_API_KEY = "sk-soc-copilot-dev-dummy-key"

AGENT_LLM_REGISTRY: Dict[str, Tuple[str, str, str]] = {
    "01_ingestion": ("01_ingestion", "AGENT_01_INGESTION", "fast"),
    "ingestion": ("01_ingestion", "AGENT_01_INGESTION", "fast"),
    "02_triage": ("02_triage", "AGENT_02_TRIAGE", "fast"),
    "triage": ("02_triage", "AGENT_02_TRIAGE", "fast"),
    "03_threat_intel": ("03_threat_intel", "AGENT_03_THREAT_INTEL", "fast"),
    "threat_intel": ("03_threat_intel", "AGENT_03_THREAT_INTEL", "fast"),
    "enrichment": ("03_threat_intel", "AGENT_03_THREAT_INTEL", "fast"),
    "04_rca": ("04_rca", "AGENT_04_RCA", "reasoning"),
    "rca": ("04_rca", "AGENT_04_RCA", "reasoning"),
    "rca_correlation": ("04_rca", "AGENT_04_RCA", "reasoning"),
    "05_response": ("05_response", "AGENT_05_RESPONSE", "reasoning"),
    "response": ("05_response", "AGENT_05_RESPONSE", "reasoning"),
    "06_reporting": ("06_reporting", "AGENT_06_REPORTING", "reasoning"),
    "reporting": ("06_reporting", "AGENT_06_REPORTING", "reasoning"),
    "pi_copilot": ("pi_copilot", "PI_COPILOT", "reasoning"),
    "copilot": ("pi_copilot", "PI_COPILOT", "reasoning"),
    "pi": ("pi_copilot", "PI_COPILOT", "reasoning"),
}

DEFAULT_WAZUH_OVA_IP = "127.0.0.1"
DEFAULT_WAZUH_HOST_IP = "127.0.0.1"
DEFAULT_WEBHOOK_HOST = "0.0.0.0"
DEFAULT_WEBHOOK_PORT = 8000
DEFAULT_WAZUH_ALLOWED_IPS = "127.0.0.1,localhost"
DEFAULT_WAZUH_MIN_LEVEL = 7
DEFAULT_WAZUH_WEBHOOK_SECRET = "soc-super-secret-token-2026"
DEFAULT_MAX_BODY_SIZE = 2 * 1024 * 1024  # 2MB
DEFAULT_LLM_TIMEOUT_SECONDS = 15.0
DEFAULT_LLM_MAX_RETRIES = 2

DEFAULT_SOC_ALERT_EMAIL = "king18022005@gmail.com"
DEFAULT_SMTP_HOST = "smtp.gmail.com"
DEFAULT_SMTP_PORT = 587
DEFAULT_SMTP_SENDER_NAME = "HCMUTE SOC Multi-Agent System"
DEFAULT_SMTP_TIMEOUT_SECONDS = 15.0

DEFAULT_DISCORD_SENDER_NAME = "Wazuh SOC PI Assistant"
DEFAULT_DISCORD_TIMEOUT_SECONDS = 15.0

DEFAULT_RAG_BACKEND = "auto"
DEFAULT_RAG_EMBEDDING_PROVIDER = "auto"
DEFAULT_RAG_EMBEDDING_DIM = 512

_ENV_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


def get_project_root() -> Path:
    """Return the root directory of TLCN_MULTI_AGENT."""
    return Path(__file__).resolve().parent.parent.parent


def _should_skip_dotenv() -> bool:
    """Skip loading .env during pytest or when SOC_SKIP_DOTENV=1 unless forced."""
    if os.getenv("PYTEST_CURRENT_TEST"):
        return True
    if "pytest" in sys.modules:
        return True
    if os.getenv("SOC_SKIP_DOTENV") == "1":
        return True
    return False


def _strip_inline_comment(raw_val: str) -> str:
    """Strip unquoted trailing '#' comments from a .env value."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw_val):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw_val[idx - 1].isspace():
                return raw_val[:idx].rstrip()
    return raw_val.strip()


def _parse_env_line(line: str) -> Optional[Tuple[str, str]]:
    """Parse a single KEY=VALUE line from a .env file."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    match = _ENV_KEY_RE.match(stripped)
    if not match:
        return None

    key = match.group(1).strip()
    raw_val = _strip_inline_comment(match.group(2).strip())

    if len(raw_val) >= 2 and (
        (raw_val.startswith('"') and raw_val.endswith('"'))
        or (raw_val.startswith("'") and raw_val.endswith("'"))
    ):
        quote = raw_val[0]
        inner = raw_val[1:-1]
        if quote == '"':
            inner = (
                inner.replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace('\\"', '"')
                .replace("\\\\", "\\")
            )
        return key, inner

    return key, raw_val


def _load_env_pure_python(target_path: Path, override: bool = False) -> bool:
    """Fallback pure-Python .env loader when python-dotenv is unavailable."""
    try:
        content = target_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        logger.warning("Cannot read env file %s: %s", target_path, exc)
        return False

    for line in content.splitlines():
        parsed = _parse_env_line(line)
        if not parsed:
            continue
        key, value = parsed
        if override:
            os.environ[key] = value
        else:
            os.environ.setdefault(key, value)
    return True


def load_project_env(
    env_path: Optional[Union[Path, str]] = None,
    force: bool = False,
    override: bool = False,
) -> bool:
    """Safely load project .env into os.environ unless running under pytest/isolation."""
    if not force and _should_skip_dotenv():
        return False

    target_path = Path(env_path) if env_path is not None else (get_project_root() / ".env")
    if not target_path.is_file():
        return False

    try:
        from dotenv import load_dotenv  # type: ignore

        load_dotenv(dotenv_path=target_path, override=override)
        return True
    except ImportError:
        return _load_env_pure_python(target_path, override=override)
    except Exception as exc:
        logger.debug("python-dotenv failed for %s, using fallback: %s", target_path, exc)
        return _load_env_pure_python(target_path, override=override)


def _get_nonempty_env(*names: str) -> Optional[str]:
    """Return the first non-None, non-whitespace-only env var value."""
    for name in names:
        val = os.getenv(name)
        if val is not None:
            cleaned = val.strip()
            if cleaned:
                return cleaned
    return None


def _safe_int_env(
    names: Tuple[str, ...],
    default: int,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> int:
    raw = _get_nonempty_env(*names)
    if raw is None:
        return default
    try:
        parsed = int(raw)
        if min_val is not None and parsed < min_val:
            return default
        if max_val is not None and parsed > max_val:
            return default
        return parsed
    except (ValueError, TypeError):
        return default


def _safe_float_env(
    names: Tuple[str, ...],
    default: float,
    min_val: Optional[float] = None,
) -> float:
    raw = _get_nonempty_env(*names)
    if raw is None:
        return default
    try:
        parsed = float(raw)
        if min_val is not None and parsed < min_val:
            return default
        return parsed
    except (ValueError, TypeError):
        return default


def _safe_bool_env(names: Tuple[str, ...], default: bool) -> bool:
    raw = _get_nonempty_env(*names)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


# =====================================================================
# WAZUH & WEBHOOK GETTERS
# =====================================================================
def get_wazuh_ova_ip(default: str = DEFAULT_WAZUH_OVA_IP) -> str:
    """Return Wazuh OVA IP (`WAZUH_OVA_IP`, fallback `WAZUH_MANAGER_IP`)."""
    return _get_nonempty_env("WAZUH_OVA_IP", "WAZUH_MANAGER_IP") or default


def get_wazuh_host_ip(default: str = DEFAULT_WAZUH_HOST_IP) -> str:
    """Return SOC host IP receiving webhooks (`WAZUH_HOST_IP`)."""
    return _get_nonempty_env("WAZUH_HOST_IP") or default


def get_webhook_host(default: str = DEFAULT_WEBHOOK_HOST) -> str:
    """Return bind host for the Webhook server (`HOST`)."""
    return _get_nonempty_env("HOST") or default


def get_webhook_port(default: int = DEFAULT_WEBHOOK_PORT) -> int:
    """Return Webhook port (`WEBHOOK_PORT`, fallback `PORT`)."""
    return _safe_int_env(("WEBHOOK_PORT", "PORT"), default=default, min_val=1, max_val=65535)


def get_wazuh_allowed_ips(default: str = DEFAULT_WAZUH_ALLOWED_IPS) -> List[str]:
    """Return allowed Webhook source IPs/CIDRs, auto-appending WAZUH_OVA_IP if set."""
    raw = _get_nonempty_env("WAZUH_ALLOWED_IPS") or default
    ips = [item.strip() for item in raw.split(",") if item.strip()]
    ova_ip = _get_nonempty_env("WAZUH_OVA_IP", "WAZUH_MANAGER_IP")
    if ova_ip and "*" not in ips and ova_ip not in ips:
        ips.append(ova_ip)
    return ips


def get_webhook_allowed_ips(default: str = DEFAULT_WAZUH_ALLOWED_IPS) -> List[str]:
    """Alias for `get_wazuh_allowed_ips`."""
    return get_wazuh_allowed_ips(default=default)


def get_wazuh_min_level(default: int = DEFAULT_WAZUH_MIN_LEVEL) -> int:
    """Return minimum Wazuh rule level accepted by Webhook (`WAZUH_MIN_LEVEL`)."""
    return _safe_int_env(("WAZUH_MIN_LEVEL",), default=default, min_val=0, max_val=15)


def get_webhook_min_level(default: int = DEFAULT_WAZUH_MIN_LEVEL) -> int:
    """Alias for `get_wazuh_min_level`."""
    return get_wazuh_min_level(default=default)


def get_wazuh_webhook_secret(default: str = DEFAULT_WAZUH_WEBHOOK_SECRET) -> str:
    """Return shared HMAC/token secret for Webhook authentication (`WAZUH_WEBHOOK_SECRET`)."""
    return _get_nonempty_env("WAZUH_WEBHOOK_SECRET") or default


def get_soc_env(default: str = "") -> str:
    """Return normalized deployment environment (`SOC_ENV`, e.g. 'production')."""
    val = _get_nonempty_env("SOC_ENV")
    return val.lower() if val else default


def is_strong_secret_required() -> bool:
    """Return True when production or explicit flag requires a non-default webhook secret."""
    if get_soc_env() == "production":
        return True
    return _safe_bool_env(("WAZUH_REQUIRE_STRONG_SECRET",), default=False)


def get_max_body_size(default: int = DEFAULT_MAX_BODY_SIZE) -> int:
    """Return maximum allowed Webhook HTTP body size in bytes (`MAX_BODY_SIZE`)."""
    return _safe_int_env(("MAX_BODY_SIZE",), default=default, min_val=1024)


def get_wazuh_dedup_window_seconds(default: int = 30) -> int:
    """Return sliding deduplication window in seconds (`WAZUH_WEBHOOK_DEDUP_WINDOW_SECONDS`)."""
    return _safe_int_env(("WAZUH_WEBHOOK_DEDUP_WINDOW_SECONDS",), default=default, min_val=0, max_val=3600)


def get_wazuh_burst_coalesce_seconds(default: int = 0) -> int:
    """Return agent+rule burst coalescing window in seconds (`WAZUH_WEBHOOK_BURST_COALESCE_SECONDS`)."""
    return _safe_int_env(("WAZUH_WEBHOOK_BURST_COALESCE_SECONDS",), default=default, min_val=0, max_val=300)


def get_wazuh_correlation_window_seconds(default: int = 0) -> int:
    """Return cross-rule incident correlation window in seconds (`WAZUH_CORRELATION_WINDOW_SECONDS`)."""
    return _safe_int_env(("WAZUH_CORRELATION_WINDOW_SECONDS",), default=default, min_val=0, max_val=600)


def get_wazuh_correlation_debounce_seconds(default: float = 0.0) -> float:
    """Return pre-orchestration correlation debounce delay in seconds (`WAZUH_CORRELATION_DEBOUNCE_SECONDS`)."""
    raw = os.environ.get("WAZUH_CORRELATION_DEBOUNCE_SECONDS")
    if raw is None or not str(raw).strip():
        return float(default)
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return float(default)
    return max(0.0, min(val, 30.0))


def _parse_csv_list(raw: Optional[str]) -> List[str]:
    """Parse a comma-separated string into unique, non-empty ordered items."""
    if not raw:
        return []
    seen = set()
    items: List[str] = []
    for part in str(raw).split(","):
        cleaned = part.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return items


# =====================================================================
# LLM / GATEWAY GETTERS
# =====================================================================
def get_llm_provider_mode(default: str = DEFAULT_LLM_PROVIDER_MODE) -> str:
    """Return configured LLM provider mode (`LLM_PROVIDER_MODE`)."""
    val = _get_nonempty_env("LLM_PROVIDER_MODE")
    return val.lower() if val else default


def get_llm_model(default: Optional[str] = None) -> str:
    """Return default LLM model (`LLM_MODEL`, `COPILOT_MODEL`, `OMNIROUTE_MODEL`)."""
    return _get_nonempty_env("COPILOT_MODEL", "OMNIROUTE_MODEL", "LLM_MODEL") or default or DEFAULT_MODEL


def get_llm_model_fast(default: Optional[str] = None) -> str:
    """Return fast-tier LLM model (`LLM_MODEL_FAST`, `OMNIROUTE_FAST_MODEL`)."""
    return _get_nonempty_env("LLM_MODEL_FAST", "OMNIROUTE_FAST_MODEL") or default or DEFAULT_MODEL


def get_llm_model_reasoning(default: Optional[str] = None) -> str:
    """Return reasoning-tier LLM model (`LLM_MODEL_REASONING`, `OMNIROUTE_REASONING_MODEL`)."""
    return _get_nonempty_env("LLM_MODEL_REASONING", "OMNIROUTE_REASONING_MODEL") or default or DEFAULT_MODEL


def get_llm_api_key(default: str = DEFAULT_OMNIROUTER_API_KEY) -> str:
    """Return global LLM API key (`LLM_API_KEY`, `GEMINI_API_KEY`, `OMNIROUTER_API_KEY`, `OPENROUTER_API_KEY`)."""
    return (
        _get_nonempty_env("LLM_API_KEY", "GEMINI_API_KEY", "OMNIROUTER_API_KEY", "OPENROUTER_API_KEY")
        or default
    )


def get_omnirouter_api_key(default: str = DEFAULT_OMNIROUTER_API_KEY) -> str:
    """Return API key prioritizing OmniRouter/OpenRouter before global LLM_API_KEY/GEMINI_API_KEY."""
    return (
        _get_nonempty_env("OMNIROUTER_API_KEY", "OPENROUTER_API_KEY", "LLM_API_KEY", "GEMINI_API_KEY")
        or default
    )


def get_llm_endpoint(
    provider_mode: Optional[str] = None,
    default: Optional[str] = None,
) -> str:
    """Return OpenAI-compatible Chat Completions endpoint for the resolved provider mode."""
    mode = (provider_mode or get_llm_provider_mode()).lower()
    if mode == "openrouter":
        explicit = _get_nonempty_env("OPENROUTER_BASE_URL", "OMNIROUTE_BASE_URL", "OMNIROUTER_BASE_URL")
        if explicit:
            return explicit
        return default or DEFAULT_OPENROUTER_ENDPOINT
    if mode == "gemini":
        explicit = _get_nonempty_env(
            "GEMINI_BASE_URL",
            "LLM_BASE_URL",
            "OMNIROUTE_BASE_URL",
            "OMNIROUTER_BASE_URL",
        )
        if explicit:
            return explicit
        return default or DEFAULT_GEMINI_ENDPOINT
    explicit = _get_nonempty_env("OMNIROUTE_BASE_URL", "OMNIROUTER_BASE_URL", "LLM_BASE_URL", "GEMINI_BASE_URL")
    if explicit:
        return explicit
    return default or DEFAULT_OMNIROUTER_ENDPOINT


def get_omnirouter_endpoint(
    provider_mode: Optional[str] = None,
    default: Optional[str] = None,
) -> str:
    """Return Chat Completions endpoint URL for OmniRouter, OpenRouter, or Gemini."""
    return get_llm_endpoint(provider_mode=provider_mode, default=default)


def get_llm_fallback_models(env_prefix: Optional[str] = None) -> List[str]:
    """Return ordered fallback model list from `<PREFIX>_FALLBACK_MODELS` and `LLM_FALLBACK_MODELS`."""
    items: List[str] = []
    seen = set()
    sources = (
        [_get_nonempty_env(f"{env_prefix}_FALLBACK_MODELS"), _get_nonempty_env("LLM_FALLBACK_MODELS")]
        if env_prefix
        else [_get_nonempty_env("LLM_FALLBACK_MODELS")]
    )
    for raw in sources:
        for mdl in _parse_csv_list(raw):
            if mdl not in seen:
                seen.add(mdl)
                items.append(mdl)
    return items


def get_llm_api_key_pool(env_prefix: Optional[str] = None) -> List[str]:
    """Return deduplicated API key pool from per-agent keys and global `LLM_API_KEY_POOL`."""
    pool: List[str] = []
    seen = set()
    raw_sources: List[Optional[str]] = []
    if env_prefix:
        raw_sources.append(_get_nonempty_env(f"{env_prefix}_API_KEY"))
        raw_sources.append(_get_nonempty_env(f"{env_prefix}_API_KEYS"))
    raw_sources.append(_get_nonempty_env("LLM_API_KEY_POOL"))
    for raw in raw_sources:
        for key in _parse_csv_list(raw):
            if key not in seen:
                seen.add(key)
                pool.append(key)
    return pool


def get_llm_secondary_config() -> Dict[str, str]:
    """Return secondary cloud backup provider settings (`LLM_SECONDARY_*`)."""
    sec_mode = (_get_nonempty_env("LLM_SECONDARY_PROVIDER_MODE") or "").strip().lower()
    sec_key = (_get_nonempty_env("LLM_SECONDARY_API_KEY") or "").strip()
    sec_url = (_get_nonempty_env("LLM_SECONDARY_BASE_URL") or "").strip()
    sec_model = (_get_nonempty_env("LLM_SECONDARY_MODEL") or "").strip()
    if sec_mode and not sec_url:
        if sec_mode == "gemini":
            sec_url = DEFAULT_GEMINI_ENDPOINT
        elif sec_mode == "openrouter":
            sec_url = DEFAULT_OPENROUTER_ENDPOINT
        elif sec_mode in ("omnirouter", "auto"):
            sec_url = DEFAULT_OMNIROUTER_ENDPOINT
    return {
        "provider_mode": sec_mode,
        "endpoint": sec_url,
        "api_key": sec_key,
        "model": sec_model,
    }


def get_agent_llm_config(agent_id: str) -> Dict[str, object]:
    """Resolve isolated per-agent LLM settings (`<PREFIX>_*`) with global fallback."""
    key_norm = str(agent_id or "").strip().lower()
    canonical_id, env_prefix, default_tier = AGENT_LLM_REGISTRY.get(
        key_norm,
        (
            str(agent_id or "").strip() or "unknown",
            f"AGENT_{str(agent_id or 'UNKNOWN').strip().upper()}",
            "default",
        ),
    )

    dedicated_mode = _get_nonempty_env(f"{env_prefix}_PROVIDER_MODE")
    dedicated_key_raw = _get_nonempty_env(f"{env_prefix}_API_KEY")
    dedicated_keys = _parse_csv_list(dedicated_key_raw)
    dedicated_key = dedicated_keys[0] if dedicated_keys else None
    dedicated_endpoint = _get_nonempty_env(f"{env_prefix}_BASE_URL")
    dedicated_model = _get_nonempty_env(f"{env_prefix}_MODEL")

    resolved_mode = (dedicated_mode or get_llm_provider_mode()).lower()
    if dedicated_endpoint:
        resolved_endpoint = dedicated_endpoint
    elif dedicated_mode:
        resolved_endpoint = get_llm_endpoint(provider_mode=resolved_mode)
    else:
        resolved_endpoint = get_llm_endpoint(provider_mode=resolved_mode)

    global_model = get_llm_model()
    global_fast = get_llm_model_fast(global_model)
    global_reasoning = get_llm_model_reasoning(global_model)

    if dedicated_model:
        resolved_model = dedicated_model
    elif default_tier == "fast":
        resolved_model = global_fast
    elif default_tier == "reasoning":
        resolved_model = global_reasoning
    else:
        resolved_model = global_model

    global_keys = _parse_csv_list(get_llm_api_key())
    resolved_key = dedicated_key or (global_keys[0] if global_keys else get_llm_api_key())
    api_key_pool = get_llm_api_key_pool(env_prefix=env_prefix)
    fallback_models = get_llm_fallback_models(env_prefix=env_prefix)
    has_dedicated_key = bool(dedicated_key)
    has_dedicated_model = bool(dedicated_model)
    has_dedicated_endpoint = bool(dedicated_endpoint)
    has_dedicated_mode = bool(dedicated_mode)

    return {
        "agent_id": canonical_id,
        "env_prefix": env_prefix,
        "tier": default_tier,
        "provider_mode": resolved_mode,
        "api_key": resolved_key,
        "api_key_pool": api_key_pool,
        "fallback_models": fallback_models,
        "endpoint": resolved_endpoint,
        "model": resolved_model,
        "fast_model": dedicated_model if (dedicated_model and default_tier == "fast") else global_fast,
        "reasoning_model": (
            dedicated_model if (dedicated_model and default_tier == "reasoning") else global_reasoning
        ),
        "has_dedicated_key": has_dedicated_key,
        "has_dedicated_model": has_dedicated_model,
        "has_dedicated_endpoint": has_dedicated_endpoint,
        "has_dedicated_mode": has_dedicated_mode,
        "has_dedicated_config": any(
            (has_dedicated_key, has_dedicated_model, has_dedicated_endpoint, has_dedicated_mode, bool(api_key_pool), bool(fallback_models))
        ),
        "key_source": "dedicated" if has_dedicated_key else "shared",
    }


def get_ollama_url(default: str = DEFAULT_OLLAMA_URL) -> str:
    """Return local Ollama Chat API URL (`OLLAMA_URL`)."""
    return _get_nonempty_env("OLLAMA_URL") or default


def get_ollama_model(default: str = DEFAULT_OLLAMA_MODEL) -> str:
    """Return local Ollama model (`OLLAMA_MODEL`)."""
    return _get_nonempty_env("OLLAMA_MODEL") or default


def get_llm_timeout(default: float = DEFAULT_LLM_TIMEOUT_SECONDS) -> float:
    """Return LLM API timeout in seconds (`LLM_TIMEOUT_SECONDS`)."""
    return _safe_float_env(("LLM_TIMEOUT_SECONDS",), default=default, min_val=0.5)


def get_llm_max_retries(default: int = DEFAULT_LLM_MAX_RETRIES) -> int:
    """Return max retries for HTTP 429/503 (`LLM_MAX_RETRIES`)."""
    return _safe_int_env(("LLM_MAX_RETRIES",), default=default, min_val=0, max_val=10)


# =====================================================================
# RAG & CTI FEED GETTERS
# =====================================================================
def get_rag_backend(default: str = DEFAULT_RAG_BACKEND) -> str:
    """Return configured RAG vector store backend (`RAG_BACKEND`)."""
    val = _get_nonempty_env("RAG_BACKEND")
    return val.lower() if val else default


def get_rag_db_path(default: Optional[str] = None) -> str:
    """Return persistent RAG directory (`RAG_DB_PATH`, default `<root>/data/chromadb`)."""
    return _get_nonempty_env("RAG_DB_PATH") or default or str(get_project_root() / "data" / "chromadb")


def get_rag_qdrant_url(default: str = "") -> str:
    """Return Qdrant server or ':memory:' URL (`QDRANT_URL`)."""
    return _get_nonempty_env("QDRANT_URL") or default


def get_rag_qdrant_path(default: Optional[str] = None) -> Optional[str]:
    """Return local Qdrant store path (`QDRANT_PATH`) if configured."""
    return _get_nonempty_env("QDRANT_PATH") or default


def get_rag_embedding_provider(default: str = DEFAULT_RAG_EMBEDDING_PROVIDER) -> str:
    """Return RAG embedding provider mode (`RAG_EMBEDDING_PROVIDER`)."""
    val = _get_nonempty_env("RAG_EMBEDDING_PROVIDER")
    return val.lower() if val else default


def get_rag_embedding_model(default: str = "") -> str:
    """Return RAG embedding model override (`RAG_EMBEDDING_MODEL`)."""
    return _get_nonempty_env("RAG_EMBEDDING_MODEL") or default


def get_rag_embedding_dim(default: int = DEFAULT_RAG_EMBEDDING_DIM) -> int:
    """Return RAG embedding vector dimension (`RAG_EMBEDDING_DIM`)."""
    return _safe_int_env(("RAG_EMBEDDING_DIM",), default=default, min_val=32)


def get_rag_embedding_url(default: str = "", *, include_llm_fallbacks: bool = False) -> str:
    """Return OpenAI-compatible RAG embedding URL (`RAG_EMBEDDING_URL`, `RAG_EMBEDDING_BASE_URL`)."""
    keys = ("RAG_EMBEDDING_URL", "RAG_EMBEDDING_BASE_URL")
    if include_llm_fallbacks:
        keys = keys + (
            "OMNIROUTE_BASE_URL",
            "OMNIROUTER_BASE_URL",
            "OMNIROUTE_URL",
            "OPENAI_BASE_URL",
            "LLM_BASE_URL",
        )
    return _get_nonempty_env(*keys) or default


def get_rag_embedding_api_key(default: str = "", *, include_llm_fallbacks: bool = True) -> str:
    """Return API key for RAG embeddings (`RAG_EMBEDDING_API_KEY` + optional LLM key fallbacks)."""
    keys = ("RAG_EMBEDDING_API_KEY",)
    if include_llm_fallbacks:
        keys = keys + (
            "OMNIROUTER_API_KEY",
            "OMNIROUTE_API_KEY",
            "OPENROUTER_API_KEY",
            "OPENAI_API_KEY",
            "LLM_API_KEY",
            "GEMINI_API_KEY",
        )
    return _get_nonempty_env(*keys) or default


def get_rag_ollama_url(default: str = "", *, include_ollama_fallback: bool = True) -> str:
    """Return Ollama URL for RAG embeddings (`RAG_OLLAMA_URL`, fallback `OLLAMA_BASE_URL`/`OLLAMA_URL`)."""
    keys = ("RAG_OLLAMA_URL",)
    if include_ollama_fallback:
        keys = keys + ("OLLAMA_BASE_URL", "OLLAMA_URL")
    return _get_nonempty_env(*keys) or default


def get_virustotal_api_key(default: str = "") -> str:
    """Return VirusTotal API key (`VT_API_KEY`, `VIRUSTOTAL_API_KEY`)."""
    return _get_nonempty_env("VT_API_KEY", "VIRUSTOTAL_API_KEY") or default


def get_abuseipdb_api_key(default: str = "") -> str:
    """Return AbuseIPDB API key (`ABUSEIPDB_API_KEY`)."""
    return _get_nonempty_env("ABUSEIPDB_API_KEY") or default


def get_otx_api_key(default: str = "") -> str:
    """Return AlienVault OTX API key (`OTX_API_KEY`)."""
    return _get_nonempty_env("OTX_API_KEY") or default


def get_cti_feed_availability() -> Dict[str, bool]:
    """Return live API key availability flags for VirusTotal, AbuseIPDB, and OTX."""
    return {
        "virustotal": bool(get_virustotal_api_key()),
        "abuseipdb": bool(get_abuseipdb_api_key()),
        "otx": bool(get_otx_api_key()),
    }


# =====================================================================
# ORCHESTRATION, SOAR & SMTP GETTERS
# =====================================================================
def is_parallel_investigation_enabled(default: bool = True) -> bool:
    """Check whether parallel CTI || RCA execution is enabled (`SOC_ENABLE_PARALLEL_INVESTIGATION`)."""
    return _safe_bool_env(("SOC_ENABLE_PARALLEL_INVESTIGATION",), default=default)


def get_soc_alert_email(default: str = DEFAULT_SOC_ALERT_EMAIL) -> str:
    """Return SOC alert recipient email (`SOC_ALERT_EMAIL`, `SOC_REPORT_EMAIL`, `SOC_EMAIL_TO`)."""
    return _get_nonempty_env("SOC_ALERT_EMAIL", "SOC_REPORT_EMAIL", "SOC_EMAIL_TO") or default


def get_smtp_host(default: str = DEFAULT_SMTP_HOST) -> str:
    """Return SMTP host (`SMTP_HOST`)."""
    return _get_nonempty_env("SMTP_HOST") or default


def get_smtp_port(default: int = DEFAULT_SMTP_PORT) -> int:
    """Return SMTP port in 1..65535 (`SMTP_PORT`)."""
    return _safe_int_env(("SMTP_PORT",), default=default, min_val=1, max_val=65535)


def get_smtp_user(default: str = "") -> str:
    """Return SMTP sender username (`SMTP_USER`, `SMTP_USERNAME`, `GMAIL_USER`)."""
    return _get_nonempty_env("SMTP_USER", "SMTP_USERNAME", "GMAIL_USER") or default


def get_smtp_app_password(default: str = "") -> str:
    """Return SMTP app password with whitespace stripped (`SMTP_APP_PASSWORD`, `SMTP_PASSWORD`, `GMAIL_APP_PASSWORD`)."""
    raw = _get_nonempty_env("SMTP_APP_PASSWORD", "SMTP_PASSWORD", "GMAIL_APP_PASSWORD")
    if raw is None:
        return re.sub(r"\s+", "", default) if default else default
    cleaned = re.sub(r"\s+", "", raw)
    return cleaned or default


def get_smtp_sender_name(default: str = DEFAULT_SMTP_SENDER_NAME) -> str:
    """Return display name for outgoing SOC emails (`SMTP_SENDER_NAME`)."""
    return _get_nonempty_env("SMTP_SENDER_NAME") or default


def is_smtp_ssl_enabled(default: bool = False) -> bool:
    """Check direct SMTP SSL mode (`SMTP_USE_SSL`); defaults to True when port is 465."""
    raw = _get_nonempty_env("SMTP_USE_SSL")
    if raw is None:
        return True if get_smtp_port() == 465 else default
    return raw.lower() in {"1", "true", "yes", "on"}


def get_smtp_timeout(default: float = DEFAULT_SMTP_TIMEOUT_SECONDS) -> float:
    """Return SMTP socket timeout in seconds (`SMTP_TIMEOUT_SECONDS`)."""
    return _safe_float_env(("SMTP_TIMEOUT_SECONDS",), default=default, min_val=0.5)


def is_auto_email_enabled(default: bool = True) -> bool:
    """Check whether SOC email reporting runs automatically (`SOC_AUTO_EMAIL_REPORT`)."""
    return _safe_bool_env(("SOC_AUTO_EMAIL_REPORT",), default=default)


def is_auto_response_enabled(default: bool = False) -> bool:
    """Check whether automated Advisory Handoff / Auto-Report is enabled (`SOC_AUTO_ADVISORY_REPORT` or `SOC_AUTO_RESPONSE`)."""
    return _safe_bool_env(("SOC_AUTO_ADVISORY_REPORT", "SOC_AUTO_RESPONSE"), default=default)


def is_auto_advisory_report_enabled(default: bool = False) -> bool:
    """Alias for `is_auto_response_enabled` reflecting Detection & Advisory-Only scope."""
    return is_auto_response_enabled(default=default)


def get_discord_webhook_url(default: str = "") -> str:
    """Return Discord Webhook URL (`DISCORD_WEBHOOK_URL`, `SOC_DISCORD_WEBHOOK_URL`)."""
    return _get_nonempty_env("DISCORD_WEBHOOK_URL", "SOC_DISCORD_WEBHOOK_URL") or default


def get_discord_sender_name(default: str = DEFAULT_DISCORD_SENDER_NAME) -> str:
    """Return Discord bot username (`DISCORD_SENDER_NAME`)."""
    return _get_nonempty_env("DISCORD_SENDER_NAME") or default


def get_discord_timeout(default: float = DEFAULT_DISCORD_TIMEOUT_SECONDS) -> float:
    """Return Discord Webhook HTTP timeout in seconds (`DISCORD_TIMEOUT_SECONDS`)."""
    return _safe_float_env(("DISCORD_TIMEOUT_SECONDS",), default=default, min_val=0.5)


def is_auto_discord_enabled(default: bool = True) -> bool:
    """Check whether automatic Discord report dispatch is enabled (`SOC_AUTO_DISCORD_REPORT`)."""
    return _safe_bool_env(("SOC_AUTO_DISCORD_REPORT",), default=default)


def is_discord_attach_report_enabled(default: bool = True) -> bool:
    """Check whether Discord dispatch attaches the full Markdown report (`DISCORD_ATTACH_REPORT_FILE`)."""
    return _safe_bool_env(("DISCORD_ATTACH_REPORT_FILE",), default=default)


__all__ = [
    "DEFAULT_MODEL",
    "DEFAULT_LLM_PROVIDER_MODE",
    "DEFAULT_OMNIROUTER_ENDPOINT",
    "DEFAULT_OPENROUTER_ENDPOINT",
    "DEFAULT_GEMINI_ENDPOINT",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OMNIROUTER_API_KEY",
    "AGENT_LLM_REGISTRY",
    "DEFAULT_WAZUH_OVA_IP",
    "DEFAULT_WAZUH_HOST_IP",
    "DEFAULT_WEBHOOK_HOST",
    "DEFAULT_WEBHOOK_PORT",
    "DEFAULT_WAZUH_ALLOWED_IPS",
    "DEFAULT_WAZUH_MIN_LEVEL",
    "DEFAULT_WAZUH_WEBHOOK_SECRET",
    "DEFAULT_MAX_BODY_SIZE",
    "DEFAULT_LLM_TIMEOUT_SECONDS",
    "DEFAULT_LLM_MAX_RETRIES",
    "DEFAULT_SOC_ALERT_EMAIL",
    "DEFAULT_SMTP_HOST",
    "DEFAULT_SMTP_PORT",
    "DEFAULT_SMTP_SENDER_NAME",
    "DEFAULT_SMTP_TIMEOUT_SECONDS",
    "DEFAULT_DISCORD_SENDER_NAME",
    "DEFAULT_DISCORD_TIMEOUT_SECONDS",
    "DEFAULT_RAG_BACKEND",
    "DEFAULT_RAG_EMBEDDING_PROVIDER",
    "DEFAULT_RAG_EMBEDDING_DIM",
    "get_project_root",
    "load_project_env",
    "get_wazuh_ova_ip",
    "get_wazuh_host_ip",
    "get_webhook_host",
    "get_webhook_port",
    "get_wazuh_allowed_ips",
    "get_webhook_allowed_ips",
    "get_wazuh_min_level",
    "get_webhook_min_level",
    "get_wazuh_webhook_secret",
    "get_soc_env",
    "is_strong_secret_required",
    "get_max_body_size",
    "get_wazuh_dedup_window_seconds",
    "get_wazuh_burst_coalesce_seconds",
    "get_wazuh_correlation_window_seconds",
    "get_wazuh_correlation_debounce_seconds",
    "get_llm_provider_mode",
    "get_llm_model",
    "get_llm_model_fast",
    "get_llm_model_reasoning",
    "get_llm_api_key",
    "get_llm_endpoint",
    "get_llm_fallback_models",
    "get_llm_api_key_pool",
    "get_llm_secondary_config",
    "get_agent_llm_config",
    "get_omnirouter_api_key",
    "get_omnirouter_endpoint",
    "get_ollama_url",
    "get_ollama_model",
    "get_llm_timeout",
    "get_llm_max_retries",
    "get_rag_backend",
    "get_rag_db_path",
    "get_rag_qdrant_url",
    "get_rag_qdrant_path",
    "get_rag_embedding_provider",
    "get_rag_embedding_model",
    "get_rag_embedding_dim",
    "get_rag_embedding_url",
    "get_rag_embedding_api_key",
    "get_rag_ollama_url",
    "get_virustotal_api_key",
    "get_abuseipdb_api_key",
    "get_otx_api_key",
    "get_cti_feed_availability",
    "is_parallel_investigation_enabled",
    "get_soc_alert_email",
    "get_smtp_host",
    "get_smtp_port",
    "get_smtp_user",
    "get_smtp_app_password",
    "get_smtp_sender_name",
    "is_smtp_ssl_enabled",
    "get_smtp_timeout",
    "is_auto_email_enabled",
    "is_auto_response_enabled",
    "is_auto_advisory_report_enabled",
    "get_discord_webhook_url",
    "get_discord_sender_name",
    "get_discord_timeout",
    "is_auto_discord_enabled",
    "is_discord_attach_report_enabled",
]
