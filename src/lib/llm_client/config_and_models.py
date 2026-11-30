# -*- coding: utf-8 -*-
"""Cấu hình mặc định, phân giải model theo tầng và hàm dẫn xuất URL gateway cho LLM Client."""

import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Type, Union
from urllib.parse import urlparse, urlunparse

from pydantic import BaseModel

logger = logging.getLogger("HybridLLMProvider")

from src.lib.config import (
    DEFAULT_GEMINI_ENDPOINT as _CFG_DEFAULT_GEMINI_ENDPOINT,
    DEFAULT_MODEL as _CFG_DEFAULT_MODEL,
    DEFAULT_OLLAMA_MODEL as _CFG_DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL as _CFG_DEFAULT_OLLAMA_URL,
    DEFAULT_OMNIROUTER_API_KEY as _CFG_DEFAULT_OMNIROUTER_API_KEY,
    DEFAULT_OMNIROUTER_ENDPOINT as _CFG_DEFAULT_OMNIROUTER_ENDPOINT,
    DEFAULT_OPENROUTER_ENDPOINT as _CFG_DEFAULT_OPENROUTER_ENDPOINT,
    get_llm_api_key,
    get_llm_api_key_pool,
    get_llm_endpoint,
    get_llm_fallback_models,
    get_llm_max_retries,
    get_llm_model,
    get_llm_model_fast,
    get_llm_model_reasoning,
    get_llm_provider_mode,
    get_llm_secondary_config,
    get_llm_timeout,
    get_ollama_model,
    get_ollama_url,
    get_omnirouter_api_key,
    get_omnirouter_endpoint,
)

DEFAULT_OMNIROUTER_API_KEY = get_omnirouter_api_key(_CFG_DEFAULT_OMNIROUTER_API_KEY)
DEFAULT_OPENROUTER_ENDPOINT = _CFG_DEFAULT_OPENROUTER_ENDPOINT
DEFAULT_OMNIROUTER_ENDPOINT = _CFG_DEFAULT_OMNIROUTER_ENDPOINT
DEFAULT_GEMINI_ENDPOINT = _CFG_DEFAULT_GEMINI_ENDPOINT
DEFAULT_MODEL = _CFG_DEFAULT_MODEL
DEFAULT_OLLAMA_URL = _CFG_DEFAULT_OLLAMA_URL
DEFAULT_OLLAMA_MODEL = _CFG_DEFAULT_OLLAMA_MODEL

DEFAULT_SOC_SYSTEM_PROMPT = (
    "Bạn là Trợ lý SOC, chuyên gia an ninh mạng cấp cao phục vụ phân tích điều tra số "
    "(DFIR) và hỗ trợ chuyên viên SOC ra quyết định phản ứng sự cố."
)

DEFAULT_STRUCTURED_SYSTEM_PROMPT = (
    f"{DEFAULT_SOC_SYSTEM_PROMPT} "
    "Bạn PHẢI chỉ phản hồi DUY NHẤT một chuỗi JSON hợp lệ tuân thủ cấu trúc schema "
    "được yêu cầu, không kèm bất kỳ lời dẫn hay văn bản giải thích nào ngoài JSON."
)


@dataclass
class LLMClientConfig:
    """Cấu hình runtime chuẩn hóa cho các LLM transport và router."""

    provider_mode: str
    api_key: str
    endpoint: str
    model: str
    fast_model: str
    reasoning_model: str
    ollama_url: str
    ollama_model: str
    ollama_fast_model: str
    ollama_reasoning_model: str
    default_temperature: float
    default_max_tokens: int
    timeout: float
    enable_fallback: bool
    max_retries: int
    retry_base_delay: float
    circuit_breaker_ttl: float
    fallback_models: List[str] = field(default_factory=list)
    api_key_pool: List[str] = field(default_factory=list)
    secondary_provider_mode: str = ""
    secondary_endpoint: str = ""
    secondary_api_key: str = ""
    secondary_model: str = ""


def _dedup_list(items: List[str]) -> List[str]:
    """Deduplicate non-empty stripped strings while preserving order."""
    seen = set()
    out: List[str] = []
    for raw in items:
        s = str(raw or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def build_initial_llm_config(
    *,
    api_key: Optional[str] = None,
    endpoint: Optional[str] = None,
    model: Optional[str] = None,
    ollama_url: Optional[str] = None,
    ollama_model: Optional[str] = None,
    provider_mode: Optional[str] = None,
    timeout: Optional[float] = None,
    enable_fallback: bool = True,
    fast_model: Optional[str] = None,
    reasoning_model: Optional[str] = None,
    ollama_fast_model: Optional[str] = None,
    ollama_reasoning_model: Optional[str] = None,
    default_temperature: float = 0.2,
    default_max_tokens: int = 1500,
    max_retries: Optional[int] = None,
    retry_base_delay: float = 0.8,
    circuit_breaker_ttl: float = 20.0,
    fallback_models: Optional[List[str]] = None,
    api_key_pool: Optional[List[str]] = None,
    secondary_provider_mode: Optional[str] = None,
    secondary_endpoint: Optional[str] = None,
    secondary_api_key: Optional[str] = None,
    secondary_model: Optional[str] = None,
) -> LLMClientConfig:
    """Khởi tạo cấu hình LLMClientConfig từ tham số tường minh và biến môi trường."""
    resolved_mode = (
        provider_mode if provider_mode is not None else get_llm_provider_mode(default="auto")
    )
    resolved_mode = str(resolved_mode or "auto").strip().lower() or "auto"

    resolved_model = model or get_llm_model(DEFAULT_MODEL)
    resolved_ollama_model = ollama_model or get_ollama_model(DEFAULT_OLLAMA_MODEL)
    env_ollama_fast = (os.getenv("OLLAMA_MODEL_FAST") or os.getenv("OLLAMA_FAST_MODEL") or "").strip()
    env_ollama_reasoning = (
        os.getenv("OLLAMA_MODEL_REASONING") or os.getenv("OLLAMA_REASONING_MODEL") or ""
    ).strip()

    default_key = (
        get_omnirouter_api_key(DEFAULT_OMNIROUTER_API_KEY)
        if resolved_mode in ("omnirouter", "openrouter")
        else get_llm_api_key(DEFAULT_OMNIROUTER_API_KEY)
    )
    raw_key_str = api_key or default_key
    split_keys = _dedup_list(str(raw_key_str).split(","))
    primary_key = split_keys[0] if split_keys else str(raw_key_str)
    env_pool = list(api_key_pool) if api_key_pool is not None else get_llm_api_key_pool()
    resolved_pool = _dedup_list((split_keys if len(split_keys) > 1 else []) + env_pool)
    resolved_fallbacks = _dedup_list(
        list(fallback_models) if fallback_models is not None else get_llm_fallback_models()
    )
    sec_cfg = get_llm_secondary_config()

    return LLMClientConfig(
        provider_mode=resolved_mode,
        api_key=primary_key,
        endpoint=endpoint or get_llm_endpoint(provider_mode=resolved_mode),
        model=resolved_model,
        fast_model=fast_model or get_llm_model_fast(resolved_model),
        reasoning_model=reasoning_model or get_llm_model_reasoning(resolved_model),
        ollama_url=ollama_url or get_ollama_url(DEFAULT_OLLAMA_URL),
        ollama_model=resolved_ollama_model,
        ollama_fast_model=ollama_fast_model or env_ollama_fast or resolved_ollama_model,
        ollama_reasoning_model=ollama_reasoning_model or env_ollama_reasoning or resolved_ollama_model,
        default_temperature=0.2 if default_temperature is None else float(default_temperature),
        default_max_tokens=1500 if default_max_tokens is None else int(default_max_tokens),
        timeout=float(timeout) if timeout is not None else get_llm_timeout(15.0),
        enable_fallback=bool(enable_fallback),
        max_retries=int(max_retries) if max_retries is not None else get_llm_max_retries(),
        retry_base_delay=float(retry_base_delay),
        circuit_breaker_ttl=float(circuit_breaker_ttl),
        fallback_models=resolved_fallbacks,
        api_key_pool=resolved_pool,
        secondary_provider_mode=(
            str(secondary_provider_mode).strip().lower()
            if secondary_provider_mode is not None
            else sec_cfg.get("provider_mode", "")
        ),
        secondary_endpoint=(
            str(secondary_endpoint).strip()
            if secondary_endpoint is not None
            else sec_cfg.get("endpoint", "")
        ),
        secondary_api_key=(
            str(secondary_api_key).strip()
            if secondary_api_key is not None
            else sec_cfg.get("api_key", "")
        ),
        secondary_model=(
            str(secondary_model).strip()
            if secondary_model is not None
            else sec_cfg.get("model", "")
        ),
    )


def is_dummy_api_key(api_key: Optional[str]) -> bool:
    """Kiểm tra khóa API hiện tại có phải giá trị placeholder/dummy hay không."""
    key_val = (api_key or "").strip()
    return (
        not key_val
        or key_val == _CFG_DEFAULT_OMNIROUTER_API_KEY
        or "dummy" in key_val.lower()
        or key_val.lower() in {"changeme", "your-api-key", "none"}
    )


def resolve_model_for_provider(
    *,
    provider: Optional[str] = None,
    provider_mode: str = "omnirouter",
    model: str = DEFAULT_MODEL,
    fast_model: Optional[str] = None,
    reasoning_model: Optional[str] = None,
    ollama_model: str = DEFAULT_OLLAMA_MODEL,
    ollama_fast_model: Optional[str] = None,
    ollama_reasoning_model: Optional[str] = None,
    model_tier: str = "default",
    model_override: Optional[str] = None,
) -> str:
    """Chọn tên model phù hợp với provider và tầng suy luận (fast / reasoning / default)."""
    if model_override:
        return model_override
    prov = (provider or provider_mode or "omnirouter").strip().lower()
    tier = (model_tier or "default").strip().lower()
    if prov == "ollama":
        if tier == "fast":
            return ollama_fast_model or ollama_model
        if tier == "reasoning":
            return ollama_reasoning_model or ollama_model
        return ollama_model
    if prov == "deterministic":
        return "Deterministic-CoT"
    if tier == "fast":
        return fast_model or model
    if tier == "reasoning":
        return reasoning_model or model
    return model


def derive_models_url(endpoint: str) -> str:
    """Suy dẫn endpoint GET /models từ URL chat/completions chuẩn OpenAI."""
    raw = (endpoint or DEFAULT_OMNIROUTER_ENDPOINT).strip()
    if "/chat/completions" in raw:
        return raw.replace("/chat/completions", "/models")
    parsed = urlparse(raw)
    if parsed.scheme and parsed.netloc:
        return urlunparse((parsed.scheme, parsed.netloc, "/v1/models", "", "", ""))
    return raw.rstrip("/") + "/models"


def derive_ollama_tags_url(ollama_url: str) -> str:
    """Suy dẫn endpoint GET /api/tags từ URL Local Ollama."""
    raw = (ollama_url or DEFAULT_OLLAMA_URL).strip()
    if "/api/chat" in raw:
        return raw.replace("/api/chat", "/api/tags")
    if "/api/generate" in raw:
        return raw.replace("/api/generate", "/api/tags")
    parsed = urlparse(raw)
    if parsed.scheme and parsed.netloc:
        return urlunparse((parsed.scheme, parsed.netloc, "/api/tags", "", "", ""))
    return raw.rstrip("/") + "/api/tags"



def apply_config_update(
    target: Any,
    *,
    endpoint: Optional[str] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    provider_mode: Optional[str] = None,
    fast_model: Optional[str] = None,
    reasoning_model: Optional[str] = None,
    ollama_url: Optional[str] = None,
    ollama_model: Optional[str] = None,
    ollama_fast_model: Optional[str] = None,
    ollama_reasoning_model: Optional[str] = None,
    default_temperature: Optional[float] = None,
    default_max_tokens: Optional[int] = None,
    timeout: Optional[float] = None,
    enable_fallback: Optional[bool] = None,
    max_retries: Optional[int] = None,
    retry_base_delay: Optional[float] = None,
    fallback_models: Optional[List[str]] = None,
    api_key_pool: Optional[List[str]] = None,
    secondary_provider_mode: Optional[str] = None,
    secondary_endpoint: Optional[str] = None,
    secondary_api_key: Optional[str] = None,
    secondary_model: Optional[str] = None,
) -> Any:
    """Cập nhật nóng cấu hình Gateway/Model trên provider và reset trạng thái cache/circuit."""
    with target._lock:
        old_model = target.model
        old_ollama_model = target.ollama_model

        if provider_mode is not None and str(provider_mode).strip():
            new_mode = str(provider_mode).strip().lower()
            target.provider_mode = new_mode
            if endpoint is None:
                default_endpoints = {
                    DEFAULT_OMNIROUTER_ENDPOINT,
                    DEFAULT_OPENROUTER_ENDPOINT,
                    DEFAULT_GEMINI_ENDPOINT,
                }
                if new_mode == "openrouter" and target.endpoint in default_endpoints:
                    target.endpoint = DEFAULT_OPENROUTER_ENDPOINT
                elif new_mode == "gemini" and target.endpoint in default_endpoints:
                    target.endpoint = DEFAULT_GEMINI_ENDPOINT
                elif new_mode in ("omnirouter", "auto") and target.endpoint in default_endpoints:
                    target.endpoint = DEFAULT_OMNIROUTER_ENDPOINT

        for attr, val in (
            ("endpoint", endpoint),
            ("api_key", api_key),
            ("fast_model", fast_model),
            ("reasoning_model", reasoning_model),
            ("ollama_url", ollama_url),
            ("ollama_fast_model", ollama_fast_model),
            ("ollama_reasoning_model", ollama_reasoning_model),
        ):
            if val is not None and str(val).strip():
                setattr(target, attr, str(val).strip())

        if model is not None and str(model).strip():
            target.model = str(model).strip()
            if fast_model is None and target.fast_model == old_model:
                target.fast_model = target.model
            if reasoning_model is None and target.reasoning_model == old_model:
                target.reasoning_model = target.model
        if ollama_model is not None and str(ollama_model).strip():
            target.ollama_model = str(ollama_model).strip()
            if ollama_fast_model is None and target.ollama_fast_model == old_ollama_model:
                target.ollama_fast_model = target.ollama_model
            if ollama_reasoning_model is None and target.ollama_reasoning_model == old_ollama_model:
                target.ollama_reasoning_model = target.ollama_model

        if default_temperature is not None:
            target.default_temperature = float(default_temperature)
        if default_max_tokens is not None:
            target.default_max_tokens = int(default_max_tokens)
        if timeout is not None:
            target.timeout = float(timeout)
        if enable_fallback is not None:
            target.enable_fallback = bool(enable_fallback)
        if max_retries is not None:
            target.max_retries = max(0, int(max_retries))
        if retry_base_delay is not None:
            target.retry_base_delay = max(0.0, float(retry_base_delay))
        if fallback_models is not None:
            target.fallback_models = _dedup_list(list(fallback_models))
        if api_key_pool is not None:
            target.api_key_pool = _dedup_list(list(api_key_pool))
        for sec_attr, sec_val in (
            ("secondary_provider_mode", secondary_provider_mode),
            ("secondary_endpoint", secondary_endpoint),
            ("secondary_api_key", secondary_api_key),
            ("secondary_model", secondary_model),
        ):
            if sec_val is not None:
                setattr(target, sec_attr, str(sec_val).strip())

        target.last_used_provider = None
        target.last_error = None
        target._last_health_status = None
        target._last_health_checked_at = 0.0
        target._reset_circuit_breaker()
    return target


def resolve_default_field_value(
    field_info: Any,
    field_name: str,
    incident_state: Optional[Any] = None,
) -> Any:
    """Sinh giá trị mặc định hợp lệ theo annotation của trường schema Pydantic."""
    ann = field_info.annotation
    if incident_state and hasattr(incident_state, field_name):
        val = getattr(incident_state, field_name)
        if val is not None:
            return val

    origin = getattr(ann, "__origin__", None)
    args = getattr(ann, "__args__", ())

    if origin is Union:
        if type(None) in args:
            return None
        non_none = [a for a in args if a is not type(None)]
        if non_none:
            ann = non_none[0]
            origin = getattr(ann, "__origin__", None)
            args = getattr(ann, "__args__", ())

    if origin in (list, List) or ann in (list, List):
        return []
    if origin in (dict, Dict) or ann in (dict, Dict):
        return {}
    if ann is str:
        if "id" in field_name.lower():
            return getattr(incident_state, "incident_id", "DEFAULT-ID") if incident_state else "DEFAULT-ID"
        return f"default_{field_name}"
    if ann is int:
        return 1
    if ann is float:
        return 0.5
    if ann is bool:
        return True
    if isinstance(ann, type) and issubclass(ann, Enum):
        members = list(ann)
        return members[0] if members else "DEFAULT"
    if isinstance(ann, type) and issubclass(ann, BaseModel):
        return create_default_pydantic_instance(ann, incident_state)
    return None


def create_default_pydantic_instance(
    model_cls: Type[BaseModel],
    incident_state: Optional[Any] = None,
) -> Any:
    """Khởi tạo đối tượng Pydantic fallback không bao giờ văng ValidationError."""
    try:
        return model_cls()
    except Exception:
        pass

    dummy_data: Dict[str, Any] = {}
    if hasattr(model_cls, "model_fields"):
        for field_name, field_info in model_cls.model_fields.items():
            if field_info.is_required():
                dummy_data[field_name] = resolve_default_field_value(
                    field_info, field_name, incident_state
                )
    try:
        return model_cls(**dummy_data)
    except Exception:
        if hasattr(model_cls, "model_construct"):
            return model_cls.model_construct(**dummy_data)
        return dummy_data


def build_default_structured_output(
    schema_class: Any,
    incident_state: Optional[Any] = None,
) -> Any:
    """Sinh đối tượng fallback hợp lệ theo schema SOC hoặc BaseModel tổng quát."""
    if (
        schema_class is dict
        or schema_class == Dict[str, Any]
        or (isinstance(schema_class, type) and issubclass(schema_class, dict))
    ):
        inc_id = getattr(incident_state, "incident_id", "INC-LOCAL") if incident_state else "INC-LOCAL"
        status = getattr(incident_state, "status", None)
        status_val = status.value if hasattr(status, "value") else str(status or "NEW")
        triage = getattr(incident_state, "triage_result", None)
        sev = getattr(triage, "severity", None)
        sev_val = sev.value if hasattr(sev, "value") else str(sev or "MEDIUM")
        return {
            "incident_id": inc_id,
            "status": status_val,
            "severity": sev_val,
            "is_incident": True,
            "mode": "deterministic_fallback",
            "summary": "Deterministic fallback structured output",
            "attack_type": (
                getattr(incident_state, "attack_type", "Chưa phân loại")
                if incident_state
                else "Chưa phân loại"
            ),
        }

    name = getattr(schema_class, "__name__", "")
    if name == "TriageOutput":
        if incident_state and getattr(incident_state, "triage_result", None):
            return incident_state.triage_result
        try:
            from src.lib.schemas import AttackCategory, SeverityLevel, TriageOutput

            sev = getattr(incident_state, "severity", None) or SeverityLevel.MEDIUM
            att_cat = getattr(incident_state, "attack_category", None)
            if not isinstance(att_cat, AttackCategory):
                att_cat = AttackCategory.UNKNOWN
            return TriageOutput(
                is_incident=True,
                confidence_score=0.85,
                severity=sev,
                summary=f"Phân loại tự động từ Deterministic CoT Fallback cho sự cố {getattr(incident_state, 'incident_id', 'INC-LOCAL')}.",
                rule_or_model="Deterministic-CoT-Fallback",
                attack_category=att_cat,
                attack_type=getattr(incident_state, "attack_type", "Phát hiện bất thường SOC"),
                primary_mitre_tactics=[],
            )
        except Exception as exc:
            logger.debug(f"Direct TriageOutput fallback construction failed: {exc}")

    elif name == "RootCauseAnalysis":
        if incident_state and getattr(incident_state, "rca_result", None):
            return incident_state.rca_result
        try:
            from src.lib.schemas import RootCauseAnalysis

            return RootCauseAnalysis(
                initial_access_vector="Deterministic Rule Correlation",
                attack_timeline=["Tiếp nhận cảnh báo", "Kích hoạt phân tích dự phòng"],
                process_tree=[],
                high_fidelity_tree=[],
                mitre_tactics=[],
                root_cause_summary=f"Phân tích nguyên nhân gốc rễ dự phòng tự động cho sự cố {getattr(incident_state, 'incident_id', 'INC-LOCAL')}.",
                confirmed_attack_type=getattr(incident_state, "attack_type", None),
            )
        except Exception as exc:
            logger.debug(f"Direct RootCauseAnalysis fallback construction failed: {exc}")

    elif name == "ThreatIntelEnrichment":
        if incident_state and getattr(incident_state, "threat_intel", None):
            return incident_state.threat_intel
        try:
            from src.lib.schemas import ThreatIntelEnrichment

            return ThreatIntelEnrichment(
                extracted_iocs=[],
                related_threat_actors=[],
                mitre_techniques=[],
                enrichment_summary="Thông tin CTI dự phòng tự động từ bộ quy tắc cục bộ.",
            )
        except Exception as exc:
            logger.debug(f"Direct ThreatIntelEnrichment fallback construction failed: {exc}")

    elif name == "IncidentReport":
        if incident_state and getattr(incident_state, "final_report", None):
            return incident_state.final_report
        try:
            from src.lib.schemas import IncidentReport

            inc_id = getattr(incident_state, "incident_id", "INC-LOCAL") if incident_state else "INC-LOCAL"
            return IncidentReport(
                report_id=f"REP-{inc_id}",
                incident_title=f"Báo cáo điều tra sự cố {inc_id}",
                executive_summary=f"Báo cáo tóm lược điều hành cho sự cố {inc_id} được tổng hợp bởi Fallback Engine.",
                detailed_findings="Không có kết nối LLM ngoại vi. Toàn bộ phát hiện dựa trên quy tắc suy luận nội bộ.",
                mitre_attack_matrix_mapping=[],
                ioc_table=[],
                action_plan=getattr(incident_state, "recommended_actions", []) if incident_state else [],
            )
        except Exception as exc:
            logger.debug(f"Direct IncidentReport fallback construction failed: {exc}")

    elif name == "RecommendedAction":
        try:
            from src.lib.schemas import ActionType, RecommendedAction

            return RecommendedAction(
                action_type=ActionType.ISOLATE_HOST,
                target=getattr(incident_state, "incident_id", "HOST-01") if incident_state else "HOST-01",
                description="Hành động ngăn chặn mặc định từ Fallback Engine.",
                priority=1,
                require_human_approval=True,
            )
        except Exception as exc:
            logger.debug(f"Direct RecommendedAction fallback construction failed: {exc}")

    if isinstance(schema_class, type) and issubclass(schema_class, BaseModel):
        return create_default_pydantic_instance(schema_class, incident_state)

    if callable(schema_class):
        try:
            return schema_class()
        except Exception:
            pass
    return {}