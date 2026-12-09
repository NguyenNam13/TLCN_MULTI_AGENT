# -*- coding: utf-8 -*-
"""Xử lý Structured Output (Pydantic v2), Self-Correction JSON, trích xuất JSON và gọi LLM an toàn."""

import inspect
import json
import logging
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .config_and_models import (
    DEFAULT_STRUCTURED_SYSTEM_PROMPT,
    build_default_structured_output,
    create_default_pydantic_instance,
    resolve_default_field_value,
)

logger = logging.getLogger("HybridLLMProvider")


def supported_kwargs(func: Any, candidates: dict) -> dict:
    """Lọc các keyword arguments mà func thực sự hỗ trợ theo inspect.signature."""
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return {}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(candidates)
    return {k: v for k, v in candidates.items() if k in params}


def _slice_outer_json(text: str) -> str:
    """Cắt chuỗi con từ dấu {/[ đầu tiên tới dấu }/] cuối cùng, ưu tiên JSON Object."""
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        return text[first_brace : last_brace + 1]

    first_bracket = text.find("[")
    last_bracket = text.rfind("]")
    if first_bracket != -1 and last_bracket > first_bracket:
        return text[first_bracket : last_bracket + 1]

    return text


def extract_json_str(text: str) -> str:
    """Trích xuất chuỗi JSON thuần từ phản hồi LLM, loại bỏ markdown fence và chữ dẫn."""
    if not text:
        return ""
    stripped = text.strip()

    # 1) Ưu tiên nội dung bên trong block markdown ```json ... ```.
    if "```" in stripped:
        fenced_blocks: List[str] = []
        for match in re.finditer(r"```(?:json)?\s*([\s\S]*?)\s*```", stripped, re.IGNORECASE):
            block = match.group(1).strip()
            if block:
                fenced_blocks.append(block)
        # Ưu tiên block có chứa cấu trúc JSON object/array.
        for block in fenced_blocks:
            if "{" in block or "[" in block:
                return _slice_outer_json(block)
        if fenced_blocks:
            return fenced_blocks[0]

    # 2) Bỏ text thừa trước/sau dấu { và } (hoặc [ và ]) đầu/cuối cùng.
    return _slice_outer_json(stripped)


def _format_raw_for_log(raw_text: Any, limit: int = 2000) -> str:
    """Rút gọn raw response để ghi log đầy đủ mà không làm tràn output."""
    text = str(raw_text or "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [đã cắt, tổng {len(text)} ký tự]"


def _is_empty_list_response(raw_text: Any) -> bool:
    """Nhận diện phản hồi LLM là list rỗng [] (degenerate, không thể tự sửa thành object)."""
    if isinstance(raw_text, (list, tuple)):
        return len(raw_text) == 0
    text = str(raw_text or "").strip()
    if not text:
        return False
    clean = extract_json_str(text)
    try:
        return json.loads(clean) == []
    except Exception:
        return False


def parse_llm_json_to_model(raw_text: Any, schema_class: Any, incident_state: Any = None) -> Any:
    """Parse chuỗi hoặc dict đầu ra LLM và xác thực theo schema_class (dict/Pydantic)."""
    if isinstance(schema_class, type) and isinstance(raw_text, schema_class):
        return raw_text

    is_dict_schema = (
        schema_class is dict
        or schema_class == Dict[str, Any]
        or (isinstance(schema_class, type) and issubclass(schema_class, dict))
    )
    if isinstance(raw_text, dict):
        if is_dict_schema:
            return raw_text
        if hasattr(schema_class, "model_validate"):
            return schema_class.model_validate(raw_text)
        if callable(schema_class):
            return schema_class(**raw_text)
        return raw_text

    # LLM trả về list rỗng [] trực tiếp → object mặc định hợp lệ thay vì lỗi validation.
    if isinstance(raw_text, (list, tuple)) and not raw_text:
        logger.warning(
            "LLM trả về list rỗng [] cho schema %s; dùng object mặc định hợp lệ.",
            getattr(schema_class, "__name__", str(schema_class)),
        )
        return build_default_structured_output(schema_class, incident_state)

    clean_json = extract_json_str(str(raw_text or ""))
    if not clean_json:
        logger.warning(
            "Không tìm thấy JSON hợp lệ. Raw LLM response: %s",
            _format_raw_for_log(raw_text),
        )
        raise ValueError("Không tìm thấy nội dung JSON hợp lệ trong chuỗi phản hồi.")

    try:
        parsed = json.loads(clean_json)
    except json.JSONDecodeError as exc:
        logger.warning(
            "JSON decode thất bại. Raw LLM response: %s | Lỗi: %s",
            _format_raw_for_log(raw_text),
            exc,
        )
        raise

    # json.loads() ra list rỗng [] → fallback object mặc định hợp lệ của schema.
    if isinstance(parsed, list) and not parsed:
        logger.warning(
            "json.loads() ra list rỗng [] cho schema %s; dùng object mặc định hợp lệ.",
            getattr(schema_class, "__name__", str(schema_class)),
        )
        return build_default_structured_output(schema_class, incident_state)

    if is_dict_schema:
        return parsed
    if hasattr(schema_class, "model_validate"):
        return schema_class.model_validate(parsed)
    if hasattr(schema_class, "model_validate_json"):
        return schema_class.model_validate_json(clean_json)

    if callable(schema_class):
        return schema_class(**parsed) if isinstance(parsed, dict) else schema_class(parsed)
    return parsed


def serialize_structured_obj(obj: Any) -> str:
    """Tuần tự hóa đối tượng structured thành JSON string để ghi nhận telemetry."""
    if obj is None:
        return "{}"
    if hasattr(obj, "model_dump_json") and callable(obj.model_dump_json):
        try:
            return obj.model_dump_json()
        except Exception:
            pass
    try:
        return json.dumps(obj, default=str, ensure_ascii=False)
    except Exception:
        return str(obj)


def is_live_llm_provider(llm_provider: Any) -> bool:
    """Kiểm tra provider có cấu hình chế độ kết nối LLM thật (không phải deterministic)."""
    if llm_provider is None:
        return False
    mode = str(getattr(llm_provider, "provider_mode", "") or "").strip().lower()
    if mode == "deterministic":
        return False
    last_prov = getattr(llm_provider, "last_used_provider", None)
    if last_prov in ("deterministic", "none"):
        return False
    return True


def resolve_llm_provider(
    llm_provider: Any = None,
    default_factory: Optional[Callable[[], Any]] = None,
) -> Optional[Any]:
    """Trả về llm_provider hiện có hoặc khởi tạo an toàn qua factory khi chưa có."""
    if llm_provider is not None:
        return llm_provider
    if callable(default_factory):
        try:
            return default_factory()
        except Exception:
            return None
    return None


def extract_call_telemetry(
    llm_provider: Any,
    info: Optional[str] = None,
) -> Dict[str, Any]:
    """Trích xuất thống nhất metadata telemetry sau khi gọi invoke_structured_llm."""
    last_tel = getattr(llm_provider, "last_telemetry", None) if llm_provider is not None else None
    last_used = getattr(llm_provider, "last_used_provider", None) if llm_provider is not None else None
    provider_used = (
        last_used
        or (getattr(last_tel, "provider_used", None) if last_tel is not None else None)
        or "llm"
    )
    tokens_used = int(getattr(last_tel, "total_tokens", 0) or 0) if last_tel is not None else 0
    prompt_tokens = int(getattr(last_tel, "prompt_tokens", 0) or 0) if last_tel is not None else 0
    completion_tokens = int(getattr(last_tel, "completion_tokens", 0) or 0) if last_tel is not None else 0
    latency_ms = float(getattr(last_tel, "latency_ms", 0.0) or 0.0) if last_tel is not None else 0.0
    model = str(getattr(last_tel, "model", "") or "") if last_tel is not None else ""
    fallback_reason = (
        info
        or (getattr(last_tel, "fallback_reason", None) if last_tel is not None else None)
        or f"provider_{last_used or 'deterministic'}"
    )
    return {
        "last_telemetry": last_tel,
        "provider_used": str(provider_used),
        "tokens_used": tokens_used,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "latency_ms": latency_ms,
        "model": model,
        "fallback_reason": str(fallback_reason),
    }


def invoke_structured_llm(
    llm_provider: Any,
    prompt: str,
    schema_class: Any,
    system_prompt: Optional[str] = None,
    incident_state: Optional[Any] = None,
    *,
    model_tier: str = "default",
    temperature: float = 0.1,
    max_tokens: int = 1500,
    timeout: Optional[float] = None,
    agent_name: Optional[str] = None,
) -> Tuple[Optional[Any], bool, Optional[str]]:
    """Gọi LLM structured output an toàn cho cả 6 Agent và mock tests, không bao giờ raise."""
    if llm_provider is None:
        return None, False, "no_llm_provider"

    try:
        structured_fn = getattr(llm_provider, "generate_structured_output", None)
        if callable(structured_fn):
            kwargs = supported_kwargs(
                structured_fn,
                {
                    "system_prompt": system_prompt,
                    "incident_state": incident_state,
                    "model_tier": model_tier,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                    "timeout": timeout,
                    "agent_name": agent_name,
                },
            )
            obj = structured_fn(prompt, schema_class, **kwargs)
            used_real_llm = getattr(llm_provider, "last_used_provider", None) not in (
                None,
                "deterministic",
                "none",
            )
            return obj, used_real_llm, None

        response_fn = getattr(llm_provider, "generate_response", None)
        if callable(response_fn):
            kwargs = supported_kwargs(response_fn, {"system_prompt": system_prompt})
            raw_text = response_fn(prompt, **kwargs)
            return None, True, raw_text if isinstance(raw_text, str) else str(raw_text)

        return None, False, "unsupported_llm_provider"
    except Exception as exc:  # noqa: BLE001 - tuyệt đối không để lỗi LLM làm sập Agent
        return None, False, f"error:{type(exc).__name__}"


def _run_structured_with_provider(
    provider: Any,
    prompt: str,
    schema_class: Any,
    system_prompt: Optional[str] = None,
    incident_state: Optional[Any] = None,
    *,
    messages: Optional[List[Dict[str, Any]]] = None,
    model_tier: str = "default",
    model_override: Optional[str] = None,
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = None,
    agent_name: Optional[str] = None,
) -> Any:
    """Thực thi JSON Mode + Self-Correction và ghi đúng 1 bản ghi telemetry hợp nhất."""
    if provider is None:
        return build_default_structured_output(schema_class, incident_state)

    t_start = time.perf_counter()
    schema_name = getattr(schema_class, "__name__", str(schema_class))
    provider_mode = getattr(provider, "provider_mode", "auto")
    enable_fallback = bool(getattr(provider, "enable_fallback", True))
    usage_acc: Dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    def _record_struct_telemetry(
        *,
        provider_used: str,
        model: str,
        attempts: int,
        schema_valid: bool,
        fb_reason: Optional[str],
        prompt_text: str,
        completion_text: str,
        recorded_usage: Optional[Dict[str, int]] = None,
    ) -> None:
        recorder = getattr(provider, "_record_telemetry", None)
        if callable(recorder):
            recorder(
                provider_used=provider_used,
                model=model,
                latency_ms=(time.perf_counter() - t_start) * 1000.0,
                prompt_text=prompt_text,
                completion_text=completion_text,
                usage=recorded_usage,
                model_tier=model_tier,
                agent_name=agent_name,
                structured_attempts=attempts,
                schema_valid=schema_valid,
                schema_name=schema_name,
                success=True,
                fallback_reason=fb_reason,
                incident_state=incident_state,
            )

    def _det_fallback(
        *,
        attempts: int,
        schema_valid: bool,
        fb_reason: str,
        prompt_text: str,
        completion_text: Optional[str] = None,
        with_usage: bool = False,
        force_provider: bool = False,
    ) -> Any:
        if force_provider:
            if hasattr(provider, "_set_last_used_provider"):
                provider._set_last_used_provider("deterministic")
            else:
                provider.last_used_provider = "deterministic"
        out = build_default_structured_output(schema_class, incident_state)
        _record_struct_telemetry(
            provider_used="deterministic",
            model="Deterministic-CoT",
            attempts=attempts,
            schema_valid=schema_valid,
            fb_reason=fb_reason,
            prompt_text=prompt_text,
            completion_text=completion_text if completion_text is not None else serialize_structured_obj(out),
            recorded_usage=usage_acc if with_usage else None,
        )
        return out

    def _accumulate_usage() -> None:
        pop_fn = getattr(provider, "_pop_thread_usage", None)
        u = pop_fn() if callable(pop_fn) else {}
        for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
            usage_acc[k] += int(u.get(k) or 0)

    if provider_mode == "deterministic":
        return _det_fallback(
            attempts=1,
            schema_valid=True,
            fb_reason="provider_mode=deterministic",
            prompt_text=prompt,
            force_provider=True,
        )

    sys_prompt = system_prompt or DEFAULT_STRUCTURED_SYSTEM_PROMPT
    schema_json_str = ""
    if hasattr(schema_class, "model_json_schema"):
        try:
            schema_json_str = json.dumps(schema_class.model_json_schema(), ensure_ascii=False, indent=2)
        except Exception as exc:
            logger.debug(f"Could not dump model_json_schema: {exc}")

    prompt_with_schema = (
        f"{prompt}\n\n[YÊU CẦU ĐỊNH DẠNG JSON SCHEMA]:\n"
        f"Phản hồi PHẢI tuân thủ 100% theo JSON Schema sau:\n{schema_json_str}"
        if schema_json_str
        else prompt
    )

    def _call_json_llm(call_prompt: str) -> Union[str, Any]:
        # JSON Mode đồng bộ cho mọi Agent: ép provider trả JSON Object + temperature=0
        # (tương đương `.with_structured_output(Schema)` đối với provider custom này).
        return provider.generate_response(
            prompt=call_prompt,
            system_prompt=sys_prompt,
            stream=False,
            incident_state=incident_state,
            response_format={"type": "json_object"},
            messages=messages,
            temperature=0.0,
            max_tokens=max_tokens,
            timeout=timeout,
            model_tier=model_tier,
            model_override=model_override,
            agent_name=agent_name,
            _record_telemetry=False,
        )

    raw_text: Optional[str] = None
    try:
        raw_res = _call_json_llm(prompt_with_schema)
        _accumulate_usage()
        if getattr(provider, "last_used_provider", None) == "deterministic":
            return _det_fallback(
                attempts=1,
                schema_valid=True,
                fb_reason=getattr(provider, "last_error", None) or "fallback_to_deterministic",
                prompt_text=prompt_with_schema,
            )
        raw_text = raw_res if isinstance(raw_res, str) else "".join(list(raw_res))
    except Exception as llm_err:
        logger.warning(f"LLM call failed during generate_structured_output: {llm_err}")
        if enable_fallback:
            return _det_fallback(
                attempts=1,
                schema_valid=False,
                fb_reason=str(llm_err),
                prompt_text=prompt_with_schema,
                force_provider=True,
            )
        raise

    used_prov = getattr(provider, "last_used_provider", None) or "omnirouter"
    used_mdl = provider.resolve_model(used_prov, model_tier=model_tier, model_override=model_override)

    # LLM trả về list rỗng [] → degenerate, fallback object mặc định ngay thay vì lỗi validation.
    if _is_empty_list_response(raw_text):
        logger.warning(
            "LLM trả về list rỗng [] cho schema %s; dùng deterministic fallback.", schema_name
        )
        if not enable_fallback:
            raise ValueError(f"LLM returned empty JSON list [] for schema {schema_name}")
        return _det_fallback(
            attempts=1,
            schema_valid=False,
            fb_reason="llm_returned_empty_list",
            prompt_text=prompt_with_schema,
            completion_text=raw_text or "",
            with_usage=True,
            force_provider=True,
        )

    # LLM trả về nội dung rỗng/trắng → không có JSON để parse, bỏ qua Self-Correction vô ích.
    if isinstance(raw_text, str) and not raw_text.strip():
        logger.warning(
            "LLM trả về nội dung rỗng cho schema %s; bỏ qua Self-Correction, dùng deterministic fallback.",
            schema_name,
        )
        if not enable_fallback:
            raise ValueError(f"LLM returned empty content for schema {schema_name}")
        return _det_fallback(
            attempts=1,
            schema_valid=False,
            fb_reason="llm_returned_empty_content",
            prompt_text=prompt_with_schema,
            completion_text=raw_text or "",
            with_usage=True,
            force_provider=True,
        )

    try:
        parsed = parse_llm_json_to_model(raw_text, schema_class, incident_state=incident_state)
        _record_struct_telemetry(
            provider_used=used_prov,
            model=used_mdl,
            attempts=1,
            schema_valid=True,
            fb_reason=getattr(provider, "last_error", None) if used_prov == "ollama" else None,
            prompt_text=prompt_with_schema,
            completion_text=raw_text or "",
            recorded_usage=usage_acc,
        )
        return parsed
    except Exception as val_err:
        first_err = val_err
        logger.warning(
            "JSON validation failed for schema %s: %s. Raw LLM response: %s. "
            "Initiating Self-Correction loop...",
            schema_name,
            val_err,
            _format_raw_for_log(raw_text),
        )

    correction_prompt = (
        f"Phản hồi JSON trước đó của bạn KHÔNG hợp lệ hoặc không khớp JSON Schema yêu cầu.\n"
        f"Chi tiết lỗi phát sinh: {first_err}\n\n"
        f"=== NỘI DUNG THÔ BỊ LỖI (raw_content) ===\n"
        f"```\n{raw_text}\n```\n\n"
        f"=== JSON SCHEMA YÊU CẦU ===\n"
        f"{schema_json_str if schema_json_str else str(schema_class)}\n\n"
        f"=== YÊU CẦU NGHIỆP VỤ BAN ĐẦU ===\n"
        f"{prompt}\n\n"
        f"QUAN TRỌNG: Chỉ xuất DUY NHẤT một JSON Object thô hợp lệ, không dùng markdown fence "
        f"```json ... ```, không lời dẫn trước/sau, không bình luận, và KHÔNG trả list rỗng []."
    )

    corrected_text: Optional[str] = None
    try:
        corrected_res = _call_json_llm(correction_prompt)
        _accumulate_usage()
        if getattr(provider, "last_used_provider", None) == "deterministic":
            return _det_fallback(
                attempts=2,
                schema_valid=False,
                fb_reason=getattr(provider, "last_error", None) or str(first_err),
                prompt_text=prompt_with_schema,
                completion_text=raw_text or None,
                with_usage=True,
            )

        corrected_text = corrected_res if isinstance(corrected_res, str) else "".join(list(corrected_res))
        parsed = parse_llm_json_to_model(corrected_text, schema_class, incident_state=incident_state)
        used_prov2 = getattr(provider, "last_used_provider", None) or used_prov
        used_mdl2 = provider.resolve_model(used_prov2, model_tier=model_tier, model_override=model_override)
        _record_struct_telemetry(
            provider_used=used_prov2,
            model=used_mdl2,
            attempts=2,
            schema_valid=True,
            fb_reason=getattr(provider, "last_error", None) if used_prov2 == "ollama" else None,
            prompt_text=prompt_with_schema + "\n" + correction_prompt,
            completion_text=(raw_text or "") + "\n" + corrected_text,
            recorded_usage=usage_acc,
        )
        return parsed
    except Exception as corr_err:
        logger.warning(
            "Self-correction failed for %s: %s. Raw corrected response: %s",
            schema_name,
            corr_err,
            _format_raw_for_log(corrected_text),
        )
        if enable_fallback:
            logger.info("Falling back to deterministic structured output generator...")
            return _det_fallback(
                attempts=2,
                schema_valid=False,
                fb_reason=f"self_correction_failed: {corr_err}",
                prompt_text=prompt_with_schema,
                completion_text=raw_text or None,
                with_usage=True,
                force_provider=True,
            )
        raise


def generate_structured_output(
    prompt_or_provider: Any,
    schema_or_prompt: Any,
    system_or_schema: Any = None,
    incident_state: Optional[Any] = None,
    *,
    provider: Optional[Any] = None,
    messages: Optional[List[Dict[str, Any]]] = None,
    model_tier: str = "default",
    model_override: Optional[str] = None,
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = None,
    agent_name: Optional[str] = None,
) -> Any:
    """Điều phối tạo Structured Output hỗ trợ cả gọi trực tiếp (prompt, schema) hoặc kèm provider."""
    if not isinstance(prompt_or_provider, str) and hasattr(prompt_or_provider, "generate_response"):
        target_provider = prompt_or_provider
        actual_prompt = str(schema_or_prompt)
        actual_schema = system_or_schema
        actual_system = None
    else:
        target_provider = provider
        actual_prompt = str(prompt_or_provider)
        actual_schema = schema_or_prompt
        actual_system = system_or_schema if isinstance(system_or_schema, str) or system_or_schema is None else None

    return _run_structured_with_provider(
        provider=target_provider,
        prompt=actual_prompt,
        schema_class=actual_schema,
        system_prompt=actual_system,
        incident_state=incident_state,
        messages=messages,
        model_tier=model_tier,
        model_override=model_override,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout=timeout,
        agent_name=agent_name,
    )
