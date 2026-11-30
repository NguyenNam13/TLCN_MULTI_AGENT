# -*- coding: utf-8 -*-
"""Facade HybridLLMProvider điều phối Multi-Provider Failover, Circuit Breaker và Telemetry."""

import json
import logging
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

import requests

from src.lib.llm_client import (
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_OMNIROUTER_API_KEY,
    DEFAULT_OMNIROUTER_ENDPOINT,
    DEFAULT_OPENROUTER_ENDPOINT,
    DEFAULT_SOC_SYSTEM_PROMPT,
    apply_config_update,
    build_initial_llm_config,
    derive_models_url,
    derive_ollama_tags_url,
    generate_structured_output as _client_generate_structured_output,
    is_dummy_api_key,
    resolve_model_for_provider,
)
from src.lib.schemas import LLMCallTelemetry, LLMCompletionResult, LLMHealthStatus

from .provider_adapters import _HybridProviderTransportMixin
from .resilience_and_health import (
    QuotaExhaustedError,
    clear_key_model_cooldowns,
    evaluate_health_status,
    is_circuit_open,
    is_connection_error,
    is_key_model_on_cooldown,
    is_rate_limit_or_overload_error,
    mark_key_model_cooldown,
    probe_ollama,
    probe_omnirouter,
    reset_circuit_breaker,
    trip_circuit_breaker,
)

logger = logging.getLogger("HybridLLMProvider")


class HybridLLMProvider(_HybridProviderTransportMixin):
    """Provider kết nối LLM đa tầng: OmniRouter/OpenRouter -> Local Ollama -> Deterministic CoT."""

    def __init__(
        self,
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
    ):
        cfg = build_initial_llm_config(
            api_key=api_key,
            endpoint=endpoint,
            model=model,
            ollama_url=ollama_url,
            ollama_model=ollama_model,
            provider_mode=provider_mode,
            timeout=timeout,
            enable_fallback=enable_fallback,
            fast_model=fast_model,
            reasoning_model=reasoning_model,
            ollama_fast_model=ollama_fast_model,
            ollama_reasoning_model=ollama_reasoning_model,
            default_temperature=default_temperature,
            default_max_tokens=default_max_tokens,
            max_retries=max_retries,
            retry_base_delay=retry_base_delay,
            circuit_breaker_ttl=circuit_breaker_ttl,
            fallback_models=fallback_models,
            api_key_pool=api_key_pool,
            secondary_provider_mode=secondary_provider_mode,
            secondary_endpoint=secondary_endpoint,
            secondary_api_key=secondary_api_key,
            secondary_model=secondary_model,
        )
        self.provider_mode: str = cfg.provider_mode
        self.api_key: str = cfg.api_key
        self.endpoint: str = cfg.endpoint
        self.model: str = cfg.model
        self.fast_model: str = cfg.fast_model
        self.reasoning_model: str = cfg.reasoning_model
        self.ollama_url: str = cfg.ollama_url
        self.ollama_model: str = cfg.ollama_model
        self.ollama_fast_model: str = cfg.ollama_fast_model
        self.ollama_reasoning_model: str = cfg.ollama_reasoning_model
        self.default_temperature: float = cfg.default_temperature
        self.default_max_tokens: int = cfg.default_max_tokens
        self.timeout: float = cfg.timeout
        self.enable_fallback: bool = cfg.enable_fallback
        self.max_retries: int = cfg.max_retries
        self.retry_base_delay: float = cfg.retry_base_delay
        self.circuit_breaker_ttl: float = cfg.circuit_breaker_ttl
        self.fallback_models: List[str] = list(cfg.fallback_models)
        self.api_key_pool: List[str] = list(cfg.api_key_pool)
        self.secondary_provider_mode: str = cfg.secondary_provider_mode
        self.secondary_endpoint: str = cfg.secondary_endpoint
        self.secondary_api_key: str = cfg.secondary_api_key
        self.secondary_model: str = cfg.secondary_model

        # Chưa thực thi thành công thì last_used_provider giữ None để phản ánh trung thực
        self.last_used_provider: Optional[str] = None
        self.last_error: Optional[str] = None
        self._last_health_status: Optional[LLMHealthStatus] = None
        self._last_health_checked_at: float = 0.0
        self._health_cache_ttl: float = 30.0
        self._circuit_open_until: Dict[str, float] = {}
        self._circuit_open_reason: Dict[str, str] = {}
        self.last_telemetry: Optional[LLMCallTelemetry] = None
        self.telemetry_history: List[LLMCallTelemetry] = []
        self._thread_usage: Dict[int, Dict[str, Any]] = {}
        self._lock = threading.RLock()

    @property
    def last_health(self) -> Optional[LLMHealthStatus]:
        return self._last_health_status

    @property
    def last_call_telemetry(self) -> Optional[LLMCallTelemetry]:
        return self.last_telemetry

    @property
    def provider_type(self) -> str:
        return self.get_active_provider()

    def get_active_provider(self) -> str:
        """Trả về provider đã dùng gần nhất hoặc trạng thái xác thực hiện tại."""
        if self.last_used_provider is not None:
            return self.last_used_provider
        if self._last_health_status is not None:
            return self._last_health_status.active_provider
        return "deterministic" if self.provider_mode == "deterministic" else "none"

    def _is_dummy_key(self) -> bool:
        return is_dummy_api_key(self.api_key)

    def _set_last_used_provider(self, provider_name: Optional[str]) -> None:
        with self._lock:
            self.last_used_provider = provider_name

    def _pop_thread_usage(self) -> Dict[str, Any]:
        with self._lock:
            return self._thread_usage.pop(threading.get_ident(), {})

    def _store_thread_usage(self, usage: Dict[str, Any]) -> None:
        with self._lock:
            self._thread_usage[threading.get_ident()] = usage

    def resolve_model(
        self,
        provider: Optional[str] = None,
        model_tier: str = "default",
        model_override: Optional[str] = None,
        *,
        provider_name: Optional[str] = None,
    ) -> str:
        """Chọn model tương ứng với provider và tầng suy luận (fast / reasoning / default)."""
        return resolve_model_for_provider(
            provider=provider or provider_name,
            provider_mode=self.provider_mode,
            model=self.model,
            fast_model=self.fast_model,
            reasoning_model=self.reasoning_model,
            ollama_model=self.ollama_model,
            ollama_fast_model=self.ollama_fast_model,
            ollama_reasoning_model=self.ollama_reasoning_model,
            model_tier=model_tier,
            model_override=model_override,
        )

    def _reset_circuit_breaker(self, provider_key: Optional[str] = None) -> None:
        reset_circuit_breaker(self._lock, self._circuit_open_until, self._circuit_open_reason, provider_key)
        clear_key_model_cooldowns(provider_key)

    def _is_circuit_open(self, provider_key: str) -> bool:
        return is_circuit_open(
            self._lock, self._circuit_open_until, self._circuit_open_reason, provider_key, self.enable_fallback
        )

    def _trip_circuit_breaker(self, provider_key: str, reason: str = "") -> None:
        trip_circuit_breaker(
            self._lock,
            self._circuit_open_until,
            self._circuit_open_reason,
            provider_key,
            reason,
            enable_fallback=self.enable_fallback,
            ttl=self.circuit_breaker_ttl,
        )

    @staticmethod
    def _is_connection_error(exc: Exception) -> bool:
        return is_connection_error(exc)

    def update_config(
        self,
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
    ) -> "HybridLLMProvider":
        """Cập nhật nóng cấu hình Gateway/Model và reset Circuit Breaker & Health Cache."""
        return apply_config_update(
            self,
            endpoint=endpoint,
            api_key=api_key,
            model=model,
            provider_mode=provider_mode,
            fast_model=fast_model,
            reasoning_model=reasoning_model,
            ollama_url=ollama_url,
            ollama_model=ollama_model,
            ollama_fast_model=ollama_fast_model,
            ollama_reasoning_model=ollama_reasoning_model,
            default_temperature=default_temperature,
            default_max_tokens=default_max_tokens,
            timeout=timeout,
            enable_fallback=enable_fallback,
            max_retries=max_retries,
            retry_base_delay=retry_base_delay,
            fallback_models=fallback_models,
            api_key_pool=api_key_pool,
            secondary_provider_mode=secondary_provider_mode,
            secondary_endpoint=secondary_endpoint,
            secondary_api_key=secondary_api_key,
            secondary_model=secondary_model,
        )

    reconfigure = update_config

    @staticmethod
    def _derive_models_url(endpoint: str) -> str:
        return derive_models_url(endpoint)

    @staticmethod
    def _derive_ollama_tags_url(ollama_url: str) -> str:
        return derive_ollama_tags_url(ollama_url)

    def _probe_omnirouter(self, probe_timeout: float) -> Tuple[bool, Optional[float], Optional[str]]:
        return probe_omnirouter(
            endpoint=self.endpoint,
            api_key=self.api_key,
            model=self.model,
            probe_timeout=probe_timeout,
            on_reset=self._reset_circuit_breaker,
            on_trip=self._trip_circuit_breaker,
        )

    def _probe_ollama(self, probe_timeout: float) -> Tuple[bool, Optional[float], Optional[str]]:
        return probe_ollama(
            ollama_url=self.ollama_url,
            probe_timeout=probe_timeout,
            on_reset=self._reset_circuit_breaker,
            on_trip=self._trip_circuit_breaker,
        )

    def check_health(self, force: bool = False, timeout: float = 1.5) -> LLMHealthStatus:
        """Kiểm tra chủ động trạng thái kết nối thực tế tới OmniRouter/OpenRouter và Ollama."""
        with self._lock:
            now = time.monotonic()
            if (
                not force
                and self._last_health_status is not None
                and (now - self._last_health_checked_at) < self._health_cache_ttl
            ):
                return self._last_health_status

        if force:
            self._reset_circuit_breaker()

        probe_timeout = max(0.3, min(float(timeout), 5.0))
        status = evaluate_health_status(
            mode=self.provider_mode,
            endpoint=self.endpoint,
            model=self.model,
            ollama_url=self.ollama_url,
            ollama_model=self.ollama_model,
            enable_fallback=self.enable_fallback,
            dummy_key=self._is_dummy_key(),
            probe_timeout=probe_timeout,
            probe_omni_fn=self._probe_omnirouter,
            probe_ollama_fn=self._probe_ollama,
        )
        with self._lock:
            self._last_health_status = status
            self._last_health_checked_at = time.monotonic()
            if self.provider_mode != "deterministic":
                self.last_error = status.error
        return status

    def get_connection_status(self, force: bool = False) -> LLMHealthStatus:
        """Lấy trạng thái kết nối hiện có hoặc probe mới khi chưa kiểm tra / force=True."""
        if not force and self._last_health_status is not None:
            return self._last_health_status
        return self.check_health(force=force)

    def ping(self, force: bool = True, timeout: float = 1.5) -> bool:
        """Trả về True nếu có kết nối LLM Gateway hoặc Ollama đang hoạt động."""
        return bool(self.check_health(force=force, timeout=timeout).connected)

    def _build_primary_candidates(self, primary_model: str) -> List[Tuple[str, str]]:
        """Tạo danh sách ứng viên (api_key, model) theo thứ tự ưu tiên chính -> key pool -> model fallback."""
        keys: List[str] = []
        seen_k = set()
        for raw_k in [self.api_key] + list(getattr(self, "api_key_pool", []) or []):
            ks = str(raw_k or "").strip()
            if ks and ks not in seen_k:
                seen_k.add(ks)
                keys.append(ks)
        if not keys:
            keys = [str(self.api_key or "")]

        models: List[str] = []
        seen_m = set()
        for raw_m in [primary_model] + list(getattr(self, "fallback_models", []) or []):
            ms = str(raw_m or "").strip()
            if ms and ms not in seen_m:
                seen_m.add(ms)
                models.append(ms)

        candidates: List[Tuple[str, str]] = []
        for mdl in models:
            for key in keys:
                candidates.append((key, mdl))
        return candidates

    def _run_failover_chain(
        self,
        *,
        op_label: str,
        model_tier: str,
        model_override: Optional[str],
        exec_omni: Callable[[str, Optional[str], Optional[str], Optional[str]], Any],
        finalize_omni: Callable[[Any, str, str, Optional[str]], Any],
        exec_ollama: Callable[[str], Any],
        finalize_ollama: Callable[[Any, str, Optional[str]], Any],
        run_det: Callable[[Optional[str]], Any],
    ) -> Any:
        """Điều phối chuỗi failover 4 tầng: Primary (Key Pool x Fallback Models) -> Secondary Cloud -> Ollama -> Deterministic."""
        if self.provider_mode == "deterministic":
            return run_det(None)

        if self.provider_mode == "ollama":
            ollama_mdl = self.resolve_model("ollama", model_tier=model_tier, model_override=model_override)
            try:
                if self._is_circuit_open("ollama"):
                    raise requests.ConnectionError(
                        self._circuit_open_reason.get("ollama", "Ollama circuit breaker open")
                    )
                raw = exec_ollama(ollama_mdl)
                with self._lock:
                    self.last_error = None
                return finalize_ollama(raw, ollama_mdl, None)
            except Exception as exc:
                if self._is_connection_error(exc):
                    self._trip_circuit_breaker("ollama", str(exc))
                with self._lock:
                    self.last_error = f"Ollama: {exc}"
                logger.warning(f"Ollama {op_label} failed: {exc}")
                if self.enable_fallback:
                    return run_det(f"Ollama: {exc}")
                self._set_last_used_provider(None)
                raise

        if self.provider_mode in ("auto", "omnirouter", "openrouter", "gemini", "openai_compatible"):
            primary_name = (
                self.provider_mode
                if self.provider_mode in ("openrouter", "gemini", "openai_compatible")
                else "omnirouter"
            )
            cb_key = primary_name if primary_name in ("gemini", "openai_compatible") else "omnirouter"
            primary_mdl = self.resolve_model(primary_name, model_tier=model_tier, model_override=model_override)
            primary_err: Optional[Exception] = None

            if self._is_circuit_open(cb_key):
                primary_err = requests.ConnectionError(
                    self._circuit_open_reason.get(cb_key, f"{primary_name} circuit breaker open")
                )
                with self._lock:
                    self.last_error = f"{primary_name} error: {primary_err}"
                logger.warning(f"{primary_name} {op_label} skipped: {primary_err}")
                if not self.enable_fallback:
                    self._set_last_used_provider(None)
                    raise primary_err
            else:
                candidates = (
                    self._build_primary_candidates(primary_mdl)
                    if self.enable_fallback
                    else [(self.api_key, primary_mdl)]
                )
                active_candidates = [
                    (cand_k, cand_m)
                    for cand_k, cand_m in candidates
                    if not is_key_model_on_cooldown(cb_key, cand_k, cand_m)[0]
                ]
                if not active_candidates:
                    primary_err = QuotaExhaustedError(
                        f"All {len(candidates)} {primary_name} (key, model) candidates are on rate-limit cooldown",
                        status_code=429,
                        is_daily_quota=True,
                    )
                    with self._lock:
                        self.last_error = f"{primary_name} error: {primary_err}"
                    logger.warning(f"{primary_name} {op_label}: {primary_err}")
                else:
                    for cand_key, cand_mdl in active_candidates:
                        try:
                            raw = exec_omni(cand_mdl, cand_key, self.endpoint, None)
                            with self._lock:
                                self.last_error = None
                            rotated = cand_key != self.api_key or cand_mdl != primary_mdl
                            fb_reason = (
                                f"{primary_name}: rotated from {primary_mdl} to {cand_mdl} after rate limit"
                                if rotated
                                else None
                            )
                            return finalize_omni(raw, primary_name, cand_mdl, fb_reason)
                        except Exception as exc:
                            primary_err = exc
                            with self._lock:
                                self.last_error = f"{primary_name} error: {exc}"
                            logger.warning(f"{primary_name} {op_label} ({cand_mdl}) failed: {exc}")
                            if self._is_connection_error(exc):
                                self._trip_circuit_breaker(cb_key, str(exc))
                                break
                            if is_rate_limit_or_overload_error(exc):
                                if isinstance(exc, QuotaExhaustedError) and exc.is_daily_quota:
                                    ttl = min(3600.0, max(300.0, exc.retry_after_seconds or 900.0))
                                else:
                                    ttl = 45.0
                                mark_key_model_cooldown(cb_key, cand_key, cand_mdl, ttl, reason=str(exc)[:200])
                                continue
                            break

                if not self.enable_fallback and primary_err is not None:
                    self._set_last_used_provider(None)
                    raise primary_err

            # Tầng 2: Secondary Cloud Provider (ví dụ xKiro / OpenRouter dự phòng)
            sec_err: Optional[Exception] = None
            sec_key = str(getattr(self, "secondary_api_key", "") or "").strip()
            sec_ep = str(getattr(self, "secondary_endpoint", "") or "").strip()
            sec_mdl = str(getattr(self, "secondary_model", "") or "").strip()
            sec_mode = str(getattr(self, "secondary_provider_mode", "") or "openai_compatible").strip().lower()
            if (
                sec_key
                and not is_dummy_api_key(sec_key)
                and sec_ep
                and sec_mdl
                and not self._is_circuit_open("secondary_cloud")
            ):
                sec_label = "OpenAI-Compatible" if sec_mode == "openai_compatible" else sec_mode.title()
                try:
                    raw = exec_omni(sec_mdl, sec_key, sec_ep, sec_label)
                    with self._lock:
                        self.last_error = None
                    return finalize_omni(raw, sec_mode, sec_mdl, f"{primary_name}: {primary_err}")
                except Exception as se:
                    sec_err = se
                    if self._is_connection_error(se):
                        self._trip_circuit_breaker("secondary_cloud", str(se))
                    logger.warning(f"Secondary cloud ({sec_mode}/{sec_mdl}) {op_label} failed: {se}")

            # Tầng 3: Local Ollama Server
            ollama_mdl = self.resolve_model("ollama", model_tier=model_tier, model_override=model_override)
            ollama_err: Optional[Exception] = None
            try:
                if self._is_circuit_open("ollama"):
                    raise requests.ConnectionError(
                        self._circuit_open_reason.get("ollama", "Ollama circuit breaker open")
                    )
                if op_label == "provider":
                    logger.info("Falling back to Local Ollama...")
                raw = exec_ollama(ollama_mdl)
                fb_chain = f"{primary_name}: {primary_err}" + (
                    f" | Secondary({sec_mode}): {sec_err}" if sec_err else ""
                )
                return finalize_ollama(raw, ollama_mdl, fb_chain)
            except Exception as oe:
                ollama_err = oe
                if self._is_connection_error(oe):
                    self._trip_circuit_breaker("ollama", str(oe))
                sec_part = f" | Secondary({sec_mode}): {sec_err}" if sec_err else ""
                combined = f"OmniRouter: {primary_err}{sec_part} | Ollama: {ollama_err}"
                with self._lock:
                    self.last_error = combined
                logger.warning(f"Local Ollama {op_label} failed: {ollama_err}")

            # Tầng 4: Deterministic CoT Engine
            if op_label == "provider":
                logger.info("Falling back to Tier 3 Deterministic CoT Engine...")
            sec_part = f" | Secondary({sec_mode}): {sec_err}" if sec_err else ""
            return run_det(f"OmniRouter: {primary_err}{sec_part} | Ollama: {ollama_err}")

        return run_det(f"Unsupported provider_mode: {self.provider_mode}")

    def generate_response(
        self,
        prompt: Optional[str] = "",
        system_prompt: Optional[str] = None,
        stream: bool = False,
        incident_state: Optional[Any] = None,
        response_format: Optional[Dict[str, Any]] = None,
        *,
        messages: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
        model_tier: str = "default",
        model_override: Optional[str] = None,
        agent_name: Optional[str] = None,
        _record_telemetry: bool = True,
    ) -> Union[str, Iterator[str]]:
        """Tạo phản hồi text hoặc stream từ LLM theo thứ tự failover đa tầng."""
        raw_prompt = prompt or ""
        effective_prompt = self._extract_prompt_from_messages(raw_prompt, messages)
        telemetry_prompt_text = (
            "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict) and m.get("content"))
            if messages
            else effective_prompt
        )
        if raw_prompt and messages and raw_prompt not in telemetry_prompt_text:
            telemetry_prompt_text = f"{telemetry_prompt_text}\n{raw_prompt}".strip()

        sys_prompt = system_prompt or DEFAULT_SOC_SYSTEM_PROMPT
        t_start = time.perf_counter()
        self._pop_thread_usage()

        def _finalize(
            result: Union[str, Iterator[str]],
            used_provider: str,
            used_model: str,
            fb_reason: Optional[str] = None,
        ) -> Union[str, Iterator[str]]:
            with self._lock:
                self.last_used_provider = used_provider
                usage = self._pop_thread_usage() if _record_telemetry else {}
            if _record_telemetry:
                self._record_telemetry(
                    provider_used=used_provider,
                    model=used_model,
                    latency_ms=(time.perf_counter() - t_start) * 1000.0,
                    prompt_text=telemetry_prompt_text or effective_prompt,
                    completion_text=result if isinstance(result, str) else "",
                    usage=usage,
                    model_tier=model_tier,
                    agent_name=agent_name,
                    success=True,
                    fallback_reason=fb_reason,
                    incident_state=incident_state,
                )
            return result

        def _run_det(fb_reason: Optional[str] = None) -> Union[str, Iterator[str]]:
            res = self._deterministic_cot_generate(
                prompt=effective_prompt,
                system_prompt=sys_prompt,
                stream=stream,
                incident_state=incident_state,
                response_format=response_format,
            )
            return _finalize(res, "deterministic", "Deterministic-CoT", fb_reason=fb_reason)

        return self._run_failover_chain(
            op_label="provider",
            model_tier=model_tier,
            model_override=model_override,
            exec_omni=lambda mdl, key_ov=None, ep_ov=None, lbl_ov=None: self._call_openrouter(
                raw_prompt,
                sys_prompt,
                stream=stream,
                response_format=response_format,
                model_override=mdl,
                api_key_override=key_ov,
                endpoint_override=ep_ov,
                provider_label_override=lbl_ov,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=timeout,
            ),
            finalize_omni=lambda res, prov, mdl, fb=None: _finalize(res, prov, mdl, fb_reason=fb),
            exec_ollama=lambda mdl: self._call_ollama(
                raw_prompt,
                sys_prompt,
                stream=stream,
                response_format=response_format,
                model_override=mdl,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=timeout,
            ),
            finalize_ollama=lambda res, mdl, fb: _finalize(res, "ollama", mdl, fb_reason=fb),
            run_det=_run_det,
        )

    def stream_response(
        self,
        prompt: Optional[str] = "",
        system_prompt: Optional[str] = None,
        incident_state: Optional[Any] = None,
        response_format: Optional[Dict[str, Any]] = None,
        *,
        messages: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
        model_tier: str = "default",
        model_override: Optional[str] = None,
        agent_name: Optional[str] = None,
    ) -> Iterator[str]:
        """Stream phản hồi từng phần (Token Chunk Generator)."""
        res = self.generate_response(
            prompt=prompt,
            system_prompt=system_prompt,
            stream=True,
            incident_state=incident_state,
            response_format=response_format,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout=timeout,
            model_tier=model_tier,
            model_override=model_override,
            agent_name=agent_name,
        )
        if isinstance(res, str):
            yield res
        else:
            yield from res

    def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        *,
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        response_format: Optional[Dict[str, Any]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        timeout: Optional[float] = None,
        model_tier: str = "default",
        model_override: Optional[str] = None,
        incident_state: Optional[Any] = None,
        agent_name: Optional[str] = None,
    ) -> LLMCompletionResult:
        """Gọi Chat Completion hỗ trợ OpenAI-compatible Tool Calling và fallback đa tầng."""
        t_start = time.perf_counter()
        default_sys = DEFAULT_SOC_SYSTEM_PROMPT
        normalized_messages = self._build_messages("", default_sys, messages)
        last_user_prompt = self._extract_prompt_from_messages("", normalized_messages)
        prompt_text_for_est = "\n".join(
            str(m.get("content", "")) for m in normalized_messages if isinstance(m, dict) and m.get("content")
        )

        def _build_result(
            content: str,
            tool_calls: List[Dict[str, Any]],
            finish_reason: Optional[str],
            used_provider: str,
            used_model: str,
            usage: Optional[Dict[str, Any]] = None,
            fb_reason: Optional[str] = None,
        ) -> LLMCompletionResult:
            self._set_last_used_provider(used_provider)
            comp_preview = content or (json.dumps(tool_calls, ensure_ascii=False) if tool_calls else "")
            telemetry = self._record_telemetry(
                provider_used=used_provider,
                model=used_model,
                latency_ms=(time.perf_counter() - t_start) * 1000.0,
                prompt_text=prompt_text_for_est or last_user_prompt,
                completion_text=comp_preview,
                usage=usage,
                model_tier=model_tier,
                agent_name=agent_name,
                tool_calls_count=len(tool_calls),
                success=True,
                fallback_reason=fb_reason,
                incident_state=incident_state,
            )
            return LLMCompletionResult(
                content=content or "",
                tool_calls=tool_calls,
                finish_reason=finish_reason,
                provider_used=used_provider,
                model=used_model,
                telemetry=telemetry,
            )

        def _det_completion(fb_reason: Optional[str] = None) -> LLMCompletionResult:
            det_res = self._deterministic_cot_generate(
                prompt=last_user_prompt,
                system_prompt=default_sys,
                stream=False,
                incident_state=incident_state,
                response_format=response_format,
            )
            det_text = det_res if isinstance(det_res, str) else "".join(list(det_res))
            return _build_result(det_text, [], "stop", "deterministic", "Deterministic-CoT", fb_reason=fb_reason)

        return self._run_failover_chain(
            op_label="chat_completion",
            model_tier=model_tier,
            model_override=model_override,
            exec_omni=lambda mdl, key_ov=None, ep_ov=None, lbl_ov=None: self._call_openrouter_chat_completion(
                messages=normalized_messages,
                model_override=mdl,
                api_key_override=key_ov,
                endpoint_override=ep_ov,
                provider_label_override=lbl_ov,
                tools=tools,
                tool_choice=tool_choice,
                response_format=response_format,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=timeout,
            ),
            finalize_omni=lambda raw, prov, mdl, fb=None: _build_result(
                raw[0], raw[1], raw[2], prov, mdl, raw[3], raw[4] or fb
            ),
            exec_ollama=lambda mdl: self._call_ollama_chat_completion(
                messages=normalized_messages,
                model_override=mdl,
                tools=tools,
                response_format=response_format,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=timeout,
            ),
            finalize_ollama=lambda raw, mdl, fb: _build_result(
                raw[0], raw[1], raw[2], "ollama", mdl, raw[3], raw[4] or fb
            ),
            run_det=_det_completion,
        )

    def generate_structured_output(
        self,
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
        """Tạo Structured Output (JSON Mode + Self-Correction) xác thực theo schema_class."""
        return _client_generate_structured_output(
            prompt,
            schema_class,
            system_prompt,
            incident_state,
            provider=self,
            messages=messages,
            model_tier=model_tier,
            model_override=model_override,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout=timeout,
            agent_name=agent_name,
        )
