# -*- coding: utf-8 -*-
"""LLM Gateway health badge, pipeline telemetry observability panel, and SOC Copilot chat view."""

import inspect
from typing import Any, Callable, Dict, List, Optional

import streamlit as st

from design.logic.dashboard_flow import GATEWAY_MODE_OPTIONS, LAYOUT_RATIOS
from design.modules.dashboard.copilot_and_telemetry import (
    get_copilot_quick_chips,
    get_copilot_reset_message,
    render_copilot_context_card_html,
    render_llm_health_badge_html,
    render_llm_health_panel_html,
)
from src.lib.config import (
    get_llm_api_key,
    get_llm_endpoint,
    get_llm_max_retries,
    get_llm_model,
    get_llm_model_fast,
    get_llm_model_reasoning,
    get_llm_provider_mode,
    get_llm_timeout,
    get_ollama_model,
    get_ollama_url,
    get_omnirouter_endpoint,
    load_project_env,
)
from src.lib.llm_router import HybridLLMProvider
from src.lib.rbac import (
    ROLE_SOC_ANALYST,
    ROLE_SOC_MANAGER,
    enforce_hitl_rbac,
    extract_action_type_str,
    has_permission,
    is_protected_process,
)
from src.lib.state import IncidentState
from src.lib.ui_formatters import (
    format_llm_telemetry_rows,
    safe_attr_get,
    summarize_llm_telemetry,
)


def build_shared_llm_provider() -> HybridLLMProvider:
    """Create the shared `HybridLLMProvider` configured from `src.lib.config`."""
    load_project_env()
    mode = get_llm_provider_mode()
    return HybridLLMProvider(
        api_key=get_llm_api_key(),
        endpoint=get_llm_endpoint(provider_mode=mode),
        model=get_llm_model(),
        fast_model=get_llm_model_fast(),
        reasoning_model=get_llm_model_reasoning(),
        ollama_url=get_ollama_url(),
        ollama_model=get_ollama_model(),
        provider_mode=mode,
        timeout=get_llm_timeout(),
        max_retries=get_llm_max_retries(),
        enable_fallback=True,
    )


def refresh_llm_health_status(provider: Any) -> Any:
    """Actively invoke `provider.check_health(force=True)` when supported."""
    if provider is None:
        return {
            "connected": False,
            "active_provider": "none",
            "error": "Chưa khởi tạo LLM Provider.",
        }
    if hasattr(provider, "check_health") and callable(provider.check_health):
        try:
            sig = inspect.signature(provider.check_health)
            if "force" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            ):
                return provider.check_health(force=True)
            return provider.check_health()
        except Exception as exc:
            return {
                "connected": False,
                "active_provider": "deterministic" if getattr(provider, "enable_fallback", True) else "none",
                "model": getattr(provider, "model", "N/A"),
                "error": str(exc),
                "detail": f"Kiểm tra kết nối thất bại: {exc}",
            }
    return {
        "connected": False,
        "active_provider": "unverified",
        "model": getattr(provider, "model", "default"),
        "detail": "Provider không hỗ trợ kiểm tra health trực tiếp.",
    }


def _extract_health_field(obj: Any, attr: str, default: Any = None) -> Any:
    """Read an attribute or dict key safely from `LLMHealthStatus` or dict mock."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(attr, default)
    return safe_attr_get(obj, attr, default)


def render_llm_health_badge(
    llm_provider: Any = None,
    health: Any = None,
    key_prefix: str = "llm",
    probe: bool = True,
) -> Dict[str, Any]:
    """Check LLM Gateway connectivity honestly and render the Dark SOC health panel."""
    connected = False
    active_provider = "none"
    configured_mode = "none"
    model = "N/A"
    endpoint = ""
    latency_ms: Optional[float] = None
    detail = ""
    error: Optional[str] = None
    using_dummy_key = False
    enable_fallback = True
    is_unverified = False

    if llm_provider is not None:
        enable_fallback = bool(getattr(llm_provider, "enable_fallback", True))
        configured_mode = str(getattr(llm_provider, "provider_mode", "auto") or "auto")
        model = str(getattr(llm_provider, "model", "default") or "default")
        endpoint = str(getattr(llm_provider, "endpoint", "") or "")
        active_provider = str(
            getattr(llm_provider, "last_used_provider", None)
            or getattr(llm_provider, "provider_type", "unknown")
            or "unknown"
        )
        error = getattr(llm_provider, "last_error", None)

    if health is not None:
        explicit_status = str(_extract_health_field(health, "status", "") or "").strip().lower()
        explicit_checked = _extract_health_field(health, "checked", None)
        health_connected = bool(_extract_health_field(health, "connected", False))
        health_active = str(_extract_health_field(health, "active_provider", active_provider) or active_provider)

        if (
            explicit_status in {"unverified", "unchecked", "not_checked"}
            or (explicit_checked is False and not health_connected)
            or health_active.strip().lower() == "unverified"
        ):
            is_unverified = True
            connected = False
            active_provider = "unverified"
            detail = str(_extract_health_field(health, "detail", "") or "Chưa kiểm tra kết nối LLM Gateway.")
        else:
            connected = health_connected
            active_provider = health_active
            configured_mode = str(_extract_health_field(health, "configured_mode", configured_mode) or configured_mode)
            model = str(_extract_health_field(health, "model", model) or model)
            endpoint = str(_extract_health_field(health, "endpoint", endpoint) or endpoint)
            latency_ms = _extract_health_field(health, "latency_ms", None)
            detail = str(_extract_health_field(health, "detail", "") or "")
            error = _extract_health_field(health, "error", error)
            using_dummy_key = bool(_extract_health_field(health, "using_dummy_key", False))
            if _extract_health_field(health, "enable_fallback", None) is not None:
                enable_fallback = bool(_extract_health_field(health, "enable_fallback", True))
            elif llm_provider is None and active_provider.strip().lower() == "none":
                enable_fallback = False
    elif llm_provider is None:
        detail = "Chưa khởi tạo LLM Provider."
        error = "provider_not_configured"
    elif not probe:
        is_unverified = True
        connected = False
        active_provider = "unverified"
        detail = "Chưa kiểm tra kết nối tới LLM Gateway (bấm '🔌 Kiểm tra LLM')."
    elif hasattr(llm_provider, "check_health") and callable(llm_provider.check_health):
        try:
            health_res = llm_provider.check_health()
            connected = bool(_extract_health_field(health_res, "connected", False))
            active_provider = str(_extract_health_field(health_res, "active_provider", active_provider) or active_provider)
            configured_mode = str(
                _extract_health_field(health_res, "configured_mode", configured_mode) or configured_mode
            )
            model = str(_extract_health_field(health_res, "model", model) or model)
            endpoint = str(_extract_health_field(health_res, "endpoint", endpoint) or endpoint)
            latency_ms = _extract_health_field(health_res, "latency_ms", None)
            detail = str(_extract_health_field(health_res, "detail", "") or "")
            error = _extract_health_field(health_res, "error", error)
            using_dummy_key = bool(_extract_health_field(health_res, "using_dummy_key", False))
        except Exception as exc:
            connected = False
            error = str(exc)
            detail = f"Kiểm tra kết nối thất bại: {exc}"
    else:
        connected = False
        if active_provider.strip().lower() == "deterministic" or configured_mode.strip().lower() == "deterministic":
            detail = "Chế độ Deterministic Fallback."
        else:
            is_unverified = True
            active_provider = "unverified"
            detail = "Provider không hỗ trợ kiểm tra health trực tiếp."

    active_lower = active_provider.strip().lower()
    mode_lower = configured_mode.strip().lower()
    lat_part = f" • {latency_ms:.0f}ms" if isinstance(latency_ms, (int, float)) else ""

    if connected and active_lower not in {"deterministic", "none", "offline", "unverified", ""}:
        state_key = "online"
        if active_lower == "ollama":
            badge_text = f"🟢 Live Local Ollama ({model}{lat_part}) [Online]"
        else:
            badge_text = f"🟢 Live Cloud AI ({model}{lat_part}) [Online]"
    elif is_unverified:
        state_key = "unverified"
        badge_text = "⚪ Chưa kiểm tra kết nối"
    elif (
        (llm_provider is not None or health is not None)
        and (enable_fallback or active_lower == "deterministic" or mode_lower == "deterministic")
        and active_lower != "none"
    ):
        state_key = "degraded"
        short_err = str(error).strip().replace("\n", " ")[:60] if error else ""
        badge_text = f"🟡 Fallback: Deterministic CoT ({short_err})" if short_err else "🟡 Fallback: Deterministic CoT"
    elif llm_provider is not None and enable_fallback and active_lower == "none" and mode_lower == "deterministic":
        state_key = "degraded"
        badge_text = "🟡 Fallback: Deterministic CoT"
    else:
        state_key = "offline"
        badge_text = "🔴 Offline"

    detail_text = detail or (str(error) if error else "")
    if using_dummy_key:
        dummy_note = "⚠️ API Key đang là giá trị mẫu/placeholder."
        detail_text = f"{detail_text} • {dummy_note}".strip(" •")

    badge_html = render_llm_health_badge_html(
        key_prefix=key_prefix,
        state_key=state_key,
        badge_text=badge_text,
    )
    panel_html = render_llm_health_panel_html(
        badge_html=badge_html,
        active_provider=active_provider,
        model=model,
        detail_text=detail_text,
    )

    try:
        st.markdown(panel_html, unsafe_allow_html=True)
    except Exception:
        pass

    return {
        "status": state_key,
        "badge": badge_text,
        "connected": connected,
        "active_provider": active_provider,
        "configured_mode": configured_mode,
        "model": model,
        "endpoint": endpoint,
        "latency_ms": latency_ms,
        "using_dummy_key": using_dummy_key,
        "detail": detail,
        "error": error,
        "badge_html": badge_html,
    }


def format_llm_telemetry_data(state: Optional[IncidentState]) -> List[Dict[str, Any]]:
    """Format `state.llm_telemetry` rows for Streamlit `st.dataframe`."""
    return format_llm_telemetry_rows(state)


def render_llm_telemetry_panel(state: Optional[IncidentState]) -> Dict[str, Any]:
    """Render the 4-metric StateGraph/LLM telemetry panel and call log table."""
    summary = summarize_llm_telemetry(state)

    try:
        st.subheader("📊 Giám sát Telemetry LLM & Hiệu năng StateGraph")
        col1, col2, col3, col4 = st.columns(LAYOUT_RATIOS.get("telemetry_4", 4))
        with col1:
            st.metric("Orchestrator Engine", summary["engine_mode"])
        with col2:
            total_tok = summary["total_tokens"]
            st.metric(
                "Tổng LLM Tokens",
                f"{total_tok:,}",
                delta=(
                    f"P: {summary['total_prompt_tokens']:,} / C: {summary['total_completion_tokens']:,}"
                    if total_tok > 0
                    else None
                ),
                delta_color="off",
            )
        with col3:
            st.metric(
                "Lượt gọi AI (Live / Fallback / Tiết kiệm Tiered)",
                summary["calls_breakdown"],
                delta=f"Tổng thực thi: {summary['llm_calls_count']} lượt",
                delta_color="off",
            )
        with col4:
            st.metric("Tổng thời gian điều tra (ms)", f"{summary['total_investigation_ms']:.1f} ms")

        if summary["rows"]:
            st.dataframe(summary["rows"], use_container_width=True)
        else:
            st.info("Chưa ghi nhận bản ghi LLM Telemetry chi tiết nào trong phiên điều tra hiện tại.")
    except Exception:
        pass

    return summary


def _invoke_copilot_message(
    copilot_engine: Any,
    user_message: str,
    state: IncidentState,
    chat_history: List[Dict[str, Any]],
    user_role: Optional[str],
) -> Any:
    """Call `copilot_engine.process_message` passing `user_role` safely for legacy mocks."""
    kwargs: Dict[str, Any] = {
        "user_message": user_message,
        "state": state,
        "chat_history": chat_history,
    }
    try:
        sig = inspect.signature(copilot_engine.process_message)
        if "user_role" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            kwargs["user_role"] = user_role
    except (TypeError, ValueError):
        kwargs["user_role"] = user_role
    return copilot_engine.process_message(**kwargs)


def _apply_gateway_config_to_provider(
    target_provider: Any,
    cfg_key: str,
    cfg_endpoint: str,
    cfg_model: str,
    cfg_mode: str,
) -> None:
    """Update provider configuration using `update_config`, `reconfigure`, or direct attributes."""
    if target_provider is None:
        return
    if hasattr(target_provider, "update_config") and callable(target_provider.update_config):
        target_provider.update_config(
            api_key=cfg_key,
            endpoint=cfg_endpoint,
            model=cfg_model,
            provider_mode=cfg_mode,
        )
    elif hasattr(target_provider, "reconfigure") and callable(target_provider.reconfigure):
        target_provider.reconfigure(
            api_key=cfg_key,
            endpoint=cfg_endpoint,
            model=cfg_model,
            provider_mode=cfg_mode,
        )
    else:
        target_provider.endpoint = cfg_endpoint
        target_provider.model = cfg_model
        target_provider.api_key = cfg_key
        if hasattr(target_provider, "provider_mode"):
            target_provider.provider_mode = cfg_mode


def render_copilot_chat_view(
    state: IncidentState,
    copilot_engine: Any = None,
    on_sync_orchestrator_provider: Optional[Callable[[Any], None]] = None,
) -> None:
    """Render minimalist icon-free SOC Copilot chat and HITL control panel."""
    st.subheader("Trợ lý AI SOC (Tương tác Điều tra & Điều khiển HITL)")

    engine = copilot_engine if copilot_engine is not None else st.session_state.get("copilot_engine")
    if engine is None:
        st.warning("Trợ lý AI SOC chưa được khởi tạo trong phiên làm việc.")
        return

    provider_obj = getattr(engine, "provider", getattr(engine, "llm_provider", None))
    provider_name = getattr(provider_obj, "provider_type", "Hybrid") if provider_obj else "Unknown"
    active_model = getattr(provider_obj, "model", "default") if provider_obj else "Unknown"

    col_chat, col_context = st.columns(LAYOUT_RATIOS.get("copilot_split", [1.7, 1.0]))

    with col_context:
        sev_obj = None
        if hasattr(state, "severity") and state.severity is not None:
            sev_obj = state.severity
        elif state.triage_result and hasattr(state.triage_result, "severity"):
            sev_obj = state.triage_result.severity
        sev_label = sev_obj.value if hasattr(sev_obj, "value") else str(sev_obj or "Chưa phân loại")
        ioc_cnt = len(getattr(state.threat_intel, "extracted_iocs", [])) if state.threat_intel else 0

        cached_health = st.session_state.get("llm_health_status")
        if cached_health is None and provider_obj is not None:
            cached_health = getattr(provider_obj, "_last_health_status", None)

        health_info = render_llm_health_badge(
            provider_obj,
            health=cached_health,
            key_prefix="copilot_status",
            probe=False,
        )
        if st.button("Kiểm tra LLM", key="copilot_btn_check_llm", use_container_width=True):
            st.session_state.llm_health_status = refresh_llm_health_status(provider_obj)
            st.rerun()

        st.markdown(
            render_copilot_context_card_html(
                badge_display=str(health_info.get("badge") or "Offline"),
                active_gateway_display=str(health_info.get("active_provider") or provider_name).upper(),
                active_model_display=str(health_info.get("model") or active_model),
                incident_id=str(state.incident_id),
                severity_label=str(sev_label),
            ),
            unsafe_allow_html=True,
        )

        last_err = health_info.get("error") or getattr(provider_obj, "last_error", None)
        if not health_info.get("connected") and last_err:
            st.warning(f"**Đang dùng Fallback / Gateway chưa kết nối:** `{last_err}`")

        with st.expander("Cấu hình AI Gateway & Model", expanded=False):
            mode_options = list(GATEWAY_MODE_OPTIONS)
            curr_gw_mode = str(getattr(provider_obj, "provider_mode", get_llm_provider_mode()) or "auto").lower()
            if curr_gw_mode not in mode_options:
                mode_options.append(curr_gw_mode)

            cfg_mode = st.selectbox(
                "Chế độ Provider",
                options=mode_options,
                index=mode_options.index(curr_gw_mode),
                key="copilot_cfg_mode",
            )
            cfg_endpoint = st.text_input(
                "API Endpoint",
                value=getattr(provider_obj, "endpoint", get_omnirouter_endpoint(provider_mode=curr_gw_mode)),
                key="copilot_cfg_endpoint",
            )
            cfg_model = st.text_input(
                "Tên Model / Combo Provider",
                value=getattr(provider_obj, "model", get_llm_model()),
                key="copilot_cfg_model",
            )
            cfg_key = st.text_input(
                "API Key",
                value=getattr(provider_obj, "api_key", ""),
                type="password",
                key="copilot_cfg_key",
            )
            if st.button("💾 Lưu & Áp dụng Cấu hình", use_container_width=True):
                target_provider = st.session_state.get("llm_provider") or provider_obj
                _apply_gateway_config_to_provider(target_provider, cfg_key, cfg_endpoint, cfg_model, cfg_mode)

                if hasattr(engine, "update_llm_config") and callable(engine.update_llm_config):
                    engine.update_llm_config(
                        api_key=cfg_key,
                        endpoint=cfg_endpoint,
                        model=cfg_model,
                        provider_mode=cfg_mode,
                    )
                elif target_provider is not None and hasattr(engine, "provider"):
                    engine.provider = target_provider

                st.session_state.llm_provider = target_provider
                if callable(on_sync_orchestrator_provider):
                    on_sync_orchestrator_provider(target_provider)
                elif "orchestrator" in st.session_state and hasattr(st.session_state.orchestrator, "set_llm_provider"):
                    st.session_state.orchestrator.set_llm_provider(target_provider)

                st.session_state.llm_health_status = refresh_llm_health_status(target_provider)
                st.success("Đã cập nhật và đồng bộ cấu hình AI Gateway sang Copilot & toàn bộ Pipeline!")
                st.rerun()

        with st.expander("Bối cảnh Sự cố Đang Tải", expanded=True):
            st.markdown(f"**Loại tấn công:** `{state.attack_type or 'Chưa xác định'}`")
            st.markdown(f"**Trạng thái:** `{state.status.value}`")
            if state.rca_result:
                st.caption(f"**Root Cause:** {state.rca_result.root_cause_summary[:160]}...")
            strategy_summary = getattr(state, "response_strategy_summary", None)
            if strategy_summary:
                strategy_preview = str(strategy_summary).strip()
                if len(strategy_preview) > 220:
                    strategy_preview = strategy_preview[:220] + "..."
                st.info(f"**Chiến lược Phản ứng:** {strategy_preview}")
            st.markdown(f"**Số lượng IoC:** `{ioc_cnt}`")
            approved_cnt = sum(1 for a in state.recommended_actions if a.is_approved is True)
            st.markdown(f"**Hành động đã duyệt:** `{approved_cnt}/{len(state.recommended_actions)}`")

        if st.button("Xóa Lịch sử Hội thoại", use_container_width=True):
            st.session_state.copilot_messages = [
                {"role": "assistant", "content": get_copilot_reset_message()}
            ]
            st.rerun()

    with col_chat:
        current_user_role = st.session_state.get("user_role", ROLE_SOC_ANALYST)
        rbac_batch_check = enforce_hitl_rbac(
            current_user_role,
            action_type="APPROVE_ALL",
            actions=state.recommended_actions or [],
        )
        has_approve_all_perm = has_permission(current_user_role, "APPROVE_ALL")
        has_protected_target = any(
            is_protected_process(getattr(a, "target", None))
            for a in (state.recommended_actions or [])
            if extract_action_type_str(a) in {"KILL_PROCESS", "ISOLATE_HOST"}
        )
        approve_plan_disabled = (
            (not has_approve_all_perm)
            or (not rbac_batch_check.get("allowed", False))
            or has_protected_target
        )
        if has_protected_target:
            approve_plan_warning = (
                "Process Whitelist Guard: Danh sách hành động nhắm vào tiến trình hệ thống trọng yếu, "
                "bị chặn duyệt đồng loạt."
            )
        elif not has_approve_all_perm or not rbac_batch_check.get("allowed", False):
            approve_plan_warning = (
                f"Yêu cầu vai trò {ROLE_SOC_MANAGER} để sử dụng nút Duyệt Toàn bộ Kế hoạch Phản ứng."
            )
        else:
            approve_plan_warning = "Phê duyệt toàn bộ kế hoạch phản ứng"

        st.markdown("##### Gợi ý Lệnh Nhanh:")
        chips = get_copilot_quick_chips()
        chips_cols_count = LAYOUT_RATIOS.get("copilot_chips_2", 2)
        quick_prompt: Optional[str] = None
        for start_idx in range(0, len(chips), chips_cols_count):
            row_cols = st.columns(chips_cols_count)
            for col_obj, chip in zip(row_cols, chips[start_idx : start_idx + chips_cols_count]):
                with col_obj:
                    if chip.get("requires_approve_all"):
                        if st.button(
                            chip["label"],
                            use_container_width=True,
                            disabled=approve_plan_disabled,
                            help=approve_plan_warning,
                        ):
                            quick_prompt = chip["prompt"]
                    else:
                        if st.button(chip["label"], use_container_width=True):
                            quick_prompt = chip["prompt"]

        if approve_plan_disabled:
            st.warning(approve_plan_warning)

        st.divider()

        chat_container = st.container()
        with chat_container:
            for msg in st.session_state.get("copilot_messages", []):
                with st.chat_message(msg["role"]):
                    st.markdown(msg["content"])
                    if msg.get("action_card"):
                        card = msg["action_card"]
                        if card.get("status") == "RBAC_DENIED":
                            st.error(
                                f"**Bị từ chối bởi RBAC:** `{card.get('type')}` trên `{card.get('target')}` "
                                f"(Trạng thái: `{card.get('status')}`)"
                            )
                        else:
                            st.info(
                                f"**Lệnh can thiệp:** `{card.get('type')}` trên `{card.get('target')}` "
                                f"(Trạng thái: `{card.get('status')}`)"
                            )

        user_input = st.chat_input("Nhập câu hỏi hoặc chỉ đạo nghiệp vụ cho Trợ lý SOC...")
        prompt_to_process = quick_prompt or user_input

        if prompt_to_process:
            st.session_state.copilot_messages.append({"role": "user", "content": prompt_to_process})
            with st.chat_message("user"):
                st.markdown(prompt_to_process)

            with st.chat_message("assistant"):
                with st.spinner("Trợ lý AI đang phân tích bối cảnh và suy luận..."):
                    copilot_res = _invoke_copilot_message(
                        copilot_engine=engine,
                        user_message=prompt_to_process,
                        state=state,
                        chat_history=st.session_state.copilot_messages,
                        user_role=current_user_role,
                    )
                    st.markdown(copilot_res.response_text)

                    ea = copilot_res.executed_action
                    is_denied = False
                    if isinstance(ea, dict):
                        is_denied = bool(
                            ea.get("rbac_denied")
                            or ea.get("blocked")
                            or ea.get("type") == "RBAC_DENIED"
                            or ea.get("status") == "RBAC_DENIED"
                        )
                        if is_denied:
                            st.error(
                                f"⛔ **Từ chối thực thi (RBAC / Guardrail):** "
                                f"{ea.get('message', 'Không đủ thẩm quyền thực thi hành động này.')}"
                            )
                        else:
                            st.success(f"✅ **Đã đồng bộ với StateGraph & Wazuh:** {ea.get('message', '')}")
                    elif ea:
                        st.success("✅ **Đã đồng bộ với StateGraph & Wazuh.**")

                    assistant_msg: Dict[str, Any] = {
                        "role": "assistant",
                        "content": copilot_res.response_text,
                    }
                    if isinstance(ea, dict):
                        intent_str = getattr(copilot_res.intent, "value", str(copilot_res.intent))
                        card_status = (
                            "RBAC_DENIED"
                            if is_denied
                            else (
                                "APPROVED"
                                if intent_str == "APPROVE_ACTION"
                                else (
                                    "REJECTED"
                                    if intent_str == "REJECT_ACTION"
                                    else str(ea.get("status", "EXECUTED"))
                                )
                            )
                        )
                        assistant_msg["action_card"] = {
                            "type": ea.get("action_type") or ea.get("type", "HITL"),
                            "target": ea.get("target", "System"),
                            "status": card_status,
                        }
                    st.session_state.copilot_messages.append(assistant_msg)
                    st.rerun()


def render_ai_copilot_telemetry_view(
    state: IncidentState,
    copilot_engine: Any = None,
    include_telemetry: bool = False,
    on_sync_orchestrator_provider: Optional[Callable[[Any], None]] = None,
) -> Optional[Dict[str, Any]]:
    """Combined view wrapper rendering SOC Copilot chat and optional LLM telemetry panel."""
    render_copilot_chat_view(
        state=state,
        copilot_engine=copilot_engine,
        on_sync_orchestrator_provider=on_sync_orchestrator_provider,
    )
    if include_telemetry:
        st.divider()
        return render_llm_telemetry_panel(state)
    return None


__all__ = [
    "build_shared_llm_provider",
    "refresh_llm_health_status",
    "render_llm_health_badge",
    "format_llm_telemetry_data",
    "render_llm_telemetry_panel",
    "render_copilot_chat_view",
    "render_ai_copilot_telemetry_view",
]
