# -*- coding: utf-8 -*-
"""Report exporters (MD/JSON/DOCX), Gmail SOC email dispatch, and Incident Archive view."""

import importlib
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import streamlit as st

from design.logic.dashboard_flow import LAYOUT_RATIOS, VIEW_TAB_SPECS
from design.modules.dashboard.reports_and_archive import (
    get_archive_table_column_config,
    render_email_dispatch_status_html,
    render_empty_archive_html,
)
from design.tokens.status_labels import STATUS_DISPLAY_MAP
from design.tokens.typography import (
    VN_DATETIME_ARCHIVE_FORMAT,
    VN_DATETIME_EMAIL_SENT_FORMAT,
    VN_DATETIME_SELECT_FORMAT,
)
from src.lib.config import (
    get_project_root,
    get_smtp_app_password,
    get_smtp_host,
    get_smtp_port,
    get_smtp_user,
    get_soc_alert_email,
)
from src.lib.env_store import upsert_dotenv_values
from src.lib.incident_store import IncidentStore
from src.lib.pipeline_utils import call_with_supported_kwargs, infer_current_node
from src.lib.scenario_loader import (
    extract_raw_alert_dicts,
    persist_incident_state,
)
from src.lib.schemas import IncidentReport, IncidentStatus, SeverityLevel
from src.lib.state import IncidentState
from src.lib.time_utils import format_vn_time
from src.lib.ui_formatters import safe_attr_get
from src.modules.dashboard.kpi_and_banners import render_incident_timing_banner
from src.modules.dashboard.siem_and_cti import (
    build_streamlit_column_config,
    format_ioc_table_data,
)


def _call_reporting_exporter(mod_name: str, fn_name: str, report: IncidentReport) -> Any:
    """Resolve an exporter function from `src.modules.reporting.*` with `ReportingAgent` fallback."""
    try:
        mod = importlib.import_module(mod_name)
        fn = getattr(mod, fn_name, None)
        if callable(fn):
            return fn(report)
    except ImportError:
        pass
    rep_mod = importlib.import_module("src.agents.reporting_agent")
    rep_cls = getattr(rep_mod, "ReportingAgent")
    return getattr(rep_cls, fn_name)(report)


def _generate_report_with_agent(state: IncidentState, llm_provider: Any = None) -> IncidentReport:
    """Generate an `IncidentReport` lazily via `ReportingAgent` shim when no callback is injected."""
    rep_mod = importlib.import_module("src.agents.reporting_agent")
    rep_cls = getattr(rep_mod, "ReportingAgent")
    agent = rep_cls(llm_provider=llm_provider)
    return agent.generate_report(state)


def _resolve_email_notifier_cls() -> Any:
    """Lazily resolve `SOCEmailNotifier` from Tier 2 `src.modules.notifications` or `src.tools`."""
    for mod_name in ("src.modules.notifications.email_notifier", "src.tools.email_notifier"):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "SOCEmailNotifier", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    return None


def generate_markdown_report(report: IncidentReport) -> str:
    """Export `IncidentReport` as formatted Markdown."""
    return str(_call_reporting_exporter("src.modules.reporting.markdown_exporter", "export_markdown", report))


def generate_json_report(report: IncidentReport) -> str:
    """Export `IncidentReport` as formatted JSON string."""
    return str(_call_reporting_exporter("src.modules.reporting.delivery", "export_json", report))


def generate_docx_report(report: IncidentReport) -> bytes:
    """Export `IncidentReport` as Microsoft Word `.docx` bytes."""
    return bytes(_call_reporting_exporter("src.modules.reporting.docx_exporter", "export_docx", report))


def render_report_export_buttons(report: IncidentReport, key_prefix: str) -> None:
    """Render 3 download buttons (`.md`, `.json`, `.docx`) preserving legacy widget keys."""
    md_content = generate_markdown_report(report)
    json_content = generate_json_report(report)
    docx_bytes = generate_docx_report(report)

    dl_col1, dl_col2, dl_col3 = st.columns(LAYOUT_RATIOS.get("export_3", 3))
    with dl_col1:
        st.download_button(
            label="Tải Markdown (.md)",
            data=md_content,
            file_name=f"{report.report_id}.md",
            mime="text/markdown",
            key=f"{key_prefix}_dl_md",
            use_container_width=True,
        )
    with dl_col2:
        st.download_button(
            label="Tải Dữ liệu JSON (.json)",
            data=json_content,
            file_name=f"{report.report_id}.json",
            mime="application/json",
            key=f"{key_prefix}_dl_json",
            use_container_width=True,
        )
    with dl_col3:
        st.download_button(
            label="Tải Báo cáo Word (.docx)",
            data=docx_bytes,
            file_name=f"{report.report_id}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            key=f"{key_prefix}_dl_docx",
            use_container_width=True,
        )


def render_soc_email_dispatch_panel(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
    key_prefix: str = "soc_email",
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
) -> Optional[Any]:
    """Render Gmail SOC report dispatch status, SMTP `.env` settings, Send Now, and `.eml` export."""
    if report is None:
        return None

    st.markdown("#### 📧 Gửi Báo cáo Điều tra Sự cố tới Gmail SOC")

    feedback = st.session_state.pop(f"{key_prefix}_dispatch_feedback", None)
    if isinstance(feedback, dict):
        lvl = feedback.get("level", "info")
        msg = feedback.get("message", "")
        if lvl == "success":
            st.success(msg)
        elif lvl == "warning":
            st.warning(msg)
        elif lvl == "error":
            st.error(msg)
        else:
            st.info(msg)

    default_recipient = get_soc_alert_email("king18022005@gmail.com")
    delivery_obj = safe_attr_get(report, "email_delivery", None) or (
        safe_attr_get(state, "email_delivery", None) if state is not None else None
    )
    if delivery_obj is None and state is not None:
        wf_tel = safe_attr_get(state, "workflow_telemetry", {}) or {}
        if isinstance(wf_tel, dict):
            delivery_obj = wf_tel.get("email_delivery")

    delivery_status = str(safe_attr_get(delivery_obj, "status", "") or "").strip().upper()
    delivery_recipient = str(safe_attr_get(delivery_obj, "recipient", "") or default_recipient)
    delivery_detail = str(safe_attr_get(delivery_obj, "detail", "") or "")
    delivery_err = str(safe_attr_get(delivery_obj, "error", "") or "")
    delivery_outbox = str(safe_attr_get(delivery_obj, "outbox_path", "") or "")
    delivery_sent_at = safe_attr_get(delivery_obj, "sent_at", None)

    desc_map = {
        "SENT": f"Đã gửi thành công tới {delivery_recipient}",
        "QUEUED_OUTBOX": f"Đã lưu gói .eml vào Outbox: {delivery_outbox or 'data/outbox/'}",
        "FAILED": delivery_err or delivery_detail or "Gửi Gmail SMTP thất bại.",
        "SKIPPED_UNCONFIGURED": "Chưa cấu hình SMTP_USER / SMTP_APP_PASSWORD.",
    }
    st_desc = desc_map.get(
        delivery_status,
        f"Sẵn sàng gửi báo cáo + đính kèm (.docx, .md, .json) tới {default_recipient}",
    )
    if delivery_status == "SENT" and delivery_sent_at is not None:
        try:
            if isinstance(delivery_sent_at, str):
                delivery_sent_at_dt = datetime.fromisoformat(delivery_sent_at.replace("Z", "+00:00"))
            else:
                delivery_sent_at_dt = delivery_sent_at
            st_desc += f" lúc {format_vn_time(delivery_sent_at_dt, VN_DATETIME_EMAIL_SENT_FORMAT)}"
        except Exception:
            pass

    st.markdown(
        render_email_dispatch_status_html(
            delivery_status=delivery_status or "UNVERIFIED",
            description=st_desc,
        ),
        unsafe_allow_html=True,
    )

    target_email_raw = st.text_input(
        "Email SOC nhận báo cáo:",
        value=default_recipient,
        key=f"{key_prefix}_recipient_email",
        help="Địa chỉ email SOC nhận báo cáo tự động và thủ công (mặc định king18022005@gmail.com).",
    )
    target_email = (target_email_raw or "").strip() or default_recipient

    with st.expander("⚙️ Cấu hình Gmail SMTP (Google App Password)", expanded=False):
        c_smtp1, c_smtp2 = st.columns(LAYOUT_RATIOS.get("smtp_form", [2, 1]))
        with c_smtp1:
            smtp_user_in = st.text_input(
                "SMTP_USER (Tài khoản Gmail gửi)",
                value=get_smtp_user(""),
                placeholder="soc-notifier@gmail.com",
                key=f"{key_prefix}_smtp_user",
            )
            smtp_pwd_in = st.text_input(
                "SMTP_APP_PASSWORD (Google App Password 16 ký tự)",
                value=get_smtp_app_password(""),
                type="password",
                key=f"{key_prefix}_smtp_pwd",
            )
        with c_smtp2:
            smtp_host_in = st.text_input(
                "SMTP_HOST",
                value=get_smtp_host("smtp.gmail.com"),
                key=f"{key_prefix}_smtp_host",
            )
            smtp_port_in = st.number_input(
                "SMTP_PORT",
                min_value=1,
                max_value=65535,
                value=get_smtp_port(587),
                key=f"{key_prefix}_smtp_port",
            )

        if st.button("💾 Áp dụng & Lưu cấu hình SMTP (.env)", key=f"{key_prefix}_save_smtp", use_container_width=True):
            clean_pwd = re.sub(r"\s+", "", smtp_pwd_in or "")
            updates = {
                "SOC_ALERT_EMAIL": target_email,
                "SMTP_USER": (smtp_user_in or "").strip(),
                "SMTP_APP_PASSWORD": clean_pwd,
                "SMTP_HOST": (smtp_host_in or "smtp.gmail.com").strip(),
                "SMTP_PORT": str(int(smtp_port_in)),
                "SMTP_USE_SSL": "true" if int(smtp_port_in) == 465 else "false",
            }
            for key_name, val_str in updates.items():
                os.environ[key_name] = val_str
            upsert_dotenv_values(get_project_root() / ".env", updates)
            st.session_state[f"{key_prefix}_dispatch_feedback"] = {
                "level": "success",
                "message": "✅ Đã áp dụng cấu hình Gmail SMTP và lưu vào tệp .env!",
            }
            st.rerun()

    notifier_cls = _resolve_email_notifier_cls()
    if notifier_cls is None:
        st.warning("⚠️ Module `SOCEmailNotifier` hiện chưa khả dụng.")
        return None

    persist_cb = persist_fn or persist_incident_state
    notifier = notifier_cls(recipient=target_email)
    em_col1, em_col2 = st.columns(LAYOUT_RATIOS.get("email_dispatch", [1.4, 1]))

    with em_col1:
        if st.button(
            f"📨 Gửi Báo cáo Ngay đến Gmail SOC ({target_email})",
            type="primary",
            key=f"{key_prefix}_send_now",
            use_container_width=True,
        ):
            with st.spinner(f"Đang đóng gói (.docx, .md, .json) và gửi báo cáo tới {target_email}..."):
                delivery = call_with_supported_kwargs(
                    notifier.send_incident_report,
                    report,
                    state=state,
                    recipient=target_email,
                    include_attachments=True,
                    attach_markdown=True,
                    attach_json=True,
                    attach_docx=True,
                )
                try:
                    report.email_delivery = delivery
                except Exception:
                    pass
                if state is not None:
                    try:
                        state.email_delivery = delivery
                    except Exception:
                        pass
                    if isinstance(getattr(state, "workflow_telemetry", None), dict):
                        state.workflow_telemetry["email_delivery"] = (
                            delivery.model_dump(mode="json")
                            if hasattr(delivery, "model_dump")
                            else dict(delivery)
                            if isinstance(delivery, dict)
                            else str(delivery)
                        )
                    persist_cb(state)
                    active_state = st.session_state.get("incident_state")
                    if active_state is not None and getattr(active_state, "incident_id", None) == state.incident_id:
                        st.session_state.incident_state = state

                d_status = str(getattr(delivery, "status", "") or "")
                if d_status == "SENT":
                    st.session_state[f"{key_prefix}_dispatch_feedback"] = {
                        "level": "success",
                        "message": f"✅ Đã gửi báo cáo `{report.report_id}` tới `{target_email}` thành công!",
                    }
                elif d_status == "QUEUED_OUTBOX":
                    out_p = getattr(delivery, "outbox_path", "data/outbox/")
                    st.session_state[f"{key_prefix}_dispatch_feedback"] = {
                        "level": "warning",
                        "message": f"📥 Chưa có Gmail App Password — đã xuất gói email `.eml` vào `{out_p}`.",
                    }
                elif d_status == "SKIPPED_UNCONFIGURED":
                    st.session_state[f"{key_prefix}_dispatch_feedback"] = {
                        "level": "warning",
                        "message": "⚪ Chưa cấu hình SMTP_USER / SMTP_APP_PASSWORD. Hãy mở mục 'Cấu hình Gmail SMTP' bên trên.",
                    }
                else:
                    err_txt = getattr(delivery, "error", None) or getattr(delivery, "detail", "Lỗi không xác định")
                    st.session_state[f"{key_prefix}_dispatch_feedback"] = {
                        "level": "error",
                        "message": f"❌ Gửi Gmail thất bại: {err_txt}",
                    }
                st.rerun()

    with em_col2:
        try:
            eml_bytes = call_with_supported_kwargs(
                notifier.export_eml_bytes,
                report,
                state=state,
                recipient=target_email,
                include_attachments=True,
                attach_markdown=True,
                attach_json=True,
                attach_docx=True,
            )
            st.download_button(
                label="📥 Tải gói Email (.eml kèm đính kèm)",
                data=eml_bytes,
                file_name=f"{report.report_id}.eml",
                mime="message/rfc822",
                key=f"{key_prefix}_dl_eml",
                use_container_width=True,
            )
        except Exception as exc:
            st.caption(f"Không thể tạo tệp .eml: {exc}")

    return delivery_obj


def _reset_live_wazuh_fallback() -> None:
    """Minimal standby reset fallback when `reset_pipeline_fn` callback is omitted."""
    now = datetime.now(timezone.utc)
    st.session_state.evidence_source_mode = "live_wazuh"
    st.session_state.selected_scenario_key = "live_wazuh"
    st.session_state.raw_alerts = []
    st.session_state.incident_state = IncidentState(
        incident_id=f"INC-WAZUH-STANDBY-{now.strftime('%H%M%S')}",
        status=IncidentStatus.NEW,
        raw_logs=[],
        created_at=now,
        updated_at=now,
    )
    st.session_state.current_node = "ingestion"


def render_reports_archive_view(
    state: IncidentState,
    persist_fn: Optional[Callable[[IncidentState], Any]] = None,
    reset_pipeline_fn: Optional[Callable[[str, Optional[str]], Any]] = None,
    generate_report_fn: Optional[Callable[[IncidentState, Any], IncidentReport]] = None,
) -> None:
    """Render View 7 (`06. Agent Reporting`): active NIST report and persistent archive."""
    st.subheader("Lịch sử & Báo cáo Điều tra Sự cố Toàn diện (NIST SP 800-61)")

    persist_cb = persist_fn or persist_incident_state
    report_cb = generate_report_fn or _generate_report_with_agent

    tab_labels = VIEW_TAB_SPECS.get(
        "reports_archive",
        [
            "Báo cáo Sự cố Hiện tại",
            "Kho Lưu trữ Sự cố",
        ],
    )
    tab_rep_current, tab_rep_archive = st.tabs(tab_labels)

    with tab_rep_current:
        st.markdown(f"##### Báo cáo Điều tra Sự cố: `{state.incident_id}`")
        render_incident_timing_banner(state)

        if state.final_report is None:
            st.info(
                "**Báo cáo sự cố chưa được xuất bản.** "
                "Bạn có thể khởi chạy quy trình phân tích ở thanh bên trái "
                "hoặc bấm nút xuất bản tức thì bên dưới."
            )
            col_pub1, _ = st.columns(LAYOUT_RATIOS.get("publish_report", [1.5, 2.5]))
            with col_pub1:
                if st.button("Xuất bản & Lưu Báo cáo Ngay", type="primary", use_container_width=True):
                    with st.spinner("Reporting Agent đang tổng hợp thông tin và sinh báo cáo NIST SP 800-61..."):
                        rep = report_cb(state, st.session_state.get("llm_provider"))
                        state.final_report = rep
                        st.session_state.incident_state = state
                        saved_path = persist_cb(state)
                        st.success(f"Đã xuất bản và lưu trữ sự cố thành công tại: `{saved_path}`")
                        st.rerun()
        else:
            rep = state.final_report
            render_report_export_buttons(rep, key_prefix=f"active_{state.incident_id}")
            st.divider()
            render_soc_email_dispatch_panel(
                rep,
                state=state,
                key_prefix=f"active_email_{state.incident_id}",
                persist_fn=persist_cb,
            )
            st.divider()
            if st.button(
                "💾 Lưu vào Kho Lưu trữ",
                use_container_width=True,
                help="Lưu đè trạng thái hiện tại vào kho lưu trữ disk",
            ):
                persist_cb(state)
                st.success(f"Đã lưu: `{state.incident_id}`")

            st.divider()
            st.markdown(generate_markdown_report(rep))

    with tab_rep_archive:
        store = IncidentStore()
        historical_incidents = store.list_incidents(limit=100)

        if not historical_incidents:
            st.markdown(render_empty_archive_html(), unsafe_allow_html=True)
            col_empty1, col_empty2 = st.columns(LAYOUT_RATIOS.get("empty_archive_2", [1, 1]))
            with col_empty1:
                if st.button("🚀 Lưu Sự cố Đang Phân tích Hiện tại vào Kho", type="primary", use_container_width=True):
                    persist_cb(state)
                    st.success(f"Đã lưu thành công sự cố `{state.incident_id}` vào kho!")
                    st.rerun()
            with col_empty2:
                if st.button("🔄 Nạp Cảnh báo Mới từ Wazuh Live", use_container_width=True):
                    st.session_state.evidence_source_mode = "live_wazuh"
                    if callable(reset_pipeline_fn):
                        reset_pipeline_fn("live_wazuh", None)
                    else:
                        _reset_live_wazuh_fallback()
                    st.rerun()
            return

        total_archived = len(historical_incidents)
        total_with_reports = sum(1 for inc in historical_incidents if inc.final_report is not None)
        total_critical_high = sum(
            1 for inc in historical_incidents if getattr(inc, "severity", None) in {SeverityLevel.CRITICAL, SeverityLevel.HIGH}
        )

        kpi_col1, kpi_col2, kpi_col3 = st.columns(LAYOUT_RATIOS.get("archive_kpi_3", 3))
        kpi_col1.metric("Tổng Sự cố Đã Lưu", f"{total_archived} sự cố")
        kpi_col2.metric("Báo cáo NIST Hoàn chỉnh", f"{total_with_reports}/{total_archived}")
        kpi_col3.metric("Sự cố Nguy cấp / Cao", f"{total_critical_high}")

        st.write("")
        st.markdown("##### Bảng Tổng hợp Lịch sử Sự cố:")

        table_rows = []
        for inc in historical_incidents:
            sev_val = inc.severity.value if hasattr(inc.severity, "value") else str(inc.severity or "UNKNOWN")
            status_val = inc.status.value if hasattr(inc.status, "value") else str(inc.status or "UNKNOWN")
            has_rep = "Đã xuất bản" if inc.final_report else "Chưa có"

            if inc.final_report and inc.final_report.executive_summary:
                summary_text = inc.final_report.executive_summary[:90] + "..."
            elif inc.rca_result and inc.rca_result.root_cause_summary:
                summary_text = inc.rca_result.root_cause_summary[:90] + "..."
            else:
                summary_text = f"Sự cố {inc.attack_type or 'Chưa phân loại'} ({len(inc.raw_logs)} logs)"

            created_str = format_vn_time(inc.created_at, VN_DATETIME_ARCHIVE_FORMAT)
            table_rows.append(
                {
                    "Mã Sự Cố": inc.incident_id,
                    "Thời Gian Ghi Nhận": created_str,
                    "Loại Tấn Công": inc.attack_type or "Chưa phân loại",
                    "Mức Độ": sev_val,
                    "Trạng Thái": status_val,
                    "Báo Cáo": has_rep,
                    "Tóm Tắt Điều Tra": summary_text,
                }
            )

        st.dataframe(
            table_rows,
            use_container_width=True,
            column_config=build_streamlit_column_config(get_archive_table_column_config()),
        )

        st.divider()
        st.markdown("##### 🔍 Khám nghiệm Chi tiết & Tải Báo cáo Sự cố Lịch sử:")

        incident_dict = {inc.incident_id: inc for inc in historical_incidents}
        incident_labels = [
            f"[{format_vn_time(inc.created_at, VN_DATETIME_SELECT_FORMAT)}] {inc.incident_id} — "
            f"{inc.attack_type or 'Mới tiếp nhận'} "
            f"({inc.severity.value if hasattr(inc.severity, 'value') else inc.severity})"
            for inc in historical_incidents
        ]
        incident_keys = [inc.incident_id for inc in historical_incidents]

        selected_idx = st.selectbox(
            "Chọn sự cố cần xem chi tiết:",
            options=range(len(incident_keys)),
            format_func=lambda idx: incident_labels[idx],
        )
        selected_inc = incident_dict[incident_keys[selected_idx]]

        act_col1, act_col2 = st.columns(LAYOUT_RATIOS.get("archive_actions", [1.5, 1]))
        with act_col1:
            if st.button(
                f"📂 Nạp (Load) Sự cố `{selected_inc.incident_id}` vào Phiên làm việc Hiện tại",
                type="primary",
                use_container_width=True,
                help="Nạp toàn bộ bối cảnh sự cố này vào Dashboard để xem phả hệ Sysmon, MITRE ATT&CK và trao đổi với Trợ lý SOC",
            ):
                st.session_state.incident_state = selected_inc
                st.session_state.raw_alerts = extract_raw_alert_dicts(selected_inc)
                st.session_state.current_node = infer_current_node(selected_inc)
                st.success(
                    f"✅ Đã nạp thành công sự cố `{selected_inc.incident_id}` vào phiên làm việc! "
                    "Hãy chuyển sang các Tab khác để xem chi tiết."
                )
                st.rerun()

        with act_col2:
            if st.button(
                f"🗑️ Xóa Sự cố `{selected_inc.incident_id}`",
                use_container_width=True,
                help="Xóa vĩnh viễn tệp JSON của sự cố này khỏi ổ đĩa",
            ):
                store.delete_incident(selected_inc.incident_id)
                st.warning(f"Đã xóa sự cố `{selected_inc.incident_id}` khỏi kho lưu trữ.")
                st.rerun()

        st.write("")
        meta_col1, meta_col2, meta_col3, meta_col4 = st.columns(LAYOUT_RATIOS.get("archive_meta_4", 4))
        meta_col1.markdown(f"**Loại tấn công:** `{selected_inc.attack_type or 'N/A'}`")
        meta_col2.markdown(
            f"**Mức độ:** `{selected_inc.severity.value if hasattr(selected_inc.severity, 'value') else selected_inc.severity}`"
        )
        raw_st = selected_inc.status.value if hasattr(selected_inc.status, "value") else str(selected_inc.status)
        meta_col3.markdown(
            f"**Trạng thái phân tích:** `{STATUS_DISPLAY_MAP.get(str(raw_st).upper(), raw_st)}`"
        )
        meta_col4.markdown(
            f"**Số lượng IoC:** `{len(selected_inc.threat_intel.extracted_iocs) if selected_inc.threat_intel and selected_inc.threat_intel.extracted_iocs else 0}`"
        )
        render_incident_timing_banner(selected_inc)

        with st.expander(f"🔎 Xem Bằng chứng & IoCs đã phát hiện ({selected_inc.incident_id})", expanded=False):
            iocs_preview = format_ioc_table_data(selected_inc.threat_intel)
            if iocs_preview:
                st.dataframe(iocs_preview, use_container_width=True)
            else:
                st.caption("Chưa ghi nhận danh sách IoC trong sự cố này.")

        if selected_inc.final_report is None:
            st.info("Sự cố này chưa có Báo cáo Điều tra Toàn diện.")
            if st.button("📝 Sinh Báo cáo Ngay cho Sự cố Này", key=f"gen_rep_{selected_inc.incident_id}"):
                with st.spinner("Đang sinh báo cáo NIST SP 800-61..."):
                    rep = report_cb(selected_inc, st.session_state.get("llm_provider"))
                    selected_inc.final_report = rep
                    store.save_incident(selected_inc)
                    st.success("Đã sinh và lưu báo cáo thành công!")
                    st.rerun()
        else:
            rep_hist = selected_inc.final_report
            render_report_export_buttons(rep_hist, key_prefix=f"hist_{selected_inc.incident_id}")
            st.divider()
            render_soc_email_dispatch_panel(
                rep_hist,
                state=selected_inc,
                key_prefix=f"hist_email_{selected_inc.incident_id}",
                persist_fn=persist_cb,
            )

            with st.expander("📄 Đọc Toàn văn Báo cáo Sự cố Lịch sử (Markdown Preview)", expanded=True):
                st.markdown(generate_markdown_report(rep_hist))


__all__ = [
    "generate_markdown_report",
    "generate_json_report",
    "generate_docx_report",
    "render_report_export_buttons",
    "render_soc_email_dispatch_panel",
    "render_reports_archive_view",
]
