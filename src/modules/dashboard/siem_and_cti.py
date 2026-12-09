# -*- coding: utf-8 -*-
"""Wazuh SIEM evidence table, IoC reputation table, and Live CTI Hunter view."""

import importlib
from typing import Any, Callable, Dict, List, Optional, Tuple

import streamlit as st

from design.logic.dashboard_flow import (
    CTI_INDICATOR_TYPE_OPTIONS,
    LAYOUT_RATIOS,
    VIEW_TAB_SPECS,
)
from design.modules.dashboard.siem_and_cti import (
    get_alert_table_column_config,
    get_ioc_table_column_config,
    render_cti_lookup_result_html,
    render_ioc_summary_box_html,
)
from src.lib.config import get_cti_feed_availability
from src.lib.network_utils import detect_and_validate_ioc
from src.lib.schemas import ThreatIntelEnrichment
from src.lib.state import IncidentState
from src.modules.dashboard.assessment_rca import render_mitre_matrix


def build_streamlit_column_config(spec_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Convert pure design column specifications into Streamlit `st.column_config` objects."""
    col_cfg: Dict[str, Any] = {}
    for col_name, spec in spec_map.items():
        col_type = str(spec.get("type", "text")).lower()
        label = str(spec.get("label", col_name))
        if col_type == "number":
            kwargs: Dict[str, Any] = {}
            if spec.get("help") is not None:
                kwargs["help"] = spec["help"]
            col_cfg[col_name] = st.column_config.NumberColumn(label, **kwargs)
        elif col_type == "progress":
            kwargs = {
                "format": spec.get("format", "%d"),
                "min_value": spec.get("min_value", 0),
                "max_value": spec.get("max_value", 100),
            }
            if spec.get("help") is not None:
                kwargs["help"] = spec["help"]
            col_cfg[col_name] = st.column_config.ProgressColumn(label, **kwargs)
        else:
            kwargs = {}
            if spec.get("width") is not None:
                kwargs["width"] = spec["width"]
            if spec.get("help") is not None:
                kwargs["help"] = spec["help"]
            col_cfg[col_name] = st.column_config.TextColumn(label, **kwargs)
    return col_cfg


def render_evidence_siem_view(
    state: IncidentState,
    raw_alerts: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """Render Wazuh SIEM alert table and raw JSON evidence expander."""
    st.subheader("Bằng chứng Cảnh báo Wazuh SIEM & Nhật ký Thực nghiệm")

    alerts = raw_alerts if raw_alerts is not None else st.session_state.get("raw_alerts", [])
    st.markdown(
        f"**Số lượng cảnh báo trong kịch bản:** `{len(alerts)}` | "
        f"**Đã phân tích:** `{len(state.parsed_events)}` sự kiện."
    )

    if alerts:
        alert_rows = []
        for idx, alert in enumerate(alerts, start=1):
            rule = alert.get("rule", {})
            agent = alert.get("agent", {})
            data_field = alert.get("data", {})
            alert_rows.append(
                {
                    "#": idx,
                    "Rule ID": rule.get("id", "N/A"),
                    "Level": rule.get("level", 0),
                    "Mô tả Luật": rule.get("description", "N/A"),
                    "Agent": agent.get("name", "N/A"),
                    "IP Nguồn": data_field.get("srcip")
                    or data_field.get("win", {}).get("eventdata", {}).get("ipAddress", "N/A"),
                    "IP Đích": data_field.get("dstip", "N/A"),
                }
            )

        st.dataframe(
            alert_rows,
            use_container_width=True,
            column_config=build_streamlit_column_config(get_alert_table_column_config()),
        )

        with st.expander(
            "Khám nghiệm Dữ liệu Nhật ký Thô & Bằng chứng Gốc (Wazuh Telemetry Raw Alerts JSON)",
            expanded=False,
        ):
            st.caption(
                "Dữ liệu payload JSON gốc được thu thập từ máy chủ Wazuh SIEM "
                "phục vụ đối soát toàn diện khi được yêu cầu:"
            )
            for idx, alert in enumerate(alerts, start=1):
                st.markdown(
                    f"**Cảnh báo #{idx}:** Rule `{alert.get('rule', {}).get('id')}` - "
                    f"{alert.get('rule', {}).get('description')}"
                )
                st.json(alert)
    else:
        st.info("Chưa có dữ liệu cảnh báo nào được nạp.")


def format_ioc_table_data(threat_intel: Optional[ThreatIntelEnrichment]) -> List[Dict[str, Any]]:
    """Format `ThreatIntelEnrichment.extracted_iocs` into clean deduplicated dataframe rows."""
    if not threat_intel or not threat_intel.extracted_iocs:
        return []

    rows: List[Dict[str, Any]] = []
    seen = set()
    for ioc in threat_intel.extracted_iocs:
        val = str(ioc.value or "").strip()
        ioc_type = str(ioc.ioc_type or "UNKNOWN").upper().strip()

        if val.upper().startswith("SHA256="):
            ioc_type = "SHA-256"
            val = val[7:].strip()
        elif val.upper().startswith("MD5="):
            ioc_type = "MD5"
            val = val[4:].strip()
        elif len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val):
            ioc_type = "SHA-256"
        elif len(val) == 32 and all(c in "0123456789abcdefABCDEF" for c in val):
            ioc_type = "MD5"

        key = (ioc_type, val)
        if key in seen:
            continue
        seen.add(key)

        score = ioc.reputation_score if ioc.reputation_score is not None else 0
        if score >= 80 or ioc.is_malicious:
            assessment = "Độc hại nguy cấp (Critical)"
        elif score >= 50:
            assessment = "Độc hại (Suspicious)"
        elif score > 0:
            assessment = "Cảnh báo (Low)"
        else:
            assessment = "Đã thẩm định (Benign)"

        display_type = "IPv4" if ioc_type == "IPV4" else ("IPv6" if ioc_type == "IPV6" else ioc_type)

        rows.append(
            {
                "Loại IoC": display_type,
                "Giá trị Chỉ số": val,
                "Điểm Độc hại": score,
                "Điểm Nguy cơ": score,
                "Đánh giá": assessment,
                "Đánh giá CTI": assessment,
                "Nhóm Tấn công": ioc.threat_actor or "Chưa định danh",
                "Nguồn Thẩm định": str(ioc.details.get("source", ioc.details.get("verdict", "VirusTotal & OTX"))),
            }
        )
    return rows


def render_ioc_table(threat_intel: Optional[ThreatIntelEnrichment]) -> None:
    """Render the Dark SOC IoC table and Threat Actors / CTI feeds summary card."""
    st.markdown("#### Danh sách Chỉ số Xâm phạm (IoC Table)")

    if threat_intel is None:
        st.info("Sự cố chưa chuyển qua Threat Intel Agent (hoặc đã được đóng sớm do False Positive).")
        return

    extracted_iocs = threat_intel.extracted_iocs or []
    raw_summary = str(threat_intel.enrichment_summary or "").strip()

    if not extracted_iocs:
        st.info(
            "Agent 03 đã hoàn tất phân tích: không phát hiện IoC mạng/hash ngoại lai "
            "(IP công cộng, Domain, URL, File Hash) vì đây là sự cố hành vi nội bộ Endpoint — "
            "xem ánh xạ kỹ thuật MITRE ATT&CK bên dưới."
        )
        if not raw_summary or "0/0 IoC" in raw_summary:
            summary_text = (
                "Không có IoC mạng/hash bên ngoài (sự cố hành vi nội bộ Endpoint). "
                "Đánh giá mối đe dọa được xác định qua ánh xạ kỹ thuật MITRE ATT&CK và phân tích ngữ cảnh RCA."
            )
        else:
            summary_text = raw_summary
    else:
        data = format_ioc_table_data(threat_intel)
        st.dataframe(
            data,
            use_container_width=True,
            column_config=build_streamlit_column_config(get_ioc_table_column_config()),
        )
        summary_text = (
            raw_summary
            or "Đã hoàn tất phân tích bóc tách và đối soát với các cơ sở dữ liệu tình báo an ninh mạng."
        )

    actors = threat_intel.related_threat_actors or []
    feed_avail = get_cti_feed_availability()

    st.markdown(
        render_ioc_summary_box_html(
            actors=list(actors),
            summary_text=summary_text,
            vt_live=bool(feed_avail.get("virustotal")),
            abuse_live=bool(feed_avail.get("abuseipdb")),
            otx_live=bool(feed_avail.get("otx")),
        ),
        unsafe_allow_html=True,
    )


def _validate_live_cti_ioc(chosen_type: str, raw_val: str) -> Tuple[bool, str, str, str]:
    """Validate Live CTI Hunter input via `src.lib.network_utils.detect_and_validate_ioc`."""
    v = str(raw_val or "").strip()
    if not v:
        return False, "Vui lòng nhập giá trị chỉ số IoC cần tra cứu.", "UNKNOWN", v

    ip_ok, ip_norm, _, _ = detect_and_validate_ioc("IP Address", v)
    hash_ok, hash_norm, _, _ = detect_and_validate_ioc("File Hash", v)
    dom_ok, dom_norm, _, _ = detect_and_validate_ioc("Domain / URL", v)

    if ip_ok:
        real_type, clean_val = "IP Address", ip_norm
    elif hash_ok:
        real_type, clean_val = "File Hash (SHA256/MD5)", hash_norm
    elif dom_ok:
        real_type, clean_val = "Domain / URL", dom_norm
    else:
        real_type, clean_val = "UNKNOWN", v

    if "Auto-Detect" in chosen_type or "tự động" in chosen_type.lower():
        if real_type == "UNKNOWN":
            return (
                False,
                f"Giá trị '{v}' không thuộc định dạng IP, Domain hay File Hash (MD5/SHA256) hợp lệ.",
                real_type,
                v,
            )
        return True, "", real_type, clean_val

    if chosen_type == "IP Address" and not ip_ok:
        return False, f"Giá trị nhập vào là {real_type}, không phải địa chỉ IP!", real_type, v

    if "Hash" in chosen_type and not hash_ok:
        return False, f"Giá trị nhập vào là {real_type}, không phải mã băm MD5/SHA256!", real_type, v

    if "Domain" in chosen_type and not dom_ok:
        return False, f"Giá trị nhập vào là {real_type}, không phải tên miền/URL!", real_type, v

    return True, "", real_type, clean_val


def _resolve_threat_intel_tools_cls() -> Any:
    """Lazily load `ThreatIntelTools` from Tier 2 `src.modules.wazuh` or legacy `src.tools`."""
    for mod_name in ("src.modules.wazuh.threat_intel_client", "src.tools.threat_intel"):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "ThreatIntelTools", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    return None


def render_live_cti_hunter(
    lookup_fn: Optional[Callable[[str, str], Any]] = None,
) -> None:
    """Render the interactive Live CTI Hunter lookup tab."""
    st.markdown("#### 🔎 Tra Cứu & Thẩm Định Chỉ Số Xâm Phạm Độc Lập")
    st.caption(
        "Công cụ cho phép chuyên viên SOC trực tiếp truy vấn danh tiếng bất kỳ địa chỉ IP, "
        "Domain hoặc File Hash với hệ thống CTI:"
    )

    col_in1, col_in2, col_in3 = st.columns(LAYOUT_RATIOS.get("cti_lookup", [1.2, 2, 1]))
    with col_in1:
        lookup_type = st.selectbox(
            "Loại Chỉ Số (Indicator Type):",
            options=CTI_INDICATOR_TYPE_OPTIONS,
            index=0,
        )
    with col_in2:
        lookup_query = st.text_input(
            "Giá trị Chỉ số Cần Tra cứu:",
            value="194.26.29.112",
            key="cti_lookup_input",
        )
    with col_in3:
        st.write("")
        st.write("")
        btn_lookup = st.button("🔍 Tra Cứu CTI Ngay", type="primary", use_container_width=True)

    if btn_lookup and lookup_query:
        is_valid, err_msg, actual_type, clean_query = _validate_live_cti_ioc(lookup_type, lookup_query)
        if not is_valid:
            st.error(f"❌ **Không khớp định dạng:** {err_msg}")
            st.warning(
                f"💡 **Gợi ý khắc phục:** Giá trị bạn vừa nhập được nhận diện là **{actual_type}**. "
                "Hãy chọn đúng loại chỉ số hoặc chuyển sang **'✨ Tự động nhận diện (Auto-Detect)'** để tra cứu!"
            )
            return

        with st.spinner(f"Đang truy vấn cơ sở dữ liệu CTI cho {actual_type}: `{clean_query}`..."):
            if callable(lookup_fn):
                res = lookup_fn(actual_type, clean_query)
            else:
                tools_cls = _resolve_threat_intel_tools_cls()
                if tools_cls is None:
                    st.error("❌ Module ThreatIntelTools hiện chưa khả dụng.")
                    return
                if actual_type == "IP Address":
                    res = tools_cls.lookup_ip(clean_query)
                elif "Hash" in actual_type:
                    res = tools_cls.lookup_hash(clean_query)
                else:
                    res = tools_cls.lookup_domain(clean_query)

        details = getattr(res, "details", {}) or {}
        if details.get("status") == "invalid_format":
            st.error(f"❌ Lỗi định dạng từ CTI Engine: {details.get('error')}")
            return

        st.markdown(
            render_cti_lookup_result_html(
                value=str(getattr(res, "value", clean_query)),
                actual_type=actual_type,
                reputation_score=int(getattr(res, "reputation_score", 0) or 0),
                is_malicious=bool(getattr(res, "is_malicious", False)),
                threat_actor=getattr(res, "threat_actor", None),
                source=str(details.get("source", "CTI Verified")),
            ),
            unsafe_allow_html=True,
        )


def render_ioc_siem_view(
    state: IncidentState,
    lookup_fn: Optional[Callable[[str, str], Any]] = None,
) -> None:
    """Render View 5 (`🛡️ IOC & SIEM`): 4 CTI KPIs and 3 tabs (IoC Table, MITRE, Live CTI Hunter)."""
    st.subheader("🛡️ Trung Tâm Tình Báo Mối Đe Dọa (CTI) & Chỉ Số Xâm Phạm (IoC Console)")
    st.caption(
        "Đối soát đa chiều chỉ số IoC thời gian thực với VirusTotal, AlienVault OTX, AbuseIPDB "
        "và ánh xạ khung ma trận MITRE ATT&CK Enterprise."
    )

    ti = state.threat_intel
    raw_iocs = getattr(ti, "extracted_iocs", []) if ti else []
    seen_vals = set()
    clean_iocs = []
    for item in raw_iocs:
        v = str(item.value or "").strip()
        if v and v not in seen_vals:
            seen_vals.add(v)
            clean_iocs.append(item)

    total_cnt = len(clean_iocs)
    mal_cnt = sum(1 for i in clean_iocs if i.is_malicious or (i.reputation_score or 0) >= 70)
    actors_list = getattr(ti, "related_threat_actors", []) if ti else []
    tech_list = getattr(ti, "mitre_techniques", []) if ti else []

    if mal_cnt > 0:
        ioc_delta = "Đã gắn cờ CTI"
        ioc_delta_color = "inverse"
    elif total_cnt == 0:
        ioc_delta = "Hành vi nội bộ (0 IoC mạng)"
        ioc_delta_color = "off"
    else:
        ioc_delta = "Chưa ghi nhận độc hại"
        ioc_delta_color = "normal"

    c_kpi1, c_kpi2, c_kpi3, c_kpi4 = st.columns(LAYOUT_RATIOS.get("cti_kpi_4", 4))
    c_kpi1.metric("🔍 Tổng IoCs Bóc Tách", f"{total_cnt} chỉ số")
    c_kpi2.metric(
        "🚨 IoC Độc Hại Xác Nhận",
        f"{mal_cnt} độc hại",
        delta=ioc_delta,
        delta_color=ioc_delta_color,
    )
    c_kpi3.metric("🎯 Kỹ Thuật MITRE ATT&CK", f"{len(tech_list)} kỹ thuật")
    c_kpi4.metric(
        "🏴‍☠️ Threat Actors / APT",
        f"{len(actors_list)} nhóm",
        help=", ".join(actors_list) if actors_list else "Chưa định danh",
    )

    st.divider()

    tab_labels = VIEW_TAB_SPECS.get(
        "ioc_siem",
        [
            "🛡️ 1. Bảng Chỉ Số Xâm Phạm (IoC Table)",
            "🎯 2. Ma Trận Kỹ Thuật MITRE ATT&CK",
            "🔎 3. Tra Cứu Tình Báo Trực Tiếp (Live CTI Hunter)",
        ],
    )
    tab_cti_ioc, tab_cti_mitre, tab_cti_lookup = st.tabs(tab_labels)

    with tab_cti_ioc:
        render_ioc_table(state.threat_intel)

    with tab_cti_mitre:
        render_mitre_matrix(state.threat_intel, state.rca_result)

    with tab_cti_lookup:
        render_live_cti_hunter(lookup_fn=lookup_fn)


__all__ = [
    "build_streamlit_column_config",
    "render_evidence_siem_view",
    "format_ioc_table_data",
    "render_ioc_table",
    "render_live_cti_hunter",
    "render_ioc_siem_view",
]
