# -*- coding: utf-8 -*-
"""MITRE ATT&CK Matrix, Sysmon Process Tree, 5-Whys, Ishikawa, CIA & Integrity Gate view."""

import html
from typing import Any, Dict, List, Optional

import streamlit as st

from design.logic.dashboard_flow import LAYOUT_RATIOS, VIEW_TAB_SPECS
from design.tokens import colors
from design.modules.dashboard.assessment_rca import (
    render_cia_triad_card_html,
    render_compliance_summary_html,
    render_five_whys_header_html,
    render_ishikawa_card_html,
    render_mitre_tactic_card_html,
    render_mitre_technique_card_html,
    render_process_node_card_html,
)
from src.lib.grounded_report_views import (
    extract_grounded_five_whys,
    extract_grounded_impact,
    extract_grounded_ishikawa,
    extract_grounded_operational_metrics,
    extract_grounded_verification_gate,
)
from src.lib.mitre_catalog import MITRE_TECHNIQUE_METADATA
from src.lib.schemas import RootCauseAnalysis, ThreatIntelEnrichment
from src.lib.state import IncidentState
from src.modules.dashboard.kpi_and_banners import (
    render_attack_detection_banner,
    render_incident_timing_banner,
    render_kpi_cards,
)


def extract_mitre_data(
    threat_intel: Optional[ThreatIntelEnrichment],
    rca: Optional[RootCauseAnalysis],
) -> Dict[str, Any]:
    """Extract unique MITRE ATT&CK Tactics and Techniques from CTI and RCA results."""
    tactics: List[str] = []
    techniques: List[str] = []

    if rca and rca.mitre_tactics:
        tactics = list(dict.fromkeys(rca.mitre_tactics))

    if threat_intel and threat_intel.mitre_techniques:
        techniques = list(dict.fromkeys(threat_intel.mitre_techniques))

    return {
        "tactics": tactics,
        "techniques": techniques,
        "total_tactics": len(tactics),
        "total_techniques": len(techniques),
    }


def render_mitre_matrix(
    threat_intel: Optional[ThreatIntelEnrichment],
    rca: Optional[RootCauseAnalysis],
) -> None:
    """Render MITRE ATT&CK Tactics and Techniques cards using Dark SOC design templates."""
    st.markdown("#### 🎯 Ma trận Chiến thuật & Kỹ thuật MITRE ATT&CK")

    mitre_data = extract_mitre_data(threat_intel, rca)
    tactics = mitre_data["tactics"]
    techniques = mitre_data["techniques"]

    if not tactics and not techniques:
        st.info("Chưa có thông tin định danh MITRE ATT&CK trong sự cố hiện tại.")
        return

    col1, col2 = st.columns(LAYOUT_RATIOS.get("mitre", [1, 1.2]))

    with col1:
        st.markdown("##### 🏹 Chiến thuật (Tactics)")
        if tactics:
            for tactic in tactics:
                st.markdown(render_mitre_tactic_card_html(tactic), unsafe_allow_html=True)
        else:
            st.caption("Chưa xác định Chiến thuật cụ thể.")

    with col2:
        st.markdown("##### 🛠️ Kỹ thuật (Techniques)")
        if techniques:
            for tech in techniques:
                meta = MITRE_TECHNIQUE_METADATA.get(
                    tech,
                    {
                        "name": tech,
                        "tactic": "Chiến thuật liên kết",
                        "description": "Kỹ thuật được bóc tách từ dấu vết cảnh báo SIEM.",
                    },
                )
                st.markdown(
                    render_mitre_technique_card_html(
                        tech_id=tech,
                        tech_name=meta["name"],
                        tech_desc=meta.get("description", ""),
                    ),
                    unsafe_allow_html=True,
                )
        else:
            st.caption("Chưa xác định Kỹ thuật cụ thể.")


def format_process_tree_data(rca: Optional[RootCauseAnalysis]) -> List[Dict[str, Any]]:
    """Format `rca.process_tree` into serializable dicts for UI rendering and unit tests."""
    if not rca or not rca.process_tree:
        return []

    return [
        {
            "pid": p.process_id,
            "name": p.process_name,
            "cmd": p.command_line,
            "parent_id": p.parent_id,
            "is_origin": p.is_malicious_origin,
        }
        for p in rca.process_tree
    ]


def format_timeline_data(rca: Optional[RootCauseAnalysis]) -> List[str]:
    """Return `rca.attack_timeline` entries as a list of strings."""
    if not rca or not rca.attack_timeline:
        return []
    return list(rca.attack_timeline)


def render_process_tree(rca: Optional[RootCauseAnalysis]) -> None:
    """Render the Sysmon process lineage tree and attack timeline tabs."""
    st.subheader("🌲 Cây Tiến trình Sysmon & Dòng Thời gian Tấn công (Process Lineage & Timeline)")

    if not rca:
        st.info("Chưa có kết quả phân tích nguyên nhân gốc rễ (RCA Agent chưa chạy).")
        return

    st.markdown(f"**Cửa ngõ Xâm nhập Ban đầu (Initial Access Vector):** `{rca.initial_access_vector}`")
    st.markdown(f"**Tóm lược Nguyên nhân Gốc rễ:** {rca.root_cause_summary}")

    tab_tree_label, tab_tl_label = VIEW_TAB_SPECS.get(
        "process_tree",
        ["🌳 Cây Tiến trình (Process Lineage)", "⏱️ Dòng Thời gian (Attack Timeline)"],
    )
    tab_tree, tab_timeline = st.tabs([tab_tree_label, tab_tl_label])

    with tab_tree:
        tree_data = format_process_tree_data(rca)
        if tree_data:
            for item in tree_data:
                st.markdown(
                    render_process_node_card_html(
                        name=item["name"],
                        pid=item["pid"],
                        parent_id=item["parent_id"],
                        cmd=item["cmd"],
                        is_origin=bool(item["is_origin"]),
                    ),
                    unsafe_allow_html=True,
                )
        else:
            st.caption("Không ghi nhận cây tiến trình Sysmon chi tiết.")

    with tab_timeline:
        timeline = format_timeline_data(rca)
        if timeline:
            for idx, entry in enumerate(timeline, start=1):
                st.markdown(f"**{idx}.** {entry}")
        else:
            st.caption("Không có dữ liệu timeline sự kiện.")


def _extract_correlation_trace(state: Optional[IncidentState]) -> Optional[Dict[str, Any]]:
    """Extract existing 4-stage CorrelationTrace from `state` or build lazily."""
    if state is None:
        return None
    telemetry = getattr(state, "workflow_telemetry", None) or {}
    existing = telemetry.get("correlation_trace")
    if isinstance(existing, dict) and isinstance(existing.get("stages"), dict):
        return existing
    try:
        from src.modules.pi.correlation_trace import build_correlation_trace

        return build_correlation_trace(state, mode="passive", pass_number=1)
    except Exception:
        return None


def build_correlation_trace_html(trace: Dict[str, Any]) -> str:
    """Build escaped HTML card rendering the 4-stage PI CorrelationTrace."""
    mode = str(trace.get("mode") or "passive").strip().lower()
    pass_num = int(trace.get("pass_number") or (2 if mode == "active" else 1))
    is_active = mode == "active" or pass_num >= 2
    mode_badge = "ACTIVE PASS 2" if is_active else "PASSIVE PASS 1"
    badge_color = colors.AMBER_LIGHT if is_active else colors.SKY_LIGHT
    badge_bg = "rgba(245, 158, 11, 0.14)" if is_active else "rgba(56, 189, 248, 0.14)"

    delegated = [html.escape(str(a)) for a in (trace.get("delegated_agents") or []) if str(a).strip()]
    delegated_html = ", ".join(f"<code>{a}</code>" for a in delegated) if delegated else "<em>Chưa có agent ủy quyền</em>"

    user_req = str(trace.get("user_request") or "").strip()
    user_req_html = (
        f'<div style="margin-top: 8px; padding: 6px 10px; border-radius: 6px; '
        f'background: {colors.BG_BLACK_OVERLAY_20}; color: {colors.TEXT_BODY}; font-size: 0.85rem;">'
        f'<strong>Yêu cầu Active Mode:</strong> {html.escape(user_req)}</div>'
        if user_req
        else ""
    )

    stages = trace.get("stages") or {}
    cause = stages.get("cause") or {}
    reasoning = stages.get("reasoning") or {}
    detection = stages.get("detection") or {}
    presentation = stages.get("presentation") or {}

    patient_zero = cause.get("patient_zero") or {}
    pz_name = patient_zero.get("process_name") if isinstance(patient_zero, dict) else None
    cause_body = (
        f"Vector: <strong>{html.escape(str(cause.get('initial_access_vector') or 'Chưa xác định'))}</strong><br>"
        f"Patient Zero: <code>{html.escape(str(pz_name or 'N/A'))}</code><br>"
        f"{html.escape(str(cause.get('root_cause_summary') or '')[:220])}"
    )

    tactics = ", ".join(html.escape(str(t)) for t in (reasoning.get("mitre_tactics") or [])) or "N/A"
    feedback_txt = str(reasoning.get("analyst_feedback") or "").strip()
    reasoning_body = (
        f"Triage: {html.escape(str(reasoning.get('triage_summary') or 'N/A')[:180])}<br>"
        f"MITRE Tactics: <code>{tactics}</code>"
        + (f"<br>Feedback/Pass-2: <em>{html.escape(feedback_txt[:140])}</em>" if feedback_txt else "")
    )

    techs = ", ".join(html.escape(str(t)) for t in (detection.get("mitre_techniques") or [])) or "N/A"
    det_flag = "True Positive" if detection.get("is_incident") else "Benign / Non-Incident"
    detection_body = (
        f"Kết luận: <strong>{html.escape(det_flag)}</strong> | "
        f"Severity: <code>{html.escape(str(detection.get('severity') or 'LOW'))}</code> | "
        f"IoCs: <code>{len(detection.get('iocs') or [])}</code><br>"
        f"Loại: {html.escape(str(detection.get('attack_type') or 'N/A'))}<br>"
        f"MITRE: <code>{techs}</code>"
    )

    pres_body = (
        f"Trạng thái: <code>{html.escape(str(presentation.get('status') or 'N/A'))}</code> | "
        f"Hành động: <code>{len(presentation.get('recommended_actions') or [])}</code> "
        f"(HITL chờ: <code>{int(presentation.get('hitl_pending_count') or 0)}</code>)<br>"
        f"{html.escape(str(presentation.get('executive_summary') or '')[:220])}"
    )

    citations = reasoning.get("rag_citations") or []
    cit_items: List[str] = []
    for cit in citations[:6]:
        if isinstance(cit, dict):
            cid = html.escape(str(cit.get("id") or cit.get("title") or "doc"))
            col = html.escape(str(cit.get("collection") or cit.get("source_collection") or ""))
            scope = html.escape(str(cit.get("rag_scope") or "shared"))
            cit_items.append(f"<code>[{scope}] {cid}</code> ({col})")
        else:
            cit_items.append(f"<code>{html.escape(str(cit))}</code>")
    citations_html = ", ".join(cit_items) if cit_items else "<em>Chưa có trích dẫn Scoped RAG</em>"

    step_cards = [
        ("1. Nguyên nhân", cause_body, colors.RED_LIGHT),
        ("2. Suy luận", reasoning_body, colors.SKY_LIGHT),
        ("3. Phát hiện", detection_body, colors.AMBER_LIGHT),
        ("4. Hiển thị", pres_body, colors.EMERALD_LIGHT),
    ]
    cards_markup = "".join(
        f'<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; '
        f'border-top: 3px solid {accent}; border-radius: 8px; padding: 14px 16px;">'
        f'<div style="color: {accent}; font-weight: 800; font-size: 1.15rem; margin-bottom: 8px;">{html.escape(title)}</div>'
        f'<div style="color: {colors.TEXT_BODY}; font-size: 1.02rem; line-height: 1.5;">{body}</div>'
        f'</div>'
        for title, body, accent in step_cards
    )

    return (
        f'<div style="background: {colors.BG_SURFACE}; border: 1px solid {colors.BORDER_DEFAULT}; '
        f'border-radius: 10px; padding: 18px; margin: 12px 0;">'
        f'<div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">'
        f'<strong style="color: {colors.TEXT_HEADING}; font-size: 1.25rem;">Chuỗi Truy vết Tương quan 4 Giai đoạn (PI CorrelationTrace)</strong>'
        f'<span style="background: {badge_bg}; color: {badge_color}; border: 1px solid {badge_color}; '
        f'padding: 4px 12px; border-radius: 999px; font-size: 0.94rem; font-weight: 800;">{html.escape(mode_badge)}</span>'
        f'</div>'
        f'<div style="color: {colors.TEXT_MUTED}; font-size: 1rem; margin-top: 8px;">'
        f'<strong>PI Agents ủy quyền:</strong> {delegated_html}</div>'
        f'{user_req_html}'
        f'<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-top: 14px;">'
        f'{cards_markup}'
        f'</div>'
        f'<div style="color: {colors.TEXT_MUTED}; font-size: 0.96rem; margin-top: 12px;">'
        f'<strong>Scoped RAG Citations:</strong> {citations_html}</div>'
        f'</div>'
    )


def render_correlation_trace_panel(state: Optional[IncidentState]) -> Optional[Dict[str, Any]]:
    """Headless-safe renderer for the 4-stage PI CorrelationTrace panel."""
    if state is None:
        try:
            st.info("Chưa có dữ liệu sự cố để hiển thị chuỗi truy vết 4 giai đoạn (PI CorrelationTrace).")
        except Exception:
            pass
        return None

    trace = _extract_correlation_trace(state)
    if not trace:
        try:
            st.info("Chưa tạo được PI CorrelationTrace cho sự cố hiện tại.")
        except Exception:
            pass
        return None

    panel_html = build_correlation_trace_html(trace)
    try:
        st.markdown(panel_html, unsafe_allow_html=True)
    except Exception:
        pass
    return trace


def render_incident_assessment_view(state: IncidentState) -> None:
    """Render grounded RCA/CIA/Gate assessment view."""
    st.subheader("Đánh giá Mức độ Rủi ro & Nguyên nhân Gốc rễ Chuyên sâu (RCA)")
    render_attack_detection_banner(state)
    render_kpi_cards(state)
    render_incident_timing_banner(state)
    render_correlation_trace_panel(state)
    st.divider()

    tab_labels = VIEW_TAB_SPECS.get(
        "assessment",
        [
            "🧬 1. Phả hệ Tiến trình & MITRE",
            "🔍 2. Phân tích 5-Whys & Nhân quả",
            "🐟 3. Biểu đồ Xương cá Ishikawa",
            "⚖️ 4. Đánh giá CIA & Pháp lý (NĐ 13)",
            "🛡️ 5. Cổng Kiểm định An toàn (Integrity Gate)",
        ],
    )
    tab_rca1, tab_rca2, tab_rca3, tab_rca4, tab_rca5 = st.tabs(tab_labels)

    with tab_rca1:
        col_r1, col_r2 = st.columns(LAYOUT_RATIOS.get("rca_split", [1, 1]))
        with col_r1:
            render_mitre_matrix(state.threat_intel, state.rca_result)
        with col_r2:
            if state.rca_result:
                st.markdown("#### 🧬 Tóm lược Nguyên nhân Gốc rễ")
                st.info(state.rca_result.root_cause_summary)
                if state.rca_result.initial_access_vector:
                    st.markdown(f"**Vector Xâm nhập Ban đầu:** `{state.rca_result.initial_access_vector}`")
            else:
                st.info("Chưa có kết quả phân tích RCA. Vui lòng bấm '🚀 Chạy Hết' trên thanh điều khiển.")

        st.divider()
        render_process_tree(state.rca_result)

    with tab_rca2:
        st.markdown("### 🔍 Phân tích Chuỗi Nhân quả 5 Whys (Root Cause Analysis)")
        st.caption("Truy vết nhân quả dựa trực tiếp trên bằng chứng thực tế trong IncidentState và báo cáo:")

        op_metrics = extract_grounded_operational_metrics(state)
        m1, m2, m3, m4 = st.columns(LAYOUT_RATIOS.get("timing_4", 4))
        m1.metric("⏱️ MTTA", op_metrics["mtta"])
        m2.metric("🛡️ MTTC", op_metrics["mttc"])
        m3.metric("🔧 MTTR", op_metrics["mttr"])
        m4.metric("📏 Trạng thái SLA", op_metrics["sla"])

        applicable_whys, whys_list = extract_grounded_five_whys(state)
        if not applicable_whys or not whys_list:
            if state.triage_result and not state.triage_result.is_incident:
                st.info("Sự cố được phân loại **Benign / False Positive** — không phát sinh chuỗi nhân quả tấn công 5-Whys.")
            else:
                st.info("Chưa có dữ liệu phân tích nhân quả 5-Whys. Vui lòng chạy quy trình điều tra để tổng hợp.")
        else:
            attack_type_str = state.attack_type or "Security Incident"
            st.markdown(
                render_five_whys_header_html(
                    attack_type=str(attack_type_str),
                    incident_id=str(state.incident_id or "INC-UNKNOWN"),
                ),
                unsafe_allow_html=True,
            )
            for w_idx, why_item in enumerate(whys_list, start=1):
                if w_idx == len(whys_list):
                    st.error(why_item)
                else:
                    st.info(why_item)

        if state.rca_result and state.rca_result.attack_timeline:
            st.markdown("#### ⏱️ Dòng thời gian Diễn biến Sự cố (Attack Timeline)")
            for idx, t_step in enumerate(state.rca_result.attack_timeline, start=1):
                st.markdown(f"**Bước {idx}:** {t_step}")

    with tab_rca3:
        st.markdown("### 🐟 Biểu đồ Xương cá Ishikawa (Fishbone Diagram)")
        st.caption("Bóc tách các nhóm nguyên nhân từ bằng chứng sự cố thực tế:")

        applicable_ishi, ishi_factors = extract_grounded_ishikawa(state)
        if not applicable_ishi or not ishi_factors:
            if state.triage_result and not state.triage_result.is_incident:
                st.info("Sự cố được phân loại **Benign / False Positive** — không áp dụng biểu đồ xương cá Ishikawa.")
            else:
                st.info("Chưa có dữ liệu Ishikawa. Vui lòng chạy quy trình điều tra để tổng hợp.")
        else:
            col_f1, col_f2 = st.columns(LAYOUT_RATIOS.get("ishikawa_2", 2))
            for idx, factor in enumerate(ishi_factors):
                target_col = col_f1 if idx % 2 == 0 else col_f2
                branch_lbl = str(
                    factor.get("branch")
                    or factor.get("category")
                    or factor.get("group")
                    or f"Nhóm {idx + 1}"
                )
                detail_txt = str(
                    factor.get("finding")
                    or factor.get("detail")
                    or factor.get("description")
                    or factor.get("cause")
                    or "Không ghi nhận."
                )
                cm_txt = str(factor.get("countermeasure") or factor.get("remediation") or "").strip()
                with target_col:
                    st.markdown(
                        render_ishikawa_card_html(
                            branch=branch_lbl,
                            finding=detail_txt,
                            countermeasure=cm_txt,
                        ),
                        unsafe_allow_html=True,
                    )

    with tab_rca4:
        st.markdown("### ⚖️ Đánh giá Tác động Toàn diện & Tuân thủ Pháp lý")
        st.caption(
            "Đánh giá theo bộ ba an toàn thông tin (CIA Triad), vận hành và Nghị định 13/2023/NĐ-CP "
            "dựa trên dữ liệu thực tế:"
        )

        impact_data = extract_grounded_impact(state)
        col_c1, col_c2, col_c3 = st.columns(LAYOUT_RATIOS.get("cia_3", 3))
        with col_c1:
            st.markdown(
                render_cia_triad_card_html("confidentiality", impact_data["c_level"], impact_data["c_text"]),
                unsafe_allow_html=True,
            )
        with col_c2:
            st.markdown(
                render_cia_triad_card_html("integrity", impact_data["i_level"], impact_data["i_text"]),
                unsafe_allow_html=True,
            )
        with col_c3:
            st.markdown(
                render_cia_triad_card_html("availability", impact_data["a_level"], impact_data["a_text"]),
                unsafe_allow_html=True,
            )

        st.write("")
        st.markdown(
            render_compliance_summary_html(
                compliance_note=impact_data["compliance_note"],
                financial_note=impact_data["financial_note"],
                sla_note=impact_data["sla_note"],
            ),
            unsafe_allow_html=True,
        )

    with tab_rca5:
        st.markdown("### 🛡️ Cổng Kiểm định An toàn trước khi Khôi phục (Integrity Gate)")
        st.caption("Trạng thái kiểm định kỹ thuật thực tế dựa trên tiến độ điều tra và phê duyệt HITL:")

        gate_items = extract_grounded_verification_gate(state)
        for idx, item in enumerate(gate_items):
            icon = "✅" if item["checked"] else "⏳"
            label_txt = f"{icon} {item['label']}"
            if item.get("detail"):
                label_txt += f" — {item['detail']}"
            st.checkbox(
                label_txt,
                value=bool(item["checked"]),
                disabled=True,
                key=f"ig_gate_{state.incident_id}_{idx}",
            )

        if gate_items and all(item["checked"] for item in gate_items):
            st.success("🟢 ĐÃ ĐẠT TẤT CẢ CÁC CỔNG KIỂM ĐỊNH AN TOÀN")
        elif (
            len(gate_items) >= 4
            and gate_items[0]["checked"]
            and gate_items[1]["checked"]
            and gate_items[2]["checked"]
            and "Bàn giao SOC" in str(gate_items[3].get("detail") or "")
        ):
            st.success("🟢 ĐẠT CHUẨN ADVISORY-ONLY (3/3 CỔNG HỆ THỐNG) — Đã đóng gói bàn giao đội SOC kiểm chứng thực địa (Gate 4)")
        else:
            st.warning("🟡 CHƯA ĐẠT ĐỦ TIÊU CHUẨN — Vui lòng hoàn tất các bước kiểm định còn thiếu bên trên.")


__all__ = [
    "extract_mitre_data",
    "render_mitre_matrix",
    "format_process_tree_data",
    "format_timeline_data",
    "render_process_tree",
    "build_correlation_trace_html",
    "render_correlation_trace_panel",
    "render_incident_assessment_view",
]
