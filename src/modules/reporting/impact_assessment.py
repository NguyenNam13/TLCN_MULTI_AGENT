# -*- coding: utf-8 -*-
"""CIA Triad, operational SLA, financial impact, and ND 13/2023 compliance assessment for Reporting."""

from __future__ import annotations

import re
from typing import Dict, Optional

from design.modules.reporting.metrics_impact import format_compliance_note_text
from src.lib.schemas import (
    ActionType,
    AttackCategory,
    CIADimension,
    ImpactAssessment,
    IncidentReport,
    OperationalMetrics,
)
from src.lib.state import IncidentState
from src.modules.reporting.evidence_ioc_mitre import extract_trigger_snapshot
from src.modules.reporting.metrics_impact import (
    build_operational_metrics,
    collect_evidence_text,
    get_actions,
    get_rca,
    get_triage,
    has_pii_or_exfil_indicator,
    is_action_executed,
    is_action_rolled_back,
    is_benign_context,
    resolve_report_severity,
)

__all__ = [
    "apply_cia_rationale",
    "build_impact_assessment",
    "coerce_impact_assessment",
]


def build_impact_assessment(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> ImpactAssessment:
    """Đánh giá tác động CIA, vận hành, tài chính và tuân thủ NĐ 13/2023/NĐ-CP."""
    is_benign = is_benign_context(report, state)
    triage = get_triage(state)
    rca = get_rca(state)
    actions = get_actions(report, state)
    executed_actions = [a for a in actions if is_action_executed(a, state, report)]
    rolled_back_actions = [a for a in actions if is_action_rolled_back(a)]

    iocs = list(report.ioc_table or [])
    if not iocs and state is not None and state.threat_intel and state.threat_intel.extracted_iocs:
        iocs = list(state.threat_intel.extracted_iocs)
    malicious_iocs = [i for i in iocs if i.is_malicious]

    mitre_codes = {m.upper() for m in (report.mitre_attack_matrix_mapping or [])}
    text = collect_evidence_text(report, state)
    snap = extract_trigger_snapshot(state, report)
    entity_hint_parts = []
    if snap.get("rule_id"):
        entity_hint_parts.append(f"Rule `{snap['rule_id']}`")
    if snap.get("process"):
        entity_hint_parts.append(f"tiến trình `{snap['process']}`")
    if snap.get("target_file"):
        entity_hint_parts.append(f"tệp `{snap['target_file']}`")
    entity_hint = f" ({', '.join(entity_hint_parts)})" if entity_hint_parts else ""
    attack_cat = str(report.attack_category or "").upper()
    if not attack_cat and triage is not None and getattr(triage, "attack_category", None):
        cat_obj = triage.attack_category
        attack_cat = (cat_obj.value if hasattr(cat_obj, "value") else str(cat_obj)).upper()
    severity_label = resolve_report_severity(report, state)

    # 1. Confidentiality
    if is_benign:
        conf_dim = CIADimension(
            level="Không (None)",
            assessment="Không phát hiện rò rỉ hay truy cập trái phép dữ liệu (sự kiện lành tính / dương tính giả).",
        )
    else:
        has_cred_dump = any(
            k in text for k in ("lsass", "mimikatz", "sam dump", "reg save", "hklm\\sam", "hklm\\system", "ntds.dit")
        ) or any(
            m.startswith("T1003") for m in mitre_codes
        )
        has_exfil = has_pii_or_exfil_indicator(report, state)
        has_cred_attack = (
            attack_cat == AttackCategory.CREDENTIAL_ACCESS.value
            or any(m.startswith("T1110") or m.startswith("T1078") for m in mitre_codes)
            or any(k in text for k in ("brute", "ssh", "failed password", "password spray"))
        )
        has_mal_c2 = bool(malicious_iocs) or any(m.startswith("T1071") or m.startswith("T1105") for m in mitre_codes)

        if has_exfil or (has_cred_dump and has_mal_c2) or has_cred_dump:
            evidence_bits = []
            if has_cred_dump:
                evidence_bits.append(f"trích xuất thông tin xác thực{entity_hint}")
            if malicious_iocs:
                evidence_bits.append(f"IoC độc hại `{malicious_iocs[0].value}`")
            if has_exfil:
                evidence_bits.append("dấu hiệu trích xuất/rò rỉ dữ liệu")
            conf_dim = CIADimension(
                level="Cao (High)",
                assessment=f"Ghi nhận rủi ro lộ lọt thông tin dựa trên bằng chứng: {', '.join(evidence_bits)}.",
            )
        elif has_cred_attack:
            conf_dim = CIADimension(
                level="Trung bình (Medium)",
                assessment=f"Ghi nhận nỗ lực xâm phạm thông tin xác thực/tài khoản{entity_hint}; cần kiểm tra nhật ký đăng nhập thành công bất thường.",
            )
        elif has_mal_c2:
            ioc_sample = f"`{malicious_iocs[0].value}`" if malicious_iocs else "đích mạng đáng ngờ"
            conf_dim = CIADimension(
                level="Cao (High)" if severity_label == "CRITICAL" else "Trung bình (Medium)",
                assessment=f"Phát hiện liên lạc tới hạ tầng mạng đáng ngờ ({ioc_sample}){entity_hint}; chưa ghi nhận bằng chứng rò rỉ dữ liệu cá nhân trực tiếp.",
            )
        elif attack_cat == AttackCategory.RECONNAISSANCE.value or any(
            m.startswith("T1046") or m.startswith("T1595") for m in mitre_codes
        ):
            conf_dim = CIADimension(
                level="Thấp (Low)",
                assessment=f"Chỉ ghi nhận hoạt động rà quét/thăm dò mạng{entity_hint}; chưa có dấu hiệu đọc hoặc đánh cắp dữ liệu.",
            )
        else:
            conf_dim = CIADimension(
                level="Thấp (Low)",
                assessment=f"Chưa ghi nhận bằng chứng lộ lọt thông tin mật từ sự kiện{entity_hint} trong phạm vi log hiện tại.",
            )

    # 2. Integrity
    if is_benign:
        int_dim = CIADimension(
            level="Không (None)",
            assessment="Không phát hiện thay đổi trái phép tệp tin, tiến trình hoặc cấu hình hệ thống.",
        )
    else:
        has_persistence = any(
            k in text for k in ("schtasks", "scheduled task", "registry", "run key", "autorun")
        ) or any(m.startswith("T1053") or m.startswith("T1547") for m in mitre_codes)
        has_destructive = any(m.startswith("T1486") or m.startswith("T1490") for m in mitre_codes)
        has_exec_or_drop = (
            bool(rca and getattr(rca, "process_tree", None))
            or any(m.startswith("T1059") or m.startswith("T1105") for m in mitre_codes)
            or any(k in text for k in ("filecreate", "powershell", "cmd.exe", "drop"))
        )

        if has_destructive:
            int_dim = CIADimension(
                level="Cao (High)",
                assessment="Phát hiện dấu hiệu mã hóa/phá hoại tệp tin hoặc ảnh hưởng nghiêm trọng tới tính toàn vẹn dữ liệu.",
            )
        elif has_persistence or has_exec_or_drop:
            observed = []
            if has_persistence:
                observed.append("cơ chế duy trì truy cập (persistence)")
            if has_exec_or_drop:
                observed.append(f"thực thi tiến trình/tệp tin đáng ngờ{entity_hint}")
            int_dim = CIADimension(
                level="Trung bình (Medium)",
                assessment=f"Ghi nhận tác động lên tính toàn vẹn qua bằng chứng: {', '.join(observed)}.",
            )
        elif attack_cat in {AttackCategory.CREDENTIAL_ACCESS.value, AttackCategory.RECONNAISSANCE.value}:
            int_dim = CIADimension(
                level="Không (None)",
                assessment="Chưa ghi nhận dấu hiệu chỉnh sửa tệp hệ thống, cấu hình hoặc mã độc trên endpoint trong log hiện có.",
            )
        else:
            int_dim = CIADimension(
                level="Chưa xác định (Pending)",
                assessment="Chưa đủ dữ liệu telemetry endpoint để kết luận mức độ biến đổi toàn vẹn tệp/cấu hình.",
            )

    # 3. Availability (chỉ dựa trên hành động EXECUTED hoặc gián đoạn thực tế)
    if is_benign:
        if rolled_back_actions and any(
            (a.parameters or {}).get("rollback_reason") == "SERVICE_DISRUPTION"
            for a in rolled_back_actions
        ):
            avail_dim = CIADimension(
                level="Thấp (Low)",
                assessment="Đã hoàn tác hành động can thiệp do nguy cơ gián đoạn dịch vụ; hệ thống đã khôi phục bình thường.",
            )
        else:
            avail_dim = CIADimension(
                level="Không (None)",
                assessment="Hệ thống vận hành bình thường, không có hành động cô lập hay gián đoạn dịch vụ.",
            )
    else:
        executed_isolations = [a for a in executed_actions if a.action_type == ActionType.ISOLATE_HOST]
        if executed_isolations:
            targets = ", ".join(a.target for a in executed_isolations)
            avail_dim = CIADimension(
                level="Trung bình (Medium)" if severity_label != "CRITICAL" else "Cao (High)",
                assessment=f"Đã thực thi cô lập mạng đối với `{targets}`, gây gián đoạn kết nối cục bộ trên đối tượng bị cô lập trong thời gian xử lý.",
            )
        elif executed_actions:
            act_types = ", ".join(
                sorted({a.action_type.value if hasattr(a.action_type, "value") else str(a.action_type) for a in executed_actions})
            )
            avail_dim = CIADimension(
                level="Thấp (Low)",
                assessment=f"Đã thực thi {len(executed_actions)} hành động ngăn chặn mục tiêu ({act_types}); các dịch vụ hệ thống cốt lõi không bị cô lập.",
            )
        elif any(m.startswith(("T1486", "T1490")) for m in mitre_codes) or "ransomware" in str(report.attack_type or "").lower():
            avail_dim = CIADimension(
                level="Cao (High)",
                assessment=f"Phát hiện dấu hiệu mã hóa tệp hàng loạt hoặc tác động Volume Shadow Copy (VSS){entity_hint}, đe dọa trực tiếp tính sẵn sàng dữ liệu.",
            )
        else:
            avail_dim = CIADimension(
                level="Không (None)",
                assessment="Chưa thực thi hành động cô lập hoặc ngắt kết nối hệ thống (chưa phát sinh gián đoạn vận hành từ công tác ứng phó).",
            )

    op_metrics = (
        OperationalMetrics.model_validate(report.operational_metrics)
        if isinstance(report.operational_metrics, dict)
        else (report.operational_metrics or build_operational_metrics(report, state))
    )
    if op_metrics.mttr_seconds is not None or op_metrics.mttc_seconds is not None:
        operational_sla_note = (
            f"MTTA: {op_metrics.mtta_display} | MTTC: {op_metrics.mttc_display} | "
            f"MTTR: {op_metrics.mttr_display} ({op_metrics.sla_status})."
        )
    elif op_metrics.triage_latency_seconds is not None or op_metrics.advisory_latency_seconds is not None or op_metrics.report_latency_seconds is not None:
        t_tri = op_metrics.triage_latency_display or op_metrics.mtta_display or "N/A"
        t_adv = op_metrics.advisory_latency_display or "N/A"
        t_rep = op_metrics.report_latency_display or "N/A"
        operational_sla_note = (
            f"Chế độ Detection & Advisory-Only: T_triage={t_tri} | T_advisory={t_adv} | "
            f"T_report={t_rep} (MTTC/MTTR doanh nghiệp: N/A — chờ đội SOC thao tác thủ công)."
        )
    else:
        operational_sla_note = (
            "Chưa đo lường được thời gian phản ứng/khắc phục thực tế do thiếu dữ liệu mốc thời gian hoàn chỉnh."
        )

    financial_impact_note = (
        "Không phát sinh thiệt hại tài chính (sự kiện lành tính / dương tính giả)."
        if is_benign
        else "Chưa ước tính thiệt hại tài chính trực tiếp (chưa có dữ liệu định lượng tổn thất kinh doanh)."
    )

    compliance_note = format_compliance_note_text(
        severity_str=severity_label,
        is_fp=is_benign,
        has_pii_or_exfil=has_pii_or_exfil_indicator(report, state),
    )

    return ImpactAssessment(
        confidentiality=conf_dim,
        integrity=int_dim,
        availability=avail_dim,
        operational_sla_note=operational_sla_note,
        financial_impact_note=financial_impact_note,
        compliance_note=compliance_note,
    )


def apply_cia_rationale(
    impact: ImpactAssessment,
    cia_rationale: Optional[Dict[str, str]],
) -> ImpactAssessment:
    """Làm giàu đánh giá CIA trong ImpactAssessment từ cia_rationale đã qua grounding."""
    if not isinstance(cia_rationale, dict) or not cia_rationale:
        return impact

    normalized: Dict[str, str] = {}
    for k, v in cia_rationale.items():
        key = str(k or "").strip().lower()
        val = re.sub(r"\s+", " ", str(v or "")).replace("|", "/").strip()
        if not val or val.lower() in {"n/a", "na", "none", "null", "-"}:
            continue
        if key in {"confidentiality", "c", "bao_mat", "bảo mật"}:
            normalized["confidentiality"] = val
        elif key in {"integrity", "i", "toan_ven", "toàn vẹn"}:
            normalized["integrity"] = val
        elif key in {"availability", "a", "san_sang", "sẵn sàng"}:
            normalized["availability"] = val

    for dim_name in ("confidentiality", "integrity", "availability"):
        rationale = normalized.get(dim_name)
        if not rationale:
            continue
        dim = getattr(impact, dim_name, None)
        if dim is None:
            continue
        lvl_low = (dim.level or "").lower()
        pref_m = re.match(r"^(không|thấp|trung bình|cao)\s*:\s*", rationale, re.IGNORECASE)
        if pref_m:
            pref_word = pref_m.group(1).lower()
            if pref_word not in lvl_low:
                rationale = rationale[pref_m.end():].strip()
        base_text = (dim.assessment or "").strip()
        if not base_text or len(rationale) >= 25:
            dim.assessment = rationale
        elif rationale.lower() not in base_text.lower():
            dim.assessment = f"{base_text} ({rationale})"

    return impact


def coerce_impact_assessment(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> ImpactAssessment:
    """Chuẩn hóa ImpactAssessment từ report hoặc tái tính từ state."""
    if report.impact_assessment is not None and state is None:
        if isinstance(report.impact_assessment, ImpactAssessment):
            return report.impact_assessment
        return ImpactAssessment.model_validate(report.impact_assessment)
    if report.impact_assessment is not None and isinstance(report.impact_assessment, ImpactAssessment):
        return report.impact_assessment
    return build_impact_assessment(report, state)
