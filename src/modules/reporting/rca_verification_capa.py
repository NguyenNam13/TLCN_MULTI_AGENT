# -*- coding: utf-8 -*-
"""Deep RCA (5-Whys/Ishikawa), Integrity Verification Gate, and CAPA builders."""

from __future__ import annotations

from typing import Dict, List, Optional

from design.modules.reporting.rca_verification_capa import (
    format_verification_gate_labels,
)
from src.lib.schemas import (
    AttackCategory,
    CAPAItem,
    DeepRCABreakdown,
    IncidentReport,
    IncidentStatus,
    VerificationGateItem,
)
from src.lib.state import IncidentState
from src.modules.reporting.metrics_impact import (
    collect_evidence_text,
    get_actions,
    get_rca,
    get_triage,
    has_macro_evidence,
    has_pii_or_exfil_indicator,
    has_powershell_evidence,
    is_action_executed,
    is_action_rolled_back,
    is_benign_context,
)

__all__ = [
    "build_capa_plan",
    "build_deep_rca_breakdown",
    "build_verification_gate",
    "coerce_capa_plan",
    "coerce_deep_rca",
    "coerce_verification_gate",
    "extract_finding_field",
    "summarize_verification_gate",
]


def extract_finding_field(detailed_findings: str, prefix: str) -> Optional[str]:
    """Trích xuất giá trị một dòng trường từ detailed_findings khi thiếu state."""
    if not detailed_findings:
        return None
    for line in detailed_findings.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            val = stripped[len(prefix) :].strip().strip("*").strip()
            if val:
                return val
    return None


def build_deep_rca_breakdown(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> DeepRCABreakdown:
    """
    Trích xuất phân tích nguyên nhân gốc rễ 3 tầng, chuỗi 5 Whys và Ishikawa
    gắn chặt với state.rca / report.detailed_findings / MITRE mapping.
    Tuyệt đối không bịa Office Macro khi sự cố không liên quan đến Macro.
    """
    is_benign = is_benign_context(report, state)
    triage = get_triage(state)
    rca = get_rca(state)

    if is_benign:
        triage_note = (
            getattr(triage, "summary", None)
            or report.executive_summary
            or "Hoạt động hợp lệ bình thường."
        )
        return DeepRCABreakdown(
            applicable=False,
            proximate_cause=(
                "Không ghi nhận hành vi tấn công — sự kiện được xác minh là hoạt động hợp lệ "
                "(Benign / False Positive)."
            ),
            contributing_factors=(
                "Ngưỡng quy tắc phát hiện cần tinh chỉnh ngoại lệ (rule tuning) cho tác vụ hợp lệ."
            ),
            root_cause=triage_note.strip().splitlines()[0],
            five_whys=[],
            ishikawa_factors=[],
        )

    initial_vector = (
        getattr(rca, "initial_access_vector", None)
        or extract_finding_field(report.detailed_findings, "- Vector xâm nhập:")
        or "Chưa xác định"
    )
    rca_summary = (
        getattr(rca, "root_cause_summary", None)
        or extract_finding_field(report.detailed_findings, "- Tóm tắt nguyên nhân gốc rễ:")
        or ""
    )

    text = collect_evidence_text(report, state)
    mitre_codes = {m.upper() for m in (report.mitre_attack_matrix_mapping or [])}
    attack_cat = str(report.attack_category or "").upper()
    has_macro = has_macro_evidence(state, report)
    has_powershell = has_powershell_evidence(state, report)
    has_cred_brute = (
        attack_cat == AttackCategory.CREDENTIAL_ACCESS.value
        or any(m.startswith("T1110") for m in mitre_codes)
        or any(k in text for k in ("ssh", "brute", "password spray", "4625", "failed password"))
    )
    has_network_only = (
        not has_macro
        and not has_powershell
        and not has_cred_brute
        and (
            attack_cat == AttackCategory.RECONNAISSANCE.value
            or any(
                m.startswith("T1071") or m.startswith("T1046") or m.startswith("T1595")
                for m in mitre_codes
            )
            or any(k in text for k in ("zeek", "port scan", "network", "dest_ip"))
        )
    )

    # Case 1: Credential Brute-Force / SSH
    if has_cred_brute:
        proximate = (
            f"Chuỗi nỗ lực xác thực/đăng nhập bất thường ({initial_vector})."
            if initial_vector and "Chưa xác định" not in initial_vector
            else "Ghi nhận chuỗi thử đăng nhập/dò mật khẩu liên tiếp từ nguồn đáng ngờ."
        )
        contributing = (
            "Dịch vụ xác thực mở truy cập chưa giới hạn tốc độ thử sai (rate-limiting/fail2ban) "
            "hoặc chưa bắt buộc xác thực khóa công khai / MFA."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu chính sách kiểm soát nguồn truy cập xác thực, khóa tài khoản tự động và xác thực đa yếu tố."
        )
        five_whys = [
            f"Why 1: Hệ thống ghi nhận cảnh báo dò quét/xâm nhập xác thực ({initial_vector}).",
            "Why 2: Nguồn ngoài có thể gửi liên tiếp yêu cầu đăng nhập vào dịch vụ xác thực.",
            "Why 3: Cơ chế chặn IP tự động theo ngưỡng thất bại chưa chặn kịp thời từ vòng đầu.",
            "Why 4: Dịch vụ quản trị/xác thực chưa giới hạn theo danh sách IP tin cậy (allowlist) hoặc VPN.",
            f"Why 5 (Root Cause): {root_cause}",
        ]
        ishikawa: List[Dict[str, str]] = [
            {
                "branch": "Con người (People)",
                "finding": "Rủi ro sử dụng mật khẩu yếu hoặc tái sử dụng mật khẩu quản trị.",
                "countermeasure": "Áp dụng chính sách mật khẩu mạnh và đào tạo quản lý thông tin xác thực.",
            },
            {
                "branch": "Quy trình (Process)",
                "finding": "Chưa chuẩn hóa quy trình rà soát định kỳ danh sách IP truy cập dịch vụ xác thực.",
                "countermeasure": "Thiết lập quy trình cảnh báo và chặn tự động theo ngưỡng đăng nhập thất bại.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Thiếu cơ chế rate-limit / fail2ban hoặc MFA cho cổng xác thực.",
                "countermeasure": "Bật SSH key-only / MFA và tích hợp chặn IP tự động qua tường lửa.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Cổng dịch vụ xác thực tiếp xúc trực tiếp với vùng mạng không tin cậy.",
                "countermeasure": "Đưa truy cập quản trị ra sau VPN hoặc giới hạn ACL theo IP nguồn.",
            },
        ]
    # Case 2: Network / Zeek C2 / Port Scan (không có Macro/PowerShell)
    elif has_network_only:
        ioc_vals = (
            ", ".join(f"`{i.value}`" for i in (report.ioc_table or [])[:3])
            or "địa chỉ IP/cổng bất thường"
        )
        proximate = (
            f"Phát hiện lưu lượng hoặc kết nối mạng bất thường liên quan tới {ioc_vals} ({initial_vector})."
            if "Chưa xác định" not in initial_vector
            else f"Phát hiện lưu lượng hoặc kết nối mạng bất thường liên quan tới {ioc_vals}."
        )
        contributing = (
            "Chính sách tường lửa biên/phân đoạn mạng chưa lọc chặt kết nối bất thường theo danh sách uy tín CTI."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu kiểm soát lọc lưu lượng mạng ra/vào theo baseline và đối chiếu chặn tự động IoC."
        )
        five_whys = [
            f"Why 1: Cảm biến mạng/Zeek ghi nhận bất thường tới {ioc_vals}.",
            "Why 2: Lưu lượng tới đích/cổng này chưa bị từ chối ở tầng tường lửa biên.",
            "Why 3: Quy tắc kiểm soát egress/ingress chưa đồng bộ danh sách IoC tình báo mối đe dọa.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Quy trình (Process)",
                "finding": "Chưa có quy trình đối chiếu định kỳ lưu lượng mạng với CTI.",
                "countermeasure": "Tự động hóa đối chiếu IoC mạng và kích hoạt playbook chặn IP khi vượt ngưỡng.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Chính sách firewall/IDS chưa chặn chủ động kết nối bất thường.",
                "countermeasure": "Bổ sung rule chặn IP/cổng không cần thiết trên tường lửa và Zeek/Suricata.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Phân tách vùng mạng giữa phân hệ nội bộ và biên ngoài chưa chặt chẽ.",
                "countermeasure": "Áp dụng phân vùng VLAN và kiểm soát egress theo nguyên tắc tối thiểu.",
            },
        ]
    # Case 3: PowerShell / Script KHÔNG có Office Macro
    elif has_powershell and not has_macro:
        proximate = (
            f"Thực thi tiến trình PowerShell đáng ngờ ({initial_vector})."
            if "Chưa xác định" not in initial_vector
            else "Thực thi lệnh PowerShell đáng ngờ trên máy trạm/máy chủ."
        )
        contributing = (
            "Endpoint chưa áp dụng PowerShell Constrained Language Mode hoặc chưa chặn tham số bypass/encoded."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu chính sách kiểm soát thực thi script PowerShell và giám sát hành vi tiến trình."
        )
        five_whys = [
            f"Why 1: Phát hiện tiến trình PowerShell thực thi lệnh đáng ngờ ({proximate}).",
            "Why 2: Hệ thống cho phép thực thi script với tham số nới lỏng chính sách.",
            "Why 3: Chính sách kiểm soát ứng dụng/script (AppLocker/WDAC/CLM) chưa hạn chế nguồn chạy.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Quy trình (Process)",
                "finding": "Thiếu kiểm soát ngoại lệ khi vận hành script quản trị PowerShell.",
                "countermeasure": "Áp dụng ký số script nội bộ và rà soát cảnh báo tham số `-enc`/`Bypass`.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "PowerShell chưa chạy ở chế độ Constrained Language Mode và thiếu kiểm soát EDR.",
                "countermeasure": "Bật Script Block Logging, AMSI và chính sách AppLocker/CLM trên endpoint.",
            },
            {
                "branch": "Môi trường (Environment)",
                "finding": "Quyền thực thi script và kết nối mạng từ tiến trình shell chưa bị giới hạn.",
                "countermeasure": "Tách quyền quản trị và kiểm soát kết nối egress từ tiến trình thông dịch.",
            },
        ]
    # Case 4: Office Macro / Spearphishing (CHỈ khi có bằng chứng thật)
    elif has_macro:
        proximate = (
            f"Kích hoạt thực thi từ tài liệu/tệp đính kèm ({initial_vector})."
            if "Chưa xác định" not in initial_vector
            else "Kích hoạt macro/script từ tài liệu văn phòng đáng ngờ."
        )
        contributing = (
            "Cơ chế kiểm soát macro từ nguồn ngoài chưa bị vô hiệu hóa triệt để hoặc tệp đính kèm chưa qua sandbox."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Thiếu chính sách chặn macro tài liệu từ Internet và thiếu lớp kiểm tra tệp đính kèm email."
        )
        five_whys = [
            f"Why 1: Tiến trình ứng dụng văn phòng/tệp đính kèm khởi chạy chuỗi thực thi ({initial_vector}).",
            "Why 2: Tài liệu chứa macro hoặc kịch bản nhúng được phép kích hoạt trên máy trạm.",
            "Why 3: Chính sách Group Policy/ASR chặn tiến trình con từ ứng dụng Office chưa được bật cưỡng bức.",
            f"Why 4 (Root Cause): {root_cause}",
        ]
        ishikawa = [
            {
                "branch": "Con người (People)",
                "finding": "Người dùng mở tệp tài liệu/đính kèm nghi vấn từ nguồn ngoài.",
                "countermeasure": "Đào tạo nhận diện phishing và quy trình báo cáo email nghi ngờ.",
            },
            {
                "branch": "Quy trình (Process)",
                "finding": "Quy trình xử lý tài liệu đính kèm từ bên ngoài chưa qua bước kiểm duyệt an toàn.",
                "countermeasure": "Chuẩn hóa quy trình kiểm tra tệp đính kèm và phản ứng nhanh khi phát sinh cảnh báo.",
            },
            {
                "branch": "Công nghệ (Technology)",
                "finding": "Thiếu Attack Surface Reduction (ASR) chặn Office tạo tiến trình con / chặn macro.",
                "countermeasure": "Bật chính sách chặn macro từ Internet và sandboxing cổng email.",
            },
        ]
    # Case 5: Dữ liệu RCA tối giản / chưa đủ chi tiết
    else:
        has_concrete_rca = bool(
            rca and initial_vector and "Chưa xác định" not in initial_vector
        )
        proximate = (
            initial_vector
            if has_concrete_rca
            else "Ghi nhận cảnh báo an ninh cần thu thập thêm dữ liệu điều tra trực tiếp."
        )
        contributing = (
            "Dữ liệu nhật ký hiện có chưa cung cấp đủ ngữ cảnh về lỗ hổng hoặc điểm yếu cấu hình cụ thể."
        )
        root_cause = (
            rca_summary
            if rca_summary and "Chưa có dữ liệu" not in rca_summary
            else "Chưa đủ bằng chứng để xác định nguyên nhân gốc rễ đầy đủ từ telemetry hiện tại."
        )
        five_whys = (
            [
                f"Why 1: Sự kiện bất thường được ghi nhận qua vector '{proximate}'.",
                f"Why 2 (Root Cause): {root_cause}",
            ]
            if has_concrete_rca
            else []
        )
        ishikawa = []

    return DeepRCABreakdown(
        applicable=True,
        proximate_cause=proximate,
        contributing_factors=contributing,
        root_cause=root_cause,
        five_whys=five_whys,
        ishikawa_factors=ishikawa,
    )


def build_verification_gate(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[VerificationGateItem]:
    """
    Xây dựng Cổng kiểm định an toàn (Integrity Verification Gate) trung thực:
    CHỈ đánh dấu checked=True ([x]) khi có bằng chứng xác thực trong state/report.
    """
    is_benign = is_benign_context(report, state)
    triage = get_triage(state)
    actions = get_actions(report, state)
    executed_actions = [a for a in actions if is_action_executed(a, state, report)]
    pending_actions = [a for a in actions if a.is_approved is None]
    rejected_actions = [
        a for a in actions if a.is_approved is False and not is_action_rolled_back(a)
    ]
    rolled_back_actions = [a for a in actions if is_action_rolled_back(a)]
    mitre_list = list(report.mitre_attack_matrix_mapping or [])

    # Gate 1: Phân loại & ánh xạ kỹ thuật
    if is_benign:
        gate1_checked = bool(
            triage is not None
            or report.is_incident is False
            or (state is not None and state.status == IncidentStatus.CLOSED_FALSE_POSITIVE)
        )
        gate1_detail = (
            "Đã xác minh phân loại sự kiện lành tính / dương tính giả (không ghi nhận kỹ thuật tấn công)."
            if gate1_checked
            else "Chưa có xác nhận phân loại từ Triage."
        )
    else:
        gate1_checked = len(mitre_list) > 0
        gate1_detail = (
            f"Đã đối chiếu và ánh xạ {len(mitre_list)} kỹ thuật MITRE ATT&CK ({', '.join(mitre_list[:4])})."
            if gate1_checked
            else "Chưa có mã kỹ thuật MITRE ATT&CK được xác thực trong báo cáo."
        )

    # Gate 2: Phê duyệt của chuyên viên (HITL Approval)
    hitl_history_approved = bool(
        state is not None
        and any(
            str(h.node).lower() == "hitl_approval" and (h.metadata or {}).get("approved") is True
            for h in (state.history or [])
        )
    )
    if state is not None:
        if state.analyst_approved is False:
            gate2_checked = False
            gate2_detail = "Chuyên viên SOC đã từ chối hoặc yêu cầu điều chỉnh kế hoạch phản ứng."
        elif pending_actions:
            gate2_checked = False
            gate2_detail = f"Còn {len(pending_actions)} hành động đang chờ chuyên viên phê duyệt HITL."
        elif (state.analyst_approved is True or hitl_history_approved) and (
            not actions or any(a.is_approved is True for a in actions)
        ):
            gate2_checked = True
            approved_cnt = sum(1 for a in actions if a.is_approved is True)
            gate2_detail = (
                f"Đã ghi nhận phê duyệt HITL cho {approved_cnt}/{len(actions)} hành động ứng phó."
                if actions
                else "Đã ghi nhận xác nhận HITL từ chuyên viên SOC."
            )
        else:
            gate2_checked = False
            gate2_detail = "Chưa ghi nhận xác nhận phê duyệt HITL từ chuyên viên SOC."
    else:
        if actions and all(a.is_approved is True for a in actions) and not rolled_back_actions:
            gate2_checked = True
            gate2_detail = f"Tất cả {len(actions)} hành động trong kế hoạch đều có trạng thái Đã duyệt."
        elif pending_actions:
            gate2_checked = False
            gate2_detail = f"Còn {len(pending_actions)} hành động chưa được phê duyệt (Chờ duyệt)."
        elif rolled_back_actions or rejected_actions:
            gate2_checked = False
            gate2_detail = "Kế hoạch có hành động bị từ chối hoặc đã hoàn tác."
        else:
            gate2_checked = False
            gate2_detail = "Chưa có bằng chứng phê duyệt HITL trong dữ liệu báo cáo."

    # Gate 3: Thực thi hành động ngăn chặn (Containment Execution)
    if is_benign and not actions:
        gate3_checked = False
        gate3_detail = "Không áp dụng biện pháp cô lập (sự kiện được phân loại Benign / False Positive)."
    elif executed_actions and not pending_actions:
        gate3_checked = True
        gate3_detail = f"Đã hoàn tất thực thi {len(executed_actions)}/{len(actions)} hành động ứng phó."
    elif pending_actions:
        gate3_checked = False
        gate3_detail = f"Chưa hoàn tất thực thi: còn {len(pending_actions)} hành động đang chờ duyệt/chưa chạy."
    elif rolled_back_actions:
        gate3_checked = False
        gate3_detail = f"Đã hoàn tác {len(rolled_back_actions)} hành động; chưa duy trì trạng thái cô lập."
    elif actions:
        gate3_checked = False
        gate3_detail = "Các hành động đề xuất chưa có xác nhận đã thực thi (EXECUTED)."
    else:
        gate3_checked = False
        gate3_detail = "Chưa có hành động ngăn chặn nào được đề xuất hoặc thực thi."

    # Gate 4: Kiểm chứng hậu khắc phục / Toàn vẹn sau khôi phục
    has_explicit_post_verify = False
    if state is not None:
        checkpoints = state.checkpoints or {}
        if "post_incident_verified" in checkpoints or "verification" in checkpoints:
            has_explicit_post_verify = True
        elif any(
            (h.metadata or {}).get("rollback_reason") == "RECOVERY_COMPLETE"
            or (h.metadata or {}).get("post_incident_verified") is True
            for h in (state.history or [])
        ):
            has_explicit_post_verify = True
        elif any(a.parameters and a.parameters.get("verified") is True for a in actions):
            has_explicit_post_verify = True

    if has_explicit_post_verify:
        gate4_checked = True
        gate4_detail = "Đã ghi nhận xác minh khôi phục/kiểm tra hậu xử lý trong IncidentState."
    else:
        gate4_checked = False
        gate4_detail = (
            "Chưa có bằng chứng quét lại endpoint, kiểm tra hash baseline và giám sát sau khôi phục."
        )

    return [
        VerificationGateItem(
            label="Phân loại & Ánh xạ kỹ thuật (Triage / MITRE ATT&CK)",
            checked=gate1_checked,
            detail=gate1_detail,
        ),
        VerificationGateItem(
            label="Phê duyệt kiểm soát con người (HITL Approval)",
            checked=gate2_checked,
            detail=gate2_detail,
        ),
        VerificationGateItem(
            label="Thực thi hành động ngăn chặn (Containment Execution)",
            checked=gate3_checked,
            detail=gate3_detail,
        ),
        VerificationGateItem(
            label="Kiểm chứng hậu khắc phục & Giám sát khôi phục",
            checked=gate4_checked,
            detail=gate4_detail,
        ),
    ]


def summarize_verification_gate(items: List[VerificationGateItem]) -> Dict[str, str]:
    """Tạo nhãn tóm tắt trạng thái Verification Gate qua module design."""
    total = len(items)
    passed = sum(1 for item in items if item.checked)
    failed = total - passed
    return format_verification_gate_labels(
        verified=(total > 0 and failed == 0),
        checked_count=total,
        passed_count=passed,
        failed_count=failed,
    )


def build_capa_plan(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[CAPAItem]:
    """
    Xây dựng kế hoạch hành động khắc phục & phòng ngừa (CAPA) gắn trực tiếp với
    action_plan, MITRE ATT&CK mapping, IoC và RCA thực tế của sự cố.
    """
    is_benign = is_benign_context(report, state)
    if is_benign:
        return [
            CAPAItem(
                code="CAPA-01",
                item=f"Tinh chỉnh luật phát hiện và danh sách ngoại lệ cho sự kiện hợp lệ ({report.report_id})",
                category="Quy trình / Detection",
                priority="P3",
                raci="R: SOC Tier 1/2 | A: SOC Manager | C: System Owner | I: IT Ops",
                timeline="Trong chu kỳ tuning kế tiếp",
                kpi="Giảm cảnh báo dương tính giả lặp lại cho cùng mẫu hành vi",
            )
        ]

    items: List[CAPAItem] = []
    idx = 1

    def add_item(
        item_desc: str,
        category: str,
        priority: str,
        raci: str,
        timeline: str,
        kpi: str,
    ) -> None:
        nonlocal idx
        items.append(
            CAPAItem(
                code=f"CAPA-{idx:02d}",
                item=item_desc,
                category=category,
                priority=priority,
                raci=raci,
                timeline=timeline,
                kpi=kpi,
            )
        )
        idx += 1

    actions = get_actions(report, state)
    for act in actions[:4]:
        act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
        is_exec = is_action_executed(act, state, report)
        if is_action_rolled_back(act):
            status_note = "Đã hoàn tác — cần phương án thay thế phù hợp"
        elif is_exec:
            status_note = "Đã thực thi — cần duy trì kiểm tra hiệu lực"
        elif act.is_approved is False:
            status_note = "Đã bị từ chối — rà soát phương án thay thế"
        else:
            status_note = "Chờ phê duyệt / hoàn tất thực thi"
        add_item(
            item_desc=f"[{act_type}] Mục tiêu `{act.target}`: {act.description} ({status_note})",
            category="Khắc phục (Corrective)",
            priority=f"P{min(max(1, int(act.priority)), 3)}",
            raci="R: SecOps | A: SOC Manager | C: Infra/System Owner | I: CISO",
            timeline="Ngay lập tức / 24h" if act.priority == 1 else "Trong 72 giờ",
            kpi=f"Xác minh trạng thái hành động `{act_type}` trên `{act.target}`",
        )

    mitre_codes = {m.upper() for m in (report.mitre_attack_matrix_mapping or [])}
    text = collect_evidence_text(report, state)
    mal_iocs = [i for i in (report.ioc_table or []) if i.is_malicious]

    if any(m.startswith("T1059.001") for m in mitre_codes) or has_powershell_evidence(state, report):
        add_item(
            item_desc="Bật PowerShell Script Block Logging, AMSI và giới hạn PowerShell Constrained Language Mode",
            category="Công nghệ (Preventive)",
            priority="P1",
            raci="R: Endpoint Eng | A: CISO | C: SecOps | I: IT Ops",
            timeline="1-2 tuần",
            kpi="100% máy trạm bật log thực thi script và chặn lệnh không ký số",
        )

    if any(m.startswith("T1110") or m.startswith("T1078") for m in mitre_codes) or any(
        k in text for k in ("ssh", "brute", "password spray", "credential")
    ):
        add_item(
            item_desc="Áp dụng khóa xác thực SSH / MFA và cơ chế giới hạn thử đăng nhập sai (fail2ban / account lockout)",
            category="Xác thực & Truy cập",
            priority="P1",
            raci="R: SysAdmin | A: Head of Infra | C: SecOps | I: CISO",
            timeline="1 tuần",
            kpi="Chặn tự động nguồn brute-force và phủ MFA 100% tài khoản quản trị",
        )

    if mal_iocs or any(
        m.startswith("T1071") or m.startswith("T1046") or m.startswith("T1595")
        for m in mitre_codes
    ):
        ioc_hint = (
            ", ".join(f"`{i.value}`" for i in mal_iocs[:3]) if mal_iocs else "IoC mạng liên quan"
        )
        add_item(
            item_desc=f"Đồng bộ chặn {ioc_hint} trên tường lửa biên/IDS và rà soát luật kiểm soát lưu lượng egress/ingress",
            category="Mạng (Preventive)",
            priority="P1" if mal_iocs else "P2",
            raci="R: NetOps | A: Head of Infra | C: SecOps | I: CISO",
            timeline="1 tuần",
            kpi="100% IoC mạng xác nhận độc hại được đồng bộ vào chính sách chặn",
        )

    if has_macro_evidence(state, report):
        add_item(
            item_desc="Cấu hình chặn Office Macro từ Internet (GPO/ASR) và tăng cường lọc tệp đính kèm cổng Email",
            category="Email & Endpoint",
            priority="P1",
            raci="R: Messaging/Endpoint Admin | A: CISO | C: SecOps | I: Toàn thể CBNV",
            timeline="1-2 tuần",
            kpi="Chặn 100% macro chưa ký từ nguồn ngoài",
        )

    if has_pii_or_exfil_indicator(report, state):
        add_item(
            item_desc="Đánh giá phạm vi dữ liệu cá nhân và lập hồ sơ tuân thủ theo Nghị định 13/2023/NĐ-CP (Cục A05)",
            category="Pháp lý & Tuân thủ",
            priority="P1",
            raci="R: Legal / DPO | A: CISO | C: IR Lead | I: Ban Giám đốc",
            timeline="Trong 72 giờ",
            kpi="Hoàn tất đánh giá và lưu hồ sơ báo cáo đúng hạn nếu xác định lộ lọt PII",
        )

    if not items:
        add_item(
            item_desc=f"Hoàn tất thu thập log bổ sung và xác định hành động khắc phục cho `{report.report_id}`",
            category="Điều tra (Investigation)",
            priority="P2",
            raci="R: SOC Analyst | A: SOC Manager | C: System Owner | I: IT Ops",
            timeline="Trong 48 giờ",
            kpi="Đóng đầy đủ nguyên nhân và biện pháp phòng ngừa cho sự cố",
        )

    return items


def coerce_deep_rca(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> DeepRCABreakdown:
    """Chuẩn hóa DeepRCABreakdown từ report hoặc tái tính từ state."""
    if report.deep_rca_breakdown is not None and state is None:
        if isinstance(report.deep_rca_breakdown, DeepRCABreakdown):
            return report.deep_rca_breakdown
        return DeepRCABreakdown.model_validate(report.deep_rca_breakdown)
    if report.deep_rca_breakdown is not None and isinstance(report.deep_rca_breakdown, DeepRCABreakdown):
        return report.deep_rca_breakdown
    return build_deep_rca_breakdown(report, state)


def coerce_verification_gate(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[VerificationGateItem]:
    """Chuẩn hóa danh sách VerificationGateItem từ report hoặc tái tính từ state."""
    raw_gate = report.verification_gate or report.verification_checklist
    if raw_gate and (state is None or all(isinstance(x, VerificationGateItem) for x in raw_gate)):
        return [
            x if isinstance(x, VerificationGateItem) else VerificationGateItem.model_validate(x)
            for x in raw_gate
        ]
    return build_verification_gate(report, state)


def coerce_capa_plan(
    report: IncidentReport,
    state: Optional[IncidentState] = None,
) -> List[CAPAItem]:
    """Chuẩn hóa danh sách CAPAItem từ report hoặc tái tính từ state."""
    raw_capa = report.capa_plan
    if raw_capa is not None and state is None:
        if isinstance(raw_capa, list):
            return [x if isinstance(x, CAPAItem) else CAPAItem.model_validate(x) for x in raw_capa]
        if isinstance(raw_capa, dict):
            raw_items = raw_capa.get("items") or []
            if isinstance(raw_items, list):
                return [x if isinstance(x, CAPAItem) else CAPAItem.model_validate(x) for x in raw_items]
    if isinstance(raw_capa, list) and all(isinstance(x, CAPAItem) for x in raw_capa):
        return raw_capa
    return build_capa_plan(report, state)
