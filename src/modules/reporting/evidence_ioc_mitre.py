# -*- coding: utf-8 -*-
"""Scope, executive summary, detailed findings 2.1-2.7, MITRE mapping, and IoC builders."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from design.modules.reporting.evidence_ioc_mitre import (
    format_trigger_snapshot_md,
    render_detailed_findings_report,
    render_evidence_citations_md,
    render_executive_summary_bullets,
    render_rollback_audit_table_md,
)
from design.tokens.status_labels import DEFAULT_ORGANIZATION_NAME
from src.lib.event_mitre_utils import extract_decoded_command
from src.lib.network_utils import is_external_ip as lib_is_external_ip, parse_file_hash_tokens
from src.lib.schemas import AttackCategory, IncidentReport, IncidentStatus, IoCItem, RecommendedAction
from src.lib.state import IncidentState
from src.lib.text_utils import MITRE_CODE_RE
from src.modules.reporting.metrics_impact import (
    collect_evidence_text,
    get_rca,
    get_triage,
    has_powershell_evidence,
    is_action_rolled_back,
    is_benign_context,
)

__all__ = [
    "append_evidence_citations",
    "build_action_plan",
    "build_detailed_findings",
    "build_executive_summary",
    "extract_mitre_mapping",
    "extract_scope",
    "extract_trigger_snapshot",
    "is_external_ip",
    "parse_file_hashes",
    "build_ioc_table",
]

_IGNORED_CITATIONS = frozenset({"n/a", "na", "none", "null", "-"})


def _clip_snapshot_str(text: Any, max_len: int = 180) -> str:
    """Collapse internal whitespace and truncate cleanly for trigger snapshot display."""
    cleaned = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def extract_trigger_snapshot(
    state: Optional[IncidentState] = None,
    report: Optional[IncidentReport] = None,
) -> Dict[str, Any]:
    """
    Trích xuất dấu hiệu kích hoạt cốt lõi (Wazuh rule, process/cmd, decoded Base64,
    tệp mục tiêu, IP ngoại lai) trực tiếp từ sự kiện/RCA đã kiểm chứng trong state/report.
    """
    snapshot: Dict[str, Any] = {
        "rule_id": "",
        "rule_description": "",
        "host": "",
        "user": "",
        "process": "",
        "parent_process": "",
        "command_line": "",
        "decoded_command": "",
        "target_file": "",
        "external_ips": [],
        "title_suffix": "",
    }
    ext_ips: List[str] = []
    seen_ips: Set[str] = set()

    def _add_ext_ip(candidate: Optional[str]) -> None:
        cleaned = str(candidate or "").strip()
        if cleaned and cleaned not in seen_ips and is_external_ip(cleaned):
            seen_ips.add(cleaned)
            ext_ips.append(cleaned)

    events = list(getattr(state, "parsed_events", None) or []) if state is not None else []
    if events:
        def _event_priority(evt: Any) -> Tuple[int, int, int, int]:
            raw = getattr(evt, "raw_attributes", None) or {}
            try:
                lvl = int(raw.get("wazuh_rule_level") or 0)
            except (TypeError, ValueError):
                lvl = 0
            has_decoded = 1 if extract_decoded_command(evt) else 0
            has_cmd = 1 if getattr(evt, "command_line", None) else 0
            has_file = 1 if (raw.get("targetFilename") or raw.get("target_filename")) else 0
            return (lvl, has_decoded, has_cmd, has_file)

        primary = max(events, key=_event_priority)
        raw = getattr(primary, "raw_attributes", None) or {}
        snapshot["rule_id"] = str(raw.get("wazuh_rule_id") or "").strip()
        snapshot["rule_description"] = _clip_snapshot_str(raw.get("wazuh_rule_description"), 160)

        for evt in events:
            if not snapshot["host"]:
                h = str(getattr(evt, "host_name", "") or "").strip()
                if h and h.upper() not in {"UNKNOWN", "UNKNOWN-HOST"}:
                    snapshot["host"] = h
            if not snapshot["user"]:
                u = str(getattr(evt, "user_name", "") or "").strip()
                if u and u.upper() not in {"UNKNOWN", "UNKNOWN-USER"}:
                    snapshot["user"] = u
            if not snapshot["decoded_command"]:
                dec = extract_decoded_command(evt)
                if dec:
                    snapshot["decoded_command"] = _clip_snapshot_str(dec, 180)
            if not snapshot["target_file"]:
                eraw = getattr(evt, "raw_attributes", None) or {}
                tf = eraw.get("targetFilename") or eraw.get("target_filename")
                if tf:
                    snapshot["target_file"] = _clip_snapshot_str(tf, 180)
            _add_ext_ip(getattr(evt, "dest_ip", None))
            _add_ext_ip(getattr(evt, "source_ip", None))

        proc_name = str(getattr(primary, "process_name", "") or "").strip()
        if not proc_name:
            ppath = str(getattr(primary, "process_path", "") or "").strip()
            if ppath:
                proc_name = ppath.replace("/", "\\").split("\\")[-1]
        snapshot["process"] = proc_name
        snapshot["parent_process"] = str(getattr(primary, "parent_process", "") or "").strip()
        snapshot["command_line"] = _clip_snapshot_str(getattr(primary, "command_line", ""), 180)

    rca = get_rca(state)
    if rca is not None:
        ptree = getattr(rca, "process_tree", None) or []
        pz = next((n for n in ptree if getattr(n, "is_malicious_origin", False)), ptree[0] if ptree else None)
        if pz is not None:
            if not snapshot["process"]:
                snapshot["process"] = str(getattr(pz, "process_name", "") or "").strip()
            if not snapshot["command_line"]:
                snapshot["command_line"] = _clip_snapshot_str(getattr(pz, "command_line", ""), 180)
            if not snapshot["host"] and getattr(pz, "host_name", None):
                snapshot["host"] = str(pz.host_name).strip()

    if report is not None:
        for ioc in getattr(report, "ioc_table", None) or []:
            if str(getattr(ioc, "ioc_type", "")).upper() == "IP":
                _add_ext_ip(getattr(ioc, "value", None))

    snapshot["external_ips"] = ext_ips

    rule_part = f"Rule {snapshot['rule_id']}" if snapshot["rule_id"] else ""
    proc_part = snapshot["process"]
    if rule_part and proc_part:
        suffix = f"{rule_part} · {proc_part}"
    elif rule_part:
        suffix = rule_part
    elif proc_part:
        suffix = proc_part
    elif ext_ips:
        suffix = ext_ips[0]
    else:
        suffix = ""
    snapshot["title_suffix"] = suffix[:48].strip()
    return snapshot


def extract_scope(state: IncidentState) -> Tuple[List[str], List[str]]:
    """Trích xuất danh sách máy trạm (hosts) và người dùng (users) bị ảnh hưởng."""
    hosts: Set[str] = set()
    users: Set[str] = set()

    for event in state.parsed_events:
        if event.host_name and event.host_name.upper() not in {"UNKNOWN", "UNKNOWN-HOST", ""}:
            hosts.add(event.host_name)
        if event.user_name and event.user_name.upper() not in {"UNKNOWN", "UNKNOWN-USER", ""}:
            users.add(event.user_name)

    hosts_list = sorted(list(hosts)) if hosts else ["Hệ thống giám sát nội bộ"]
    users_list = sorted(list(users)) if users else ["Chưa xác định tài khoản cụ thể"]
    return hosts_list, users_list


def build_executive_summary(
    state: IncidentState,
    severity: str,
    status_display: str,
    hosts: List[str],
    users: List[str],
    attack_type: Optional[str] = None,
    *,
    organization_name: str = DEFAULT_ORGANIZATION_NAME,
) -> str:
    """Xây dựng phần tóm tắt dành cho C-Level (CISO/CIO)."""
    triage = get_triage(state)
    rca = get_rca(state)

    if rca and getattr(rca, "initial_access_vector", None):
        attack_nature = rca.initial_access_vector
    elif triage and getattr(triage, "summary", None):
        attack_nature = triage.summary
    else:
        attack_nature = "Hành vi bất thường phát hiện trên nhật ký an ninh hệ thống."

    hosts_str = ", ".join(hosts)
    users_str = ", ".join(users)
    rolled_back_count = sum(1 for a in state.recommended_actions if is_action_rolled_back(a))

    if state.status == IncidentStatus.CLOSED_FALSE_POSITIVE:
        if rolled_back_count > 0:
            action_status_text = (
                f"Đã thu hồi {rolled_back_count} đề xuất khuyến nghị & xác minh Dương tính giả (False Positive)."
            )
        else:
            action_status_text = (
                "Xác minh Dương tính giả (False Positive) — Không cần triển khai biện pháp can thiệp."
            )
    elif rolled_back_count > 0:
        action_status_text = (
            f"Ghi nhận {rolled_back_count} khuyến nghị đã được thu hồi/điều chỉnh bởi Chuyên viên SOC "
            "để phòng ngừa gián đoạn dịch vụ hoặc tái cấu hình phương án."
        )
    elif state.analyst_approved is True:
        is_auto_handoff = False
        has_human_review = False
        for tr in getattr(state, "history", None) or []:
            meta = getattr(tr, "metadata", None) or {}
            if isinstance(meta, dict):
                if meta.get("human_reviewed") is True or (
                    meta.get("approved_all") is True
                    and str(meta.get("analyst_id", "")).strip() not in {"", "safety_guard_auto"}
                ):
                    has_human_review = True
                if meta.get("auto_approve") is True or str(meta.get("execution_mode", "")).upper() == "ADVISORY_AUTO_HANDOFF":
                    is_auto_handoff = True
        if not has_human_review and any(
            isinstance(getattr(a, "parameters", None), dict)
            and (
                a.parameters.get("execution_mode") == "ADVISORY_AUTO_HANDOFF"
                or a.parameters.get("human_reviewed") is False
            )
            for a in state.recommended_actions
        ):
            is_auto_handoff = True

        if is_auto_handoff and not has_human_review:
            action_status_text = (
                f"Hệ thống đã hoàn tất kiểm tra an toàn và đóng gói {len(state.recommended_actions)} "
                "khuyến nghị tham khảo (Advisory-Only) — Chờ chuyên viên SOC thẩm định & triển khai thủ công."
            )
        else:
            action_status_text = "Đã được Chuyên viên SOC thẩm định phương án khuyến nghị (Chờ đội SOC triển khai thủ công trên hạ tầng)."
    elif state.analyst_approved is False:
        action_status_text = "Chuyên viên An ninh đã từ chối hoặc yêu cầu điều chỉnh phương án khuyến nghị."
    elif state.recommended_actions:
        action_status_text = f"Đã đề xuất {len(state.recommended_actions)} hành động khuyến nghị để đội SOC xem xét và triển khai thủ công."
    else:
        action_status_text = "Chưa có hành động khuyến nghị nào được đề xuất."

    trigger_snap = extract_trigger_snapshot(state)
    trigger_md = format_trigger_snapshot_md(trigger_snap)

    return render_executive_summary_bullets(
        organization_name=organization_name,
        incident_id=state.incident_id,
        severity=severity,
        attack_type=attack_type,
        attack_nature=attack_nature,
        hosts_str=hosts_str,
        users_str=users_str,
        status_display=status_display,
        action_status_text=action_status_text,
        trigger_snapshot_md=trigger_md,
    )


def append_evidence_citations(detailed_findings: str, citations: List[str]) -> str:
    """Gắn danh sách trích dẫn bằng chứng (evidence_citations) đã qua grounding vào detailed_findings."""
    cleaned: List[str] = []
    seen: Set[str] = set()
    for raw_item in citations:
        item = re.sub(r"\s+", " ", str(raw_item or "")).strip()
        if item and item.lower() not in _IGNORED_CITATIONS and item.lower() not in seen:
            seen.add(item.lower())
            cleaned.append(item)
    if not cleaned:
        return detailed_findings
    citations_block = render_evidence_citations_md(cleaned[:12])
    return f"{detailed_findings}\n\n{citations_block}"


def build_detailed_findings(
    state: IncidentState,
    *,
    include_raw_logs: bool = True,
) -> str:
    """Xây dựng phần phân tích kỹ thuật chi tiết 2.1-2.6 dành cho SOC Tier 2/3 và DFIR."""
    sections: List[Tuple[str, str]] = []
    rca = get_rca(state)

    sections.append(
        (
            "### 2.1. Thống kê dữ liệu sự kiện",
            f"- Tổng số bản ghi log thô tiếp nhận: {len(state.raw_logs)}\n"
            f"- Tổng số sự kiện an ninh đã bóc tách và chuẩn hóa: {len(state.parsed_events)}",
        )
    )

    if rca:
        initial_vector = rca.initial_access_vector
        rca_summary = rca.root_cause_summary
    else:
        initial_vector = "Chưa xác định (Cần phân tích bổ sung từ RCA)"
        rca_summary = "Chưa có dữ liệu phân tích nguyên nhân gốc rễ chi tiết từ RCA Agent."

    sections.append(
        (
            "### 2.2. Phương thức xâm nhập ban đầu (Initial Access Vector)",
            f"- Vector xâm nhập: **{initial_vector}**\n- Tóm tắt nguyên nhân gốc rễ: {rca_summary}",
        )
    )

    if rca and rca.process_tree:
        proc_lines = []
        for node in rca.process_tree:
            mal_badge = " **[GỐC ĐỘC HẠI - PATIENT ZERO]**" if node.is_malicious_origin else ""
            parent_info = f" (Cha PID: {node.parent_id})" if node.parent_id else ""
            proc_lines.append(
                f"- PID `{node.process_id}`: `{node.process_name}`{parent_info}{mal_badge}\n"
                f"  + Dòng lệnh: `{node.command_line}`"
            )
        proc_body = "\n".join(proc_lines)
    else:
        proc_body = "*Không có dữ liệu cây tiến trình tái hiện từ sự kiện.*"
    sections.append(("### 2.3. Tái hiện cây tiến trình độc hại (Process Lineage)", proc_body))

    if rca and rca.attack_timeline:
        timeline_body = "\n".join(
            f"{idx}. {item}" for idx, item in enumerate(rca.attack_timeline, start=1)
        )
    else:
        timeline_body = "*Chưa ghi nhận dòng thời gian chuỗi sự kiện chi tiết.*"
    sections.append(("### 2.4. Dòng thời gian sự kiện (Attack Timeline)", timeline_body))

    if include_raw_logs and state.raw_logs:
        raw_samples = []
        for idx, rlog in enumerate(state.raw_logs[:5], start=1):
            payload_snip = rlog.raw_payload[:200] + ("..." if len(rlog.raw_payload) > 200 else "")
            raw_samples.append(f"- [Log {idx}] Nguồn: `{rlog.log_source}` | Payload: `{payload_snip}`")
        sections.append(("### 2.5. Trích lục nhật ký thô (Raw Logs Excerpt)", "\n".join(raw_samples)))

    rollback_actions = [a for a in state.recommended_actions if is_action_rolled_back(a)]
    rollback_rows: List[Dict[str, str]] = []
    for act in rollback_actions:
        act_type = act.action_type.value if hasattr(act.action_type, "value") else str(act.action_type)
        rb_reason = str((act.parameters or {}).get("rollback_reason", "Chưa rõ"))
        rb_by = str((act.parameters or {}).get("rollback_by", "SOC Analyst"))
        rb_cmd = (
            act.script_bundle.rollback_script
            if act.script_bundle and act.script_bundle.rollback_script
            else "Khôi phục trạng thái ban đầu"
        )
        rollback_rows.append(
            {
                "action_id": str(act.action_id),
                "action_type": act_type,
                "target": str(act.target),
                "reason": rb_reason,
                "rollback_by": rb_by,
                "rollback_cmd": rb_cmd,
            }
        )
    sections.append(
        (
            "### 2.6. Nhật ký Hoàn tác & Khôi phục Hiện trạng (Remediation Rollback & Restoration Log)",
            render_rollback_audit_table_md(rollback_rows),
        )
    )

    return render_detailed_findings_report(sections)


def extract_mitre_mapping(state: IncidentState) -> List[str]:
    """
    Trích xuất và tổng hợp danh sách kỹ thuật MITRE ATT&CK thực tế.
    Không tự bịa 'T1059.001' khi thiếu bằng chứng PowerShell; trả về [] cho Benign thiếu CTI.
    """
    techniques: List[str] = []
    seen: Set[str] = set()

    def add_tech(t: str) -> None:
        clean_t = str(t).strip()
        if clean_t and clean_t not in seen:
            seen.add(clean_t)
            techniques.append(clean_t)

    triage = get_triage(state)
    rca = get_rca(state)
    is_benign = is_benign_context(None, state)

    if state.threat_intel and state.threat_intel.mitre_techniques:
        for t in state.threat_intel.mitre_techniques:
            add_tech(t)

    for ev in state.parsed_events:
        raw_attrs = ev.raw_attributes or {}
        for key in ("wazuh_mitre_ids", "mitre_techniques", "mitre_ids"):
            val = raw_attrs.get(key)
            if isinstance(val, list):
                for item in val:
                    add_tech(item)
            elif isinstance(val, str):
                for match in MITRE_CODE_RE.findall(val):
                    add_tech(match.upper())

    if rca:
        for hnode in getattr(rca, "high_fidelity_tree", None) or []:
            for t in getattr(hnode, "mitre_techniques", None) or []:
                add_tech(t)
        for t in getattr(rca, "mitre_tactics", None) or []:
            add_tech(t)

    if is_benign:
        if not (state.threat_intel and state.threat_intel.mitre_techniques):
            return []
        return techniques

    if techniques:
        return techniques

    evidence_text = collect_evidence_text(None, state)

    if has_powershell_evidence(state, None):
        add_tech("T1059.001")
    if any(k in evidence_text for k in ("cmd.exe", "t1059.003")):
        add_tech("T1059.003")
    if any(k in evidence_text for k in ("/bin/bash", "/bin/sh", "t1059.004")):
        add_tech("T1059.004")
    if any(k in evidence_text for k in ("schtasks", "scheduled task", "t1053.005")):
        add_tech("T1053.005")
    if any(k in evidence_text for k in ("lsass", "mimikatz", "t1003")):
        add_tech("T1003")

    triage_cat = ""
    if triage and getattr(triage, "attack_category", None):
        c = triage.attack_category
        triage_cat = (c.value if hasattr(c, "value") else str(c)).upper()

    if triage_cat == AttackCategory.CREDENTIAL_ACCESS.value or any(
        k in evidence_text for k in ("ssh", "brute", "password spray", "failed password", "4625", "t1110")
    ):
        add_tech("T1110")

    if triage_cat == AttackCategory.RECONNAISSANCE.value or any(
        k in evidence_text for k in ("port scan", "nmap", "network scan", "scanning", "t1046")
    ):
        add_tech("T1046")

    explicit_c2_network = any(
        k in evidence_text for k in ("dns", "http c2", "c2", "t1071", "zeek-conn", "zeek_conn")
    )
    has_network_source = any(
        (ev.dest_ip or ev.dest_port or (ev.source_type and "zeek" in ev.source_type.lower()))
        for ev in state.parsed_events
    )
    if explicit_c2_network or (not techniques and has_network_source):
        add_tech("T1071")

    return techniques


def is_external_ip(ip_str: Optional[str]) -> bool:
    """Kiểm tra địa chỉ IP (IPv4/IPv6) hợp lệ và KHÔNG thuộc dải nội bộ/loopback/link-local."""
    if not ip_str:
        return False
    cleaned = str(ip_str).strip()
    if not cleaned:
        return False
    # Dùng allow_doc_test_nets=True để giữ nguyên hành vi RFC5737 như _PRIVATE_NETS gốc
    return lib_is_external_ip(cleaned, allow_doc_test_nets=True)


def parse_file_hashes(raw_hash: Optional[str]) -> List[Tuple[str, str]]:
    """
    Bóc tách danh sách mã băm hợp lệ (SHA256/SHA1/MD5) từ chuỗi đơn
    hoặc chuỗi danh sách Sysmon dạng 'SHA256=...,SHA1=...,MD5=...,IMPHASH=...'.
    """
    if not raw_hash:
        return []
    text = str(raw_hash).strip()
    if not text:
        return []

    supported_algos = {"SHA256", "SHA1", "MD5"}
    orig_by_norm: Dict[Tuple[str, str], str] = {}
    sanitized_parts: List[str] = []

    for part in re.split(r"[,;\s]+", text):
        token = part.strip()
        if not token:
            continue
        algo_hint: Optional[str] = None
        candidate = token
        if "=" in token:
            prefix, candidate = token.split("=", 1)
            algo_hint = prefix.strip().upper().replace("-", "")
            candidate = candidate.strip()
        elif ":" in token:
            prefix, candidate = token.split(":", 1)
            algo_hint = prefix.strip().upper().replace("-", "")
            candidate = candidate.strip()

        if algo_hint is not None:
            if algo_hint not in supported_algos:
                continue
            sanitized_parts.append(f"{algo_hint}={candidate}")
            orig_by_norm.setdefault((algo_hint, candidate.lower()), candidate)
        else:
            sanitized_parts.append(candidate)
            for algo in ("SHA256", "SHA1", "MD5"):
                orig_by_norm.setdefault((algo, candidate.lower()), candidate)

    if not sanitized_parts:
        return []

    parsed = parse_file_hash_tokens(" ".join(sanitized_parts), include_imphash=False)
    return [
        (ioc_type, orig_by_norm.get((ioc_type, hval.lower()), hval))
        for ioc_type, hval in parsed
    ]


def build_ioc_table(state: IncidentState) -> List[IoCItem]:
    """Trích xuất bảng IoC từ Threat Intel hoặc sự kiện (lọc IP nội bộ/loopback/link-local)."""
    if state.threat_intel and state.threat_intel.extracted_iocs:
        return state.threat_intel.extracted_iocs

    is_benign = is_benign_context(None, state)
    fallback_iocs: List[IoCItem] = []
    seen_values: Set[str] = set()

    for event in state.parsed_events:
        for ip_val in (event.dest_ip, event.source_ip):
            cleaned_ip = str(ip_val).strip() if ip_val else ""
            if cleaned_ip and cleaned_ip.lower() not in seen_values and is_external_ip(cleaned_ip):
                seen_values.add(cleaned_ip.lower())
                fallback_iocs.append(
                    IoCItem(
                        ioc_type="IP",
                        value=cleaned_ip,
                        reputation_score=0 if is_benign else 75,
                        is_malicious=not is_benign,
                        threat_actor="N/A" if is_benign else "Chưa định danh",
                        details={"source": "Fallback from ParsedEvent"},
                    )
                )
        if event.file_hash:
            for hash_type, hash_val in parse_file_hashes(event.file_hash):
                if hash_val.lower() not in seen_values:
                    seen_values.add(hash_val.lower())
                    fallback_iocs.append(
                        IoCItem(
                            ioc_type=hash_type,
                            value=hash_val,
                            reputation_score=0 if is_benign else 85,
                            is_malicious=not is_benign,
                            threat_actor="N/A" if is_benign else "Chưa định danh",
                            details={"source": "Fallback from ParsedEvent"},
                        )
                    )

    return fallback_iocs


def build_action_plan(state: IncidentState) -> List[RecommendedAction]:
    """Lấy danh sách hành động ứng phó từ state."""
    return list(state.recommended_actions)
