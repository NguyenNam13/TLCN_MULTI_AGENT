# -*- coding: utf-8 -*-
"""
src/modules/pipeline/stage_nodes.py
Layer 2 pipeline node handlers: ingestion, triage, check_incident, closed_fp,
enrichment (CTI), rca, response, hitl_checkpoint, and reporting.
"""

import importlib
import logging
from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple

from src.lib.log_parsers import LogParserTool
from src.lib.network_utils import is_private_ip
from src.lib.pipeline_utils import (
    call_with_supported_kwargs,
    compute_event_signature,
    compute_raw_log_key,
    stamp_preapproved_low_risk_actions,
)
from src.lib.rbac import is_protected_process
from src.lib.schemas import (
    ActionType,
    IncidentPhase,
    IncidentReport,
    IncidentStatus,
    IoCItem,
    ParsedEvent,
    ProcessNode,
    RecommendedAction,
    RootCauseAnalysis,
    SeverityLevel,
    ThreatIntelEnrichment,
    TriageOutput,
)
from src.lib.state import IncidentState
from src.modules.hitl.hitl_orchestration import hitl_approval_node

logger = logging.getLogger("PipelineStageNodes")

END = "__end__"

_HIGH_RISK_KEYWORDS = (
    "-enc",
    "powershell -enc",
    "mimikatz",
    "c2",
    "beacon",
    "vssadmin delete shadows",
    "certutil -urlcache",
    "whoami /all",
    "rundll32",
    "psexec",
    "invoke-expression",
    "iex",
)


def _emit_checkpoint(orchestrator: Any, state: IncidentState, node_name: str) -> None:
    ckpt_fn = getattr(orchestrator, "_checkpoint", None) if orchestrator is not None else None
    if callable(ckpt_fn):
        ckpt_fn(state, node_name)


def _resolve_threat_intel_tools() -> Optional[Any]:
    """Lazily resolve ThreatIntelTools from Layer 2 wazuh module or legacy shim."""
    for mod_name in (
        "src.modules.wazuh.threat_intel_client",
        "src.modules.wazuh",
        "src.tools.threat_intel",
    ):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "ThreatIntelTools", None)
            if cls is not None:
                return cls
        except Exception:
            continue
    return None


def _resolve_response_playbooks() -> Optional[Any]:
    """Lazily resolve ResponsePlaybooks from Layer 2 wazuh module or legacy shim."""
    for mod_name in (
        "src.modules.wazuh.playbooks",
        "src.modules.wazuh",
        "src.tools.playbooks",
    ):
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, "ResponsePlaybooks", None)
            if cls is not None:
                return cls
        except Exception:
            continue
    return None


def _extract_hash_iocs(file_hash: str, seen_ioc_keys: set) -> List[IoCItem]:
    """Extract normalized SHA256/SHA1/MD5/IMPHASH IoCItems while preserving original hash casing."""
    items: List[IoCItem] = []
    for raw_part in str(file_hash).split(","):
        h_clean = raw_part.strip()
        if not h_clean:
            continue
        explicit_prefix: Optional[str] = None
        lower_part = h_clean.lower()
        for prefix, label in (
            ("sha256=", "SHA256"),
            ("md5=", "MD5"),
            ("sha1=", "SHA1"),
            ("imphash=", "IMPHASH"),
        ):
            if lower_part.startswith(prefix):
                explicit_prefix = label
                h_clean = h_clean[len(prefix) :].strip()
                break
        else:
            if "=" in h_clean:
                p_label, h_clean = h_clean.split("=", 1)
                explicit_prefix = p_label.strip().upper() or None
                h_clean = h_clean.strip()

        if not h_clean:
            continue

        if len(h_clean) == 64:
            h_type = "SHA256"
        elif len(h_clean) == 40:
            h_type = "SHA1"
        elif len(h_clean) == 32:
            h_type = "IMPHASH" if explicit_prefix == "IMPHASH" else "MD5"
        elif explicit_prefix in {"SHA256", "SHA1", "MD5"}:
            h_type = explicit_prefix
        else:
            continue

        h_key = (h_type, h_clean.lower())
        if h_key not in seen_ioc_keys:
            seen_ioc_keys.add(h_key)
            items.append(
                IoCItem(
                    ioc_type=h_type,
                    value=h_clean,
                    reputation_score=85,
                    is_malicious=True,
                    threat_actor="Known Malware Sample",
                )
            )
    return items


def ingestion_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Ingest raw logs into deduplicated ParsedEvent records (idempotent)."""
    logger.info(f"[{state.incident_id}] Thực thi Ingestion Node...")
    ingestion_agent = getattr(orchestrator, "ingestion_agent", None) if orchestrator is not None else None

    if ingestion_agent is not None:
        if hasattr(ingestion_agent, "process_state"):
            state = ingestion_agent.process_state(state)
        elif hasattr(ingestion_agent, "parse_logs"):
            seen_sigs = {compute_event_signature(e) for e in state.parsed_events}
            ingested_keys = state.workflow_telemetry.setdefault("ingested_raw_keys", [])
            seen_raw_keys = set(ingested_keys)
            all_already_ingested = bool(state.raw_logs) and all(
                compute_raw_log_key(r.log_source, r.raw_payload) in seen_raw_keys
                for r in state.raw_logs
            )
            if not all_already_ingested:
                parsed = ingestion_agent.parse_logs(state.raw_logs)
                for evt in parsed:
                    sig = compute_event_signature(evt)
                    if sig not in seen_sigs:
                        seen_sigs.add(sig)
                        state.parsed_events.append(evt)
                for r in state.raw_logs:
                    rk = compute_raw_log_key(r.log_source, r.raw_payload)
                    if rk not in seen_raw_keys:
                        seen_raw_keys.add(rk)
                        ingested_keys.append(rk)
    else:
        deduped_existing: List[ParsedEvent] = []
        seen_sigs = set()
        for existing_evt in state.parsed_events:
            sig = compute_event_signature(existing_evt)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                deduped_existing.append(existing_evt)
        if len(deduped_existing) != len(state.parsed_events):
            state.parsed_events = deduped_existing

        ingested_keys = state.workflow_telemetry.setdefault("ingested_raw_keys", [])
        seen_raw_keys = set(ingested_keys)

        for raw_item in state.raw_logs:
            raw_key = compute_raw_log_key(raw_item.log_source, raw_item.raw_payload)
            if raw_key in seen_raw_keys:
                continue

            source = (raw_item.log_source or "").lower()
            payload = raw_item.raw_payload
            try:
                if "wazuh" in source:
                    parsed_event = LogParserTool.parse_wazuh_alert(payload)
                elif "sysmon" in source:
                    parsed_event = LogParserTool.parse_sysmon(payload)
                elif "zeek" in source:
                    parsed_event = LogParserTool.parse_zeek_conn(payload)
                elif "evtx" in source or "windows" in source:
                    parsed_event = LogParserTool.parse_windows_evtx(payload)
                else:
                    parsed_event = LogParserTool.parse_sysmon(payload)
            except Exception as ex:
                logger.warning(f"Lỗi parse raw log ({source}): {ex}")
                parsed_event = ParsedEvent(
                    event_id=f"EVT-UNKNOWN-{len(state.parsed_events) + 1}",
                    timestamp=datetime.now(timezone.utc),
                    source_type=raw_item.log_source,
                    raw_attributes={"raw_payload": payload, "parse_error": str(ex)},
                )

            sig = compute_event_signature(parsed_event)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                state.parsed_events.append(parsed_event)

            seen_raw_keys.add(raw_key)
            ingested_keys.append(raw_key)

    state.record_transition(
        node="ingestion",
        to_status=IncidentStatus.NEW,
        message=f"Bóc tách thành công {len(state.parsed_events)} sự kiện ParsedEvent từ {len(state.raw_logs)} raw logs",
        metadata={"parsed_count": len(state.parsed_events), "raw_count": len(state.raw_logs)},
    )
    _emit_checkpoint(orchestrator, state, "ingestion")
    return state


def builtin_heuristic_triage(state: IncidentState) -> TriageOutput:
    """Built-in fallback heuristic triage engine when no TriageAgent is injected."""
    if not state.parsed_events:
        return TriageOutput(
            is_incident=False,
            confidence_score=0.9,
            severity=SeverityLevel.LOW,
            summary="Không tìm thấy sự kiện nào trong parsed_events để thẩm định.",
            rule_or_model="Builtin-Heuristic-Engine",
        )

    is_attack = False
    confidence = 0.8
    severity = SeverityLevel.LOW
    reasons: List[str] = []

    ti_tools = _resolve_threat_intel_tools()
    known_malicious_ips = getattr(ti_tools, "KNOWN_MALICIOUS_IPS", {}) if ti_tools else {}

    for evt in state.parsed_events:
        cmd = (evt.command_line or "").lower()
        raw_attrs = evt.raw_attributes or {}

        wazuh_level = raw_attrs.get("wazuh_rule_level")
        if wazuh_level is not None:
            if wazuh_level >= 10:
                is_attack = True
                severity = SeverityLevel.CRITICAL if wazuh_level >= 12 else SeverityLevel.HIGH
                confidence = 0.95
                reasons.append(f"Wazuh Rule Level cao ({wazuh_level}): {raw_attrs.get('wazuh_rule_desc', '')}")
            elif wazuh_level >= 7:
                is_attack = True
                severity = SeverityLevel.MEDIUM
                confidence = 0.85
                reasons.append(f"Wazuh Rule Level trung bình ({wazuh_level})")

        for kw in _HIGH_RISK_KEYWORDS:
            if kw in cmd:
                is_attack = True
                confidence = 0.95
                severity = SeverityLevel.HIGH if severity != SeverityLevel.CRITICAL else severity
                reasons.append(f"Phát hiện mẫu lệnh độc hại nguy hiểm '{kw}'")
                break

        if evt.dest_ip and evt.dest_ip in known_malicious_ips:
            is_attack = True
            confidence = 0.98
            severity = SeverityLevel.CRITICAL
            reasons.append(f"Kết nối tới IP độc hại C2 đã biết: {evt.dest_ip}")

        if "4625" in evt.event_id:
            is_attack = True
            severity = SeverityLevel.MEDIUM
            reasons.append("Ghi nhận sự kiện đăng nhập thất bại Windows (Event 4625)")

    if not is_attack:
        return TriageOutput(
            is_incident=False,
            confidence_score=0.92,
            severity=SeverityLevel.LOW,
            summary="Hoạt động thường nhật / Đăng nhập hợp lệ của người dùng, không có dấu hiệu xâm nhập (False Positive).",
            rule_or_model="Builtin-Heuristic-Engine",
        )

    summary_text = "; ".join(reasons) if reasons else "Phát hiện hành vi bất thường trên hệ thống"
    return TriageOutput(
        is_incident=True,
        confidence_score=confidence,
        severity=severity,
        summary=summary_text,
        rule_or_model="Builtin-Heuristic-Engine",
    )


def triage_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Classify True Positive vs False Positive and assign initial severity."""
    logger.info(f"[{state.incident_id}] Thực thi Triage Node...")
    triage_agent = getattr(orchestrator, "triage_agent", None) if orchestrator is not None else None

    if triage_agent is not None:
        if hasattr(triage_agent, "triage_state"):
            state = triage_agent.triage_state(state)
        elif hasattr(triage_agent, "triage"):
            state = triage_agent.triage(state)
        elif hasattr(triage_agent, "evaluate"):
            state.triage_result = call_with_supported_kwargs(
                triage_agent.evaluate, state.parsed_events, incident_state=state
            )
        elif hasattr(triage_agent, "evaluate_models_parallel"):
            res = call_with_supported_kwargs(
                triage_agent.evaluate_models_parallel, state.parsed_events, incident_state=state
            )
            state.triage_result = res.get("consensus")
    else:
        state.triage_result = builtin_heuristic_triage(state)

    triage = state.triage_result
    if triage is not None:
        if triage.is_incident:
            next_status = IncidentStatus.INVESTIGATING
            msg = f"Xác nhận sự cố thực sự (True Positive) - {triage.severity.value}: {triage.summary}"
        else:
            next_status = IncidentStatus.CLOSED_FALSE_POSITIVE
            msg = f"Đóng sự cố - Dương tính giả (False Positive): {triage.summary}"
    else:
        next_status = IncidentStatus.TRIAGED
        msg = "Hoàn tất Triage sơ bộ"

    state.record_transition(
        node="triage",
        to_status=next_status,
        message=msg,
        metadata={
            "is_incident": triage.is_incident if triage else None,
            "confidence_score": triage.confidence_score if triage else 0.0,
            "severity": triage.severity.value if triage else "UNKNOWN",
            "rule_or_model": triage.rule_or_model if triage else "N/A",
        },
    )
    _emit_checkpoint(orchestrator, state, "triage")
    return state


def route_triage_decision(state: IncidentState) -> str:
    """Conditional edge routing True Positive to deep investigation or False Positive short-circuit."""
    if state.triage_result is not None and state.triage_result.is_incident:
        logger.info(f"[{state.incident_id}] Rẽ nhánh điều tra chuyên sâu (True Positive -> investigate)")
        return "investigate"
    logger.info(f"[{state.incident_id}] Rẽ nhánh kết thúc sớm (False Positive -> false_positive)")
    return "false_positive"


def closed_false_positive_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Close False Positive incident early and mark graph terminal state."""
    logger.info(f"[{state.incident_id}] Thực thi Closed False Positive Node (Short-circuit)...")
    state.record_transition(
        node="closed_fp",
        to_status=IncidentStatus.CLOSED_FALSE_POSITIVE,
        message="Sự cố đã được đóng tự động do phân loại False Positive hoặc hoạt động bình thường",
        metadata={"closed_at": datetime.now(timezone.utc).isoformat()},
    )
    state.next_node = END
    _emit_checkpoint(orchestrator, state, "closed_fp")
    return state


def enrichment_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Perform CTI IoC enrichment, MITRE mapping, and Self-Correction escalation."""
    logger.info(f"[{state.incident_id}] Thực thi Threat Intel Enrichment Node...")
    ti_agent = getattr(orchestrator, "threat_intel_agent", None) if orchestrator is not None else None

    if ti_agent is not None:
        if hasattr(ti_agent, "enrich_state"):
            state = ti_agent.enrich_state(state)
        elif hasattr(ti_agent, "enrich_events"):
            state.threat_intel = ti_agent.enrich_events(state.parsed_events)
    else:
        extracted_iocs: List[IoCItem] = []
        seen_ioc_keys = set()
        mitre_techniques: List[str] = []
        threat_actors: List[str] = []
        ti_tools = _resolve_threat_intel_tools()

        for event in state.parsed_events:
            for ip in (event.source_ip, event.dest_ip):
                if ip and not is_private_ip(
                    ip, allow_doc_test_nets=True, invalid_as_private=True, empty_as_private=True
                ):
                    ip_clean = str(ip).strip()
                    ioc = ti_tools.lookup_ip(ip_clean) if ti_tools is not None else IoCItem(
                        ioc_type="IP",
                        value=ip_clean,
                        reputation_score=0,
                        is_malicious=False,
                    )
                    if ioc:
                        ip_key = (
                            str(ioc.ioc_type or "IP").upper(),
                            str(ioc.value or ip_clean).strip().lower(),
                        )
                        if ip_key not in seen_ioc_keys:
                            seen_ioc_keys.add(ip_key)
                            extracted_iocs.append(ioc)
                            if ioc.threat_actor and ioc.threat_actor not in threat_actors:
                                threat_actors.append(ioc.threat_actor)

            if event.process_name:
                p_lower = event.process_name.lower()
                if "powershell" in p_lower:
                    mitre_techniques.append("T1059.001")
                elif "cmd" in p_lower:
                    mitre_techniques.append("T1059.003")

            if event.file_hash:
                extracted_iocs.extend(_extract_hash_iocs(event.file_hash, seen_ioc_keys))

        for event in state.parsed_events:
            for m_id in (event.raw_attributes or {}).get("mitre_ids", []):
                if m_id not in mitre_techniques:
                    mitre_techniques.append(m_id)

        state.threat_intel = ThreatIntelEnrichment(
            extracted_iocs=extracted_iocs,
            related_threat_actors=threat_actors if threat_actors else ["Unknown / Commodity Threat"],
            mitre_techniques=list(set(mitre_techniques)) if mitre_techniques else ["T1059.001"],
            enrichment_summary=(
                f"Đã phát hiện và làm giàu {len(extracted_iocs)} IoCs, "
                f"ánh xạ {len(mitre_techniques)} kỹ thuật MITRE ATT&CK."
            ),
        )

    # Self-Correction Escalation Loop: upgrade LOW/MEDIUM to CRITICAL on high-threat CTI IoCs.
    if state.threat_intel and state.triage_result:
        highest_score = max(
            [ioc.reputation_score or 0 for ioc in state.threat_intel.extracted_iocs], default=0
        )
        if highest_score >= 80 and state.triage_result.severity in (
            SeverityLevel.LOW,
            SeverityLevel.MEDIUM,
        ):
            old_sev = state.triage_result.severity
            state.triage_result.severity = SeverityLevel.CRITICAL
            state.triage_result.summary += (
                f" [Self-Correction: Tự động nâng cấp mức độ nguy hiểm từ {old_sev.value} "
                f"lên CRITICAL do phát hiện IoC có điểm đe dọa CTI cao: {highest_score}/100]"
            )
            state.record_transition(
                node="enrichment",
                to_status=IncidentStatus.INVESTIGATING,
                message=(
                    f"Tự động hiệu chỉnh sai lệch: Nâng cấp severity từ {old_sev.value} "
                    f"lên CRITICAL dựa trên CTI (Threat Score: {highest_score})"
                ),
                metadata={"escalated": True, "highest_threat_score": highest_score},
            )

    state.record_transition(
        node="enrichment",
        to_status=IncidentStatus.INVESTIGATING,
        message="Hoàn tất làm giàu dữ liệu tình báo mối đe dọa (CTI Enrichment)",
        metadata={
            "ioc_count": len(state.threat_intel.extracted_iocs) if state.threat_intel else 0,
            "mitre_count": len(state.threat_intel.mitre_techniques) if state.threat_intel else 0,
        },
    )
    _emit_checkpoint(orchestrator, state, "enrichment")
    return state


def rca_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Reconstruct process lineage and root cause via RCAAgent or fallback builder."""
    logger.info(f"[{state.incident_id}] Thực thi RCA Node...")
    rca_agent = getattr(orchestrator, "rca_agent", None) if orchestrator is not None else None

    if rca_agent is not None:
        if hasattr(rca_agent, "analyze_state"):
            state = rca_agent.analyze_state(state)
        elif hasattr(rca_agent, "analyze_events"):
            state.rca_result = rca_agent.analyze_events(
                state.parsed_events, threat_intel=state.threat_intel
            )
        _emit_checkpoint(orchestrator, state, "rca")
        return state

    process_tree: List[ProcessNode] = []
    timeline: List[str] = []

    for idx, event in enumerate(state.parsed_events):
        if event.process_name or event.command_line:
            p_node = ProcessNode(
                process_id=f"PID-{1000 + idx}",
                process_name=event.process_name or "unknown.exe",
                command_line=event.command_line or "",
                parent_id=f"PID-{999 + idx}" if idx > 0 else None,
                is_malicious_origin=(idx == 0),
            )
            process_tree.append(p_node)
            timeline.append(
                f"[{event.timestamp.strftime('%H:%M:%S')}] {p_node.process_name} thực thi: {p_node.command_line[:60]}"
            )

    initial_vector = "Spearphishing Email / Malicious Attachment"
    if state.parsed_events and any("zeek" in e.source_type.lower() for e in state.parsed_events):
        initial_vector = "Network Exploitation / External Vulnerability Scan"

    state.rca_result = RootCauseAnalysis(
        initial_access_vector=initial_vector,
        attack_timeline=timeline if timeline else ["Bắt đầu ghi nhận cảnh báo bất thường trên máy trạm"],
        process_tree=process_tree,
        mitre_tactics=["Initial Access", "Execution", "Defense Evasion"],
        root_cause_summary=(
            f"Tấn công khởi nguồn từ {initial_vector}, "
            f"thực thi chuỗi tiến trình độc hại qua {len(process_tree)} bước."
        ),
    )

    state.record_transition(
        node="rca",
        to_status=IncidentStatus.INVESTIGATING,
        message="Tái hiện thành công chuỗi tiến trình (Process Lineage) và nguyên nhân gốc rễ",
        metadata={"tree_depth": len(process_tree), "initial_vector": initial_vector},
    )
    _emit_checkpoint(orchestrator, state, "rca")
    return state


def _stamp_low_risk_only(state: IncidentState) -> None:
    """Stamp advisory-only metadata onto pre-classified actions (no endpoint execution)."""
    for action in state.recommended_actions:
        if action.parameters is None:
            action.parameters = {}
        is_rolled_back = bool(action.parameters.get("rollback_executed"))
        if action.require_human_approval is False and action.is_approved is True and not is_rolled_back:
            action.parameters.setdefault("execution_status", "ADVISORY_ONLY")
            action.parameters["advisory_only"] = True
            action.parameters["executed"] = False


def _create_fallback_bundle(playbooks: Optional[Any], action_id: str, action_type: ActionType, target: str) -> Any:
    if playbooks is not None and hasattr(playbooks, "create_bundle"):
        return playbooks.create_bundle(action_id, action_type, target, IncidentPhase.CONTAINMENT)
    return None


def response_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Generate NIST SP 800-61 containment and remediation actions without fabricating IPs."""
    logger.info(f"[{state.incident_id}] Thực thi Response Node...")
    response_agent = getattr(orchestrator, "response_agent", None) if orchestrator is not None else None

    if response_agent is not None:
        if hasattr(response_agent, "process_state"):
            state = response_agent.process_state(state)
        elif hasattr(response_agent, "analyze_state"):
            state = response_agent.analyze_state(state)
        elif hasattr(response_agent, "recommend_actions"):
            state.recommended_actions = response_agent.recommend_actions(state)
        _stamp_low_risk_only(state)
        if getattr(orchestrator, "auto_approve", False):
            stamp_preapproved_low_risk_actions(state, execution_mode="ADVISORY_ONLY")
        _emit_checkpoint(orchestrator, state, "response")
        return state

    host: Optional[str] = None
    malicious_ip: Optional[str] = None
    proc: Optional[str] = None

    known_clean_ips = set()
    if state.threat_intel:
        extracted = getattr(state.threat_intel, "extracted_iocs", None) or []
        for ioc in extracted:
            ioc_val = str(getattr(ioc, "value", "") or "").strip()
            details = getattr(ioc, "details", None)
            if isinstance(details, dict) and details.get("status") == "known_clean_ip" and ioc_val:
                known_clean_ips.add(ioc_val)
        for ioc in extracted:
            ioc_val = str(getattr(ioc, "value", "") or "").strip()
            if (
                str(getattr(ioc, "ioc_type", "")).upper() == "IP"
                and getattr(ioc, "is_malicious", False)
                and ioc_val
                and not is_private_ip(ioc_val, allow_doc_test_nets=True, invalid_as_private=True)
            ):
                malicious_ip = ioc_val
                break
        if not malicious_ip:
            for ioc in extracted:
                ioc_val = str(getattr(ioc, "value", "") or "").strip()
                if (
                    str(getattr(ioc, "ioc_type", "")).upper() == "IP"
                    and ioc_val
                    and ioc_val not in known_clean_ips
                    and not is_private_ip(ioc_val, allow_doc_test_nets=True, invalid_as_private=True)
                ):
                    malicious_ip = ioc_val
                    break

    for event in state.parsed_events:
        if event.host_name and event.host_name != "UNKNOWN-HOST":
            host = event.host_name
        if not malicious_ip:
            for candidate_ip in (event.dest_ip, event.source_ip):
                if (
                    candidate_ip
                    and candidate_ip not in known_clean_ips
                    and not is_private_ip(candidate_ip, allow_doc_test_nets=True, invalid_as_private=True)
                ):
                    malicious_ip = candidate_ip.strip()
                    break
        if event.process_name:
            proc = event.process_name

    playbooks = _resolve_response_playbooks()
    resolved_host = host or "WORKSTATION-01"
    mal_playbook_fn = None
    if playbooks is not None:
        mal_playbook_fn = getattr(playbooks, "malware_incident_playbook", None) or getattr(
            playbooks, "malware_playbook", None
        )
    if malicious_ip and proc and callable(mal_playbook_fn):
        actions = mal_playbook_fn(
            host_name=resolved_host,
            malicious_ip=malicious_ip,
            process_name=proc,
        )
    else:
        actions = [
            RecommendedAction(
                action_id="ACT-MALW-ISOLATE",
                action_type=ActionType.ISOLATE_HOST,
                target=resolved_host,
                description=f"Cô lập máy trạm {resolved_host} khỏi mạng nội bộ để ngăn chặn lây lan.",
                priority=1,
                require_human_approval=True,
                phase=IncidentPhase.CONTAINMENT,
                script_bundle=_create_fallback_bundle(
                    playbooks, "ACT-MALW-ISOLATE", ActionType.ISOLATE_HOST, resolved_host
                ),
            )
        ]
        if proc:
            is_crit = is_protected_process(proc)
            actions.append(
                RecommendedAction(
                    action_id="ACT-MALW-KILL",
                    action_type=ActionType.KILL_PROCESS,
                    target=proc,
                    description=(
                        f"CẢNH BÁO: Tiến trình {proc} là tiến trình hệ thống trọng yếu. Đề xuất cô lập máy trạm thay vì tiêu diệt."
                        if is_crit
                        else f"Tiêu diệt tiến trình độc hại {proc} đang chạy trên máy trạm."
                    ),
                    priority=1 if is_crit else 2,
                    require_human_approval=True if is_crit else False,
                    phase=IncidentPhase.CONTAINMENT,
                    script_bundle=_create_fallback_bundle(
                        playbooks, "ACT-MALW-KILL", ActionType.KILL_PROCESS, proc
                    ),
                )
            )
        if malicious_ip:
            actions.append(
                RecommendedAction(
                    action_id="ACT-MALW-BLOCK",
                    action_type=ActionType.BLOCK_IP,
                    target=malicious_ip,
                    description=f"Chặn địa chỉ IP C2 {malicious_ip} trên Firewall và Web Proxy.",
                    priority=1,
                    require_human_approval=True,
                    phase=IncidentPhase.CONTAINMENT,
                    script_bundle=_create_fallback_bundle(
                        playbooks, "ACT-MALW-BLOCK", ActionType.BLOCK_IP, malicious_ip
                    ),
                )
            )

    state.recommended_actions = actions
    _stamp_low_risk_only(state)
    state.record_transition(
        node="response",
        to_status=IncidentStatus.INVESTIGATING,
        message=f"Đã đề xuất {len(actions)} hành động ứng phó khẩn cấp theo NIST SP 800-61",
        metadata={"action_count": len(actions)},
    )
    _emit_checkpoint(orchestrator, state, "response")
    return state


def reporting_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Synthesize final IncidentReport via ReportingAgent or built-in fallback."""
    logger.info(f"[{state.incident_id}] Thực thi Reporting Node...")
    reporting_agent = getattr(orchestrator, "reporting_agent", None) if orchestrator is not None else None

    if reporting_agent is not None:
        if hasattr(reporting_agent, "process_state"):
            state = reporting_agent.process_state(state)
        elif hasattr(reporting_agent, "generate_report"):
            state.final_report = reporting_agent.generate_report(state)
            state.record_transition(
                node="reporting",
                to_status=IncidentStatus.RESOLVED,
                message="Đã xuất bản thành công Báo cáo Điều tra Toàn diện qua ReportingAgent",
                metadata={"report_id": state.final_report.report_id},
            )
        state.next_node = END
        _emit_checkpoint(orchestrator, state, "reporting")
        return state

    triage = state.triage_result
    sev = triage.severity.value if triage else "HIGH"
    summary = triage.summary if triage else "Phát hiện sự cố an ninh nghiêm trọng"

    attack_type = (
        state.attack_type
        or (state.rca_result.confirmed_attack_type if state.rca_result else None)
        or (triage.attack_type if triage else None)
        or (
            "Normal Administrative Activity (Benign)"
            if (triage and not triage.is_incident)
            else "Endpoint Malware & C2 Reverse Shell"
        )
    )
    if not state.attack_type:
        state.attack_type = attack_type

    if triage and triage.attack_category:
        attack_category = (
            triage.attack_category.value
            if hasattr(triage.attack_category, "value")
            else str(triage.attack_category)
        )
    elif "Malware" in attack_type or "Reverse Shell" in attack_type:
        attack_category = "MALWARE"
    elif "Password" in attack_type or "Credential" in attack_type:
        attack_category = "CREDENTIAL_ACCESS"
    elif "Scanning" in attack_type or "Discovery" in attack_type:
        attack_category = "RECONNAISSANCE"
    elif "Web" in attack_type:
        attack_category = "WEB_ATTACK"
    elif "Benign" in attack_type or "Normal" in attack_type:
        attack_category = "BENIGN"
    else:
        attack_category = "UNKNOWN"

    confidence_level = (
        float(triage.confidence_score)
        if (triage and triage.confidence_score is not None)
        else 0.90
    )

    report = IncidentReport(
        report_id=f"REP-{state.incident_id}",
        incident_title=f"Báo cáo Điều tra Sự cố [{sev}]: {attack_type} - {state.incident_id}",
        created_at=datetime.now(timezone.utc),
        executive_summary=(
            f"Sự cố {state.incident_id} đã được phát hiện và phân tích bởi hệ thống SOC Multi-Agent. "
            f"Đánh giá rủi ro: {sev}. Định danh loại tấn công: {attack_type}. {summary} "
            f"Đã tổng hợp {len(state.recommended_actions)} khuyến nghị ứng phó để đội SOC xem xét và triển khai thủ công."
        ),
        detailed_findings=(
            f"1. Tổng số sự kiện phân tích: {len(state.parsed_events)}\n"
            f"2. Nguồn xâm nhập ban đầu: "
            f"{state.rca_result.initial_access_vector if state.rca_result else 'Chưa xác định'}\n"
            f"3. Tóm lược phân tích nguyên nhân: "
            f"{state.rca_result.root_cause_summary if state.rca_result else 'N/A'}"
        ),
        mitre_attack_matrix_mapping=(
            state.threat_intel.mitre_techniques if state.threat_intel else ["T1059.001"]
        ),
        ioc_table=state.threat_intel.extracted_iocs if state.threat_intel else [],
        action_plan=state.recommended_actions,
        attack_type=attack_type,
        attack_category=attack_category,
        confidence_level=confidence_level,
    )
    state.final_report = report

    state.record_transition(
        node="reporting",
        to_status=IncidentStatus.RESOLVED,
        message="Đã xuất bản thành công Báo cáo Điều tra Toàn diện (Final Incident Report)",
        metadata={"report_id": report.report_id},
    )
    state.next_node = END
    _emit_checkpoint(orchestrator, state, "reporting")
    return state


def hitl_checkpoint_node(orchestrator: Any, state: IncidentState) -> IncidentState:
    """Delegate HITL checkpoint execution to `src.modules.hitl.hitl_orchestration`."""
    return hitl_approval_node(orchestrator, state)


# Semantic aliases matching domain stage names.
check_incident = route_triage_decision
threat_intel_node = enrichment_node


__all__ = [
    "ingestion_node",
    "triage_node",
    "route_triage_decision",
    "check_incident",
    "closed_false_positive_node",
    "enrichment_node",
    "threat_intel_node",
    "rca_node",
    "response_node",
    "hitl_checkpoint_node",
    "reporting_node",
    "builtin_heuristic_triage",
]
