# -*- coding: utf-8 -*-
"""
src/modules/dataset_training/loghub_otrf_loader.py
LogHub log loader, OTRF knowledge doc ingestion into RAG, and PublicDatasetTrainer pipeline.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.lib.config import get_project_root
from src.lib.event_mitre_utils import safe_int
from src.lib.log_parsers import LogParserTool
from src.lib.mitre_catalog import CORE_PROTECTED_MITRE_IDS, MITRE_TACTIC_ID_MAP
from src.lib.pipeline_utils import call_with_supported_kwargs
from src.lib.schemas import AttackCategory, ParsedEvent
from src.lib.time_utils import now_utc
from src.modules.dataset_training.mordor_loader import (
    extract_mordor_hash,
    infer_mordor_scenario_meta,
    is_suspicious_event,
    load_mordor_file,
    normalize_mordor_source_type,
    parse_mordor_event,
    parse_mordor_timestamp,
)

LOGHUB_SUSPICIOUS_KEYWORDS = (
    "failed password",
    "invalid user",
    "break-in attempt",
    "authentication failure",
    "error",
    "mod_jk",
    "root",
    "unknown user",
    "user unknown",
)

_LOGHUB_SCENARIO_RULES: Tuple[
    Tuple[Tuple[str, ...], str, List[str], str, List[str], str], ...
] = (
    (
        ("openssh", "ssh"),
        "Credential Access / OpenSSH Brute Force & Auth Failures (LogHub)",
        ["T1110", "T1078"],
        AttackCategory.CREDENTIAL_ACCESS.value,
        ["Credential Access", "Initial Access"],
        "Tập log thực tế OpenSSH từ LogHub ghi nhận các đợt tấn công vét cạn mật khẩu SSH, "
        "đăng nhập tài khoản không hợp lệ (invalid user) và cảnh báo break-in attempt.",
    ),
    (
        ("apache", "web", "http"),
        "Initial Access & Impact / Apache Web Server Error & Worker Anomaly (LogHub)",
        ["T1190", "T1071.001"],
        AttackCategory.WEB_ATTACK.value,
        ["Initial Access", "Command and Control"],
        "Tập log máy chủ web Apache từ LogHub ghi nhận trạng thái worker và các lỗi "
        "mod_jk / truy vấn HTTP bất thường.",
    ),
    (
        ("linux",),
        "Credential Access & Privilege Escalation / Linux Syslog & PAM Auth (LogHub)",
        ["T1110", "T1548.003", "T1078"],
        AttackCategory.PRIVILEGE_ESCALATION.value,
        ["Credential Access", "Privilege Escalation"],
        "Tập log hệ thống Linux Syslog từ LogHub ghi nhận xác thực PAM, "
        "các lần đăng nhập root thất bại và phiên làm việc su/pam_unix.",
    ),
)

_BASE_EVENT_TO_MITRE_MAPPING: Dict[str, List[str]] = {
    "1": ["T1059.001", "T1059.004", "T1053.005", "T1490", "T1105"],
    "3": ["T1071.001", "T1046", "T1018", "T1021.002", "T1041"],
    "7": ["T1059.001", "T1056.002", "T1003.001"],
    "10": ["T1003.001", "T1056.002"],
    "11": ["T1486", "T1505.003", "T1105"],
    "12": ["T1053.005", "T1078.002"],
    "13": ["T1053.005", "T1078.002"],
    "22": ["T1071.001", "T1018"],
    "104": ["T1070.001"],
    "1102": ["T1070.001"],
    "4103": ["T1059.001", "T1056.002", "T1027"],
    "4104": ["T1059.001", "T1056.002", "T1027"],
    "4624": ["T1078.002", "T1021.002"],
    "4625": ["T1110", "T1078.002"],
    "4661": ["T1087", "T1087.002"],
    "4672": ["T1078.002", "T1087.002"],
    "4688": ["T1059.001", "T1490", "T1087"],
    "4698": ["T1053.005"],
    "4798": ["T1087", "T1087.002"],
    "4799": ["T1087", "T1087.002"],
    "5140": ["T1021.002", "T1087.002"],
    "5145": ["T1021.002", "T1087.002"],
    "5156": ["T1071.001", "T1046", "T1018"],
    "5158": ["T1071.001"],
}


def load_loghub_file(
    file_path: str,
    max_events: int = 500,
    only_suspicious: bool = False,
) -> List[ParsedEvent]:
    """Load and parse a LogHub `.log` file (OpenSSH, Linux, Apache) into `ParsedEvent` objects."""
    if not os.path.exists(file_path):
        return []

    fname_lower = os.path.basename(file_path).lower()
    is_apache = "apache" in fname_lower or "web" in fname_lower or "http" in fname_lower

    events: List[ParsedEvent] = []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if max_events and len(events) >= max_events:
                break
            line_str = line.strip()
            if not line_str:
                continue
            if only_suspicious:
                line_lower = line_str.lower()
                if not any(kw in line_lower for kw in LOGHUB_SUSPICIOUS_KEYWORDS):
                    continue
            try:
                parsed = (
                    LogParserTool.parse_web_log(line_str)
                    if is_apache
                    else LogParserTool.parse_linux_syslog(line_str)
                )
                events.append(parsed)
            except Exception:
                continue

    return events


def infer_loghub_scenario_meta(filename: str) -> Dict[str, Any]:
    """Infer scenario metadata, MITRE ATT&CK IDs, and AttackCategory from a LogHub filename."""
    lower_name = str(filename or "").lower()
    for tokens, scenario_name, mitre_techs, attack_cat, tactics, desc in _LOGHUB_SCENARIO_RULES:
        if any(tok in lower_name for tok in tokens):
            return {
                "scenario_name": scenario_name,
                "mitre_techniques": list(mitre_techs),
                "attack_category": attack_cat,
                "tactics": list(tactics),
                "description": desc,
            }
    return {
        "scenario_name": f"LogHub System Dataset ({filename})",
        "mitre_techniques": ["T1059.004"],
        "attack_category": AttackCategory.UNKNOWN.value,
        "tactics": ["Execution"],
        "description": f"Tập log hệ thống LogHub trích xuất từ {filename}.",
    }


_infer_loghub_scenario_meta = infer_loghub_scenario_meta


def _default_platform_for_doc(doc_id: str) -> List[str]:
    upper_id = doc_id.upper()
    if upper_id.startswith("SDAWS"):
        return ["AWS"]
    if upper_id.startswith("SDLIN"):
        return ["Linux"]
    return ["Windows"]


def _parse_knowledge_doc_content(content: str, filename: str) -> Dict[str, Any]:
    """Parse an OTRF knowledge document (.yaml/.yml/.json/.md) with schema normalization."""
    ext = os.path.splitext(filename)[1].lower()
    stem = os.path.splitext(os.path.basename(filename))[0]
    parsed_doc: Optional[Dict[str, Any]] = None

    if ext == ".json":
        try:
            obj = json.loads(content)
            if isinstance(obj, dict):
                doc_id = str(obj.get("id") or obj.get("doc_id") or stem).strip()
                title = str(obj.get("title") or doc_id).strip()
                platforms = obj.get("platform")
                plat_list = (
                    [str(p).strip() for p in platforms if str(p).strip()]
                    if isinstance(platforms, list)
                    else ([str(platforms).strip()] if platforms else _default_platform_for_doc(doc_id))
                )
                techs: List[str] = []
                tacs: List[str] = []
                for m in obj.get("attack_mappings") or []:
                    if not isinstance(m, dict):
                        continue
                    t = str(m.get("technique") or "").strip().upper()
                    sub = str(m.get("sub-technique") or m.get("sub_technique") or "").strip()
                    if t:
                        tid = f"{t}.{sub.zfill(3) if sub.isdigit() else sub}" if sub and sub.lower() != "none" and "." not in t else t
                        if tid not in techs:
                            techs.append(tid)
                    for raw_tac in m.get("tactics") or []:
                        tac = MITRE_TACTIC_ID_MAP.get(str(raw_tac).strip().upper(), str(raw_tac).strip())
                        if tac and tac not in tacs:
                            tacs.append(tac)
                parsed_doc = {
                    "id": doc_id,
                    "doc_id": doc_id,
                    "title": title,
                    "platform": ", ".join(plat_list),
                    "platforms": plat_list,
                    "tags": [str(x).strip() for x in (obj.get("tags") or []) if str(x).strip()],
                    "description": str(obj.get("description") or "").strip() or f"Tài liệu tri thức an ninh OTRF ({title})",
                    "mitre_techniques": techs,
                    "tactics": tacs or ["Discovery"],
                    "tools": [],
                    "adversary_commands": "",
                    "notebooks": [],
                    "source_file": filename,
                }
        except Exception:
            parsed_doc = None

    if parsed_doc is None:
        try:
            from src.modules.rag.otrf_yaml_parser import parse_otrf_knowledge_doc

            raw_parsed = parse_otrf_knowledge_doc(content, filename)
            if isinstance(raw_parsed, dict):
                doc_id = str(raw_parsed.get("id") or raw_parsed.get("doc_id") or stem).strip()
                title = str(raw_parsed.get("title") or doc_id).strip()
                plat_list = list(raw_parsed.get("platforms") or [])
                if not plat_list:
                    raw_plat = str(raw_parsed.get("platform") or "").strip()
                    if raw_plat and raw_plat.lower() != "unknown":
                        plat_list = [p.strip() for p in raw_plat.split(",") if p.strip()]
                    else:
                        plat_list = _default_platform_for_doc(doc_id)
                mitre_list = list(
                    raw_parsed.get("mitre_techniques") or raw_parsed.get("mitre_ids") or []
                )
                parsed_doc = {
                    "id": doc_id,
                    "doc_id": doc_id,
                    "title": title,
                    "platform": ", ".join(plat_list),
                    "platforms": plat_list,
                    "tags": list(raw_parsed.get("tags") or []),
                    "description": str(raw_parsed.get("description") or "").strip()
                    or f"Tài liệu tri thức an ninh OTRF ({title})",
                    "mitre_techniques": mitre_list,
                    "tactics": list(raw_parsed.get("tactics") or []) or ["Discovery"],
                    "tools": list(raw_parsed.get("tools") or []),
                    "adversary_commands": str(raw_parsed.get("adversary_commands") or ""),
                    "notebooks": list(raw_parsed.get("notebooks") or []),
                    "source_file": filename,
                }
        except ImportError:
            parsed_doc = None

    if parsed_doc is not None:
        return parsed_doc

    # Minimal regex fallback when otrf_yaml_parser is unavailable
    doc_id_m = re.search(r"^\s*id:\s*(.+)$", content, re.MULTILINE)
    title_m = re.search(r"^\s*title:\s*(.+)$", content, re.MULTILINE)
    doc_id = (doc_id_m.group(1).strip().strip("'\"") if doc_id_m else stem) or stem
    title = title_m.group(1).strip().strip("'\"") if title_m else doc_id
    plat_list = _default_platform_for_doc(doc_id)
    mitre_list = list(dict.fromkeys(t.upper() for t in re.findall(r"\b(T\d{4}(?:\.\d{3})?)\b", content)))
    tacs = []
    for ta in re.findall(r"\b(TA\d{4})\b", content, re.IGNORECASE):
        mapped = MITRE_TACTIC_ID_MAP.get(ta.upper(), ta.upper())
        if mapped not in tacs:
            tacs.append(mapped)
    return {
        "id": doc_id,
        "doc_id": doc_id,
        "title": title,
        "platform": ", ".join(plat_list),
        "platforms": plat_list,
        "tags": [],
        "description": f"Tài liệu tri thức an ninh OTRF ({title})",
        "mitre_techniques": mitre_list,
        "tactics": tacs or ["Discovery"],
        "tools": [],
        "adversary_commands": "",
        "notebooks": [],
        "source_file": filename,
    }


def _resolve_rag_kb(rag_kb: Optional[Any] = None) -> Any:
    if rag_kb is not None:
        return rag_kb
    from src.modules.rag import RAGKnowledgeBaseTool

    return RAGKnowledgeBaseTool()


def _ensure_kb_seeded(kb: Any) -> None:
    for method_name in ("ensure_expanded_seed", "seed_expanded_knowledge", "_ensure_expanded_seed"):
        fn = getattr(kb, method_name, None)
        if callable(fn):
            fn()
            return


def _ingest_docs_with_records(
    docs_dir: Optional[str] = None,
    rag_kb: Optional[Any] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    root_dir = str(get_project_root())
    target_docs_dir = docs_dir or os.path.join(root_dir, "data", "knowledge_docs")
    kb = _resolve_rag_kb(rag_kb)
    _ensure_kb_seeded(kb)

    ingested_docs: List[Dict[str, Any]] = []
    if not os.path.isdir(target_docs_dir):
        return 0, ingested_docs

    valid_exts = (".yaml", ".yml", ".json", ".md")
    doc_files = sorted(f for f in os.listdir(target_docs_dir) if f.lower().endswith(valid_exts))
    has_granular_add = callable(getattr(kb, "add_knowledge_doc", None))

    ingested_count = 0
    for fname in doc_files:
        fpath = os.path.join(target_docs_dir, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            if not content.strip():
                continue

            parsed_doc = _parse_knowledge_doc_content(content, fname)
            ingested_count += 1
            ingested_docs.append(
                {
                    "id": parsed_doc["id"],
                    "title": parsed_doc["title"],
                    "platform": parsed_doc.get("platform", "Windows"),
                    "tags": parsed_doc.get("tags", []),
                    "tools": parsed_doc.get("tools", []),
                    "notebooks": parsed_doc.get("notebooks", []),
                    "adversary_commands": parsed_doc.get("adversary_commands", "")[:400],
                    "source_file": fname,
                    "mitre_techniques": parsed_doc["mitre_techniques"],
                    "tactics": parsed_doc["tactics"],
                    "description": parsed_doc["description"][:400],
                }
            )

            if not has_granular_add:
                continue

            call_with_supported_kwargs(
                kb.add_knowledge_doc,
                doc_id=parsed_doc["id"],
                title=parsed_doc["title"],
                platform=parsed_doc.get("platform", "Windows"),
                tags=parsed_doc.get("tags", []),
                mitre_ids=parsed_doc["mitre_techniques"],
                tactics=parsed_doc["tactics"],
                description=parsed_doc["description"],
                adversary_commands=parsed_doc.get("adversary_commands", ""),
                tools=parsed_doc.get("tools", []),
                notebooks=parsed_doc.get("notebooks", []),
                source_file=fname,
                defer_save=True,
                persist=False,
                rebuild_dense=False,
            )

            tactic_str = ", ".join(parsed_doc["tactics"]) if parsed_doc["tactics"] else "Execution"
            tools_str = ", ".join(parsed_doc.get("tools", [])) or "N/A"
            for tech_id in parsed_doc["mitre_techniques"]:
                tid_clean = str(tech_id).strip().upper()
                if not tid_clean or tid_clean in CORE_PROTECTED_MITRE_IDS:
                    continue
                if callable(getattr(kb, "get_mitre_technique", None)) and kb.get_mitre_technique(tid_clean) is None:
                    detection_text = (
                        f"Monitor OTRF Security Dataset indicators ({parsed_doc['id']}, "
                        f"Platform: {parsed_doc.get('platform', 'Windows')}, Tools: {tools_str}) "
                        f"and SIEM telemetry for {parsed_doc['title']}."
                    )
                    if parsed_doc.get("adversary_commands"):
                        detection_text += f" Sample adversary commands: {parsed_doc['adversary_commands'][:260]}"
                    if callable(getattr(kb, "add_mitre_technique", None)):
                        call_with_supported_kwargs(
                            kb.add_mitre_technique,
                            technique_id=tid_clean,
                            name=f"{parsed_doc['title']} ({parsed_doc['id']})",
                            tactic=tactic_str,
                            description=parsed_doc["description"],
                            mitigations=(
                                f"Apply least-privilege access controls, audit security telemetry "
                                f"and enforce endpoint/cloud hardening for {tid_clean} ({parsed_doc['title']})."
                            ),
                            detection=detection_text,
                            defer_save=True,
                            protect_core=True,
                            persist=False,
                            rebuild_dense=False,
                        )
        except Exception:
            continue

    if not has_granular_add and callable(getattr(kb, "sync_knowledge_docs", None)):
        call_with_supported_kwargs(
            kb.sync_knowledge_docs,
            docs_dir=target_docs_dir,
            force=True,
            force_resync=True,
        )

    fallback_store = getattr(kb, "fallback_store", None)
    if fallback_store is not None and callable(getattr(fallback_store, "flush", None)):
        fallback_store.flush()
    if has_granular_add and ingested_count > 0 and callable(getattr(kb, "rebuild_all_dense_indices", None)):
        kb.rebuild_all_dense_indices()
    return ingested_count, ingested_docs


def ingest_knowledge_docs(
    docs_dir: Optional[str] = None,
    rag_kb: Optional[Any] = None,
) -> int:
    """Ingest OTRF YAML/JSON/MD docs from `docs_dir` into RAG `knowledge_docs` and `mitre_attack`."""
    count, _ = _ingest_docs_with_records(docs_dir=docs_dir, rag_kb=rag_kb)
    return count


def _collect_event_profile(
    *,
    fname: str,
    dataset_type: str,
    all_events: List[ParsedEvent],
    suspicious_events: List[ParsedEvent],
    meta: Dict[str, Any],
    scenario_name: str,
    norm_eid_fn: Callable[[str], str],
    dist_top_n: int,
    cmd_cap: int,
    net_cap: int,
    require_any_net: bool,
    all_mitre_covered: Set[str],
    event_id_distributions: Dict[str, Dict[str, int]],
    process_signatures: List[Dict[str, Any]],
    command_patterns: List[str],
    network_indicators: List[Dict[str, Any]],
    scenario_profiles: List[Dict[str, Any]],
    event_to_mitre_mapping: Optional[Dict[str, List[str]]] = None,
) -> None:
    for tid in meta["mitre_techniques"]:
        all_mitre_covered.add(tid)

    ev_counter = Counter(norm_eid_fn(ev.event_id) for ev in all_events)
    event_id_distributions[scenario_name] = dict(ev_counter.most_common(dist_top_n))
    dominant_event_ids = [eid for eid, _ in ev_counter.most_common(8)]

    if event_to_mitre_mapping is not None:
        for eid in dominant_event_ids:
            existing_list = event_to_mitre_mapping.setdefault(str(eid), [])
            for tid in meta["mitre_techniques"]:
                if tid not in existing_list:
                    existing_list.append(tid)

    proc_counter = Counter(
        ev.process_name.lower()
        for ev in all_events
        if ev.process_name and ev.process_name not in ("-", "")
    )
    key_indicators = [p for p, _ in proc_counter.most_common(6)]
    sample_cmds: List[str] = []

    for ev in suspicious_events:
        if ev.command_line:
            cmd_clean = " ".join(ev.command_line.split())
            if len(cmd_clean) > 15 and cmd_clean[:240] not in sample_cmds:
                sample_cmds.append(cmd_clean[:240])
                if cmd_clean[:240] not in command_patterns and len(command_patterns) < cmd_cap:
                    command_patterns.append(cmd_clean[:240])
        has_net = bool(ev.source_ip or ev.dest_ip or ev.dest_port) if require_any_net else bool(ev.source_ip)
        if has_net and len(network_indicators) < net_cap:
            net_item = {
                "scenario": scenario_name,
                "event_id": norm_eid_fn(ev.event_id),
                "source_ip": ev.source_ip,
                "dest_ip": ev.dest_ip,
                "dest_port": ev.dest_port,
                "process_name": ev.process_name,
            }
            if net_item not in network_indicators:
                network_indicators.append(net_item)

    for proc_name, count in proc_counter.most_common(5):
        process_signatures.append(
            {
                "process_name": proc_name,
                "occurrences": count,
                "scenario": scenario_name,
                "mitre_techniques": meta["mitre_techniques"],
                "attack_category": meta["attack_category"],
            }
        )

    scenario_profiles.append(
        {
            "scenario_name": scenario_name,
            "source_file": fname,
            "dataset_type": dataset_type,
            "total_events_analyzed": len(all_events),
            "suspicious_events_count": len(suspicious_events),
            "dominant_event_ids": dominant_event_ids,
            "mitre_techniques": meta["mitre_techniques"],
            "attack_category": meta["attack_category"],
            "key_indicators": key_indicators,
            "sample_commands": sample_cmds[:5],
        }
    )


def _norm_loghub_eid(eid: str) -> str:
    if eid.startswith(("LinuxSyslog-", "WebLog-")) and "-" in eid:
        return eid.rsplit("-", 1)[0]
    return eid


class PublicDatasetTrainer:
    """
    Behavioral log profile trainer across Mordor, LogHub, Wazuh Alert scenarios,
    and OTRF knowledge documents with RAG synchronization.
    """

    def __init__(
        self,
        mordor_dir: Optional[str] = None,
        wazuh_dir: Optional[str] = None,
        output_model_path: Optional[str] = None,
        rag_kb: Optional[Any] = None,
        loghub_dir: Optional[str] = None,
        knowledge_docs_dir: Optional[str] = None,
    ):
        self.root_dir = str(get_project_root())
        self.mordor_dir = mordor_dir or os.path.join(self.root_dir, "data", "raw", "mordor")
        self.loghub_dir = loghub_dir or os.path.join(self.root_dir, "data", "raw", "loghub")
        self.knowledge_docs_dir = knowledge_docs_dir or os.path.join(self.root_dir, "data", "knowledge_docs")
        default_sim_wazuh = os.path.join(self.root_dir, "data", "simulated", "wazuh_alerts")
        default_raw_wazuh = os.path.join(self.root_dir, "data", "raw", "wazuh")
        if wazuh_dir:
            self.wazuh_dir = wazuh_dir
        elif os.path.isdir(default_sim_wazuh):
            self.wazuh_dir = default_sim_wazuh
        else:
            self.wazuh_dir = default_raw_wazuh
        self.output_model_path = output_model_path or os.path.join(
            self.root_dir, "data", "models", "trained_log_profiles.json"
        )
        self.rag_kb = rag_kb
        self._last_ingested_docs: List[Dict[str, Any]] = []

    @staticmethod
    def _parse_timestamp(raw_obj: Dict[str, Any]) -> Any:
        return parse_mordor_timestamp(raw_obj)

    @staticmethod
    def _normalize_source_type(raw_obj: Dict[str, Any]) -> str:
        return normalize_mordor_source_type(raw_obj)

    @staticmethod
    def _extract_hash(raw_obj: Dict[str, Any]) -> Optional[str]:
        return extract_mordor_hash(raw_obj)

    @staticmethod
    def _safe_int(val: Any) -> Optional[int]:
        return safe_int(val, default=None, min_val=0, max_val=65535)

    @classmethod
    def parse_mordor_event(cls, raw_obj: Dict[str, Any]) -> ParsedEvent:
        return parse_mordor_event(raw_obj)

    @staticmethod
    def _is_suspicious_event(event: ParsedEvent, raw_obj: Dict[str, Any]) -> bool:
        return is_suspicious_event(event, raw_obj)

    @classmethod
    def load_mordor_file(
        cls,
        file_path: str,
        max_events: int = 500,
        only_suspicious: bool = False,
    ) -> List[ParsedEvent]:
        return load_mordor_file(file_path, max_events=max_events, only_suspicious=only_suspicious)

    @classmethod
    def load_loghub_file(
        cls,
        file_path: str,
        max_events: int = 500,
        only_suspicious: bool = False,
    ) -> List[ParsedEvent]:
        return load_loghub_file(file_path, max_events=max_events, only_suspicious=only_suspicious)

    @staticmethod
    def _infer_mordor_scenario_meta(filename: str) -> Dict[str, Any]:
        return infer_mordor_scenario_meta(filename)

    @staticmethod
    def _infer_loghub_scenario_meta(filename: str) -> Dict[str, Any]:
        return infer_loghub_scenario_meta(filename)

    @staticmethod
    def _parse_knowledge_doc_content(content: str, filename: str) -> Dict[str, Any]:
        return _parse_knowledge_doc_content(content, filename)

    def ingest_knowledge_docs(
        self,
        docs_dir: Optional[str] = None,
        rag_kb: Optional[Any] = None,
    ) -> int:
        target_docs_dir = docs_dir or self.knowledge_docs_dir
        count, docs = _ingest_docs_with_records(docs_dir=target_docs_dir, rag_kb=rag_kb or self.rag_kb)
        self._last_ingested_docs = docs
        return count

    def train_from_public_datasets(
        self,
        mordor_dir: Optional[str] = None,
        wazuh_dir: Optional[str] = None,
        output_model_path: Optional[str] = None,
        rag_kb: Optional[Any] = None,
        loghub_dir: Optional[str] = None,
        knowledge_docs_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Train behavioral log profiles from Mordor, LogHub, Wazuh, and OTRF docs."""
        target_mordor_dir = mordor_dir or self.mordor_dir
        target_loghub_dir = loghub_dir or self.loghub_dir
        target_docs_dir = knowledge_docs_dir or self.knowledge_docs_dir
        target_wazuh_dir = wazuh_dir or self.wazuh_dir
        target_output_path = output_model_path or self.output_model_path
        kb = _resolve_rag_kb(rag_kb or self.rag_kb)
        _ensure_kb_seeded(kb)

        scenario_profiles: List[Dict[str, Any]] = []
        event_id_distributions: Dict[str, Dict[str, int]] = {}
        process_signatures: List[Dict[str, Any]] = []
        command_patterns: List[str] = []
        network_indicators: List[Dict[str, Any]] = []
        event_to_mitre_mapping = {k: list(v) for k, v in _BASE_EVENT_TO_MITRE_MAPPING.items()}

        total_mordor_files = 0
        total_loghub_files = 0
        total_wazuh_files = 0
        total_events_trained = 0
        total_suspicious_events = 0
        all_mitre_covered: Set[str] = set()

        if os.path.isdir(target_mordor_dir):
            for fname in sorted(
                f for f in os.listdir(target_mordor_dir) if f.endswith((".json", ".jsonl"))
            ):
                fpath = os.path.join(target_mordor_dir, fname)
                all_events = self.load_mordor_file(fpath, max_events=2000, only_suspicious=False)
                suspicious_events = self.load_mordor_file(fpath, max_events=2000, only_suspicious=True)
                if not all_events:
                    continue
                total_mordor_files += 1
                total_events_trained += len(all_events)
                total_suspicious_events += len(suspicious_events)
                meta = self._infer_mordor_scenario_meta(fname)
                scenario_name = (
                    f"{meta['scenario_name']} [{fname}]"
                    if any(p.get("scenario_name") == meta["scenario_name"] for p in scenario_profiles)
                    else meta["scenario_name"]
                )
                _collect_event_profile(
                    fname=fname,
                    dataset_type="mordor",
                    all_events=all_events,
                    suspicious_events=suspicious_events,
                    meta=meta,
                    scenario_name=scenario_name,
                    norm_eid_fn=str,
                    dist_top_n=15,
                    cmd_cap=45,
                    net_cap=40,
                    require_any_net=True,
                    all_mitre_covered=all_mitre_covered,
                    event_id_distributions=event_id_distributions,
                    process_signatures=process_signatures,
                    command_patterns=command_patterns,
                    network_indicators=network_indicators,
                    scenario_profiles=scenario_profiles,
                    event_to_mitre_mapping=event_to_mitre_mapping,
                )

        if os.path.isdir(target_loghub_dir):
            for fname in sorted(f for f in os.listdir(target_loghub_dir) if f.endswith(".log")):
                fpath = os.path.join(target_loghub_dir, fname)
                all_events = self.load_loghub_file(fpath, max_events=2000, only_suspicious=False)
                suspicious_events = self.load_loghub_file(fpath, max_events=2000, only_suspicious=True)
                if not all_events:
                    continue
                total_loghub_files += 1
                total_events_trained += len(all_events)
                total_suspicious_events += len(suspicious_events)
                meta = self._infer_loghub_scenario_meta(fname)
                _collect_event_profile(
                    fname=fname,
                    dataset_type="loghub",
                    all_events=all_events,
                    suspicious_events=suspicious_events,
                    meta=meta,
                    scenario_name=meta["scenario_name"],
                    norm_eid_fn=_norm_loghub_eid,
                    dist_top_n=10,
                    cmd_cap=60,
                    net_cap=50,
                    require_any_net=False,
                    all_mitre_covered=all_mitre_covered,
                    event_id_distributions=event_id_distributions,
                    process_signatures=process_signatures,
                    command_patterns=command_patterns,
                    network_indicators=network_indicators,
                    scenario_profiles=scenario_profiles,
                )

        wazuh_dirs_to_scan: List[str] = []
        if os.path.isdir(target_wazuh_dir):
            wazuh_dirs_to_scan.append(target_wazuh_dir)
        fallback_raw_wazuh = os.path.join(self.root_dir, "data", "raw", "wazuh")
        if (not wazuh_dirs_to_scan or wazuh_dir is None) and os.path.isdir(fallback_raw_wazuh):
            if fallback_raw_wazuh not in wazuh_dirs_to_scan:
                wazuh_dirs_to_scan.append(fallback_raw_wazuh)

        seen_wazuh_files: Set[str] = set()
        for w_dir in wazuh_dirs_to_scan:
            for fname in sorted(f for f in os.listdir(w_dir) if f.endswith(".json")):
                if fname in seen_wazuh_files:
                    continue
                seen_wazuh_files.add(fname)
                try:
                    with open(os.path.join(w_dir, fname), "r", encoding="utf-8") as f:
                        raw_data = json.load(f)
                except Exception:
                    continue

                alerts = raw_data if isinstance(raw_data, list) else [raw_data]
                valid_alerts = [a for a in alerts if isinstance(a, dict) and "rule" in a]
                if not valid_alerts:
                    continue

                total_wazuh_files += 1
                total_events_trained += len(valid_alerts)
                rule_counter: Counter = Counter()
                mitre_set: List[str] = []
                key_inds: List[str] = []
                sample_cmds_w: List[str] = []
                susp_count = 0

                for alert in valid_alerts:
                    rule = alert.get("rule", {})
                    rid = str(rule.get("id", "")).strip()
                    lvl = safe_int(rule.get("level", 0), default=0) or 0
                    if rid:
                        rule_counter[rid] += 1
                    if lvl >= 7:
                        susp_count += 1
                    for tid in (rule.get("mitre", {}) or {}).get("id", []):
                        tid_str = str(tid).strip()
                        if tid_str:
                            all_mitre_covered.add(tid_str)
                            if tid_str not in mitre_set:
                                mitre_set.append(tid_str)
                    data_sec = alert.get("data", {}) or {}
                    win_data = (data_sec.get("win", {}) or {}).get("eventdata", {}) or {}
                    cmd = win_data.get("commandLine") or data_sec.get("command") or alert.get("full_log")
                    if cmd:
                        cmd_str = " ".join(str(cmd).split())[:240]
                        if cmd_str not in sample_cmds_w:
                            sample_cmds_w.append(cmd_str)
                        if lvl >= 7 and cmd_str not in command_patterns and len(command_patterns) < 70:
                            command_patterns.append(cmd_str)
                    img = win_data.get("image") or data_sec.get("srcip")
                    if img and str(img) not in key_inds:
                        key_inds.append(str(img))

                total_suspicious_events += susp_count
                scenario_label = f"Wazuh Scenario ({fname})"
                event_id_distributions[scenario_label] = dict(rule_counter.most_common(10))
                scenario_profiles.append(
                    {
                        "scenario_name": scenario_label,
                        "source_file": fname,
                        "dataset_type": "wazuh_alerts",
                        "total_events_analyzed": len(valid_alerts),
                        "suspicious_events_count": susp_count,
                        "dominant_event_ids": [r for r, _ in rule_counter.most_common(8)],
                        "mitre_techniques": mitre_set,
                        "attack_category": (
                            AttackCategory.BENIGN.value
                            if "benign" in fname.lower()
                            else AttackCategory.MALWARE.value
                        ),
                        "key_indicators": key_inds[:6],
                        "sample_commands": sample_cmds_w[:5],
                    }
                )

        total_knowledge_docs = self.ingest_knowledge_docs(docs_dir=target_docs_dir, rag_kb=kb)
        for doc_meta in self._last_ingested_docs:
            for tid in doc_meta.get("mitre_techniques", []):
                if tid:
                    all_mitre_covered.add(str(tid).strip().upper())

        total_kb_mitre = kb.count_mitre_techniques() if callable(getattr(kb, "count_mitre_techniques", None)) else 0
        total_kb_rules = kb.count_wazuh_rules() if callable(getattr(kb, "count_wazuh_rules", None)) else 0

        os.makedirs(os.path.dirname(target_output_path), exist_ok=True)
        report: Dict[str, Any] = {
            "trained_at": now_utc().isoformat(),
            "total_mordor_files": total_mordor_files,
            "total_loghub_files": total_loghub_files,
            "total_wazuh_files": total_wazuh_files,
            "total_knowledge_docs": total_knowledge_docs,
            "total_events_trained": total_events_trained,
            "total_suspicious_events": total_suspicious_events,
            "scenarios_learned": len(scenario_profiles),
            "mitre_coverage_count": max(len(all_mitre_covered), total_kb_mitre),
            "observed_dataset_mitre_ids": sorted(all_mitre_covered),
            "rag_mitre_techniques_count": total_kb_mitre,
            "rag_wazuh_rules_count": total_kb_rules,
            "model_saved_path": target_output_path,
            "event_to_mitre_mapping": event_to_mitre_mapping,
            "event_id_distributions": event_id_distributions,
            "process_signatures": process_signatures,
            "command_patterns": command_patterns,
            "network_indicators": network_indicators,
            "scenario_profiles": scenario_profiles,
            "knowledge_docs_ingested": self._last_ingested_docs,
        }
        with open(target_output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return report


def train_datasets_pipeline(
    mordor_dir: Optional[str] = None,
    wazuh_dir: Optional[str] = None,
    output_model_path: Optional[str] = None,
    rag_kb: Optional[Any] = None,
    loghub_dir: Optional[str] = None,
    knowledge_docs_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the full public-dataset training pipeline and save behavioral log profiles."""
    trainer = PublicDatasetTrainer(
        mordor_dir=mordor_dir,
        wazuh_dir=wazuh_dir,
        output_model_path=output_model_path,
        rag_kb=rag_kb,
        loghub_dir=loghub_dir,
        knowledge_docs_dir=knowledge_docs_dir,
    )
    return trainer.train_from_public_datasets()


train_from_public_datasets = train_datasets_pipeline

__all__ = [
    "LOGHUB_SUSPICIOUS_KEYWORDS",
    "load_loghub_file",
    "infer_loghub_scenario_meta",
    "_infer_loghub_scenario_meta",
    "ingest_knowledge_docs",
    "train_datasets_pipeline",
    "train_from_public_datasets",
    "PublicDatasetTrainer",
]
