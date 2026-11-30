# -*- coding: utf-8 -*-
"""
src/modules/copilot/tool_handlers.py
4 OpenAI-compatible whitelisted SOC Copilot tools (`lookup_ioc`, `query_rag_mitre`,
`deobfuscate_command`, `hitl_action_proposal`), argument parsing, and safe execution.
"""

from __future__ import annotations

import importlib
import ipaddress
import json
import logging
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from src.lib.deobfuscator import AdvancedPowerShellDeobfuscator
from src.lib.network_utils import is_private_ip
from src.lib.rbac import extract_action_type_str
from src.lib.schemas import ActionType, RecommendedAction
from src.lib.security_guard import inspect_and_wrap_untrusted
from src.lib.state import IncidentState
from src.modules.copilot.intent_and_context import _MITRE_ID_RE

logger = logging.getLogger("SOCCopilotTools")

ALLOWED_COPILOT_TOOLS = frozenset(
    {
        "lookup_ioc",
        "query_rag_mitre",
        "deobfuscate_command",
        "hitl_action_proposal",
    }
)

COPILOT_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "lookup_ioc",
            "description": (
                "Tra cứu uy tín Cyber Threat Intelligence (CTI) cho IP công khai, Domain, URL hoặc File Hash. "
                "Tự động chặn tra cứu đối với địa chỉ IP nội bộ RFC 1918 / Loopback."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "ioc_value": {
                        "type": "string",
                        "description": "Giá trị IoC cần tra cứu (IP, domain, URL hoặc hash MD5/SHA1/SHA256).",
                    },
                    "ioc_type": {
                        "type": "string",
                        "enum": ["IP", "DOMAIN", "URL", "HASH", "AUTO"],
                        "default": "AUTO",
                        "description": "Loại IoC (mặc định AUTO tự nhận diện).",
                    },
                },
                "required": ["ioc_value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_rag_mitre",
            "description": (
                "Truy vấn cơ sở tri thức RAG chuyên sâu về kỹ thuật MITRE ATT&CK, quy tắc Wazuh, "
                "Threat Feed hoặc tài liệu OTRF Playbooks."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Từ khóa, mã kỹ thuật (ví dụ T1059.001), mã rule Wazuh (ví dụ 92211) hoặc mô tả hành vi.",
                    },
                    "collection": {
                        "type": "string",
                        "enum": ["mitre_attack", "wazuh_rules", "threat_feed", "knowledge_docs", "all"],
                        "default": "all",
                        "description": "Tên collection tri thức cần tìm kiếm.",
                    },
                    "n_results": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "default": 3,
                        "description": "Số lượng kết quả tối đa trả về (mặc định 3).",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "deobfuscate_command",
            "description": (
                "Giải mã và khử làm rối dòng lệnh PowerShell (Base64 -enc, Gzip, nối chuỗi, backticks, -f) "
                "và trích xuất IoC ẩn bên trong. Kết quả được kiểm tra và cô lập an toàn chống Indirect Prompt Injection."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command_line": {
                        "type": "string",
                        "description": "Chuỗi câu lệnh nghi vấn cần khử làm rối.",
                    },
                },
                "required": ["command_line"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "hitl_action_proposal",
            "description": (
                "Liệt kê các hành động ứng phó đang chờ duyệt (LIST_PENDING) hoặc đề xuất THÊM MỚI một hành động "
                "vào danh sách chờ phê duyệt của con người (PROPOSE với require_human_approval=True, is_approved=None). "
                "Tuyệt đối KHÔNG được phép phê duyệt hay từ chối hành động thay con người."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "enum": ["LIST_PENDING", "PROPOSE"],
                        "description": "Thao tác: LIST_PENDING để xem danh sách chờ duyệt hoặc PROPOSE để đề xuất hành động mới.",
                    },
                    "action_type": {
                        "type": "string",
                        "enum": [
                            "ISOLATE_HOST",
                            "BLOCK_IP",
                            "KILL_PROCESS",
                            "REVOKE_USER",
                            "RESET_PASSWORD",
                            "PATCH_SYSTEM",
                            "WAZUH_ACTIVE_RESPONSE",
                        ],
                        "description": "Loại hành động ứng phó (bắt buộc khi operation=PROPOSE).",
                    },
                    "target": {
                        "type": "string",
                        "description": "Đối tượng mục tiêu thực thi (IP, Hostname, Process, Username).",
                    },
                    "description": {
                        "type": "string",
                        "description": "Lý do và mô tả chi tiết hành động đề xuất.",
                    },
                    "priority": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5,
                        "default": 2,
                        "description": "Mức độ ưu tiên từ 1 (khẩn cấp) đến 5 (thấp).",
                    },
                },
                "required": ["operation"],
            },
        },
    },
]


def _resolve_threat_intel_cls() -> Any:
    """Lazily resolve ThreatIntelTools from Layer 2 `src.modules.wazuh` or shim."""
    for mod_path in ("src.modules.wazuh.threat_intel_client", "src.modules.wazuh", "src.tools.threat_intel"):
        try:
            mod = importlib.import_module(mod_path)
            cls = getattr(mod, "ThreatIntelTools", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    raise ImportError("ThreatIntelTools unavailable in src.modules.wazuh")


def _resolve_hitl_manager_cls() -> Any:
    """Lazily resolve HITLManager from Layer 2 `src.modules.hitl`."""
    for mod_path in ("src.modules.hitl.hitl_manager", "src.modules.hitl", "src.core.hitl_manager"):
        try:
            mod = importlib.import_module(mod_path)
            cls = getattr(mod, "HITLManager", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    raise ImportError("HITLManager unavailable in src.modules.hitl")


def infer_ioc_type(ioc_value: str) -> str:
    """Infer IoC category (`IP`, `URL`, `HASH`, `DOMAIN`) from string pattern."""
    val = (ioc_value or "").strip()
    try:
        ipaddress.ip_address(val)
        return "IP"
    except ValueError:
        pass
    low = val.lower()
    if low.startswith(("http://", "https://", "ftp://", "hxxp://", "hxxps://")):
        return "URL"
    clean_hash = low
    for prefix in ("sha256=", "sha1=", "md5="):
        if clean_hash.startswith(prefix):
            clean_hash = clean_hash[len(prefix) :].strip()
            break
    if len(clean_hash) in (32, 40, 64) and all(c in "0123456789abcdef" for c in clean_hash):
        return "HASH"
    return "DOMAIN"


def tool_lookup_ioc(
    ioc_value: str,
    ioc_type: str = "AUTO",
    *,
    threat_intel_cls: Optional[Any] = None,
) -> Dict[str, Any]:
    """Tra cứu IoC qua ThreatIntelTools, tự động chặn IP Private RFC 1918."""
    val = str(ioc_value or "").strip()
    if not val:
        return {"error": "ioc_value không được để trống", "blocked": False}

    req_type = str(ioc_type or "AUTO").strip().upper()
    if req_type not in {"IP", "DOMAIN", "URL", "HASH"}:
        req_type = infer_ioc_type(val)

    if req_type == "IP" and is_private_ip(
        val, allow_doc_test_nets=True, invalid_as_private=False, empty_as_private=False
    ):
        return {
            "ioc_type": "IP",
            "value": val,
            "blocked": True,
            "is_private_ip": True,
            "is_malicious": False,
            "reputation_score": 0,
            "status": "private_ip_rfc1918",
            "reason": "Địa chỉ IP thuộc dải nội bộ RFC 1918 / Loopback; đã chặn tra cứu CTI bên ngoài.",
        }

    cti_tools = threat_intel_cls or _resolve_threat_intel_cls()
    if req_type == "IP":
        item = cti_tools.lookup_ip(val)
    elif req_type == "URL":
        item = cti_tools.lookup_url(val)
    elif req_type == "HASH":
        item = cti_tools.lookup_hash(val)
    else:
        item = cti_tools.lookup_domain(val)

    return {
        "ioc_type": item.ioc_type,
        "value": item.value,
        "reputation_score": item.reputation_score,
        "is_malicious": item.is_malicious,
        "threat_actor": item.threat_actor,
        "details": item.details,
        "blocked": False,
    }


def tool_query_rag_mitre(
    query: str,
    collection: Literal["mitre_attack", "wazuh_rules", "threat_feed", "knowledge_docs", "all"] = "all",
    n_results: int = 3,
    *,
    rag_kb: Optional[Any] = None,
    rag_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
) -> Dict[str, Any]:
    """Truy vấn tri thức MITRE/Wazuh/ThreatFeed/OTRF qua RAGKnowledgeBaseTool."""
    if not enable_rag:
        return {
            "query": query,
            "collection": collection,
            "disabled": True,
            "results": [],
            "message": "RAG đang bị tắt (enable_rag=False).",
        }

    kb = rag_kb if rag_kb is not None else (rag_getter() if callable(rag_getter) else None)
    if kb is None:
        return {
            "query": query,
            "collection": collection,
            "error": "RAGKnowledgeBaseTool không khả dụng",
            "results": [],
        }

    allowed_cols = {"mitre_attack", "wazuh_rules", "threat_feed", "knowledge_docs", "all"}
    col_clean = str(collection or "all").strip().lower()
    if col_clean not in allowed_cols:
        col_clean = "all"

    try:
        k = max(1, min(10, int(n_results)))
    except (TypeError, ValueError):
        k = 3

    q_str = str(query or "").strip()
    if not q_str:
        return {"query": "", "collection": col_clean, "results": []}

    raw_results: List[Dict[str, Any]] = []
    if hasattr(kb, "query_collection"):
        raw_results = kb.query_collection(col_clean, q_str, n_results=k) or []
    else:
        if col_clean in ("mitre_attack", "all") and hasattr(kb, "query_mitre_technique"):
            raw_results.extend(kb.query_mitre_technique(q_str, n_results=k) or [])
        if col_clean in ("wazuh_rules", "all") and hasattr(kb, "query_wazuh_rule"):
            raw_results.extend(kb.query_wazuh_rule(q_str, n_results=k) or [])
        if col_clean in ("threat_feed", "all") and hasattr(kb, "query_threat_feed"):
            raw_results.extend(kb.query_threat_feed(q_str, n_results=k) or [])

    if col_clean in ("mitre_attack", "all") and hasattr(kb, "get_mitre_technique"):
        for tid in _MITRE_ID_RE.findall(q_str)[:2]:
            exact = kb.get_mitre_technique(tid.upper())
            if isinstance(exact, dict) and exact:
                if not any(str(r.get("technique_id", "")).upper() == tid.upper() for r in raw_results):
                    exact_copy = dict(exact)
                    exact_copy.setdefault("source_collection", "mitre_attack")
                    exact_copy.setdefault("score", 1.0)
                    raw_results.insert(0, exact_copy)

    compact_results: List[Dict[str, Any]] = []
    for rec in raw_results[:k]:
        if not isinstance(rec, dict):
            continue
        item: Dict[str, Any] = {}
        for field in (
            "source_collection",
            "technique_id",
            "rule_id",
            "doc_id",
            "name",
            "title",
            "tactic",
            "score",
            "mitre_ids",
        ):
            if field in rec and rec[field] is not None:
                item[field] = rec[field]
        for long_field in ("description", "detection", "mitigations", "remediation", "document"):
            if long_field in rec and rec[long_field]:
                item[long_field] = str(rec[long_field])[:300]
        compact_results.append(item)

    return {
        "query": q_str,
        "collection": col_clean,
        "count": len(compact_results),
        "results": compact_results,
    }


def tool_deobfuscate_command(
    command_line: str,
    *,
    enable_security_guard: bool = True,
) -> Dict[str, Any]:
    """Giải mã dòng lệnh PowerShell làm rối và bọc kết quả bằng inspect_and_wrap_untrusted."""
    raw_cmd = str(command_line or "")
    deob_res = AdvancedPowerShellDeobfuscator().deobfuscate(raw_cmd)
    decoded_text = deob_res.deobfuscated_command

    if enable_security_guard:
        wrapped_decoded, is_inj, inj_reason = inspect_and_wrap_untrusted(
            decoded_text,
            field_name="deobfuscate_command",
            max_len=1200,
        )
        return {
            "has_obfuscation": deob_res.has_obfuscation,
            "deobfuscated_command": wrapped_decoded,
            "prompt_injection_detected": is_inj,
            "injection_reason": inj_reason,
            "layers": deob_res.layers,
            "extracted_iocs": deob_res.extracted_iocs,
        }

    return {
        "has_obfuscation": deob_res.has_obfuscation,
        "deobfuscated_command": decoded_text,
        "prompt_injection_detected": False,
        "injection_reason": None,
        "layers": deob_res.layers,
        "extracted_iocs": deob_res.extracted_iocs,
    }


def tool_hitl_action_proposal(
    state: IncidentState,
    operation: str,
    action_type: Optional[str] = None,
    target: Optional[str] = None,
    description: Optional[str] = None,
    priority: int = 2,
    *,
    hitl_manager: Optional[Any] = None,
) -> Dict[str, Any]:
    """Liệt kê hành động chờ hoặc đề xuất mới (`is_approved=None`); cấm approve/reject qua tool."""
    mgr = hitl_manager or _resolve_hitl_manager_cls()()
    op = str(operation or "").strip().upper()

    if op == "LIST_PENDING":
        pending = mgr.get_pending_actions(state)
        return {
            "operation": "LIST_PENDING",
            "pending_count": len(pending),
            "pending_actions": [
                {
                    "action_id": a.action_id,
                    "action_type": extract_action_type_str(a),
                    "target": a.target,
                    "description": a.description,
                    "priority": a.priority,
                    "require_human_approval": a.require_human_approval,
                    "is_approved": a.is_approved,
                }
                for a in pending
            ],
        }

    if op != "PROPOSE":
        return {
            "operation": op,
            "forbidden": True,
            "blocked": True,
            "error": (
                f"FORBIDDEN: Tool hitl_action_proposal chỉ hỗ trợ LIST_PENDING và PROPOSE. "
                f"Thao tác '{op}' bị cấm vì LLM không được phép phê duyệt hoặc từ chối hành động HITL."
            ),
        }

    if not action_type or not target:
        return {
            "operation": "PROPOSE",
            "proposed": False,
            "error": "Thiếu tham số bắt buộc action_type hoặc target khi operation=PROPOSE.",
        }

    try:
        act_enum = ActionType(str(action_type).strip().upper())
    except ValueError:
        return {
            "operation": "PROPOSE",
            "proposed": False,
            "error": f"action_type không hợp lệ: '{action_type}'.",
        }

    try:
        prio_val = max(1, min(5, int(priority if priority is not None else 2)))
    except (TypeError, ValueError):
        prio_val = 2

    target_clean = str(target).strip()
    desc_clean = str(
        description or f"Đề xuất từ Trợ lý SOC: {act_enum.value} -> {target_clean}"
    ).strip()

    existing_ids = {a.action_id for a in state.recommended_actions if a.action_id}
    next_idx = len(state.recommended_actions) + 1
    new_id = f"ACT-{next_idx:03d}"
    while new_id in existing_ids:
        next_idx += 1
        new_id = f"ACT-{next_idx:03d}"

    proposed_action = RecommendedAction(
        action_id=new_id,
        action_type=act_enum,
        target=target_clean,
        description=desc_clean,
        priority=prio_val,
        require_human_approval=True,
        is_approved=None,
        parameters={"proposed_by": "copilot_tool"},
    )

    safety = mgr.validate_action_safety(proposed_action)
    if not safety.get("is_safe", True):
        return {
            "operation": "PROPOSE",
            "proposed": False,
            "blocked": True,
            "safety": safety,
            "error": safety.get("warning") or "Hành động không an toàn đối với tiến trình hệ thống trọng yếu.",
        }

    state.recommended_actions.append(proposed_action)
    return {
        "operation": "PROPOSE",
        "proposed": True,
        "blocked": False,
        "action": {
            "action_id": proposed_action.action_id,
            "action_type": proposed_action.action_type.value,
            "target": proposed_action.target,
            "description": proposed_action.description,
            "priority": proposed_action.priority,
            "require_human_approval": proposed_action.require_human_approval,
            "is_approved": proposed_action.is_approved,
        },
        "safety": safety,
    }


def parse_tool_arguments(raw_args: Any) -> Tuple[Dict[str, Any], Optional[str]]:
    """Parse JSON tool call arguments into a dictionary safely."""
    if isinstance(raw_args, dict):
        return raw_args, None
    if raw_args is None or raw_args == "":
        return {}, None
    try:
        parsed = json.loads(str(raw_args))
        if isinstance(parsed, dict):
            return parsed, None
        return {}, "Tool arguments JSON must be an object"
    except Exception as exc:
        return {}, f"Invalid JSON arguments: {exc}"


def execute_tool_call(
    tool_name: str,
    arguments: Dict[str, Any],
    state: IncidentState,
    *,
    hitl_manager: Optional[Any] = None,
    rag_kb: Optional[Any] = None,
    rag_getter: Optional[Callable[[], Any]] = None,
    enable_rag: bool = True,
    enable_security_guard: bool = True,
    threat_intel_cls: Optional[Any] = None,
) -> Dict[str, Any]:
    """Thực thi tool nằm trong whitelist 4 công cụ hợp lệ."""
    name = str(tool_name or "").strip()
    if name not in ALLOWED_COPILOT_TOOLS:
        return {
            "error": f"Tool '{name}' không nằm trong whitelist cho phép.",
            "blocked": True,
        }

    args = arguments if isinstance(arguments, dict) else {}
    try:
        if name == "lookup_ioc":
            return tool_lookup_ioc(
                ioc_value=args.get("ioc_value", ""),
                ioc_type=args.get("ioc_type", "AUTO"),
                threat_intel_cls=threat_intel_cls,
            )
        if name == "query_rag_mitre":
            return tool_query_rag_mitre(
                query=args.get("query", ""),
                collection=args.get("collection", "all"),
                n_results=args.get("n_results", args.get("top_k", 3)),
                rag_kb=rag_kb,
                rag_getter=rag_getter,
                enable_rag=enable_rag,
            )
        if name == "deobfuscate_command":
            return tool_deobfuscate_command(
                command_line=args.get("command_line", ""),
                enable_security_guard=enable_security_guard,
            )
        if name == "hitl_action_proposal":
            return tool_hitl_action_proposal(
                state=state,
                operation=args.get("operation", "LIST_PENDING"),
                action_type=args.get("action_type"),
                target=args.get("target"),
                description=args.get("description"),
                priority=args.get("priority", 2),
                hitl_manager=hitl_manager,
            )
    except Exception as exc:
        logger.warning("Lỗi thực thi tool '%s': %s", name, exc)
        return {"error": f"Lỗi thực thi tool '{name}': {exc}"}

    return {"error": f"Unhandled tool '{name}'"}


__all__ = [
    "ALLOWED_COPILOT_TOOLS",
    "COPILOT_TOOLS_SCHEMA",
    "infer_ioc_type",
    "tool_lookup_ioc",
    "tool_query_rag_mitre",
    "tool_deobfuscate_command",
    "tool_hitl_action_proposal",
    "parse_tool_arguments",
    "execute_tool_call",
]
