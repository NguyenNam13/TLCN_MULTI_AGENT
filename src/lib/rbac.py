# -*- coding: utf-8 -*-
"""
src/lib/rbac.py
Pure Role-Based Access Control (RBAC) and OS protected-process whitelist guard.
Zero dependencies on `design/` or UI formatting layers.
"""

import os
import re
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from src.lib.schemas import ActionType

# =====================================================================
# 1. ROLES, ACTION RISK TIERS, AND PROTECTED PROCESS CATALOG
# =====================================================================
ROLE_SOC_ANALYST = "SOC Analyst (Tier 1/2)"
ROLE_TIER1 = ROLE_SOC_ANALYST
ROLE_SOC_MANAGER = "SOC Manager (Incident Commander)"
USER_ROLES: List[str] = [ROLE_SOC_ANALYST, ROLE_SOC_MANAGER]

HIGH_RISK_ACTION_TYPES: FrozenSet[str] = frozenset({"ISOLATE_HOST", "KILL_PROCESS"})
LOW_MEDIUM_ACTION_TYPES: FrozenSet[str] = frozenset(
    {"BLOCK_IP", "REVOKE_USER", "RESET_PASSWORD", "PATCH_SYSTEM", "WAZUH_ACTIVE_RESPONSE"}
)

DANGEROUS_ACTIONS: Set[Any] = {
    ActionType.ISOLATE_HOST,
    ActionType.KILL_PROCESS,
    "ISOLATE_HOST",
    "KILL_PROCESS",
}

# Single source of truth for OS critical processes (unified across rbac/playbooks/hitl).
PROTECTED_PROCESSES: FrozenSet[str] = frozenset(
    {
        "svchost.exe",
        "lsass.exe",
        "explorer.exe",
        "csrss.exe",
        "smss.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "spoolsv.exe",
        "system",
    }
)
SYSTEM_CRITICAL_PROCESSES: Set[str] = set(PROTECTED_PROCESSES)
CRITICAL_SYSTEM_PROCESSES: Set[str] = SYSTEM_CRITICAL_PROCESSES

PERMISSION_MATRIX: Dict[str, FrozenSet[str]] = {
    ROLE_SOC_ANALYST: frozenset(
        {
            "VIEW_INCIDENT",
            "INVESTIGATE",
            "REJECT_ACTION",
            "EDIT_ACTION",
            "APPROVE_LOW_RISK",
            "BLOCK_IP",
            "REVOKE_USER",
            "RESET_PASSWORD",
            "PATCH_SYSTEM",
            "WAZUH_ACTIVE_RESPONSE",
        }
    ),
    ROLE_SOC_MANAGER: frozenset(
        {
            "VIEW_INCIDENT",
            "INVESTIGATE",
            "REJECT_ACTION",
            "EDIT_ACTION",
            "APPROVE_LOW_RISK",
            "APPROVE_HIGH_RISK",
            "APPROVE_ALL",
            "ROLLBACK_ACTION",
            "BLOCK_IP",
            "REVOKE_USER",
            "RESET_PASSWORD",
            "PATCH_SYSTEM",
            "WAZUH_ACTIVE_RESPONSE",
            "ISOLATE_HOST",
            "KILL_PROCESS",
        }
    ),
}

_PROTECTED_EXE_NAMES: Tuple[str, ...] = tuple(
    p for p in sorted(PROTECTED_PROCESSES) if p.endswith(".exe")
)


# =====================================================================
# 2. ROLE NORMALIZATION & PROCESS / ACTION INSPECTION
# =====================================================================
def normalize_role(user_role: Optional[str]) -> Optional[str]:
    """Normalize a raw role string to ROLE_SOC_MANAGER or ROLE_SOC_ANALYST (fail-closed)."""
    if user_role is None:
        return None
    role_str = str(user_role).strip().lower()
    if not role_str:
        return ROLE_SOC_ANALYST
    if any(tok in role_str for tok in ("manager", "commander", "incident_commander", "admin")):
        return ROLE_SOC_MANAGER
    return ROLE_SOC_ANALYST


def extract_action_type_str(action: Any) -> str:
    """Extract uppercase action type name from a RecommendedAction, ActionType, or str."""
    if action is None:
        return ""
    act_type = getattr(action, "action_type", action)
    val = act_type.value if hasattr(act_type, "value") else str(act_type or "")
    return str(val).strip().upper()


def is_dangerous_action(action: Any) -> bool:
    """Return True if `action` is classified as high-risk (ISOLATE_HOST or KILL_PROCESS)."""
    return extract_action_type_str(action) in HIGH_RISK_ACTION_TYPES


def is_protected_process(target: Optional[str]) -> bool:
    """Return True if `target` refers to a protected critical OS process."""
    if not target:
        return False
    target_clean = str(target).strip().lower()
    if not target_clean:
        return False

    norm_name = os.path.basename(target_clean.replace("\\", "/")).strip("'\" ")
    if norm_name in PROTECTED_PROCESSES or f"{norm_name}.exe" in PROTECTED_PROCESSES:
        return True

    for proc in _PROTECTED_EXE_NAMES:
        if re.search(rf"(?<![a-z0-9_]){re.escape(proc)}(?![a-z0-9_])", target_clean):
            return True

    if re.fullmatch(r"(?:pid\s*[:=]?\s*)?system(?:\.exe)?", target_clean):
        return True

    return False


# Backward-compatible alias for legacy playbooks/UI callers.
is_critical_system_process = is_protected_process


# =====================================================================
# 3. PERMISSION EVALUATION & STANDARDIZED DENIAL PAYLOADS
# =====================================================================
def has_permission(
    user_role: Optional[str],
    permission: str,
    allow_unset_role: bool = False,
) -> bool:
    """Check whether `user_role` holds `permission` in PERMISSION_MATRIX."""
    if user_role is None:
        if allow_unset_role:
            return True
        effective_role = ROLE_SOC_ANALYST
    else:
        effective_role = normalize_role(user_role) or ROLE_SOC_ANALYST

    perm_key = str(permission or "").strip().upper()
    if not perm_key:
        return False
    return perm_key in PERMISSION_MATRIX.get(effective_role, frozenset())


def can_user_approve_action(user_role: Optional[str], action: Any) -> bool:
    """Evaluate Simple RBAC approval eligibility (`None` keeps legacy caller compatibility)."""
    if user_role is None:
        return True
    effective_role = normalize_role(user_role) or ROLE_SOC_ANALYST
    if effective_role == ROLE_SOC_MANAGER:
        return True
    if is_dangerous_action(action):
        return False
    return True


def check_action_permission(
    user_role: Optional[str],
    action: Any,
    target: Optional[str] = None,
    allow_unset_role: bool = False,
) -> Dict[str, Any]:
    """Evaluate RBAC eligibility and protected-process guard metadata for one action."""
    effective_role = (
        None if (user_role is None and allow_unset_role) else (normalize_role(user_role) or ROLE_SOC_ANALYST)
    )
    act_type_str = extract_action_type_str(action)
    effective_target = target if target is not None else getattr(action, "target", None)
    dangerous = act_type_str in HIGH_RISK_ACTION_TYPES
    protected = is_protected_process(effective_target)

    if user_role is None and allow_unset_role:
        allowed = True
    else:
        allowed = (effective_role == ROLE_SOC_MANAGER) or (not dangerous)

    required_role = ROLE_SOC_MANAGER if dangerous else ROLE_SOC_ANALYST
    reason_code = None if allowed else "HIGH_RISK_REQUIRES_MANAGER"
    whitelist_reason_code = "PROTECTED_OS_PROCESS" if protected else None
    warning = (
        None
        if allowed
        else f"Yêu cầu vai trò {ROLE_SOC_MANAGER} để phê duyệt hành động rủi ro cao ({act_type_str})."
    )
    whitelist_warning = (
        f"Process Whitelist Guard: Mục tiêu '{effective_target}' là tiến trình hệ thống trọng yếu."
        if protected
        else None
    )

    return {
        "allowed": allowed,
        "user_role": effective_role,
        "action_type": act_type_str,
        "target": effective_target,
        "is_dangerous": dangerous,
        "is_protected_process": protected,
        "required_role": required_role,
        "reason_code": reason_code,
        "whitelist_reason_code": whitelist_reason_code,
        "warning": warning,
        "whitelist_warning": whitelist_warning,
    }


def build_rbac_denied_payload(
    action_type: str = "APPROVE_ACTION",
    target: Optional[str] = None,
    blocked_action_ids: Optional[List[str]] = None,
    allowed_action_ids: Optional[List[str]] = None,
    message: Optional[str] = None,
    user_role: Optional[str] = None,
    required_role: str = ROLE_SOC_MANAGER,
    is_protected: bool = False,
    reason_code: str = "RBAC_HIGH_RISK_DENIED",
) -> Dict[str, Any]:
    """Build a pure standardized RBAC denial dictionary shared across Copilot, HITL, and API."""
    blocked_ids = list(blocked_action_ids or [])
    allowed_ids = list(allowed_action_ids or [])
    default_msg = (
        f"Từ chối quyền (RBAC): Vai trò '{user_role or ROLE_SOC_ANALYST}' không được phép phê duyệt "
        f"hành động rủi ro cao ({action_type}). Yêu cầu vai trò '{required_role}'."
    )
    if blocked_ids:
        default_msg += f" Hành động bị chặn: {', '.join(blocked_ids)}."

    return {
        "allowed": False,
        "type": "RBAC_DENIED",
        "rbac_denied": True,
        "blocked": True,
        "status": "RBAC_DENIED",
        "reason_code": reason_code,
        "user_role": user_role,
        "action_type": action_type,
        "target": target,
        "required_role": required_role,
        "blocked_action_ids": blocked_ids,
        "allowed_action_ids": allowed_ids,
        "is_protected_process": is_protected,
        "message": message or default_msg,
    }


def enforce_hitl_rbac(
    user_role: Optional[str],
    action_type: Any = None,
    target: Optional[str] = None,
    action_ids: Optional[List[str]] = None,
    *,
    actions: Optional[List[Any]] = None,
    allow_unset_role: bool = False,
) -> Dict[str, Any]:
    """Enforce fail-closed single or atomic-batch RBAC checks for HITL approvals."""
    effective_role = (
        None if (user_role is None and allow_unset_role) else (normalize_role(user_role) or ROLE_SOC_ANALYST)
    )

    if actions is not None:
        blocked_ids: List[str] = []
        allowed_ids: List[str] = []
        first_blocked_type: Optional[str] = None
        first_blocked_target: Optional[str] = None
        any_protected = False

        for idx, act in enumerate(actions):
            aid = getattr(act, "action_id", None) or f"ACT-{idx + 1:03d}"
            perm = check_action_permission(
                user_role,
                act,
                allow_unset_role=allow_unset_role,
            )
            if perm["is_protected_process"]:
                any_protected = True
            if perm["allowed"]:
                allowed_ids.append(aid)
            else:
                blocked_ids.append(aid)
                if first_blocked_type is None:
                    first_blocked_type = perm["action_type"]
                    first_blocked_target = perm["target"]

        if blocked_ids:
            return build_rbac_denied_payload(
                action_type=first_blocked_type or extract_action_type_str(action_type) or "APPROVE_ALL",
                target=target or first_blocked_target,
                blocked_action_ids=blocked_ids,
                allowed_action_ids=allowed_ids,
                user_role=effective_role,
                required_role=ROLE_SOC_MANAGER,
                is_protected=any_protected,
            )

        return {
            "allowed": True,
            "type": "RBAC_ALLOWED",
            "rbac_denied": False,
            "blocked": False,
            "status": "ALLOWED",
            "reason_code": "RBAC_ALLOWED",
            "user_role": effective_role,
            "action_type": extract_action_type_str(action_type) or "APPROVE_ALL",
            "target": target,
            "required_role": ROLE_SOC_ANALYST,
            "blocked_action_ids": [],
            "allowed_action_ids": allowed_ids,
            "is_protected_process": any_protected,
            "message": "Được phép thực thi theo chính sách RBAC.",
        }

    perm = check_action_permission(
        user_role,
        action_type,
        target=target,
        allow_unset_role=allow_unset_role,
    )
    resolved_ids = (
        list(action_ids)
        if action_ids is not None
        else ([getattr(action_type, "action_id")] if getattr(action_type, "action_id", None) else [])
    )

    if not perm["allowed"]:
        return build_rbac_denied_payload(
            action_type=perm["action_type"] or "APPROVE_ACTION",
            target=perm["target"],
            blocked_action_ids=resolved_ids,
            allowed_action_ids=[],
            user_role=effective_role,
            required_role=perm["required_role"],
            is_protected=perm["is_protected_process"],
        )

    return {
        "allowed": True,
        "type": "RBAC_ALLOWED",
        "rbac_denied": False,
        "blocked": False,
        "status": "ALLOWED",
        "reason_code": "RBAC_ALLOWED",
        "user_role": effective_role,
        "action_type": perm["action_type"],
        "target": perm["target"],
        "required_role": perm["required_role"],
        "blocked_action_ids": [],
        "allowed_action_ids": resolved_ids,
        "is_protected_process": perm["is_protected_process"],
        "message": "Được phép thực thi theo chính sách RBAC.",
    }


__all__ = [
    "ROLE_SOC_ANALYST",
    "ROLE_TIER1",
    "ROLE_SOC_MANAGER",
    "USER_ROLES",
    "HIGH_RISK_ACTION_TYPES",
    "LOW_MEDIUM_ACTION_TYPES",
    "DANGEROUS_ACTIONS",
    "PROTECTED_PROCESSES",
    "SYSTEM_CRITICAL_PROCESSES",
    "CRITICAL_SYSTEM_PROCESSES",
    "PERMISSION_MATRIX",
    "normalize_role",
    "extract_action_type_str",
    "is_dangerous_action",
    "is_protected_process",
    "is_critical_system_process",
    "has_permission",
    "can_user_approve_action",
    "check_action_permission",
    "build_rbac_denied_payload",
    "enforce_hitl_rbac",
]
