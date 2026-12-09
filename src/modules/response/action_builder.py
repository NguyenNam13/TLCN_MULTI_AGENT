# -*- coding: utf-8 -*-
"""NIST SP 800-61 response action builder, approval policy, deduplication, and HITL feedback fallback."""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from design.modules.response.action_builder import (
    format_action_description,
    format_feedback_kill_description,
    format_user_containment_description,
)
from design.modules.response.rag_strategy import LEGACY_GUIDANCE_TAGS, append_guidance_tag
from src.lib.rbac import is_protected_process
from src.lib.schemas import ActionType, IncidentPhase, RecommendedAction
from src.lib.state import IncidentState
from src.modules.response.context_classifier import SHELL_NAMES

logger = logging.getLogger("ResponseAgent")

HIGH_RISK_ACTIONS: Set[ActionType] = {
    ActionType.ISOLATE_HOST,
    ActionType.BLOCK_IP,
    ActionType.WAZUH_ACTIVE_RESPONSE,
    ActionType.RESET_PASSWORD,
}

LOW_RISK_ACTIONS: Set[ActionType] = {
    ActionType.KILL_PROCESS,
    ActionType.REVOKE_USER,
    ActionType.PATCH_SYSTEM,
}

FEEDBACK_NO_ISOLATE_TERMS: Tuple[str, ...] = (
    "không cô lập",
    "từ chối cô lập",
    "không isolate",
    "không ngắt kết nối",
    "domain controller",
    "dc-server",
)


def resolve_playbooks(playbooks: Optional[Any] = None) -> Any:
    """Resolve explicit or default ResponsePlaybooks class without top-level src.logic dependency."""
    if playbooks is not None:
        return playbooks
    try:
        from src.modules.wazuh.playbooks import ResponsePlaybooks

        return ResponsePlaybooks
    except ImportError:
        from src.tools.playbooks import ResponsePlaybooks

        return ResponsePlaybooks


def resolve_wazuh_client(wazuh_client: Optional[Any] = None) -> Any:
    """Resolve explicit or default WazuhClientTool class without top-level src.logic dependency."""
    if wazuh_client is not None:
        return wazuh_client
    try:
        from src.modules.wazuh.client import WazuhClientTool

        return WazuhClientTool
    except ImportError:
        from src.tools.wazuh_client import WazuhClientTool

        return WazuhClientTool


def _is_critical_proc(process_name: str, playbooks: Any) -> bool:
    if is_protected_process(process_name):
        return True
    checker = getattr(playbooks, "is_critical_system_process", None) if playbooks is not None else None
    return bool(callable(checker) and checker(process_name))


def determine_approval_requirement(
    action_type: ActionType,
    *,
    require_approval_by_default: bool = True,
    auto_approve_low_risk: bool = False,
) -> bool:
    """Enforce HITL approval on high-risk actions and evaluate low-risk auto-approval policy."""
    if action_type in HIGH_RISK_ACTIONS:
        return True
    if auto_approve_low_risk:
        return False
    return require_approval_by_default


def apply_approval_policy(
    action: RecommendedAction,
    *,
    require_approval_by_default: bool = True,
    auto_approve_low_risk: bool = False,
) -> RecommendedAction:
    """Set `action.require_human_approval` according to the active HITL policy."""
    action.require_human_approval = determine_approval_requirement(
        action.action_type,
        require_approval_by_default=require_approval_by_default,
        auto_approve_low_risk=auto_approve_low_risk,
    )
    return action


def generate_malware_response(
    host_name: str,
    malicious_ip: str,
    process_name: str,
    *,
    playbooks: Optional[Any] = None,
    approval_fn: Optional[Callable[[RecommendedAction], RecommendedAction]] = None,
) -> List[RecommendedAction]:
    """Generate NIST SP 800-61 endpoint malware containment actions from playbooks."""
    pb = resolve_playbooks(playbooks)
    pb_fn = getattr(pb, "malware_incident_playbook", None) or getattr(pb, "malware_playbook")
    raw_actions = pb_fn(
        host_name=host_name,
        malicious_ip=malicious_ip,
        process_name=process_name,
    )
    apply_fn = approval_fn or apply_approval_policy
    for act in raw_actions:
        apply_fn(act)
    return raw_actions


def generate_phishing_response(
    compromised_user: str,
    phishing_ip: str,
    *,
    playbooks: Optional[Any] = None,
    approval_fn: Optional[Callable[[RecommendedAction], RecommendedAction]] = None,
) -> List[RecommendedAction]:
    """Generate NIST SP 800-61 phishing and credential compromise containment actions."""
    pb = resolve_playbooks(playbooks)
    pb_fn = getattr(pb, "phishing_credential_playbook", None) or getattr(pb, "phishing_playbook")
    raw_actions = pb_fn(
        compromised_user=compromised_user,
        phishing_ip=phishing_ip,
    )
    apply_fn = approval_fn or apply_approval_policy
    for act in raw_actions:
        apply_fn(act)
    return raw_actions


def create_wazuh_active_response(
    agent_id: str,
    command: str,
    target_ip: Optional[str] = None,
    use_wazuh_action_type: bool = False,
    *,
    playbooks: Optional[Any] = None,
    wazuh_client: Optional[Any] = None,
    approval_fn: Optional[Callable[[RecommendedAction], RecommendedAction]] = None,
) -> RecommendedAction:
    """Create a Wazuh Active Response RecommendedAction with an attached ActionScriptBundle."""
    pb = resolve_playbooks(playbooks)
    client = resolve_wazuh_client(wazuh_client)
    apply_fn = approval_fn or apply_approval_policy

    target = target_ip if target_ip else f"Agent-{agent_id}"
    if use_wazuh_action_type:
        action = RecommendedAction(
            action_type=ActionType.WAZUH_ACTIVE_RESPONSE,
            target=target,
            description=format_action_description("wazuh_ar", target, agent_id=agent_id, command=command),
            priority=1,
            require_human_approval=True,
        )
    else:
        action = client.execute_active_response(
            agent_id=agent_id,
            command=command,
            target_ip=target_ip,
        )

    if not action.script_bundle:
        action.phase = IncidentPhase.CONTAINMENT
        action.script_bundle = pb.create_bundle(
            action_id=action.action_id or f"ACT-WAZUH-{command}",
            action_type=action.action_type,
            target=target,
            phase=IncidentPhase.CONTAINMENT,
        )

    apply_fn(action)
    return action


def _merge_agent_id_hint(kept: RecommendedAction, dropped: RecommendedAction) -> None:
    """Preserve Wazuh Agent ID reference when merging duplicate or alias actions."""
    dropped_desc = str(getattr(dropped, "description", "") or "")
    kept_desc = str(getattr(kept, "description", "") or "")
    m = re.search(r"Agent ID\s+([A-Za-z0-9_-]+)", dropped_desc, re.IGNORECASE)
    if not m and str(getattr(dropped, "target", "") or "").lower().startswith("agent-"):
        agent_tok = str(dropped.target).split("-", 1)[1].strip()
    else:
        agent_tok = m.group(1) if m else ""
    if agent_tok and agent_tok not in kept_desc:
        kept.description = f"{kept_desc} (Wazuh Agent ID: {agent_tok})".strip()


def deduplicate_and_sort_actions(actions: List[RecommendedAction]) -> List[RecommendedAction]:
    """Deduplicate by `(action_type, target.lower())` and alias-merge single-host `ISOLATE_HOST`."""
    dedup_map: Dict[Tuple[ActionType, str], RecommendedAction] = {}
    for act in actions:
        key = (act.action_type, act.target.strip().lower())
        existing = dedup_map.get(key)
        if existing is None:
            dedup_map[key] = act
        elif act.priority < existing.priority:
            _merge_agent_id_hint(act, existing)
            dedup_map[key] = act
        else:
            _merge_agent_id_hint(existing, act)

    deduped = list(dedup_map.values())
    isolate_hosts = [
        a for a in deduped
        if a.action_type == ActionType.ISOLATE_HOST and not a.target.strip().lower().startswith("agent-")
    ]
    isolate_agents = [
        a for a in deduped
        if a.action_type == ActionType.ISOLATE_HOST and a.target.strip().lower().startswith("agent-")
    ]
    if len(isolate_hosts) == 1 and len(isolate_agents) == 1:
        _merge_agent_id_hint(isolate_hosts[0], isolate_agents[0])
        agent_drop = isolate_agents[0]
        deduped = [a for a in deduped if a is not agent_drop]

    return sorted(
        deduped,
        key=lambda a: (a.priority, a.action_type.value, a.target),
    )


def build_user_containment_actions(
    user: str,
    revoke_id: str,
    reset_id: str,
    *,
    playbooks: Optional[Any] = None,
    approval_fn: Optional[Callable[[RecommendedAction], RecommendedAction]] = None,
) -> List[RecommendedAction]:
    """Build REVOKE_USER + RESET_PASSWORD containment/eradication actions for an account."""
    pb = resolve_playbooks(playbooks)
    apply_fn = approval_fn or apply_approval_policy
    return [
        apply_fn(
            RecommendedAction(
                action_id=revoke_id,
                action_type=ActionType.REVOKE_USER,
                target=user,
                description=format_user_containment_description("REVOKE_USER", user),
                priority=1,
                require_human_approval=False,
                phase=IncidentPhase.CONTAINMENT,
                script_bundle=pb.create_bundle(
                    revoke_id, ActionType.REVOKE_USER, user, IncidentPhase.CONTAINMENT
                ),
            )
        ),
        apply_fn(
            RecommendedAction(
                action_id=reset_id,
                action_type=ActionType.RESET_PASSWORD,
                target=user,
                description=format_user_containment_description("RESET_PASSWORD", user),
                priority=2,
                require_human_approval=True,
                phase=IncidentPhase.ERADICATION,
                script_bundle=pb.create_bundle(
                    reset_id, ActionType.RESET_PASSWORD, user, IncidentPhase.ERADICATION
                ),
            )
        ),
    ]


def is_host_isolate_action(action: RecommendedAction) -> bool:
    """Return True if `action` isolates a host directly or via Wazuh `host-isolate`."""
    if action.action_type == ActionType.ISOLATE_HOST:
        return True
    if "host-isolate" in (action.description or "").lower():
        return True
    params = action.parameters or {}
    if isinstance(params, dict):
        for val in params.values():
            if val is not None and "host-isolate" in str(val).lower():
                return True
    elif "host-isolate" in str(params).lower():
        return True
    if action.script_bundle is not None:
        war = action.script_bundle.wazuh_active_response or {}
        if isinstance(war, dict) and "host-isolate" in str(war.get("command", "") or "").lower():
            return True
    return False


def _build_web_actions(
    hosts: List[str],
    processes: List[str],
    external_ips: List[str],
    source_ips: List[str],
    pb: Any,
    apply_fn: Callable[[RecommendedAction], RecommendedAction],
) -> List[RecommendedAction]:
    target_host = hosts[0] if hosts else "WEB-SERVER-01"
    attacker_ip = external_ips[0] if external_ips else (source_ips[0] if source_ips else None)
    web_proc: Optional[str] = None
    for p in processes:
        p_base = p.strip().lower().split("/")[-1].split("\\")[-1]
        if p_base in SHELL_NAMES:
            web_proc = p
            break
    if web_proc is None and processes:
        web_proc = processes[0]

    if attacker_ip:
        web_actions = pb.web_attack_playbook(
            host_name=target_host,
            attacker_ip=attacker_ip,
            web_process=web_proc,
        )
    else:
        web_actions = []
        if web_proc:
            proc_clean = web_proc.strip().lower().split("/")[-1].split("\\")[-1]
            if proc_clean in SHELL_NAMES:
                web_actions.append(
                    RecommendedAction(
                        action_id="ACT-WEB-KILL",
                        action_type=ActionType.KILL_PROCESS,
                        target=web_proc,
                        description=format_action_description("web_kill", web_proc, host=target_host),
                        priority=2,
                        require_human_approval=False,
                        phase=IncidentPhase.ERADICATION,
                        script_bundle=pb.create_bundle(
                            "ACT-WEB-KILL", ActionType.KILL_PROCESS, web_proc, IncidentPhase.ERADICATION
                        ),
                    )
                )
        web_actions.append(
            RecommendedAction(
                action_id="ACT-WEB-PATCH",
                action_type=ActionType.PATCH_SYSTEM,
                target=target_host,
                description=format_action_description("web_patch", target_host),
                priority=3,
                require_human_approval=False,
                phase=IncidentPhase.RECOVERY,
                script_bundle=pb.create_bundle(
                    "ACT-WEB-PATCH", ActionType.PATCH_SYSTEM, target_host, IncidentPhase.RECOVERY
                ),
            )
        )

    for act in web_actions:
        apply_fn(act)

    for ip_val in external_ips[1:]:
        web_actions.append(
            apply_fn(
                RecommendedAction(
                    action_id=f"ACT-WEB-BLOCK-{ip_val}",
                    action_type=ActionType.BLOCK_IP,
                    target=ip_val,
                    description=format_action_description("web_block_extra", ip_val),
                    priority=1,
                    require_human_approval=True,
                    phase=IncidentPhase.CONTAINMENT,
                    script_bundle=pb.create_bundle(
                        f"ACT-WEB-BLOCK-{ip_val}", ActionType.BLOCK_IP, ip_val, IncidentPhase.CONTAINMENT
                    ),
                )
            )
        )
    return web_actions


def _build_recon_actions(
    hosts: List[str],
    processes: List[str],
    external_ips: List[str],
    source_ips: List[str],
    pb: Any,
    apply_fn: Callable[[RecommendedAction], RecommendedAction],
) -> List[RecommendedAction]:
    attacker_ip = external_ips[0] if external_ips else (source_ips[0] if source_ips else None)
    target_host = hosts[0] if hosts else None
    if attacker_ip:
        recon_actions = pb.reconnaissance_playbook(attacker_ip=attacker_ip, target_host=target_host)
    else:
        recon_actions = []
        for proc in processes:
            if not _is_critical_proc(proc, pb):
                recon_actions.append(
                    RecommendedAction(
                        action_id=f"ACT-RECON-KILL-{proc}",
                        action_type=ActionType.KILL_PROCESS,
                        target=proc,
                        description=format_action_description(
                            "recon_kill", proc, host=target_host or "WORKSTATION-01"
                        ),
                        priority=2,
                        require_human_approval=False,
                        phase=IncidentPhase.CONTAINMENT,
                        script_bundle=pb.create_bundle(
                            f"ACT-RECON-KILL-{proc}", ActionType.KILL_PROCESS, proc, IncidentPhase.CONTAINMENT
                        ),
                    )
                )
                break
        if target_host or not recon_actions:
            harden_target = target_host or "NETWORK-PERIMETER"
            recon_actions.append(
                RecommendedAction(
                    action_id="ACT-RECON-HARDEN",
                    action_type=ActionType.PATCH_SYSTEM,
                    target=harden_target,
                    description=format_action_description("recon_harden", harden_target),
                    priority=3,
                    require_human_approval=False,
                    phase=IncidentPhase.RECOVERY,
                    script_bundle=pb.create_bundle(
                        "ACT-RECON-HARDEN", ActionType.PATCH_SYSTEM, harden_target, IncidentPhase.RECOVERY
                    ),
                )
            )
    for act in recon_actions:
        apply_fn(act)
    return recon_actions


def _select_preferred_process(processes: List[str], pb: Any) -> Optional[str]:
    """Prefer concrete non-critical leaf processes (e.g. powershell.exe) over generic cmd.exe or unknown.exe."""
    candidates = [p for p in processes if p and p.strip().lower() != "unknown.exe"]
    if not candidates:
        return None
    non_crit = [p for p in candidates if not _is_critical_proc(p, pb)]
    pool = non_crit or candidates
    non_cmd = [p for p in pool if p.strip().lower().rsplit("\\", 1)[-1] not in {"cmd.exe", "cmd"}]
    return non_cmd[0] if non_cmd else pool[0]


def _build_malware_actions(
    state: IncidentState,
    hosts: List[str],
    processes: List[str],
    external_ips: List[str],
    pb: Any,
    apply_fn: Callable[[RecommendedAction], RecommendedAction],
    malware_fn: Callable[..., List[RecommendedAction]],
) -> List[RecommendedAction]:
    actions: List[RecommendedAction] = []
    target_host = hosts[0] if hosts else "WORKSTATION-01"
    target_proc = _select_preferred_process(processes, pb)

    if external_ips and target_proc:
        actions.extend(
            malware_fn(
                host_name=target_host,
                malicious_ip=external_ips[0],
                process_name=target_proc,
            )
        )
    else:
        if hosts or (not external_ips and not target_proc):
            actions.append(
                apply_fn(
                    RecommendedAction(
                        action_id="ACT-MALW-ISOLATE",
                        action_type=ActionType.ISOLATE_HOST,
                        target=target_host,
                        description=format_action_description("malware_isolate", target_host),
                        priority=1,
                        require_human_approval=True,
                        phase=IncidentPhase.CONTAINMENT,
                        script_bundle=pb.create_bundle(
                            "ACT-MALW-ISOLATE", ActionType.ISOLATE_HOST, target_host, IncidentPhase.CONTAINMENT
                        ),
                    )
                )
            )
        if target_proc:
            is_crit = _is_critical_proc(target_proc, pb)
            actions.append(
                apply_fn(
                    RecommendedAction(
                        action_id="ACT-MALW-KILL",
                        action_type=ActionType.KILL_PROCESS,
                        target=target_proc,
                        description=format_action_description(
                            "malware_kill_critical" if is_crit else "malware_kill", target_proc
                        ),
                        priority=1 if is_crit else 2,
                        require_human_approval=bool(is_crit),
                        phase=IncidentPhase.CONTAINMENT,
                        script_bundle=pb.create_bundle(
                            "ACT-MALW-KILL", ActionType.KILL_PROCESS, target_proc, IncidentPhase.CONTAINMENT
                        ),
                    )
                )
            )
        if external_ips:
            actions.append(
                apply_fn(
                    RecommendedAction(
                        action_id="ACT-MALW-BLOCK",
                        action_type=ActionType.BLOCK_IP,
                        target=external_ips[0],
                        description=format_action_description("malware_block", external_ips[0]),
                        priority=1,
                        require_human_approval=True,
                        phase=IncidentPhase.CONTAINMENT,
                        script_bundle=pb.create_bundle(
                            "ACT-MALW-BLOCK", ActionType.BLOCK_IP, external_ips[0], IncidentPhase.CONTAINMENT
                        ),
                    )
                )
            )

    for h in hosts[1:]:
        actions.append(
            apply_fn(
                RecommendedAction(
                    action_id=f"ACT-MALW-ISOLATE-{h}",
                    action_type=ActionType.ISOLATE_HOST,
                    target=h,
                    description=format_action_description("malware_isolate_lateral", h),
                    priority=1,
                    require_human_approval=True,
                    phase=IncidentPhase.CONTAINMENT,
                    script_bundle=pb.create_bundle(
                        f"ACT-MALW-ISOLATE-{h}", ActionType.ISOLATE_HOST, h, IncidentPhase.CONTAINMENT
                    ),
                )
            )
        )

    rca = state.rca_result
    if rca and rca.process_tree:
        for node in rca.process_tree:
            if (
                node.process_name
                and (not target_proc or node.process_name.lower() != target_proc.lower())
                and not _is_critical_proc(node.process_name, pb)
            ):
                actions.append(
                    apply_fn(
                        RecommendedAction(
                            action_id=f"ACT-KILL-{node.process_name}",
                            action_type=ActionType.KILL_PROCESS,
                            target=node.process_name,
                            description=format_action_description(
                                "malware_kill_pid", node.process_name, pid=node.process_id
                            ),
                            priority=2,
                            require_human_approval=False,
                            phase=IncidentPhase.CONTAINMENT,
                            script_bundle=pb.create_bundle(
                                f"ACT-KILL-{node.process_name}",
                                ActionType.KILL_PROCESS,
                                node.process_name,
                                IncidentPhase.CONTAINMENT,
                            ),
                        )
                    )
                )

    for ip_val in external_ips[1:]:
        actions.append(
            apply_fn(
                RecommendedAction(
                    action_id=f"ACT-BLOCK-{ip_val}",
                    action_type=ActionType.BLOCK_IP,
                    target=ip_val,
                    description=format_action_description("malware_block_extra", ip_val),
                    priority=1,
                    require_human_approval=True,
                    phase=IncidentPhase.CONTAINMENT,
                    script_bundle=pb.create_bundle(
                        f"ACT-BLOCK-{ip_val}", ActionType.BLOCK_IP, ip_val, IncidentPhase.CONTAINMENT
                    ),
                )
            )
        )
    return actions


def build_scenario_candidate_actions(
    state: IncidentState,
    context: Dict[str, Any],
    scenario: Dict[str, Any],
    *,
    playbooks: Optional[Any] = None,
    wazuh_client: Optional[Any] = None,
    enable_wazuh_active_response: bool = True,
    approval_fn: Optional[Callable[[RecommendedAction], RecommendedAction]] = None,
    create_wazuh_ar_fn: Optional[Callable[..., RecommendedAction]] = None,
    malware_fn: Optional[Callable[..., List[RecommendedAction]]] = None,
    phishing_fn: Optional[Callable[..., List[RecommendedAction]]] = None,
) -> List[RecommendedAction]:
    """Generate NIST SP 800-61 candidate actions across all classified attack scenarios and Wazuh AR."""
    pb = resolve_playbooks(playbooks)
    client = resolve_wazuh_client(wazuh_client)
    apply_fn = approval_fn or apply_approval_policy
    hosts: List[str] = context.get("hosts", [])
    users: List[str] = context.get("users", [])
    processes: List[str] = context.get("processes", [])
    external_ips: List[str] = context.get("external_ips", [])
    source_ips: List[str] = context.get("source_ips", [])
    wazuh_agents: List[Dict[str, Optional[str]]] = context.get("wazuh_agents", [])

    actions: List[RecommendedAction] = []

    if scenario.get("is_web_attack"):
        actions.extend(_build_web_actions(hosts, processes, external_ips, source_ips, pb, apply_fn))

    if scenario.get("is_reconnaissance"):
        actions.extend(_build_recon_actions(hosts, processes, external_ips, source_ips, pb, apply_fn))

    if scenario.get("is_ransomware"):
        ransom_fn = getattr(pb, "ransomware_incident_playbook", None) or getattr(pb, "ransomware_playbook")
        ransom_actions = ransom_fn(
            host_name=hosts[0] if hosts else "WORKSTATION-01",
            process_name=_select_preferred_process(processes, pb),
            c2_ip=external_ips[0] if external_ips else None,
            compromised_user=users[0] if users else None,
        )
        for act in ransom_actions:
            apply_fn(act)
        actions.extend(ransom_actions)

    if scenario.get("is_privilege_escalation"):
        privesc_actions = pb.privilege_escalation_playbook(
            host_name=hosts[0] if hosts else "WORKSTATION-01",
            compromised_user=users[0] if users else None,
            rogue_process=processes[0] if processes else None,
        )
        for act in privesc_actions:
            apply_fn(act)
        actions.extend(privesc_actions)

    if scenario.get("is_brute_force"):
        attacker_ip = external_ips[0] if external_ips else (source_ips[0] if source_ips else None)
        bf_actions = pb.brute_force_playbook(
            host_name=hosts[0] if hosts else "WORKSTATION-01",
            attacker_ip=attacker_ip,
            target_user=users[0] if users else None,
            protocol=str(scenario.get("brute_force_protocol") or "winrm"),
            compromised_success=False,
        )
        for act in bf_actions:
            apply_fn(act)
        actions.extend(bf_actions)

    if scenario.get("is_malware_or_c2"):
        mal_callable = malware_fn or (
            lambda host_name, malicious_ip, process_name: generate_malware_response(
                host_name, malicious_ip, process_name, playbooks=pb, approval_fn=apply_fn
            )
        )
        actions.extend(
            _build_malware_actions(state, hosts, processes, external_ips, pb, apply_fn, mal_callable)
        )

    if scenario.get("is_phishing_or_credential"):
        target_user = users[0] if users else "compromised_user"
        phish_callable = phishing_fn or (
            lambda compromised_user, phishing_ip: generate_phishing_response(
                compromised_user, phishing_ip, playbooks=pb, approval_fn=apply_fn
            )
        )
        if external_ips:
            actions.extend(phish_callable(compromised_user=target_user, phishing_ip=external_ips[0]))
        else:
            actions.extend(
                build_user_containment_actions(
                    target_user, "ACT-PHISH-REVOKE", "ACT-PHISH-RESET", playbooks=pb, approval_fn=apply_fn
                )
            )
            if source_ips:
                actions.append(
                    apply_fn(
                        RecommendedAction(
                            action_id="ACT-PHISH-BLOCK",
                            action_type=ActionType.BLOCK_IP,
                            target=source_ips[0],
                            description=format_action_description("phish_block_local", source_ips[0]),
                            priority=1,
                            require_human_approval=True,
                            phase=IncidentPhase.CONTAINMENT,
                            script_bundle=pb.create_bundle(
                                "ACT-PHISH-BLOCK", ActionType.BLOCK_IP, source_ips[0], IncidentPhase.CONTAINMENT
                            ),
                        )
                    )
                )

        for u in users[1:]:
            actions.extend(
                build_user_containment_actions(
                    u, f"ACT-PHISH-REVOKE-{u}", f"ACT-PHISH-RESET-{u}", playbooks=pb, approval_fn=apply_fn
                )
            )

    if enable_wazuh_active_response and wazuh_agents:
        agent_id = str(wazuh_agents[0]["id"])
        wazuh_ar_fn = create_wazuh_ar_fn or (
            lambda agent_id, command, target_ip=None, use_wazuh_action_type=False: create_wazuh_active_response(
                agent_id,
                command,
                target_ip=target_ip,
                use_wazuh_action_type=use_wazuh_action_type,
                playbooks=pb,
                wazuh_client=client,
                approval_fn=apply_fn,
            )
        )
        for ext_ip in external_ips[:2]:
            actions.append(wazuh_ar_fn(agent_id=agent_id, command="firewall-drop", target_ip=ext_ip))

        if not (
            scenario.get("is_reconnaissance")
            or scenario.get("is_web_attack")
            or scenario.get("is_privilege_escalation")
            or scenario.get("is_brute_force")
        ):
            actions.append(wazuh_ar_fn(agent_id=agent_id, command="host-isolate", target_ip=None))

    return actions


def apply_feedback_no_isolate_fallback(
    actions: List[RecommendedAction],
    state: IncidentState,
    processes: List[str],
    *,
    playbooks: Optional[Any] = None,
    approval_fn: Optional[Callable[[RecommendedAction], RecommendedAction]] = None,
) -> List[RecommendedAction]:
    """Remove host isolation actions and add safe process kill fallback when analyst forbids isolation."""
    if not state.analyst_feedback:
        return actions
    feedback_lower = state.analyst_feedback.lower()
    if not any(term in feedback_lower for term in FEEDBACK_NO_ISOLATE_TERMS):
        return actions

    logger.info(
        "Phát hiện chỉ thị từ chối cô lập host từ phản hồi của chuyên viên. Tự động loại bỏ hành động ISOLATE_HOST."
    )
    filtered = [a for a in actions if not is_host_isolate_action(a)]
    pb = resolve_playbooks(playbooks)
    apply_fn = approval_fn or apply_approval_policy
    if not any(a.action_type == ActionType.KILL_PROCESS for a in filtered) and processes:
        non_crit_procs = [p for p in processes if not _is_critical_proc(p, pb)]
        if non_crit_procs:
            filtered.append(
                apply_fn(
                    RecommendedAction(
                        action_type=ActionType.KILL_PROCESS,
                        target=non_crit_procs[0],
                        description=format_feedback_kill_description(non_crit_procs[0]),
                        priority=1,
                        require_human_approval=False,
                    )
                )
            )
    return filtered


def attach_strategy_guidance_to_actions(
    actions: List[RecommendedAction],
    strategy_summary: Optional[str],
) -> List[RecommendedAction]:
    """Attach `[NIST/MITRE RAG Guidance]` summary onto action script bundles without duplication."""
    if not strategy_summary:
        return actions
    for act in actions:
        if act.script_bundle:
            current_inst = act.script_bundle.instructions or ""
            if not any(tag in current_inst for tag in LEGACY_GUIDANCE_TAGS):
                act.script_bundle.instructions = append_guidance_tag(
                    current_inst, strategy_summary, tag_key="rag"
                )
    return actions


__all__ = [
    "FEEDBACK_NO_ISOLATE_TERMS",
    "HIGH_RISK_ACTIONS",
    "LOW_RISK_ACTIONS",
    "apply_approval_policy",
    "apply_feedback_no_isolate_fallback",
    "attach_strategy_guidance_to_actions",
    "build_scenario_candidate_actions",
    "build_user_containment_actions",
    "create_wazuh_active_response",
    "deduplicate_and_sort_actions",
    "determine_approval_requirement",
    "generate_malware_response",
    "generate_phishing_response",
    "is_host_isolate_action",
    "resolve_playbooks",
    "resolve_wazuh_client",
]
