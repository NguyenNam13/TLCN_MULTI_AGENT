# -*- coding: utf-8 -*-
"""NIST SP 800-61 response playbooks and script bundles backed by `src.lib.rbac` and `design.modules.wazuh`."""

import re
import uuid
from typing import Any, Callable, Dict, List, Optional, Union

from design.modules.wazuh.playbooks import format_bundle_texts, format_playbook_action_description
from src.lib.rbac import CRITICAL_SYSTEM_PROCESSES, PROTECTED_PROCESSES, is_critical_system_process
from src.lib.schemas import ActionScriptBundle, ActionType, AttackCategory, IncidentPhase, RecommendedAction

_SHELL_PROCESSES = frozenset(
    {"cmd.exe", "powershell.exe", "bash", "sh", "nc", "php-cgi", "cmd", "powershell", "pwsh", "nc.exe", "netcat"}
)


class ResponsePlaybooks:
    """Standardized NIST SP 800-61 response playbooks and active-response script bundles."""

    CRITICAL_SYSTEM_PROCESSES = CRITICAL_SYSTEM_PROCESSES
    PROTECTED_PROCESSES = PROTECTED_PROCESSES
    is_critical_system_process = staticmethod(is_critical_system_process)

    @staticmethod
    def _sanitize_target(target: str, is_ip: bool = False) -> str:
        """Strip shell metacharacters and whitespace from a target identifier."""
        if not target:
            return ""
        raw = str(target).strip()
        if not is_ip and "\\" in raw:
            # Keep username after DOMAIN\user or HOST\user instead of truncating to host.
            tail = raw.rsplit("\\", 1)[-1].strip()
            if tail:
                raw = tail
        cleaned = re.split(r"[;\s|&`$<>'\"\\]", raw)[0]
        if is_ip:
            return re.sub(r"[^\w\.\:\/]", "", cleaned)
        return re.sub(r"[^\w\.\-\@\:]", "", cleaned)

    @classmethod
    def _make_action(
        cls,
        action_id: str,
        action_type: ActionType,
        target: str,
        description: str,
        priority: int,
        require_human_approval: bool,
        phase: IncidentPhase,
    ) -> RecommendedAction:
        return RecommendedAction(
            action_id=action_id,
            action_type=action_type,
            target=target,
            description=description,
            priority=priority,
            require_human_approval=require_human_approval,
            phase=phase,
            script_bundle=cls.create_bundle(action_id, action_type, target, phase),
        )

    @classmethod
    def create_bundle(
        cls,
        action_id: Any,
        action_type: Any = None,
        target: str = "",
        phase: IncidentPhase = IncidentPhase.CONTAINMENT,
    ) -> ActionScriptBundle:
        """Build an `ActionScriptBundle` with remediation, pre-response snapshot, and rollback scripts."""
        # Support both create_bundle(ActionType, target) and create_bundle(action_id, ActionType, target, phase).
        if isinstance(action_id, ActionType) or (
            isinstance(action_id, str) and action_id in ActionType._value2member_map_
        ):
            actual_action_type = ActionType(action_id)
            actual_target = str(action_type) if action_type is not None else str(target or "")
            actual_action_id = f"ACT-{uuid.uuid4().hex[:8].upper()}"
        else:
            actual_action_id = str(action_id)
            actual_action_type = ActionType(action_type) if action_type else ActionType.ISOLATE_HOST
            actual_target = target

        action_type = actual_action_type
        target = cls._sanitize_target(actual_target, is_ip=(action_type == ActionType.BLOCK_IP))
        action_id = actual_action_id

        ps_script: Optional[str] = None
        bash_script: Optional[str] = None
        wazuh_ar: Optional[Dict[str, Any]] = None
        rollback_script: Optional[str] = None
        is_critical = False
        evidence_snapshot_included = False

        # Never use '|' in PowerShell snapshot commands to avoid command-injection vectors.
        ps_evidence_cmd = (
            "New-Item -ItemType Directory -Force -Path 'data/evidence'; "
            "Get-NetTCPConnection -ErrorAction SilentlyContinue > data/evidence/network_connections.txt; "
            "Get-Process -ErrorAction SilentlyContinue > data/evidence/process_snapshot.txt;"
        )
        bash_evidence_cmd = (
            "mkdir -p data/evidence && "
            "ss -tlpn > data/evidence/network_connections.txt && "
            "ps aux > data/evidence/process_snapshot.txt;"
        )

        if action_type == ActionType.ISOLATE_HOST:
            evidence_snapshot_included = True
            ps_script = (
                f"{ps_evidence_cmd} "
                "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True; "
                "New-NetFirewallRule -DisplayName 'BlockAllExceptWazuh' -Direction Outbound -Action Block"
            )
            rollback_script = (
                "Remove-NetFirewallRule -DisplayName 'BlockAllExceptWazuh'; "
                "Enable-NetAdapter -Name * -Confirm:$false"
            )
            bash_script = (
                f"{bash_evidence_cmd} "
                "iptables -A OUTPUT -p tcp ! --dport 1514 -j DROP; "
                "iptables -A INPUT -p tcp ! --sport 1514 -j DROP"
            )
            wazuh_ar = {"command": "host-isolate", "target": target}

        elif action_type == ActionType.BLOCK_IP:
            ps_script = (
                f"New-NetFirewallRule -DisplayName 'Block_{target}_Out' "
                f"-Direction Outbound -Action Block -RemoteAddress {target}; "
                f"New-NetFirewallRule -DisplayName 'Block_{target}_In' "
                f"-Direction Inbound -Action Block -RemoteAddress {target}"
            )
            rollback_script = (
                f"Remove-NetFirewallRule -DisplayName 'Block_{target}_Out' -ErrorAction SilentlyContinue; "
                f"Remove-NetFirewallRule -DisplayName 'Block_{target}_In' -ErrorAction SilentlyContinue"
            )
            bash_script = (
                f"iptables -I INPUT -s {target} -j DROP; "
                f"iptables -I OUTPUT -d {target} -j DROP; "
                f"iptables -I FORWARD -s {target} -j DROP; "
                f"iptables -I FORWARD -d {target} -j DROP"
            )
            wazuh_ar = {"command": "firewall-drop", "target": target}

        elif action_type == ActionType.KILL_PROCESS:
            evidence_snapshot_included = True
            if cls.is_critical_system_process(target):
                is_critical = True
                ps_script = (
                    f"{ps_evidence_cmd} "
                    f"Write-Warning 'CRITICAL: Refusing to kill protected OS process {target}. Suggesting host isolation:'; "
                    "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True; "
                    "New-NetFirewallRule -DisplayName 'BlockAllExceptWazuh' -Direction Outbound -Action Block"
                )
                bash_script = (
                    f"{bash_evidence_cmd} "
                    f"echo 'CRITICAL: Refusing to kill protected OS process {target}. Suggesting host isolation:'; "
                    "iptables -A OUTPUT -p tcp ! --dport 1514 -j DROP; "
                    "iptables -A INPUT -p tcp ! --sport 1514 -j DROP"
                )
                wazuh_ar = {"command": "host-isolate", "target": target, "warning": "critical_system_process"}
                rollback_script = (
                    "Remove-NetFirewallRule -DisplayName 'BlockAllExceptWazuh'; "
                    "Enable-NetAdapter -Name * -Confirm:$false"
                )
            else:
                ps_script = f"{ps_evidence_cmd} Stop-Process -Name '{target}' -Force -ErrorAction SilentlyContinue"
                bash_script = f"{bash_evidence_cmd} pkill -9 -f '{target}'"
                wazuh_ar = {"command": "kill-process", "target": target}

        elif action_type == ActionType.REVOKE_USER:
            ps_script = (
                f"quser | Select-String -Pattern '{target}'; "
                f"# Workgroup local session sign-off: logoff <SESSION_ID> "
                f"(AD/Entra only: Revoke-AzureADUserAllRefreshToken -ObjectId '{target}')"
            )
            bash_script = f"pkill -u '{target}'"

        elif action_type == ActionType.RESET_PASSWORD:
            ps_script = (
                f"# Workgroup local account rotation & lock (run manually by SOC): "
                f"net user '{target}' * ; net user '{target}' /active:no "
                f"(AD only: Set-ADUser -Identity '{target}' -ChangePasswordAtLogon $true)"
            )
            rollback_script = f"net user '{target}' /active:yes"

        elif action_type == ActionType.PATCH_SYSTEM:
            ps_script = "Install-WindowsUpdate -AcceptAll -AutoReboot:$false"
            bash_script = "apt-get update && apt-get upgrade -y"

        texts = format_bundle_texts(action_type.value, target, is_critical=is_critical)
        return ActionScriptBundle(
            action_id=action_id,
            phase=phase,
            target=target,
            powershell_script=ps_script,
            bash_script=bash_script,
            wazuh_active_response=wazuh_ar,
            rollback_script=rollback_script,
            instructions=texts["instructions"],
            is_critical_process=is_critical,
            warning_message=texts["warning_message"],
            evidence_snapshot_included=evidence_snapshot_included,
        )

    @classmethod
    def _kill_description(cls, playbook_key: str, process_name: str, is_critical: bool) -> str:
        if is_critical:
            return format_bundle_texts("KILL_PROCESS", process_name, is_critical=True)["warning_message"]
        return format_playbook_action_description(playbook_key, "kill", target=process_name)

    @classmethod
    def malware_playbook(
        cls, host_name: str, malicious_ip: str, process_name: str
    ) -> List[RecommendedAction]:
        """Generate NIST SP 800-61 actions for endpoint malware incidents."""
        is_crit = cls.is_critical_system_process(process_name)
        return [
            cls._make_action(
                "ACT-MALW-ISOLATE",
                ActionType.ISOLATE_HOST,
                host_name,
                format_playbook_action_description("malware", "isolate", target=host_name),
                1,
                True,
                IncidentPhase.CONTAINMENT,
            ),
            cls._make_action(
                "ACT-MALW-KILL",
                ActionType.KILL_PROCESS,
                process_name,
                cls._kill_description("malware", process_name, is_crit),
                1 if is_crit else 2,
                bool(is_crit),
                IncidentPhase.CONTAINMENT,
            ),
            cls._make_action(
                "ACT-MALW-BLOCK",
                ActionType.BLOCK_IP,
                malicious_ip,
                format_playbook_action_description("malware", "block", target=malicious_ip),
                1,
                True,
                IncidentPhase.CONTAINMENT,
            ),
        ]

    malware_incident_playbook = malware_playbook

    @classmethod
    def phishing_playbook(
        cls, compromised_user: str, phishing_ip: str
    ) -> List[RecommendedAction]:
        """Generate NIST SP 800-61 actions for phishing and credential compromise."""
        return [
            cls._make_action(
                "ACT-PHISH-REVOKE",
                ActionType.REVOKE_USER,
                compromised_user,
                format_playbook_action_description("phishing", "revoke", target=compromised_user),
                1,
                False,
                IncidentPhase.CONTAINMENT,
            ),
            cls._make_action(
                "ACT-PHISH-RESET",
                ActionType.RESET_PASSWORD,
                compromised_user,
                format_playbook_action_description("phishing", "reset", target=compromised_user),
                2,
                True,
                IncidentPhase.ERADICATION,
            ),
            cls._make_action(
                "ACT-PHISH-BLOCK",
                ActionType.BLOCK_IP,
                phishing_ip,
                format_playbook_action_description("phishing", "block", target=phishing_ip),
                1,
                True,
                IncidentPhase.CONTAINMENT,
            ),
        ]

    phishing_credential_playbook = phishing_playbook

    @classmethod
    def web_attack_playbook(
        cls,
        host_name: str,
        attacker_ip: str,
        web_process: Optional[str] = None,
    ) -> List[RecommendedAction]:
        """Generate NIST SP 800-61 actions for web application attacks (SQLi, XSS, Web Shell, RCE)."""
        actions: List[RecommendedAction] = [
            cls._make_action(
                "ACT-WEB-BLOCK",
                ActionType.BLOCK_IP,
                attacker_ip,
                format_playbook_action_description("web_attack", "block", target=attacker_ip),
                1,
                True,
                IncidentPhase.CONTAINMENT,
            )
        ]

        if web_process:
            proc_clean = web_process.strip().lower().split("/")[-1].split("\\")[-1]
            if proc_clean in _SHELL_PROCESSES:
                actions.append(
                    cls._make_action(
                        "ACT-WEB-KILL",
                        ActionType.KILL_PROCESS,
                        web_process,
                        format_playbook_action_description("web_attack", "kill", target=web_process),
                        2,
                        False,
                        IncidentPhase.ERADICATION,
                    )
                )

        actions.append(
            cls._make_action(
                "ACT-WEB-PATCH",
                ActionType.PATCH_SYSTEM,
                host_name,
                format_playbook_action_description("web_attack", "patch", target=host_name),
                3,
                False,
                IncidentPhase.RECOVERY,
            )
        )
        return actions

    @classmethod
    def reconnaissance_playbook(
        cls,
        attacker_ip: str,
        target_host: Optional[str] = None,
    ) -> List[RecommendedAction]:
        """Generate NIST SP 800-61 actions for network scanning and reconnaissance."""
        actions: List[RecommendedAction] = [
            cls._make_action(
                "ACT-RECON-BLOCK",
                ActionType.BLOCK_IP,
                attacker_ip,
                format_playbook_action_description("reconnaissance", "block", target=attacker_ip),
                1,
                True,
                IncidentPhase.CONTAINMENT,
            )
        ]
        if target_host:
            actions.append(
                cls._make_action(
                    "ACT-RECON-HARDEN",
                    ActionType.PATCH_SYSTEM,
                    target_host,
                    format_playbook_action_description("reconnaissance", "patch", target=target_host),
                    3,
                    False,
                    IncidentPhase.RECOVERY,
                )
            )
        return actions

    @classmethod
    def privilege_escalation_playbook(
        cls,
        host_name: str,
        compromised_user: Optional[str] = None,
        rogue_process: Optional[str] = None,
    ) -> List[RecommendedAction]:
        """Generate NIST SP 800-61 actions for privilege escalation incidents."""
        actions: List[RecommendedAction] = []
        if compromised_user:
            actions.append(
                cls._make_action(
                    "ACT-PRIVESC-REVOKE",
                    ActionType.REVOKE_USER,
                    compromised_user,
                    format_playbook_action_description("privilege_escalation", "revoke", target=compromised_user),
                    1,
                    False,
                    IncidentPhase.CONTAINMENT,
                )
            )

        if rogue_process:
            is_crit = cls.is_critical_system_process(rogue_process)
            actions.append(
                cls._make_action(
                    "ACT-PRIVESC-KILL",
                    ActionType.KILL_PROCESS,
                    rogue_process,
                    cls._kill_description("privilege_escalation", rogue_process, is_crit),
                    1,
                    bool(is_crit),
                    IncidentPhase.CONTAINMENT,
                )
            )

        if compromised_user:
            actions.append(
                cls._make_action(
                    "ACT-PRIVESC-RESET",
                    ActionType.RESET_PASSWORD,
                    compromised_user,
                    format_playbook_action_description("privilege_escalation", "reset", target=compromised_user),
                    2,
                    True,
                    IncidentPhase.ERADICATION,
                )
            )

        actions.append(
            cls._make_action(
                "ACT-PRIVESC-PATCH",
                ActionType.PATCH_SYSTEM,
                host_name,
                format_playbook_action_description("privilege_escalation", "patch", target=host_name),
                3,
                False,
                IncidentPhase.RECOVERY,
            )
        )
        return actions

    @classmethod
    def ransomware_playbook(
        cls,
        host_name: str,
        process_name: Optional[str] = None,
        c2_ip: Optional[str] = None,
        compromised_user: Optional[str] = None,
    ) -> List[RecommendedAction]:
        """Generate NIST SP 800-61 emergency containment actions for ransomware incidents."""
        actions: List[RecommendedAction] = [
            cls._make_action(
                "ACT-RANSOM-ISOLATE",
                ActionType.ISOLATE_HOST,
                host_name,
                format_playbook_action_description("ransomware", "isolate", target=host_name),
                1,
                True,
                IncidentPhase.CONTAINMENT,
            )
        ]

        if process_name:
            is_crit = cls.is_critical_system_process(process_name)
            actions.append(
                cls._make_action(
                    "ACT-RANSOM-KILL",
                    ActionType.KILL_PROCESS,
                    process_name,
                    cls._kill_description("ransomware", process_name, is_crit),
                    1,
                    bool(is_crit),
                    IncidentPhase.CONTAINMENT,
                )
            )

        if c2_ip:
            actions.append(
                cls._make_action(
                    "ACT-RANSOM-BLOCK",
                    ActionType.BLOCK_IP,
                    c2_ip,
                    format_playbook_action_description("ransomware", "block", target=c2_ip),
                    1,
                    True,
                    IncidentPhase.CONTAINMENT,
                )
            )

        if compromised_user:
            actions.append(
                cls._make_action(
                    "ACT-RANSOM-REVOKE",
                    ActionType.REVOKE_USER,
                    compromised_user,
                    format_playbook_action_description("ransomware", "revoke", target=compromised_user),
                    1,
                    False,
                    IncidentPhase.CONTAINMENT,
                )
            )

        return actions

    ransomware_incident_playbook = ransomware_playbook

    @classmethod
    def brute_force_playbook(
        cls,
        host_name: str,
        attacker_ip: Optional[str] = None,
        target_user: Optional[str] = None,
        protocol: str = "winrm",
        compromised_success: bool = False,
    ) -> List[RecommendedAction]:
        """Generate Workgroup-safe Advisory-Only actions for network authentication brute-force."""
        actions: List[RecommendedAction] = []
        clean_user = cls._sanitize_target(target_user or "soc_staff")
        proto_low = str(protocol or "winrm").strip().lower()
        port_hint = {
            "winrm": "WinRM (5985/5986)",
            "smb": "SMB (445)",
            "rdp": "RDP (3389)",
            "ssh": "SSH (22)",
        }.get(proto_low, "WinRM/SMB (5985/445)")

        if attacker_ip:
            actions.append(
                cls._make_action(
                    "ACT-BF-BLOCK",
                    ActionType.BLOCK_IP,
                    attacker_ip,
                    format_playbook_action_description("brute_force", "block", target=attacker_ip),
                    1,
                    True,
                    IncidentPhase.CONTAINMENT,
                )
            )

        harden_desc = (
            f"[Advisory — Brute-Force] Kiểm tra nhật ký đăng nhập thành công (Event 4624) của tài khoản '{clean_user}' "
            f"từ '{attacker_ip or 'nguồn ngoài'}', rà soát Account Lockout Policy và giới hạn {port_hint} chỉ cho mạng nội bộ trên '{host_name}'."
        )
        fw_check = (
            "Set-NetFirewallRule -DisplayGroup 'Windows Remote Management' -RemoteAddress LocalSubnet"
            if proto_low == "winrm"
            else (
                "Set-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -RemoteAddress LocalSubnet"
                if proto_low == "smb"
                else "Get-NetFirewallRule -Enabled True -Direction Inbound | Select-Object DisplayName,LocalPort"
            )
        )
        harden_bundle = ActionScriptBundle(
            action_id="ACT-BF-HARDEN",
            phase=IncidentPhase.ERADICATION,
            target=cls._sanitize_target(host_name),
            powershell_script=(
                "Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625} -MaxEvents 25 | "
                "Format-Table TimeCreated,Id,Message -AutoSize; net accounts; "
                f"{fw_check}"
            ),
            bash_script=(
                f"# Perimeter Router / Firewall Advisory: block untrusted external access to {port_hint} targeting {host_name}"
            ),
            rollback_script=None,
            instructions=(
                f"Khuyến nghị Advisory-Only cho Brute-Force {port_hint} trên '{host_name}' (Workgroup-safe). "
                "Không tự động cô lập host hay khóa tài khoản khi chưa xác nhận đăng nhập thành công (Event 4624)."
            ),
        )
        actions.append(
            RecommendedAction(
                action_id="ACT-BF-HARDEN",
                action_type=ActionType.PATCH_SYSTEM,
                target=host_name,
                description=harden_desc,
                priority=2,
                require_human_approval=False,
                phase=IncidentPhase.ERADICATION,
                script_bundle=harden_bundle,
            )
        )

        if compromised_success and target_user:
            actions.append(
                cls._make_action(
                    "ACT-BF-REVOKE",
                    ActionType.REVOKE_USER,
                    clean_user,
                    format_playbook_action_description("phishing", "revoke", target=clean_user),
                    1,
                    False,
                    IncidentPhase.CONTAINMENT,
                )
            )
        return actions

    @classmethod
    def get_playbook_for_category(
        cls, category: Union[AttackCategory, str]
    ) -> Optional[Callable[..., List[RecommendedAction]]]:
        """Return the matching playbook method for an `AttackCategory` or string label."""
        raw = category.value if hasattr(category, "value") else str(category or "")
        key = raw.strip().upper()
        mapping: Dict[str, Callable[..., List[RecommendedAction]]] = {
            "MALWARE": cls.malware_playbook,
            "LATERAL_MOVEMENT": cls.malware_playbook,
            "CREDENTIAL_ACCESS": cls.phishing_playbook,
            "PHISHING": cls.phishing_playbook,
            "WEB_ATTACK": cls.web_attack_playbook,
            "WEB": cls.web_attack_playbook,
            "RECONNAISSANCE": cls.reconnaissance_playbook,
            "RECON": cls.reconnaissance_playbook,
            "PRIVILEGE_ESCALATION": cls.privilege_escalation_playbook,
            "PRIVESC": cls.privilege_escalation_playbook,
            "RANSOMWARE": cls.ransomware_playbook,
        }
        return mapping.get(key)


create_bundle = ResponsePlaybooks.create_bundle

__all__ = [
    "CRITICAL_SYSTEM_PROCESSES",
    "PROTECTED_PROCESSES",
    "ResponsePlaybooks",
    "create_bundle",
    "is_critical_system_process",
]
