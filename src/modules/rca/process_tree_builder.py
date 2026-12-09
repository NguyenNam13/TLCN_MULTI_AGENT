# -*- coding: utf-8 -*-
"""Host-partitioned Process Forest builder, DFS cycle-safe topo-sort, and Patient Zero identifier."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from src.lib.event_mitre_utils import extract_decoded_command
from src.lib.event_mitre_utils import extract_decoded_command_maps as lib_extract_decoded_command_maps
from src.lib.schemas import ParsedEvent, ProcessNode

OFFICE_APPLICATIONS: Set[str] = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "eqnedt32.exe", "msaccess.exe", "visio.exe", "mspub.exe",
}

BROWSER_AND_VIEWER_APPS: Set[str] = {
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
    "brave.exe", "opera.exe", "acrobat.exe", "acrord32.exe", "foxitreader.exe",
}

WEB_SERVER_APPS: Set[str] = {
    "w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe",
    "apache.exe", "php-cgi.exe", "java.exe",
}

BENIGN_SYSTEM_PARENTS: Set[str] = {
    "explorer.exe", "services.exe", "svchost.exe", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "lsass.exe", "taskhost.exe", "taskhostw.exe", "system",
}

LOLBINS: Set[str] = {
    "powershell.exe", "powershell_ise.exe", "cmd.exe", "certutil.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "bitsadmin.exe", "wmic.exe", "schtasks.exe",
    "vssadmin.exe", "msiexec.exe", "curl.exe", "tar.exe",
    "msbuild.exe", "installutil.exe", "reg.exe", "net.exe",
    "nltest.exe", "hh.exe", "csc.exe", "at.exe",
}


def extract_process_info(event: ParsedEvent) -> Optional[Dict[str, Any]]:
    """Extract PID, PPID, process name, command line, parent metadata, and host from `ParsedEvent`."""
    raw = event.raw_attributes or {}
    pid = (
        raw.get("process_id")
        or raw.get("ProcessId")
        or raw.get("pid")
        or raw.get("PID")
        or raw.get("processId")
        or raw.get("ProcessGuid")
    )
    ppid = (
        raw.get("parent_process_id")
        or raw.get("ParentProcessId")
        or raw.get("parent_id")
        or raw.get("ppid")
        or raw.get("PPID")
        or raw.get("parentProcessId")
        or raw.get("ParentProcessGuid")
    )

    p_name = event.process_name
    if not p_name and event.process_path:
        p_name = event.process_path.replace("/", "\\").split("\\")[-1]

    if not p_name and not event.parent_process:
        raw_groups = {str(g).lower() for g in (raw.get("wazuh_groups") or []) if g}
        evt_id_low = str(event.event_id or "").lower()
        full_log_str = str(raw.get("full_log") or "").strip()
        cmd_str = str(event.command_line or "").strip()
        is_non_proc_event = (
            not cmd_str
            or bool(full_log_str and cmd_str == full_log_str)
            or any(tag in evt_id_low for tag in ("4624", "4625", "4672", "5379", "evtx-"))
            or bool(
                raw_groups
                & {
                    "authentication_failed",
                    "authentication_failure",
                    "authentication_failures",
                    "authentication_success",
                    "syscheck",
                    "firewall",
                    "ids",
                    "network_scan",
                    "vulnerability_scan",
                    "sca",
                    "rootcheck",
                }
            )
            or any(s in str(event.source_type or "").lower() for s in ("windowssecurity", "zeek", "suricata"))
        )
        if is_non_proc_event:
            return None

    if not p_name and not event.command_line and not event.parent_process:
        return None

    p_name = p_name or "unknown.exe"
    cmd = event.command_line or p_name
    parent_name = event.parent_process
    if parent_name and ("\\" in parent_name or "/" in parent_name):
        parent_name = parent_name.replace("/", "\\").split("\\")[-1]

    parent_cmd = event.parent_command_line or parent_name
    host = (
        event.host_name
        or raw.get("Computer")
        or raw.get("computer")
        or raw.get("host")
        or raw.get("agent_name")
        or "DEFAULT_HOST"
    )

    return {
        "pid": str(pid) if pid is not None else None,
        "ppid": str(ppid) if ppid is not None else None,
        "process_name": p_name,
        "command_line": cmd,
        "parent_process": parent_name,
        "parent_command_line": parent_cmd,
        "timestamp": event.timestamp,
        "host": host,
    }


def topological_sort_tree(nodes: List[ProcessNode]) -> List[ProcessNode]:
    """DFS topological sort from ancestor to descendants with cycle breaking on recycled PIDs."""
    node_map = {n.process_id: n for n in nodes}
    visited: Set[str] = set()
    visiting: Set[str] = set()
    result: List[ProcessNode] = []

    def visit(n: ProcessNode) -> None:
        if n.process_id in visited:
            return
        if n.process_id in visiting:
            # Break cycle on PID reuse to prevent RecursionError.
            return
        visiting.add(n.process_id)
        if n.parent_id and n.parent_id in node_map and n.parent_id != n.process_id:
            visit(node_map[n.parent_id])
        visiting.remove(n.process_id)
        visited.add(n.process_id)
        result.append(n)

    for n in nodes:
        visit(n)
    return result


def assign_malicious_origin(nodes: List[ProcessNode]) -> None:
    """Identify Patient Zero across 5 prioritized rules and mark `is_malicious_origin=True`."""
    if not nodes:
        return

    for n in nodes:
        n.is_malicious_origin = False

    parent_ids = {n.parent_id for n in nodes if n.parent_id}
    nodes_with_children = {n.process_id for n in nodes if n.process_id in parent_ids}
    all_node_ids = {node.process_id for node in nodes}

    # Rules 1-3: Office Macro, Web Server Exploit, Browser / PDF Viewer spawning child processes.
    for app_group in (OFFICE_APPLICATIONS, WEB_SERVER_APPS, BROWSER_AND_VIEWER_APPS):
        for n in nodes:
            if n.process_name.lower() in app_group and n.process_id in nodes_with_children:
                n.is_malicious_origin = True
                return

    # Rule 4: Benign system parent (e.g. explorer.exe) or bare shell wrapper (cmd.exe without /c args) -> first direct child is Patient Zero.
    for n in nodes:
        if n.parent_id is None or n.parent_id not in all_node_ids:
            p_low = n.process_name.lower()
            cmd_low = (n.command_line or "").strip().strip('"').strip("'").lower()
            is_bare_cmd_wrapper = p_low == "cmd.exe" and (
                not cmd_low or cmd_low in {"cmd", "cmd.exe", "c:\\windows\\system32\\cmd.exe"}
            )
            if p_low in BENIGN_SYSTEM_PARENTS or is_bare_cmd_wrapper:
                for child in nodes:
                    if child.parent_id == n.process_id:
                        child.is_malicious_origin = True
                        return

    # Rule 5: Direct root process or LOLBin without known parent.
    for n in nodes:
        if n.parent_id is None or n.parent_id not in all_node_ids:
            n.is_malicious_origin = True
            return

    nodes[0].is_malicious_origin = True


def build_process_tree(events: List[ParsedEvent]) -> List[ProcessNode]:
    """Reconstruct a host-partitioned directed process forest with synthetic PIDs and Patient Zero."""
    if not events:
        return []

    proc_entries: List[Dict[str, Any]] = []
    for evt in events:
        info = extract_process_info(evt)
        if info:
            proc_entries.append(info)

    if not proc_entries:
        return []

    distinct_hosts = {e["host"] for e in proc_entries if e.get("host") and e["host"] != "DEFAULT_HOST"}
    is_multi_host = len(distinct_hosts) > 1
    id_counter = 1000
    all_sorted_nodes: List[ProcessNode] = []

    entries_by_host: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in proc_entries:
        entries_by_host[e["host"]].append(e)

    for host, host_entries in entries_by_host.items():
        host_nodes_by_id: Dict[str, ProcessNode] = {}
        name_to_last_id: Dict[str, str] = {}

        for entry in host_entries:
            p_name = entry["process_name"]
            p_name_lower = p_name.lower()
            cmd = entry["command_line"]
            parent_name = entry["parent_process"]
            parent_name_lower = parent_name.lower() if parent_name else None

            raw_pid = entry["pid"]
            if not raw_pid:
                id_counter += 1
                raw_pid = f"PID-{id_counter}"
            curr_id = f"{host}:{raw_pid}" if is_multi_host else raw_pid

            parent_id: Optional[str] = None
            raw_ppid = entry["ppid"]
            if raw_ppid:
                parent_id = f"{host}:{raw_ppid}" if is_multi_host else raw_ppid
            elif parent_name_lower:
                if parent_name_lower in name_to_last_id:
                    parent_id = name_to_last_id[parent_name_lower]
                else:
                    id_counter += 1
                    synth_id = f"PID-{id_counter}"
                    parent_id = f"{host}:{synth_id}" if is_multi_host else synth_id

            if parent_id and parent_name and parent_id not in host_nodes_by_id:
                host_nodes_by_id[parent_id] = ProcessNode(
                    process_id=parent_id,
                    process_name=parent_name,
                    command_line=entry["parent_command_line"] or parent_name,
                    parent_id=None,
                    is_malicious_origin=False,
                    host_name=host if is_multi_host else None,
                )
                if parent_name_lower:
                    name_to_last_id[parent_name_lower] = parent_id

            if curr_id in host_nodes_by_id:
                existing = host_nodes_by_id[curr_id]
                if len(cmd) > len(existing.command_line):
                    host_nodes_by_id[curr_id] = ProcessNode(
                        process_id=curr_id,
                        process_name=p_name,
                        command_line=cmd,
                        parent_id=existing.parent_id or parent_id,
                        is_malicious_origin=existing.is_malicious_origin,
                        host_name=host if is_multi_host else None,
                    )
            else:
                host_nodes_by_id[curr_id] = ProcessNode(
                    process_id=curr_id,
                    process_name=p_name,
                    command_line=cmd,
                    parent_id=parent_id,
                    is_malicious_origin=False,
                    host_name=host if is_multi_host else None,
                )
                name_to_last_id[p_name_lower] = curr_id

        all_sorted_nodes.extend(topological_sort_tree(list(host_nodes_by_id.values())))

    assign_malicious_origin(all_sorted_nodes)
    return all_sorted_nodes


def extract_decoded_command_maps(
    events: List[ParsedEvent],
) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
    """Build `(pid_to_decoded, cmd_to_decoded, proc_to_decoded)` maps extending shared `src.lib` helper."""
    pid_to_decoded, cmd_to_decoded, proc_to_decoded = lib_extract_decoded_command_maps(events)

    for evt in events:
        decoded_str = extract_decoded_command(evt)
        if not decoded_str:
            raw = evt.raw_attributes or {}
            deob = raw.get("deobfuscation_result")
            if isinstance(deob, dict):
                decoded_str = str(deob.get("deobfuscated_command") or "").strip() or None
            elif isinstance(deob, str):
                decoded_str = deob.strip() or None
        if not decoded_str:
            continue

        raw = evt.raw_attributes or {}
        pid = (
            raw.get("process_id")
            or raw.get("ProcessId")
            or raw.get("pid")
            or raw.get("PID")
            or raw.get("processId")
            or raw.get("ProcessGuid")
        )
        host = (
            evt.host_name
            or raw.get("Computer")
            or raw.get("computer")
            or raw.get("host")
            or raw.get("agent_name")
            or "DEFAULT_HOST"
        )
        if pid is not None:
            pid_str = str(pid)
            pid_to_decoded.setdefault(pid_str, decoded_str)
            pid_to_decoded.setdefault(f"{host}:{pid_str}", decoded_str)
        if evt.command_line:
            cmd_to_decoded.setdefault(evt.command_line, decoded_str)
        if evt.process_name:
            proc_to_decoded.setdefault(evt.process_name.lower(), decoded_str)

    return pid_to_decoded, cmd_to_decoded, proc_to_decoded


__all__ = [
    "OFFICE_APPLICATIONS",
    "BROWSER_AND_VIEWER_APPS",
    "WEB_SERVER_APPS",
    "BENIGN_SYSTEM_PARENTS",
    "LOLBINS",
    "extract_process_info",
    "topological_sort_tree",
    "assign_malicious_origin",
    "build_process_tree",
    "extract_decoded_command_maps",
]
