# Skill: Process Lineage Graph Reconstruction

## Objective
Reconstruct a deterministic parent-child execution tree (`ProcessNode` / `HighFidelityProcessNode`) from `IncidentState.parsed_events` and pinpoint **Patient Zero** (`is_malicious_origin=True`).

## Procedure
1. **Normalize Process Identifiers**:
   - Extract `process_name`, `process_path`, `command_line`, `parent_process`, `parent_command_line`, `process_id`/`pid`, and `parent_pid`/`ppid` from each `ParsedEvent`.
   - Normalize executable basenames to lowercase (e.g., `winword.exe`, `powershell.exe`, `w3wp.exe`).
2. **Link Parent-Child Edges**:
   - Connect child nodes to parent nodes using PID/PPID relationships when available, falling back to `parent_process` name matching within the same `host_name` and chronological window.
   - Preserve deobfuscated command lines (`raw_attributes["decoded_command"]`) and network endpoints on child nodes.
3. **Identify Patient Zero**:
   - Flag the earliest suspicious root or anomalous boundary transition (e.g., benign Office/Web/Browser parent spawning a shell or LOLBin, or standalone unparented suspicious binary).
   - Never hallucinate PIDs or command lines absent from telemetry.
