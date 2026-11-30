"""Mermaid flowchart rendering for the LangGraph SOC orchestrator."""

from __future__ import annotations

import json

from design.tokens.colors import (
    MERMAID_THEME_VARS,
    ORCHESTRATOR_MERMAID_NODE_STYLES,
)


def get_mermaid_theme_init_header() -> str:
    """Return the optional Mermaid dark theme %%init%% directive JSON header."""
    payload = json.dumps({"theme": "base", "themeVariables": MERMAID_THEME_VARS}, ensure_ascii=False)
    return f"%%{{init: {payload}}}%%"


def render_mermaid_flowchart(
    enable_parallel_investigation: bool = False,
    include_theme_init: bool = False,
) -> str:
    """Render the SOC LangGraph orchestration DAG in Mermaid flowchart TD syntax."""
    lines: list[str] = []
    if include_theme_init:
        lines.append(get_mermaid_theme_init_header())

    lines.extend(
        [
            "flowchart TD",
            '    ingest["1. Log Ingestion\\n(Wazuh / Normalizer)"] --> triage["2. Triage Agent\\n(Multi-Model / Tiered Fast-Path)"]',
            '    triage --> cond{"is_incident?"}',
            '    cond -- "False Positive (Skip)" --> closed_fp(["CLOSED_FALSE_POSITIVE\\n(Bỏ qua điều tra sâu)"])',
        ]
    )

    if enable_parallel_investigation:
        lines.extend(
            [
                '    cond -- "True (Parallel Investigation)" --> parallel_investigation["3. Parallel Investigation\\n(Threat Intel + RCA concurrent)"]',
                '    parallel_investigation --> response["4. Response Agent\\n(NIST Playbook / RAG)"]',
            ]
        )
    else:
        lines.extend(
            [
                '    cond -- "True (Sequential)" --> threat_intel["3a. Threat Intel Agent\\n(IoC / MITRE / CTI)"]',
                '    threat_intel --> rca["3b. RCA Agent\\n(Process Tree / Timeline)"]',
                '    rca --> response["4. Response Agent\\n(NIST Playbook / RAG)"]',
            ]
        )

    lines.extend(
        [
            '    response --> hitl{{"5. HITL Gate\\n(RBAC + Whitelist Guard)"}}',
            '    hitl --> reporting["6. Reporting Agent\\n(Metrics / Evidence / DOCX / Email)"]',
            '    reporting --> done(["END"])',
            "",
            f"    style cond {ORCHESTRATOR_MERMAID_NODE_STYLES['cond']}",
            f"    style closed_fp {ORCHESTRATOR_MERMAID_NODE_STYLES['closed_fp']}",
        ]
    )

    if enable_parallel_investigation:
        lines.append(
            f"    style parallel_investigation {ORCHESTRATOR_MERMAID_NODE_STYLES['parallel_investigation']}"
        )

    lines.extend(
        [
            f"    style hitl {ORCHESTRATOR_MERMAID_NODE_STYLES['hitl']}",
            f"    style reporting {ORCHESTRATOR_MERMAID_NODE_STYLES['reporting']}",
        ]
    )
    return "\n".join(lines)
