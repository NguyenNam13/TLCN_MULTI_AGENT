# -*- coding: utf-8 -*-
"""Color palettes for Dark SOC theme, Banners, CIA Triad, Mermaid DAG, Email HTML, and DOCX."""

from typing import Dict, Tuple

# Dark SOC canvas & surfaces
BG_CANVAS = "#090d16"
BG_SURFACE = "#0f172a"
BG_CARD = "#111422"
BG_ELEVATED = "#1e293b"
BG_PENDING = "rgba(13, 17, 30, 0.7)"
BG_SKIPPED = "rgba(15, 23, 42, 0.35)"
BG_HITL_CARD = "rgba(30, 20, 10, 0.85)"
BG_WHITE_OVERLAY_02 = "rgba(255, 255, 255, 0.02)"
BG_BLACK_OVERLAY_20 = "rgba(0, 0, 0, 0.2)"

# Borders
BORDER_SUBTLE = "#1e293b"
BORDER_DEFAULT = "#334155"
BORDER_MUTED = "#475569"
BORDER_PENDING = "#27354a"

# Typography colors
TEXT_WHITE = "#ffffff"
TEXT_PRIMARY = "#f8fafc"
TEXT_HEADING = "#f1f5f9"
TEXT_LIGHT = "#e2e8f0"
TEXT_BODY = "#cbd5e1"
TEXT_MUTED = "#94a3b8"
TEXT_DIM = "#64748b"
TEXT_SILVER = "#aaaaaa"

# Semantic & Accent colors
SKY_LIGHT = "#38bdf8"
SKY_SOFT = "#7dd3fc"
SKY_PALE = "#bae6fd"
SKY_DARK = "#0284c7"
BLUE_ACCENT = "#3b82f6"
BLUE_BOOTSTRAP = "#0d6efd"
BLUE_ROYAL = "#2563eb"

EMERALD = "#10b981"
EMERALD_LIGHT = "#34d399"
EMERALD_PALE = "#ecfdf5"
EMERALD_DARK = "#059669"
EMERALD_BG = "#064e3b"
GREEN_SUCCESS = "#28a745"
GREEN_EMAIL = "#16a34a"

AMBER = "#f59e0b"
AMBER_LIGHT = "#fbbf24"
AMBER_SOFT = "#fcd34d"
AMBER_PALE = "#fde68a"
AMBER_CREAM = "#fef3c7"
AMBER_WARM = "#fffbeb"
AMBER_DARK = "#78350f"
AMBER_BG = "#451a03"
AMBER_ICON = "#d97706"
AMBER_DEEP = "#b45309"
YELLOW_ACTIVE = "#ffc107"

ORANGE_ACCENT = "#f97316"
ORANGE_PALE = "#ffedd5"
ORANGE_EMAIL = "#ea580c"

RED = "#ef4444"
RED_DARK = "#dc2626"
RED_CRIMSON = "#dc3545"
RED_LIGHT = "#f87171"
RED_PALE = "#fca5a5"
RED_BG = "#2d0607"
ROSE = "#fb7185"
ROSE_SOFT = "#fda4af"
ROSE_PALE = "#fecdd3"

PURPLE = "#a855f7"
PURPLE_LIGHT = "#c084fc"
PURPLE_PALE = "#e9d5ff"
PURPLE_DARK = "#8b5cf6"
PINK = "#ec4899"
INDIGO = "#6366f1"
INDIGO_DARK = "#4f46e5"
TEAL_SKIPPED = "#17a2b8"
GRAY_PENDING = "#6c757d"

# Banner gradients
BANNER_GRADIENTS: Dict[str, str] = {
    "standby": "linear-gradient(135deg, #0f172a 0%, #1e293b 100%)",
    "benign": "linear-gradient(135deg, #064e3b 0%, #0f172a 100%)",
    "attack": "linear-gradient(135deg, #2d0607 0%, #0f172a 100%)",
    "strategy_callout": "linear-gradient(135deg, rgba(14, 165, 233, 0.12) 0%, #0f172a 100%)",
}

# Email & Dispatch status palette
STATUS_COLORS: Dict[str, Dict[str, str]] = {
    "SENT": {"color": EMERALD, "bg": "rgba(16, 185, 129, 0.14)", "border": EMERALD},
    "QUEUED_OUTBOX": {"color": AMBER, "bg": "rgba(245, 158, 11, 0.14)", "border": AMBER},
    "FAILED": {"color": RED, "bg": "rgba(239, 68, 68, 0.14)", "border": RED},
    "SKIPPED_UNCONFIGURED": {"color": TEXT_MUTED, "bg": "rgba(148, 163, 184, 0.14)", "border": TEXT_MUTED},
    "UNVERIFIED": {"color": SKY_LIGHT, "bg": "rgba(56, 189, 248, 0.10)", "border": SKY_LIGHT},
}

# Email HTML light-mode card & severity palette (Gmail compatible)
EMAIL_PALETTE: Dict[str, str] = {
    "outer_bg": "#f1f5f9",
    "card_bg": "#ffffff",
    "header_bg": "#0f172a",
    "section_bg": "#f8fafc",
    "border": "#cbd5e1",
    "row_border": "#e2e8f0",
    "text_dark": "#0f172a",
    "text_body": "#1e293b",
    "text_muted": "#334155",
    "text_dim": "#64748b",
    "mitre_bg": "#eef2ff",
    "mitre_fg": "#3730a3",
    "mitre_border": "#c7d2fe",
    "accent_sla": "#2563eb",
    "accent_mitre": "#4f46e5",
    "accent_ioc": "#0284c7",
    "accent_action": "#059669",
    "accent_compliance": "#b45309",
}

EMAIL_SEVERITY_PALETTE: Dict[str, Tuple[str, str]] = {
    "CRITICAL": ("#dc2626", "#fef2f2"),
    "HIGH": ("#ea580c", "#fff7ed"),
    "MEDIUM": ("#d97706", "#fffbeb"),
    "LOW": ("#2563eb", "#eff6ff"),
    "BENIGN": ("#16a34a", "#f0fdf4"),
    "DEFAULT": ("#475569", "#f8fafc"),
}

# LLM Health badge styles
LLM_HEALTH_PALETTE: Dict[str, Dict[str, str]] = {
    "online": {"color": EMERALD_LIGHT, "bg": "rgba(16, 185, 129, 0.2)", "border": "rgba(52, 211, 153, 0.4)"},
    "unverified": {"color": TEXT_BODY, "bg": "rgba(148, 163, 184, 0.16)", "border": "rgba(148, 163, 184, 0.4)"},
    "degraded": {"color": AMBER_LIGHT, "bg": "rgba(245, 158, 11, 0.18)", "border": "rgba(245, 158, 11, 0.45)"},
    "offline": {"color": RED_LIGHT, "bg": "rgba(239, 68, 68, 0.18)", "border": "rgba(239, 68, 68, 0.45)"},
}

# CIA Triad card colors
CIA_PALETTE: Dict[str, Dict[str, str]] = {
    "confidentiality": {"bg": "rgba(225, 29, 72, 0.1)", "border": "rgba(244, 63, 94, 0.35)", "title": ROSE, "level": ROSE_SOFT, "body": ROSE_PALE},
    "integrity": {"bg": "rgba(217, 119, 6, 0.1)", "border": "rgba(245, 158, 11, 0.35)", "title": AMBER_LIGHT, "level": AMBER_SOFT, "body": AMBER_PALE},
    "availability": {"bg": "rgba(2, 132, 199, 0.1)", "border": "rgba(56, 189, 248, 0.35)", "title": SKY_LIGHT, "level": SKY_SOFT, "body": SKY_PALE},
}

# DAG & Mermaid graph colors
DAG_EDGE_COLORS: Dict[str, str] = {
    "green": EMERALD,
    "purple": PURPLE,
    "pink": PINK,
    "blue": BLUE_ACCENT,
    "orange": AMBER,
    "gray": BORDER_MUTED,
    "pending": BORDER_DEFAULT,
    "join_active": SKY_LIGHT,
    "join_border": SKY_DARK,
}

DAG_NODE_STATUS_COLORS: Dict[str, str] = {
    "COMPLETED": GREEN_SUCCESS,
    "ACTIVE": YELLOW_ACTIVE,
    "HITL_ACTIVE": AMBER,
    "PENDING": GRAY_PENDING,
    "SKIPPED": TEAL_SKIPPED,
}

MERMAID_THEME_VARS: Dict[str, object] = {
    "darkMode": True,
    "background": "#0b0f19",
    "primaryColor": BG_ELEVATED,
    "primaryTextColor": TEXT_PRIMARY,
    "primaryBorderColor": SKY_LIGHT,
    "lineColor": TEXT_DIM,
    "textColor": TEXT_PRIMARY,
    "mainBkg": BG_ELEVATED,
    "nodeBorder": BORDER_DEFAULT,
    "edgeLabelBackground": BG_SURFACE,
    "tertiaryColor": BG_SURFACE,
}

MERMAID_CLASS_DEFS: Dict[str, str] = {
    "completed": "fill:#064e3b,stroke:#10b981,color:#ecfdf5,stroke-width:2px;",
    "active": "fill:#78350f,stroke:#fbbf24,color:#fffbeb,stroke-width:2.5px;",
    "skipped": "fill:#0f172a,stroke:#334155,color:#64748b,stroke-width:1.5px,stroke-dasharray: 4 4;",
    "pending": "fill:#1e293b,stroke:#334155,color:#94a3b8,stroke-width:1.5px;",
    "terminal": "fill:#0f172a,stroke:#38bdf8,color:#f8fafc,stroke-width:2px;",
    "hitlGate": "fill:#451a03,stroke:#f97316,color:#ffedd5,stroke-width:2.5px,font-weight:bold;",
}

ORCHESTRATOR_MERMAID_NODE_STYLES: Dict[str, str] = {
    "cond": "fill:#fef3c7,stroke:#d97706,stroke-width:2px",
    "closed_fp": "fill:#fee2e2,stroke:#ef4444,stroke-width:2px",
    "parallel_investigation": "fill:#ede9fe,stroke:#8b5cf6,stroke-width:2px",
    "hitl": "fill:#e0e7ff,stroke:#6366f1,stroke-width:2px",
    "reporting": "fill:#dcfce7,stroke:#22c55e,stroke-width:2px",
}

# DOCX colors (RGB tuples + hex equivalents)
DOCX_NAVY_RGB: Tuple[int, int, int] = (0, 51, 102)
DOCX_CRIMSON_RGB: Tuple[int, int, int] = (180, 0, 0)
DOCX_COLORS: Dict[str, Tuple[int, int, int]] = {
    "navy_primary": DOCX_NAVY_RGB,
    "crimson_title": DOCX_CRIMSON_RGB,
}
DOCX_HEX_COLORS: Dict[str, str] = {
    "navy_primary": "#003366",
    "crimson_title": "#B40000",
}
