# -*- coding: utf-8 -*-
"""Keyframes, neon glow box-shadows, CSS transitions, and 6 SVG arrow marker definitions."""

from typing import Dict

KEYFRAMES_DOT_ANIM = """
    @keyframes dot-anim {
        0% { opacity: 0.4; }
        50% { opacity: 1; }
        100% { opacity: 0.4; }
    }
"""

KEYFRAMES_ACTIVE_GLOW_ANIM = """
    @keyframes active-glow-anim {
        0% {
            box-shadow: 0 0 8px rgba(251, 191, 36, 0.4), 0 0 0 0 rgba(251, 191, 36, 0.3);
            border-color: #fbbf24;
        }
        100% {
            box-shadow: 0 0 24px rgba(251, 191, 36, 0.8), 0 0 12px 2px rgba(251, 191, 36, 0.5);
            border-color: #fde68a;
        }
    }
"""

SHADOWS: Dict[str, str] = {
    "canvas": "0 20px 50px rgba(0, 0, 0, 0.8), 0 0 30px rgba(56, 189, 248, 0.03)",
    "parallel_frame": "0 0 20px rgba(168, 85, 247, 0.05)",
    "completed_glow": "0 0 16px rgba(16, 185, 129, 0.35), 0 6px 18px rgba(0, 0, 0, 0.6)",
    "hitl_glow": "0 0 18px rgba(245, 158, 11, 0.15)",
    "pending": "0 4px 12px rgba(0, 0, 0, 0.4)",
    "banner": "0 10px 25px -5px rgba(0, 0, 0, 0.5)",
    "edge_badge": "0 4px 10px rgba(0,0,0,0.6)",
    "dot_amber": "0 0 6px #fbbf24",
    "dot_orange": "0 0 6px #f59e0b",
}

TRANSITIONS: Dict[str, str] = {
    "node_hover": "all 0.25s cubic-bezier(0.4, 0, 0.2, 1)",
}

SVG_ARROW_MARKER_SPECS: Dict[str, str] = {
    "arrow-green": "#10b981",
    "arrow-purple": "#a855f7",
    "arrow-pink": "#ec4899",
    "arrow-blue": "#3b82f6",
    "arrow-orange": "#f59e0b",
    "arrow-gray": "#475569",
}


def build_svg_arrow_markers() -> str:
    """Return the 6 SVG `<marker>` definitions for the Parallel DAG canvas."""
    lines = ["        <defs>"]
    for marker_id, fill_hex in SVG_ARROW_MARKER_SPECS.items():
        lines.extend(
            [
                (
                    f'            <marker id="{marker_id}" viewBox="0 0 10 10" refX="7" refY="5" '
                    'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                ),
                f'                <path d="M 0 1 L 8 5 L 0 9 z" fill="{fill_hex}" />',
                "            </marker>",
            ]
        )
    lines.append("        </defs>")
    return "\n".join(lines)


SVG_ARROW_MARKERS = build_svg_arrow_markers()
