# -*- coding: utf-8 -*-
"""Layout geometry, spacing, border radii, DAG 1410x520 coordinates, and DOCX margins."""

from typing import Dict, Tuple

RADII: Dict[str, str] = {
    "pill": "9999px",
    "pill_sm": "999px",
    "badge": "4px",
    "badge_md": "6px",
    "card_sm": "8px",
    "card": "10px",
    "card_lg": "12px",
    "node": "16px",
    "canvas": "18px",
    "frame": "20px",
}

PADDINGS: Dict[str, str] = {
    "badge": "2px 6px",
    "badge_md": "2px 8px",
    "badge_pill": "4px 12px",
    "role_card": "6px 10px",
    "process_node": "8px 12px",
    "mitre_card": "10px 14px",
    "timing_card": "12px 14px",
    "card": "14px",
    "card_wide": "14px 16px",
    "callout": "14px 18px",
    "card_lg": "16px 18px",
    "hunter_card": "18px 20px",
    "bottom_card": "20px",
    "banner": "20px 24px",
    "empty_archive": "36px 20px",
    "node": "10px 14px",
    "frame": "6px 14px",
}

MARGINS: Dict[str, str] = {
    "section_bottom": "24px",
    "grid_bottom": "20px",
    "timing_banner": "12px 0 18px 0",
    "card_bottom": "12px",
    "item_bottom": "8px",
}

GAPS: Dict[str, str] = {
    "xs": "4px",
    "sm": "6px",
    "md": "8px",
    "base": "10px",
    "node": "11px",
    "grid": "12px",
    "lg": "16px",
    "xl": "20px",
}

# Parallel DAG 1410x520 Canvas Geometry
CANVAS_WIDTH = 1410
CANVAS_HEIGHT = 520
NODE_WIDTH = 295
NODE_HEIGHT = 78
ICON_SIZE = 44
PORT_SIZE = 10
PARALLEL_FRAME_RECT: Tuple[int, int, int, int] = (1055, 10, 330, 222)

NODE_COORDS: Dict[str, Tuple[int, int]] = {
    "start": (25, 50),
    "ingestion": (370, 50),
    "triage": (715, 50),
    "enrichment": (1072, 28),
    "rca": (1072, 140),
    "response": (1072, 280),
    "hitl_approval": (715, 280),
    "reporting": (370, 280),
    "resolved": (25, 280),
    "closed_fp": (715, 165),
}

EDGE_BADGE_COORDS: Dict[str, Tuple[int, int]] = {
    "tp": (1040, 112),
    "join": (1220, 123),
    "fp": (862, 146),
    "approve": (690, 295),
    "feedback": (1050, 415),
}

IFRAME_HEIGHTS: Dict[str, int] = {
    "parallel": 580,
    "parallel_default": 560,
    "archify": 740,
}

# DOCX page margins & divider formatting
DOCX_PAGE_MARGINS_INCHES: Dict[str, int] = {
    "top": 1,
    "bottom": 1,
    "left": 1,
    "right": 1,
}
DOCX_DIVIDER_CHAR = "―"
DOCX_DIVIDER_REPEAT = 45
