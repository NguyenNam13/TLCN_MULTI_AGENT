# -*- coding: utf-8 -*-
"""Typography scales, font families, date/time display formats, and DOCX point sizes."""

from typing import Dict

FONT_SANS = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
FONT_MONO = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'
FONT_EMAIL = 'Arial, Helvetica, sans-serif'

FONT_SIZES: Dict[str, str] = {
    "hero_h1": "2.25rem",
    "hero_step_num": "1.35rem",
    "hero_desc": "1.12rem",
    "sidebar_brand": "1.45rem",
    "banner_title": "30px",
    "standby_title": "24px",
    "email_title": "20px",
    "email_h2": "15px",
    "email_body": "13px",
    "email_small": "12px",
    "timing_value": "1.15rem",
    "timing_label": "0.92rem",
    "timing_sub": "0.9rem",
    "card_title": "18px",
    "card_subtitle": "15px",
    "frame_title": "14px",
    "edge_badge": "12px",
    "badge": "13px",
    "caption": "0.92rem",
    "small": "0.96rem",
    "body": "1.08rem",
    "subheading": "1.22rem",
    "heading": "1.45rem",
}

FONT_WEIGHTS: Dict[str, int] = {
    "semibold": 600,
    "bold": 700,
    "extrabold": 800,
}

LINE_HEIGHTS: Dict[str, str] = {
    "tight": "1.2",
    "snug": "1.25",
    "timing": "1.3",
    "email": "1.35",
    "normal": "1.4",
    "relaxed": "1.5",
    "body": "1.55",
    "loose": "1.6",
}

LETTER_SPACINGS: Dict[str, str] = {
    "tight": "-0.3px",
    "badge": "0.04em",
    "label": "0.05em",
    "wide": "0.06em",
    "uppercase": "0.08em",
    "email_caps": "0.8px",
}

# DOCX point sizes matching ReportingAgent.export_docx
DOCX_FONT_SIZES: Dict[str, int] = {
    "title_pt": 18,
    "org_pt": 13,
    "dept_pt": 11,
    "exec_body_pt": 11,
    "subtitle_pt": 10,
}

# Standardized Vietnam ICT display formats
VN_DATETIME_FULL_FORMAT = "%Y-%m-%d %H:%M:%S (ICT / Giờ Việt Nam)"
VN_DATETIME_SHORT_FORMAT = "%H:%M:%S (ICT)"
VN_DATETIME_ARCHIVE_FORMAT = "%Y-%m-%d %H:%M:%S (ICT)"
VN_DATETIME_SELECT_FORMAT = "%Y-%m-%d %H:%M (ICT)"
VN_DATETIME_BANNER_FORMAT = "%H:%M:%S (ICT) • %d/%m/%Y"
VN_DATETIME_EMAIL_SENT_FORMAT = "%H:%M:%S (ICT) %d/%m/%Y"
