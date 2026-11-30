# -*- coding: utf-8 -*-
"""Presentation layout contracts: page config, navigation, tabs, column ratios, and Dark SOC CSS."""

from typing import Any, Dict, List, Tuple

from design.tokens import colors, spacing, typography

PAGE_CONFIG: Dict[str, str] = {
    "page_title": "SOC Multi-Agent PI Console",
    "layout": "wide",
    "initial_sidebar_state": "expanded",
}

NAV_ITEMS: List[str] = [
    "00. Cảnh báo tổng (PI)",
    "01. Agent Ingestion",
    "02. Agent Triage",
    "03. Agent Threat Intel",
    "04. Agent RCA",
    "05. Agent Response",
    "06. Agent Reporting",
]

NAV_LEGACY_ALIASES: Dict[str, str] = {
    "🏠 Trang chủ": "00. Cảnh báo tổng (PI)",
    "📈 Đánh giá sự cố": "04. Agent RCA",
    "🛡️ Bằng chứng & Log Wazuh SIEM": "01. Agent Ingestion",
    "💼 Quy trình IR": "05. Agent Response",
    "🛡️ IOC & SIEM": "03. Agent Threat Intel",
    "💬 Trợ lý SOC": "00. Cảnh báo tổng (PI)",
    "🕒 Lịch sử & Báo cáo": "06. Agent Reporting",
    "🕒 Lịch sử": "06. Agent Reporting",
}

ARCHIVE_NAV_ALIASES: Tuple[str, ...] = ("06. Agent Reporting",)

VIEW_TAB_SPECS: Dict[str, List[str]] = {
    "pi_trace": [
        "Truy vết tổng quan",
        "Bằng chứng tổng hợp",
        "Trợ lý AI",
    ],
    "assessment": [
        "1. Phả hệ Tiến trình & MITRE",
        "2. Phân tích 5-Whys & Nhân quả",
        "3. Biểu đồ Xương cá Ishikawa",
        "4. Đánh giá CIA & Pháp lý (NĐ 13)",
        "5. Cổng Kiểm định An toàn (Integrity Gate)",
    ],
    "process_tree": [
        "Cây Tiến trình (Process Lineage)",
        "Dòng Thời gian (Attack Timeline)",
    ],
    "ir_workflow": [
        "Đồ thị StateGraph DAG",
        "Phê duyệt Chuyên viên (HITL)",
    ],
    "ioc_siem": [
        "1. Bảng Chỉ Số Xâm Phạm (IoC Table)",
        "2. Ma Trận Kỹ Thuật MITRE ATT&CK",
        "3. Tra Cứu Tình Báo Trực Tiếp (Live CTI Hunter)",
    ],
    "reports_archive": [
        "Báo cáo Sự cố Hiện tại",
        "Kho Lưu trữ Sự cố",
    ],
}

# Column ratios and fixed column counts matching legacy st.columns() invocations
LAYOUT_RATIOS: Dict[str, Any] = {
    "hero": [1.6, 1.1],
    "hero_buttons": [1.2, 1.1, 1.1],
    "home_hitl_alert": [2.5, 1.2],
    "home_bottom": [1.5, 1, 1],
    "mitre": [1, 1.2],
    "rca_split": [1, 1],
    "ishikawa_2": 2,
    "cia_3": 3,
    "cti_kpi_4": 4,
    "cti_lookup": [1.2, 2, 1],
    "copilot_split": [1.7, 1.0],
    "copilot_chips_2": 2,
    "hitl_batch": [1, 1, 1.5],
    "hitl_edit": [2, 1],
    "hitl_actions": [1, 1, 1],
    "hitl_rollback": [1, 2],
    "hitl_execute": [1, 1.4],
    "sidebar_exec_2": 2,
    "publish_report": [1.5, 2.5],
    "empty_archive_2": [1, 1],
    "archive_kpi_3": 3,
    "archive_meta_4": 4,
    "email_dispatch": [1.4, 1],
    "smtp_form": [2, 1],
    "archive_actions": [1.5, 1],
    "kpi_6": 6,
    "timing_4": 4,
    "telemetry_4": 4,
    "export_3": 3,
}

# Display-only scenario metadata (file_names live in src/lib/scenario_loader.py)
SCENARIO_DISPLAY_META: Dict[str, Dict[str, str]] = {
    "live_wazuh": {
        "title": "Live Wazuh OVA (Nhận cảnh báo tự động qua Webhook)",
        "description": "Nhận luồng cảnh báo tự động thời gian thực từ máy chủ Wazuh OVA qua Webhook.",
        "expected_severity": "LIVE / DYNAMIC",
    },
    "malware": {
        "title": "Malware Infection (Lây nhiễm Trojan/Emotet & Reverse Shell)",
        "description": "Kịch bản phát hiện PowerShell tải payload mã độc từ IP lạ, kết nối C2 và tạo tiến trình bất thường.",
        "expected_severity": "MEDIUM / HIGH",
    },
    "phishing": {
        "title": "Credential Theft / Phishing (Đánh cắp tài khoản & Password Spraying)",
        "description": "Kịch bản tấn công Password Spraying liên tiếp vào tài khoản Domain, kích hoạt brute force rule.",
        "expected_severity": "HIGH",
    },
    "network_scan": {
        "title": "Network Scanning (Dò quét cổng & Do thám lỗ hổng)",
        "description": "Kịch bản tấn công quét mạng diện rộng qua Zeek/Wazuh nhắm vào nhiều cổng dịch vụ.",
        "expected_severity": "MEDIUM",
    },
    "benign": {
        "title": "Benign / False Positive (Hoạt động Quản trị Bình thường)",
        "description": "Kịch bản hoạt động bảo trì hệ thống hợp lệ, thử nghiệm tính năng rẽ nhánh False Positive.",
        "expected_severity": "LOW / FALSE_POSITIVE",
    },
}

SOAR_MODE_LABELS: Dict[str, str] = {
    "auto_soar": "Tự động phân tích & đề xuất phản ứng (Advisory Pipeline)",
}

SOURCE_MODE_LABELS: Dict[str, str] = {
    "live_wazuh": "1. Trực tiếp từ Wazuh OVA (Live Webhook)",
    "sample_datasets": "2. Kịch bản kiểm nghiệm mẫu (Offline)",
    "custom": "3. Tải lên file JSON cảnh báo tùy chỉnh",
}

SAMPLE_SCENARIO_LABELS: Dict[str, str] = {
    "malware": "1. Lây nhiễm Mã độc (Malware & C2 Reverse Shell)",
    "phishing": "2. Đánh cắp Danh tính (Credential Theft & Password Spraying)",
    "network_scan": "3. Quét Mạng Do Thám (Network Scanning & Discovery)",
    "benign": "4. Hoạt động Quản trị Bình thường (Benign / False Positive)",
}

IR_DIAGRAM_MODE_OPTIONS: List[str] = [
    "Tiến trình Thực thi Thời gian thực (Song song các Agent)",
    "Sơ đồ Logic Luồng Hoạt động (Workflow Engine)",
]

CTI_INDICATOR_TYPE_OPTIONS: List[str] = [
    "Tự động nhận diện (Auto-Detect)",
    "IP Address",
    "File Hash (SHA256/MD5)",
    "Domain / URL",
]

GATEWAY_MODE_OPTIONS: List[str] = [
    "gemini",
    "openai_compatible",
    "auto",
    "omnirouter",
    "openrouter",
    "ollama",
    "deterministic",
]

GLOBAL_DASHBOARD_CSS: str = f"""
:root {{
    --soc-bg-canvas: {colors.BG_CANVAS};
    --soc-bg-surface: {colors.BG_SURFACE};
    --soc-bg-card: {colors.BG_CARD};
    --soc-bg-elevated: {colors.BG_ELEVATED};
    --soc-border-subtle: {colors.BORDER_SUBTLE};
    --soc-border-default: {colors.BORDER_DEFAULT};
    --soc-text-primary: {colors.TEXT_PRIMARY};
    --soc-text-heading: {colors.TEXT_HEADING};
    --soc-text-body: {colors.TEXT_BODY};
    --soc-text-muted: {colors.TEXT_MUTED};
    --soc-accent-sky: {colors.SKY_LIGHT};
    --soc-accent-emerald: {colors.EMERALD};
    --soc-accent-amber: {colors.AMBER};
    --soc-accent-red: {colors.RED};
}}

.soc-font-sans {{
    font-family: {typography.FONT_SANS};
}}

.soc-font-mono {{
    font-family: {typography.FONT_MONO};
}}

.soc-card {{
    background: {colors.BG_SURFACE};
    border: 1px solid {colors.BORDER_DEFAULT};
    border-radius: {spacing.RADII['card']};
    padding: {spacing.PADDINGS['card_lg']};
    color: {colors.TEXT_PRIMARY};
}}

.soc-card-lg {{
    background: {colors.BG_SURFACE};
    border: 1px solid {colors.BORDER_DEFAULT};
    border-radius: {spacing.RADII['card_lg']};
    padding: {spacing.PADDINGS['bottom_card']};
    color: {colors.TEXT_PRIMARY};
}}

.soc-timing-grid {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: {spacing.GAPS['grid']};
    margin: {spacing.MARGINS['timing_banner']};
}}

.soc-workflow-grid {{
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: {spacing.GAPS['grid']};
    margin-bottom: {spacing.MARGINS['grid_bottom']};
}}

.soc-badge-pill {{
    font-size: {typography.FONT_SIZES['caption']};
    font-weight: {typography.FONT_WEIGHTS['bold']};
    padding: {spacing.PADDINGS['badge_md']};
    border-radius: {spacing.RADII['pill_sm']};
    display: inline-block;
}}

/* Global high-readability, icon-free, large-font Dark SOC overrides */
html, body, .stApp {{
    font-family: {typography.FONT_SANS};
    font-size: 17px;
    color: {colors.TEXT_PRIMARY};
}}

.stApp p, .stApp li, .stApp label, .stApp [data-testid="stMarkdownContainer"] {{
    font-size: {typography.FONT_SIZES['body']};
    line-height: 1.55;
}}

.stApp h1 {{
    font-size: 2.15rem !important;
    font-weight: 800 !important;
    color: {colors.TEXT_PRIMARY} !important;
    letter-spacing: -0.02em;
}}

.stApp h2 {{
    font-size: 1.7rem !important;
    font-weight: 800 !important;
    color: {colors.TEXT_HEADING} !important;
}}

.stApp h3 {{
    font-size: 1.38rem !important;
    font-weight: 700 !important;
    color: {colors.TEXT_HEADING} !important;
}}

.stApp h4, .stApp h5 {{
    font-size: 1.18rem !important;
    font-weight: 700 !important;
    color: {colors.TEXT_HEADING} !important;
}}

[data-testid="stSidebar"] [data-testid="stRadio"] label p {{
    font-size: 1.06rem !important;
    font-weight: 600 !important;
    padding: 4px 0 !important;
}}

.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {{
    font-size: 1.02rem !important;
    font-weight: 700 !important;
    padding: 0.62rem 1.05rem !important;
    border-radius: 8px !important;
}}

.stTabs [data-baseweb="tab"] {{
    font-size: 1.08rem !important;
    font-weight: 700 !important;
    padding: 10px 18px !important;
}}

[data-testid="stDataFrame"], [data-testid="stTable"] {{
    font-size: 1.02rem !important;
}}

[data-testid="stMetricValue"] {{
    font-size: 1.55rem !important;
    font-weight: 800 !important;
}}

[data-testid="stMetricLabel"] p {{
    font-size: 0.98rem !important;
    font-weight: 700 !important;
}}

.pi-alert-card {{
    background: {colors.BG_SURFACE};
    border: 1px solid {colors.BORDER_DEFAULT};
    border-radius: 10px;
    padding: 16px 20px;
    margin-bottom: 10px;
}}

.pi-sync-bar {{
    background: {colors.BG_ELEVATED};
    border: 1px solid {colors.BORDER_DEFAULT};
    border-left: 5px solid {colors.SKY_LIGHT};
    border-radius: 10px;
    padding: 14px 18px;
    margin-bottom: 18px;
}}

[data-testid="stMainBlockContainer"],
.stMainBlockContainer,
.main .block-container,
.block-container {{
    max-width: 100% !important;
    width: 100% !important;
    padding-left: 2rem !important;
    padding-right: 2rem !important;
}}
"""

GLOBAL_DASHBOARD_STYLE_HTML: str = (
    f"<style>{GLOBAL_DASHBOARD_CSS}</style>" if GLOBAL_DASHBOARD_CSS else ""
)
