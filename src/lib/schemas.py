# -*- coding: utf-8 -*-
"""
src/lib/schemas.py
Pydantic v2 schemas, Enums, and HITL decision types for the multi-agent SOC pipeline.
"""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentStatus(str, Enum):
    NEW = "NEW"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    CONTAINED = "CONTAINED"
    CLOSED_FALSE_POSITIVE = "CLOSED_FALSE_POSITIVE"
    RESOLVED = "RESOLVED"


class ActionType(str, Enum):
    ISOLATE_HOST = "ISOLATE_HOST"
    BLOCK_IP = "BLOCK_IP"
    KILL_PROCESS = "KILL_PROCESS"
    REVOKE_USER = "REVOKE_USER"
    RESET_PASSWORD = "RESET_PASSWORD"
    PATCH_SYSTEM = "PATCH_SYSTEM"
    WAZUH_ACTIVE_RESPONSE = "WAZUH_ACTIVE_RESPONSE"


class IncidentPhase(str, Enum):
    """Incident response phases aligned with NIST SP 800-61."""

    CONTAINMENT = "CONTAINMENT"
    ERADICATION = "ERADICATION"
    RECOVERY = "RECOVERY"
    POST_INCIDENT = "POST_INCIDENT"


class AttackCategory(str, Enum):
    MALWARE = "MALWARE"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    RECONNAISSANCE = "RECONNAISSANCE"
    WEB_ATTACK = "WEB_ATTACK"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    BENIGN = "BENIGN"
    UNKNOWN = "UNKNOWN"


class RollbackReason(str, Enum):
    """Reason categories for reverting a response action."""

    FALSE_POSITIVE = "FALSE_POSITIVE"
    SERVICE_DISRUPTION = "SERVICE_DISRUPTION"
    RECOVERY_COMPLETE = "RECOVERY_COMPLETE"


class DecisionType(str, Enum):
    """Analyst decision choices in HITL approval."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    MODIFY = "MODIFY"


# =====================================================================
# 0. WAZUH SIEM INTEGRATION SCHEMAS
# =====================================================================
class WazuhMitreInfo(BaseModel):
    """MITRE ATT&CK metadata extracted from a Wazuh rule."""

    id: List[str] = Field(default_factory=list, description="Danh sách mã kỹ thuật (Txxxx)")
    tactic: List[str] = Field(default_factory=list, description="Danh sách chiến thuật")
    technique: List[str] = Field(default_factory=list, description="Danh sách tên kỹ thuật")


class WazuhRuleInfo(BaseModel):
    """Wazuh detection rule metadata."""

    id: str = Field(..., description="ID của luật phát hiện Wazuh")
    level: int = Field(..., ge=0, le=15, description="Mức độ nghiêm trọng của Rule (0-15)")
    description: str = Field(..., description="Mô tả luật")
    groups: List[str] = Field(default_factory=list, description="Nhóm phân loại luật (windows, sysmon, web, etc.)")
    mitre: Optional[WazuhMitreInfo] = None


class WazuhAgentInfo(BaseModel):
    """Wazuh endpoint agent metadata."""

    id: str = Field(..., description="ID Agent trong Wazuh")
    name: str = Field(..., description="Tên định danh máy trạm")
    ip: Optional[str] = Field(None, description="Địa chỉ IP của Agent")


class WazuhAlert(BaseModel):
    """Normalized Wazuh SIEM alert payload."""

    id: str = Field(..., description="Mã định danh duy nhất của cảnh báo Wazuh")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    rule: WazuhRuleInfo = Field(..., description="Thông tin luật bị kích hoạt")
    agent: WazuhAgentInfo = Field(..., description="Thông tin Agent nguồn")
    full_log: Optional[str] = Field(None, description="Dòng log thô ban đầu")
    data: Dict[str, Any] = Field(default_factory=dict, description="Dữ liệu chi tiết đã giải mã (Win/Sysmon/Zeek)")
    syscheck: Optional[Dict[str, Any]] = Field(default=None, description="Dữ liệu FIM syscheck từ Wazuh")


# =====================================================================
# 1. DATA INGESTION SCHEMAS
# =====================================================================
class RawLogInput(BaseModel):
    """Raw log input wrapper prior to parsing."""

    log_source: str = Field(..., description="Nguồn log: Sysmon, Zeek, EVTX, Firewall, EDR")
    raw_payload: str = Field(..., description="Dữ liệu thô (chuỗi JSON, XML, Syslog line)")
    collected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Thời điểm tiếp nhận log",
    )


class ParsedEvent(BaseModel):
    """Normalized security event extracted from raw telemetry."""

    event_id: str = Field(..., description="ID sự kiện (ví dụ: Sysmon 1, EVTX 4624)")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Thời gian xảy ra sự kiện",
    )
    source_type: str = Field(..., description="Loại log: Sysmon, Zeek, WindowsSecurity")
    host_name: Optional[str] = Field(None, description="Tên máy trạm / máy chủ ghi nhận")
    user_name: Optional[str] = Field(None, description="Tài khoản người dùng liên quan")
    process_name: Optional[str] = Field(None, description="Tên tiến trình (ví dụ: powershell.exe)")
    process_path: Optional[str] = Field(None, description="Đường dẫn file thực thi")
    command_line: Optional[str] = Field(None, description="Toàn bộ câu lệnh thực thi kèm tham số")
    parent_process: Optional[str] = Field(None, description="Tiến trình cha (Parent Process)")
    parent_command_line: Optional[str] = Field(None, description="Câu lệnh tiến trình cha")
    source_ip: Optional[str] = Field(None, description="Địa chỉ IP nguồn")
    source_port: Optional[int] = Field(None, description="Cổng nguồn")
    dest_ip: Optional[str] = Field(None, description="Địa chỉ IP đích")
    dest_port: Optional[int] = Field(None, description="Cổng đích")
    file_hash: Optional[str] = Field(None, description="Hash tệp tin (MD5, SHA256)")
    raw_attributes: Dict[str, Any] = Field(default_factory=dict, description="Các thuộc tính mở rộng khác")


# =====================================================================
# 2. DETECTION & TRIAGE SCHEMAS
# =====================================================================
class TriageOutput(BaseModel):
    """Preliminary classification and risk score from Triage Agent."""

    is_incident: bool = Field(..., description="True nếu là sự cố an ninh thực sự, False nếu là False Positive")
    confidence_score: float = Field(..., ge=0.0, le=1.0, description="Độ tin cậy của nhận định (0.0 đến 1.0)")
    severity: SeverityLevel = Field(..., description="Mức độ nghiêm trọng sơ bộ")
    summary: str = Field(..., description="Tóm tắt nhận định ban đầu và lý do phân loại")
    rule_or_model: str = Field("LLM-Triage-Engine", description="Tên quy tắc hoặc mô hình đưa ra phán đoán")
    attack_category: Optional[AttackCategory] = Field(default=None, description="Phân loại nhóm tấn công chính")
    attack_type: Optional[str] = Field(default=None, description="Định danh cụ thể loại tấn công")
    primary_mitre_tactics: List[str] = Field(default_factory=list, description="Danh sách chiến thuật MITRE chính")


class TriageCoTSteps(BaseModel):
    """Four-step Chain-of-Thought reasoning structure for Triage Agent."""

    observation: str = Field(..., description="Bước 1: Quan sát các hành vi đáng ngờ có trong bằng chứng")
    contextualization: str = Field(..., description="Bước 2: Phân tích bối cảnh (công cụ hợp lệ hay bất thường)")
    risk_scoring: str = Field(..., description="Bước 3: Lý giải điểm rủi ro và mức độ nghiêm trọng")
    conclusion: str = Field(..., description="Bước 4: Kết luận True Positive / False Positive")


class TriageLLMResult(BaseModel):
    """Structured LLM triage result combining Chain-of-Thought and attack taxonomy."""

    is_incident: bool = Field(..., description="True nếu là sự cố thực sự")
    confidence_score: float = Field(..., ge=0.0, le=1.0, description="Độ tin cậy (0.0 - 1.0)")
    severity: SeverityLevel = Field(..., description="Mức độ nghiêm trọng")
    score: float = Field(..., ge=0.0, le=100.0, description="Điểm rủi ro 0-100")
    attack_category: AttackCategory = Field(..., description="Nhóm tấn công chính")
    attack_type: str = Field(..., description="Định danh cụ thể loại tấn công")
    primary_mitre_tactics: List[str] = Field(default_factory=list, description="Chiến thuật MITRE chính")
    cot_steps: TriageCoTSteps = Field(..., description="Các bước suy luận CoT")
    rationale: str = Field(..., description="Giải thích ngắn gọn căn cứ phân loại")


# =====================================================================
# 3. THREAT INTELLIGENCE (CTI) SCHEMAS
# =====================================================================
class MultiDimensionalCTIScore(BaseModel):
    """Composite multi-feed threat intelligence reputation breakdown."""

    abuseipdb_score: Optional[int] = Field(None, ge=0, le=100, description="Tỷ lệ phần trăm độc hại AbuseIPDB (0-100%)")
    virustotal_ratio: Optional[str] = Field(None, description="Tỉ lệ phát hiện VirusTotal (ví dụ: '45/72')")
    virustotal_score: Optional[float] = Field(None, ge=0.0, le=1.0, description="Điểm chuẩn hóa VirusTotal (0.0 - 1.0)")
    otx_pulses: Optional[int] = Field(None, ge=0, description="Số lượng AlienVault OTX Pulses liên quan")
    threat_actor_tags: List[str] = Field(default_factory=list, description="Thẻ định danh nhóm APT / Threat Actor")
    composite_score: float = Field(0.0, ge=0.0, le=100.0, description="Điểm rủi ro tổng hợp đa chiều CTI (0.0 - 100.0)")


class IoCItem(BaseModel):
    """Extended Indicator of Compromise item with multi-feed CTI context."""

    ioc_type: str = Field(..., description="Loại IoC: IP, DOMAIN, MD5, SHA256, URL")
    value: str = Field(..., description="Giá trị chỉ số")
    reputation_score: Optional[int] = Field(None, ge=0, le=100, description="Điểm đánh giá độc hại (0-100)")
    is_malicious: bool = Field(False, description="Đã xác nhận độc hại từ CTI feeds hay chưa")
    threat_actor: Optional[str] = Field(None, description="Nhóm tấn công liên quan nếu có")
    details: Dict[str, Any] = Field(default_factory=dict, description="Dữ liệu chi tiết từ VirusTotal, AbuseIPDB...")
    cti_score: Optional[MultiDimensionalCTIScore] = Field(None, description="Điểm CTI đa chiều chi tiết")
    first_seen: Optional[datetime] = Field(None, description="Thời điểm phát hiện đầu tiên")
    last_seen: Optional[datetime] = Field(None, description="Thời điểm phát hiện gần nhất")
    mitre_tactics: List[str] = Field(default_factory=list, description="Chiến thuật MITRE liên quan")
    is_public: Optional[bool] = Field(None, description="IP công khai (True) hay IP nội bộ (False)")
    context_source: Optional[str] = Field(
        None,
        description="Nguồn trích xuất: CommandLine, Network, FileHash, Deobfuscator",
    )


EnhancedIoCItem = IoCItem


class ThreatIntelEnrichment(BaseModel):
    """Aggregated threat intelligence and RAG MITRE context."""

    extracted_iocs: List[IoCItem] = Field(default_factory=list, description="Danh sách IoC bóc tách được")
    indicators: Optional[List[IoCItem]] = Field(default=None, description="Danh sách IoC tương thích mở rộng")
    related_threat_actors: List[str] = Field(default_factory=list, description="Các nhóm tấn công (APTs)")
    mitre_techniques: List[str] = Field(default_factory=list, description="Các mã kỹ thuật MITRE ATT&CK (ví dụ: T1059.001)")
    enrichment_summary: str = Field(default="", description="Tóm tắt kết quả tra cứu và làm giàu thông tin")
    rag_mitre_context: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Ngữ cảnh kỹ thuật MITRE ATT&CK bổ sung từ RAG Knowledge Base",
    )

    def model_post_init(self, __context: Any) -> None:
        # Preserve bidirectional compatibility between indicators and extracted_iocs.
        if self.indicators and not self.extracted_iocs:
            self.extracted_iocs = self.indicators
        elif self.extracted_iocs and not self.indicators:
            self.indicators = self.extracted_iocs


class ThreatIntelLLMAnalysis(BaseModel):
    """Structured LLM CTI synthesis and MITRE technique mapping."""

    mitre_techniques: List[str] = Field(
        default_factory=list,
        description="Danh sách mã kỹ thuật MITRE ATT&CK hợp lệ (định dạng Txxxx hoặc Txxxx.xxx)",
    )
    mitre_rationale: str = Field(
        default="",
        description="Lý giải ngắn gọn cơ sở ánh xạ các mã kỹ thuật MITRE ATT&CK từ bằng chứng và RAG",
    )
    threat_assessment_summary: str = Field(
        default="",
        description="Tóm tắt đánh giá tình báo mối đe dọa ngắn gọn, bám sát bằng chứng đã cung cấp",
    )
    evidence_citations: List[str] = Field(
        default_factory=list,
        description="Danh sách trích dẫn bằng chứng cụ thể từ sự kiện và ngữ cảnh RAG",
    )


# =====================================================================
# 4. ROOT CAUSE ANALYSIS (RCA) SCHEMAS
# =====================================================================
class ProcessNode(BaseModel):
    """Node inside a reconstructed process lineage tree."""

    process_id: str = Field(..., description="PID hoặc định danh duy nhất của tiến trình")
    process_name: str = Field(..., description="Tên tiến trình")
    command_line: str = Field(..., description="Dòng lệnh thực thi")
    parent_id: Optional[str] = Field(None, description="PID của tiến trình cha")
    is_malicious_origin: bool = Field(False, description="Có phải điểm bắt đầu của mã độc/tấn công không")
    host_name: Optional[str] = Field(default=None, description="Tên máy chủ thực thi tiến trình")


class HighFidelityProcessNode(ProcessNode):
    """Millisecond-precision process node enriched with hashes and network links."""

    timestamp_ms: Optional[int] = Field(None, description="Dấu thời gian theo mili-giây (Unix Epoch ms)")
    iso_timestamp: Optional[str] = Field(None, description="Thời gian định dạng ISO 8601 chuẩn xác")
    user: Optional[str] = Field(None, description="Tài khoản người dùng thực thi (User/SID)")
    integrity_level: Optional[str] = Field(None, description="Mức độ toàn vẹn (System, High, Medium, Low)")
    file_hashes: Dict[str, str] = Field(default_factory=dict, description="Bảng hash file (MD5, SHA1, SHA256, IMPHASH)")
    parent_process_name: Optional[str] = Field(None, description="Tên tiến trình cha")
    child_process_ids: List[str] = Field(default_factory=list, description="Danh sách PID tiến trình con")
    network_connections: List[Dict[str, Any]] = Field(default_factory=list, description="Các kết nối mạng được khởi tạo")
    deobfuscated_command: Optional[str] = Field(None, description="Câu lệnh đã qua giải mã deobfuscation")
    mitre_techniques: List[str] = Field(default_factory=list, description="Mã kỹ thuật MITRE ATT&CK phát hiện được")
    risk_score: Optional[float] = Field(None, ge=0.0, le=100.0, description="Điểm rủi ro của tiến trình (0-100)")


class RootCauseAnalysis(BaseModel):
    """Root cause reconstruction and attack chain summary."""

    initial_access_vector: str = Field(..., description="Phương thức xâm nhập ban đầu (Phishing, Exploit, v.v.)")
    attack_timeline: List[str] = Field(default_factory=list, description="Dòng thời gian các bước tấn công")
    process_tree: List[ProcessNode] = Field(default_factory=list, description="Cây tiến trình tái hiện")
    high_fidelity_tree: List[HighFidelityProcessNode] = Field(
        default_factory=list,
        description="Cây tiến trình chi tiết millisecond",
    )
    mitre_tactics: List[str] = Field(default_factory=list, description="Các chiến thuật ATT&CK đã phát hiện")
    root_cause_summary: str = Field(..., description="Báo cáo phân tích nguyên nhân gốc rễ chi tiết")
    confirmed_attack_type: Optional[str] = Field(default=None, description="Định danh loại tấn công đã xác nhận qua RCA")
    attack_scope: Optional[str] = Field(default=None, description="Phạm vi ảnh hưởng của tấn công")


class RCALLMAnalysis(BaseModel):
    """Structured LLM cognitive synthesis for RCA Agent."""

    defense_evasion_techniques: List[str] = Field(default_factory=list)
    child_process_purposes: List[str] = Field(default_factory=list)
    attacker_objective: str = Field(..., description="Mục tiêu / động cơ của kẻ tấn công")
    refined_initial_access_vector: Optional[str] = None
    refined_attack_type: Optional[str] = None
    mitre_tactics_inferred: List[str] = Field(default_factory=list)
    analyst_feedback_addressed: Optional[str] = None
    cognitive_narrative: str = Field(..., description="Diễn giải nhận thức bám sát bằng chứng")
    evidence_citations: List[str] = Field(default_factory=list)


# =====================================================================
# 5. RESPONSE RECOMMENDATION SCHEMAS
# =====================================================================
class ActionScriptBundle(BaseModel):
    """Executable containment/remediation script bundle per NIST SP 800-61 phase."""

    bundle_id: str = Field(
        default_factory=lambda: f"BUNDLE-{uuid.uuid4().hex[:8].upper()}",
        description="Mã gói kịch bản",
    )
    action_id: str = Field(..., description="ID hành động tương ứng")
    phase: IncidentPhase = Field(..., description="Giai đoạn ứng phó sự cố (CONTAINMENT, ERADICATION, RECOVERY...)")
    target: str = Field(..., description="Mục tiêu thực thi (IP, Hostname, Process PID...)")
    powershell_script: Optional[str] = Field(None, description="Kịch bản PowerShell remediate trên Windows")
    bash_script: Optional[str] = Field(None, description="Kịch bản Bash iptables/kill trên Linux")
    wazuh_active_response: Optional[Dict[str, Any]] = Field(None, description="Lệnh Wazuh Active Response API/Agent")
    rollback_script: Optional[str] = Field(None, description="Kịch bản hoàn tác (Rollback)")
    instructions: str = Field("", description="Hướng dẫn vận hành cho SOC Analyst")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Thời điểm khởi tạo bundle",
    )
    is_critical_process: bool = Field(default=False, description="Cờ cảnh báo tiến trình hệ thống trọng yếu")
    warning_message: Optional[str] = Field(default=None, description="Thông điệp cảnh báo an toàn hệ thống")
    evidence_snapshot_included: bool = Field(
        default=False,
        description="Cờ đánh dấu kịch bản đã tích hợp Pre-response Snapshot bảo toàn chứng cứ",
    )


class RecommendedAction(BaseModel):
    """Recommended containment or remediation action."""

    action_id: Optional[str] = Field(
        default_factory=lambda: f"ACT-{uuid.uuid4().hex[:8].upper()}",
        description="Định danh duy nhất của hành động",
    )
    action_type: ActionType = Field(..., description="Loại hành động")
    target: str = Field(..., description="Đối tượng thực thi (IP, Hostname, Process PID, Username)")
    description: str = Field(..., description="Giải thích chi tiết lý do và cách thức thực hiện")
    priority: int = Field(..., ge=1, le=5, description="Mức độ ưu tiên (1: Khẩn cấp nhất, 5: Thấp nhất)")
    require_human_approval: bool = Field(True, description="Có cần chuyên viên duyệt (HITL) hay không")
    is_approved: Optional[bool] = Field(None, description="Trạng thái phê duyệt: True/False/None")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Các tham số thực thi chi tiết")
    phase: Optional[IncidentPhase] = Field(None, description="Giai đoạn ứng phó sự cố NIST SP 800-61")
    script_bundle: Optional[ActionScriptBundle] = Field(None, description="Gói kịch bản thực thi tự động")


class ActionAdjustment(BaseModel):
    """LLM-suggested refinement on an existing deterministic response action."""

    action_id: Optional[str] = None
    action_type: ActionType
    target: str
    operation: Literal["KEEP", "REPRIORITIZE", "CUSTOMIZE_RATIONALE", "SUPPRESS_PER_FEEDBACK"]
    new_priority: Optional[int] = Field(default=None, ge=1, le=5)
    custom_description: Optional[str] = None
    reason: str


class ResponseLLMStrategy(BaseModel):
    """Structured LLM response strategy for Response Agent."""

    rationale: str
    containment_guidance: str
    eradication_recovery_guidance: str
    operational_safety_notes: str
    analyst_feedback_addressed: Optional[str] = None
    action_adjustments: List[ActionAdjustment] = Field(default_factory=list)
    rag_citations: List[str] = Field(default_factory=list)
    strategy_summary: str


# =====================================================================
# 6. REPORTING AGENT SCHEMAS (GROUNDED TELEMETRY & STRUCTURED REPORT)
# =====================================================================
class OperationalMetrics(BaseModel):
    """Measured incident response operational & monotonic advisory pipeline metrics from IncidentState."""

    mtta_display: str = "N/A (Chưa đo)"
    mttc_display: str = "N/A (Chưa đo)"
    mttr_display: str = "N/A (Chưa đo)"
    mtta_seconds: Optional[float] = None
    mttc_seconds: Optional[float] = None
    mttr_seconds: Optional[float] = None
    sla_status: str = "Chưa đánh giá"
    received_at: Optional[datetime] = None
    triaged_at: Optional[datetime] = None
    response_proposed_at: Optional[datetime] = None
    responded_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    response_proposal_seconds: Optional[float] = None
    response_proposal_display: str = "N/A (Chưa đo)"
    executed_actions_count: int = 0
    triage_latency_seconds: Optional[float] = None
    triage_latency_display: str = "N/A (Chưa đo)"
    advisory_latency_seconds: Optional[float] = None
    advisory_latency_display: str = "N/A (Chưa đo)"
    report_latency_seconds: Optional[float] = None
    report_latency_display: str = "N/A (Chưa đo)"
    siem_ingestion_delay_seconds: Optional[float] = None
    siem_ingestion_delay_display: Optional[str] = None
    stage_latencies_ms: Dict[str, float] = Field(default_factory=dict)
    llm_latency_ms: float = 0.0
    local_compute_ms: float = 0.0
    execution_mode_label: str = "Deterministic / Rule-Fallback"
    is_advisory_only: bool = True


class EmailDeliveryResult(BaseModel):
    """Result record for SOC incident report email dispatch."""

    status: Literal[
        "SENT", "QUEUED_OUTBOX", "SKIPPED_UNCONFIGURED", "SKIPPED_FALSE_POSITIVE", "FAILED"
    ] = "SKIPPED_UNCONFIGURED"
    recipient: str = "king18022005@gmail.com"
    sender: Optional[str] = None
    subject: str = ""
    report_id: Optional[str] = None
    incident_id: Optional[str] = None
    sent_at: Optional[datetime] = None
    latency_ms: Optional[float] = None
    attachments: List[str] = Field(default_factory=list)
    outbox_path: Optional[str] = None
    detail: str = ""
    error: Optional[str] = None


class DiscordDeliveryResult(BaseModel):
    """Result record for SOC incident report Discord Webhook dispatch."""

    status: Literal[
        "SENT", "SKIPPED_UNCONFIGURED", "SKIPPED_FALSE_POSITIVE", "FAILED"
    ] = "SKIPPED_UNCONFIGURED"
    webhook_masked: str = ""
    report_id: Optional[str] = None
    incident_id: Optional[str] = None
    sent_at: Optional[datetime] = None
    latency_ms: Optional[float] = None
    http_status: Optional[int] = None
    attachments: List[str] = Field(default_factory=list)
    detail: str = ""
    error: Optional[str] = None


class CIADimension(BaseModel):
    """Assessment of one CIA Triad impact dimension."""

    level: str = Field(default="Không (None)", description="Mức độ tác động: Không/Thấp/Trung bình/Cao")
    assessment: str = Field(default="", description="Đánh giá gắn với bằng chứng thực tế trong IncidentState")


class ImpactAssessment(BaseModel):
    """Comprehensive CIA, operational SLA, financial, and compliance impact assessment."""

    confidentiality: CIADimension = Field(default_factory=CIADimension)
    integrity: CIADimension = Field(default_factory=CIADimension)
    availability: CIADimension = Field(default_factory=CIADimension)
    operational_sla_note: str = ""
    financial_impact_note: str = ""
    compliance_note: str = ""


class DeepRCABreakdown(BaseModel):
    """Structured root cause breakdown (3 tiers, 5 Whys, Ishikawa)."""

    applicable: bool = True
    proximate_cause: str = ""
    contributing_factors: str = ""
    root_cause: str = ""
    five_whys: List[str] = Field(default_factory=list)
    ishikawa_factors: List[Dict[str, str]] = Field(default_factory=list)


class VerificationGateItem(BaseModel):
    """Pre-recovery safety verification checklist item."""

    label: str
    checked: bool = False
    detail: str = ""


class CAPAItem(BaseModel):
    """Corrective and Preventive Action (CAPA) remediation entry."""

    code: str
    item: str
    category: str = "Công nghệ"
    priority: str = "P2"
    raci: str = ""
    timeline: str = ""
    kpi: str = ""


class ReportingLLMSynthesis(BaseModel):
    """Grounded LLM executive synthesis for Reporting Agent."""

    executive_advisory: str
    business_impact_assessment: str = ""
    cia_rationale: Optional[Dict[str, str]] = None
    five_whys: List[str] = Field(default_factory=list)
    ishikawa_factors: List[Dict[str, str]] = Field(default_factory=list)
    strategic_lessons_learned: List[str] = Field(default_factory=list)
    capa_recommendations: List[CAPAItem] = Field(default_factory=list)
    evidence_citations: List[str] = Field(default_factory=list)


class IncidentReport(BaseModel):
    """Final comprehensive incident investigation report."""

    report_id: str = Field(..., description="Mã định danh báo cáo")
    incident_title: str = Field(..., description="Tiêu đề sự cố")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Thời gian xuất báo cáo",
    )
    executive_summary: str = Field(..., description="Tóm lược điều hành cho cấp quản lý")
    detailed_findings: str = Field(..., description="Phân tích kỹ thuật chi tiết")
    mitre_attack_matrix_mapping: List[str] = Field(default_factory=list, description="Danh sách kỹ thuật ATT&CK")
    ioc_table: List[IoCItem] = Field(default_factory=list, description="Bảng IoC phát hiện được")
    action_plan: List[RecommendedAction] = Field(default_factory=list, description="Kế hoạch phản ứng và khắc phục")
    attack_type: Optional[str] = Field(default=None, description="Loại tấn công chính được xác định")
    attack_category: Optional[str] = Field(default=None, description="Nhóm phân loại tấn công")
    confidence_level: Optional[float] = Field(default=None, description="Độ tin cậy tổng thể của phán đoán (0.0 - 1.0)")
    severity: Optional[str] = Field(default=None, description="Mức độ nghiêm trọng thực tế của sự cố")
    incident_status: Optional[str] = Field(default=None, description="Trạng thái phân tích & báo cáo sự cố tại thời điểm xuất báo cáo (chỉ hỗ trợ phát hiện & khuyến nghị)")
    is_incident: Optional[bool] = Field(default=None, description="True nếu là sự cố thực sự, False nếu False Positive")
    organization_name: Optional[str] = Field(default=None, description="Tên cơ quan/tổ chức điều tra")
    response_strategy_summary: Optional[str] = Field(default=None, description="Tóm tắt chiến lược phản ứng từ RAG & LLM")
    llm_grounded: bool = Field(default=False, description="Cờ đánh dấu báo cáo đã qua kiểm chứng grounding thực thể")
    operational_metrics: Optional[Union[OperationalMetrics, Dict[str, Any]]] = Field(
        default=None,
        description="Chỉ số vận hành IR thực đo từ timeline sự cố (MTTA, MTTC, MTTR, SLA)",
    )
    impact_assessment: Optional[Union[ImpactAssessment, Dict[str, Any]]] = Field(
        default=None,
        description="Đánh giá mức độ ảnh hưởng CIA, vận hành và tuân thủ pháp lý",
    )
    deep_rca_breakdown: Optional[Union[DeepRCABreakdown, Dict[str, Any]]] = Field(
        default=None,
        description="Phân tích nguyên nhân gốc rễ chuyên sâu (3 tầng, 5 Whys, Ishikawa)",
    )
    verification_checklist: Optional[List[Union[VerificationGateItem, Dict[str, Any]]]] = Field(
        default=None,
        description="Danh sách kiểm định an toàn trước khi khôi phục (Integrity Verification Gate)",
    )
    verification_gate: List[Union[VerificationGateItem, Dict[str, Any]]] = Field(
        default_factory=list,
        description="Danh sách cổng kiểm định an toàn (đồng bộ với verification_checklist)",
    )
    capa_plan: Optional[Union[List[Union[CAPAItem, Dict[str, Any]]], Dict[str, Any]]] = Field(
        default=None,
        description="Kế hoạch hành động khắc phục & phòng ngừa dài hạn (CAPA)",
    )
    email_delivery: Optional[Union[EmailDeliveryResult, Dict[str, Any]]] = Field(
        default=None,
        description="Kết quả gửi email báo cáo sự cố tới hộp thư SOC",
    )
    discord_delivery: Optional[Union[DiscordDeliveryResult, Dict[str, Any]]] = Field(
        default=None,
        description="Kết quả gửi báo cáo sự cố tới kênh Discord Webhook SOC",
    )

    def model_post_init(self, __context: Any) -> None:
        # Keep verification_checklist and verification_gate synchronized.
        if self.verification_checklist is not None and not self.verification_gate:
            self.verification_gate = list(self.verification_checklist)
        elif self.verification_gate and self.verification_checklist is None:
            self.verification_checklist = list(self.verification_gate)


# =====================================================================
# 7. LLM HEALTH & TELEMETRY OBSERVABILITY SCHEMAS
# =====================================================================
class LLMHealthStatus(BaseModel):
    """Health check status for the configured LLM gateway."""

    connected: bool = False
    active_provider: str = "deterministic"
    configured_mode: str = "auto"
    endpoint: str = ""
    model: str = ""
    latency_ms: Optional[float] = None
    using_dummy_key: bool = False
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    detail: str = ""
    error: Optional[str] = None


class LLMCallTelemetry(BaseModel):
    """Per-call LLM execution telemetry for pipeline and Copilot."""

    model_config = ConfigDict(populate_by_name=True)

    call_id: str = Field(default_factory=lambda: f"LLM-{uuid.uuid4().hex[:8].upper()}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_name: str = Field(
        default="Unknown",
        validation_alias=AliasChoices("agent_name", "agent"),
        description="Tên Agent hoặc thành phần gọi LLM",
    )
    node: Optional[str] = Field(default=None, description="Tên node thực thi trong StateGraph")
    model_tier: str = Field(default="default", description="Tầng model: fast, reasoning, default")
    provider_used: str = Field(
        default="deterministic",
        validation_alias=AliasChoices("provider_used", "provider"),
        description="Provider thực tế: omnirouter, openrouter, ollama, deterministic, skipped_tiered",
    )
    model: str = Field(default="", description="Tên model được sử dụng")
    latency_ms: float = Field(default=0.0, ge=0.0, description="Độ trễ thực thi (ms)")
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    usage_estimated: bool = Field(default=False, description="True nếu token được ước lượng khi thiếu usage từ API")
    structured_attempts: int = Field(default=1, ge=0)
    self_corrected: bool = Field(default=False)
    schema_valid: bool = Field(default=True)
    schema_name: Optional[str] = Field(default=None)
    tool_calls_count: int = Field(default=0, ge=0)
    success: bool = Field(default=True)
    fallback_reason: Optional[str] = Field(default=None)

    @model_validator(mode="before")
    @classmethod
    def _normalize_legacy_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            normalized = dict(data)
            if "structured_attempts" not in normalized and "self_correction_attempts" in normalized:
                try:
                    normalized["structured_attempts"] = 1 + max(0, int(normalized["self_correction_attempts"]))
                except (TypeError, ValueError):
                    pass
            return normalized
        return data

    def model_post_init(self, __context: Any) -> None:
        if self.total_tokens == 0 and (self.prompt_tokens > 0 or self.completion_tokens > 0):
            self.total_tokens = self.prompt_tokens + self.completion_tokens
        if self.structured_attempts > 1 and not self.self_corrected:
            self.self_corrected = True

    @property
    def agent(self) -> str:
        return self.agent_name

    @property
    def provider(self) -> str:
        return self.provider_used

    @property
    def self_correction_attempts(self) -> int:
        return max(0, self.structured_attempts - 1)


class LLMCompletionResult(BaseModel):
    """Structured result returned from chat completion calls supporting tool calling."""

    content: str = ""
    tool_calls: List[Dict[str, Any]] = Field(default_factory=list)
    finish_reason: Optional[str] = None
    provider_used: Optional[str] = None
    model: Optional[str] = None
    telemetry: Optional[LLMCallTelemetry] = None


# =====================================================================
# 8. HITL DECISION SCHEMA
# =====================================================================
class HITLDecision(BaseModel):
    """SOC analyst review decision for a single recommended action."""

    decision_id: str = Field(
        default_factory=lambda: f"DEC-{uuid.uuid4().hex[:8].upper()}",
        description="ID duy nhất của quyết định thẩm định",
    )
    decision_type: DecisionType = Field(
        ...,
        description="Loại quyết định: APPROVE (chấp thuận), REJECT (từ chối), MODIFY (sửa tham số & chấp thuận)",
    )
    action_id: str = Field(
        ...,
        description="ID của hành động phản ứng (RecommendedAction.action_id) được áp dụng",
    )
    modified_parameters: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Các tham số thực thi được điều chỉnh nếu decision_type=MODIFY",
    )
    analyst_id: str = Field(
        default="soc_analyst_01",
        description="Mã định danh chuyên viên phân tích SOC thực hiện quyết định",
    )
    feedback_notes: Optional[str] = Field(
        default=None,
        description="Ghi chú, lý do hoặc chỉ dẫn nghiệp vụ của chuyên viên",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Thời điểm chuyên viên đưa ra quyết định",
    )
