"""Triage Agent presentation strings, CoT fast-path blocks, and consensus summaries."""

from __future__ import annotations

from typing import Dict

BUILTIN_FP_SUMMARY = (
    "[Built-in FP Suppression] Cảnh báo khớp với quy tắc loại trừ dương tính giả đã biết "
    "(tác vụ bảo trì/quản trị hợp lệ). Đóng nhanh không cần điều tra sâu."
)

TIERED_FAST_PATH_RATIONALE = (
    "[Tiered Fast-Path] Điểm rủi ro ở mức tối thiểu (<= ngưỡng thấp) và không phát hiện "
    "chỉ dấu xâm nhập nghiêm trọng; bỏ qua suy luận đa mô hình để tối ưu độ trễ."
)

TIERED_FAST_PATH_MITRE_RATIONALE = (
    "Không ánh xạ kỹ thuật MITRE ATT&CK ở mức sự cố (Tiered Fast-Path Benign/Low Noise)."
)


def build_tiered_fast_path_cot_steps(risk_score: float = 10.0) -> Dict[str, str]:
    """Build the 4-step deterministic Chain-of-Thought dictionary for Tiered Fast-Path."""
    return {
        "step_1_observation": (
            f"Ghi nhận sự kiện mức nhiễu thấp với điểm rủi ro tổng hợp {risk_score:.1f}/100."
        ),
        "step_2_context": (
            "Không có quy trình bất thường, kết nối C2 hay hành vi leo thang đặc quyền đi kèm."
        ),
        "step_3_mitre": TIERED_FAST_PATH_MITRE_RATIONALE,
        "step_4_conclusion": (
            "Phân loại nhanh là hoạt động bình thường / dương tính giả theo Tiered Fast-Path."
        ),
    }


def format_cot_risk_rationale(
    tier: str,
    risk_score: float,
    severity_label: str,
    max_level: int = 0,
) -> str:
    """Format the deterministic CoT risk assessment rationale line."""
    return (
        f"[Rule Engine | Tier: {tier}] Mức độ nghiêm trọng {severity_label} "
        f"(Risk Score: {risk_score:.1f}/100, Wazuh Max Level: {max_level})."
    )


def format_cot_conclusion(
    is_incident: bool,
    confidence_score: float,
    severity_label: str,
) -> str:
    """Format the Step 4 Chain-of-Thought conclusion line."""
    verdict = "Xác nhận SỰ CỐ AN NINH (Incident)" if is_incident else "Dương tính giả / Nhiễu (False Positive)"
    return (
        f"Kết luận: {verdict} — Mức độ: {severity_label}, "
        f"Độ tin cậy đồng thuận: {confidence_score:.1%}."
    )


def format_single_model_summary(
    is_incident: bool,
    severity_label: str,
    confidence_score: float,
    rationale: str = "",
) -> str:
    """Format the summary string returned by single-model triage mode."""
    verdict = "INCIDENT" if is_incident else "FALSE_POSITIVE"
    head = (
        f"[Triage - Single Model] Kết luận: {verdict} | Mức độ: {severity_label} | "
        f"Độ tin cậy: {confidence_score:.1%}"
    )
    if rationale:
        return f"{head}\nLý do: {rationale}"
    return head


def format_consensus_summary(
    is_incident: bool,
    severity_label: str,
    confidence_score: float,
    b_rationale: str = "",
    a_rationale: str = "",
    c_rationale: str = "",
) -> str:
    """Format the summary string aggregating Model B (Primary), A (Behavior), and C (Context)."""
    verdict = "INCIDENT" if is_incident else "FALSE_POSITIVE"
    parts = [
        (
            f"[Triage - Multi-Model Consensus] Kết luận: {verdict} | "
            f"Mức độ: {severity_label} | Độ tin cậy: {confidence_score:.1%}"
        )
    ]
    if b_rationale:
        parts.append(f"• Model B (Primary): {b_rationale}")
    if a_rationale:
        parts.append(f"• Model A (Behavior): {a_rationale}")
    if c_rationale:
        parts.append(f"• Model C (Context): {c_rationale}")
    return "\n".join(parts)
