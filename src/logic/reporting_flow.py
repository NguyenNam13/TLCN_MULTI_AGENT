# -*- coding: utf-8 -*-
"""
src/logic/reporting_flow.py
Tier 1 Reporting Agent flow preserving `ReportingAgent` API over `src.modules.reporting`.
"""

import re
from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from design.tokens.status_labels import (
    DEFAULT_DOCX_ORGANIZATION_NAME,
    DEFAULT_ORGANIZATION_NAME,
    UNMEASURED_METRIC_LABEL,
)
from src.lib.prompts import REPORTING_AGENT_SYSTEM_PROMPT, get_pi_system_prompt
from src.lib.schemas import (
    CAPAItem,
    DeepRCABreakdown,
    ImpactAssessment,
    IncidentReport,
    IncidentStatus,
    IoCItem,
    OperationalMetrics,
    RecommendedAction,
    ReportingLLMSynthesis,
    VerificationGateItem,
)
from src.lib.state import IncidentState
from src.modules.reporting import (
    append_evidence_citations,
    apply_cia_rationale,
    build_action_plan,
    build_capa_plan as _build_capa_plan_mod,
    build_deep_rca_breakdown as _build_deep_rca_mod,
    build_detailed_findings,
    build_executive_summary,
    build_impact_assessment as _build_impact_mod,
    build_ioc_table,
    build_llm_reporting_prompt,
    build_operational_metrics as _build_op_metrics_mod,
    build_verification_gate as _build_verif_gate_mod,
    delivery,
    docx_exporter,
    extract_mitre_mapping,
    extract_scope,
    extract_trigger_snapshot,
    generate_llm_executive_summary,
    is_action_rolled_back,
    is_benign_context,
    markdown_exporter,
    metrics_impact,
    synthesize_with_llm,
    validate_llm_grounding,
)


class ReportingAgent:
    """Compiles grounded incident reports, SLA metrics, CIA impact, CAPA plans, and exports."""

    pi_agent_id: str = "06_reporting"
    DEFAULT_ORGANIZATION_NAME = DEFAULT_ORGANIZATION_NAME
    DEFAULT_DOCX_ORGANIZATION_NAME = DEFAULT_DOCX_ORGANIZATION_NAME
    UNMEASURED_METRIC_LABEL = UNMEASURED_METRIC_LABEL

    def __init__(
        self,
        organization_name: Optional[str] = None,
        include_raw_logs: bool = True,
        llm_provider: Optional[Any] = None,
        enable_llm: bool = True,
        enable_security_guard: bool = True,
        enable_rag: bool = True,
        rag_kb: Optional[Any] = None,
        auto_email_report: bool = False,
        email_recipient: Optional[str] = None,
        email_notifier: Optional[Any] = None,
        auto_discord_report: bool = False,
        discord_webhook_url: Optional[str] = None,
        discord_notifier: Optional[Any] = None,
        system_prompt: Optional[str] = None,
        llm_enabled: Optional[bool] = None,
        auto_send_email: Optional[bool] = None,
        soc_recipient_email: Optional[str] = None,
        use_pi_prompt: bool = False,
    ):
        self.pi_agent_id = self.__class__.pi_agent_id
        self.organization_name = organization_name or DEFAULT_ORGANIZATION_NAME
        self.include_raw_logs = bool(include_raw_logs)
        self.llm_provider = llm_provider
        self.enable_llm = bool(enable_llm) if llm_enabled is None else bool(llm_enabled)
        self.enable_security_guard = bool(enable_security_guard)
        self.enable_rag = bool(enable_rag)
        self._rag_kb = rag_kb
        self.pi_rag_service: Optional[Any] = None
        self.auto_email_report = bool(auto_send_email) if auto_send_email is not None else bool(auto_email_report)
        self.email_recipient = soc_recipient_email if soc_recipient_email is not None else email_recipient
        self.email_notifier = email_notifier
        self.auto_discord_report = bool(auto_discord_report)
        self.discord_webhook_url = discord_webhook_url
        self.discord_notifier = discord_notifier
        self.use_pi_prompt = bool(use_pi_prompt)
        self.pi_system_prompt = get_pi_system_prompt(self.pi_agent_id)
        if system_prompt is not None:
            self.system_prompt = system_prompt
        elif self.use_pi_prompt:
            self.system_prompt = self.pi_system_prompt
        else:
            self.system_prompt = REPORTING_AGENT_SYSTEM_PROMPT
        self._last_security_flags: List[Dict[str, str]] = []
        self._last_grounding_violations: List[str] = []
        self._last_grounded_synthesis: Optional[ReportingLLMSynthesis] = None

    def get_pi_spec(self) -> Optional[Any]:
        """Load this agent's `.pi/agents/06_reporting` specification with graceful fallback."""
        try:
            from src.modules.pi.pi_loader import load_pi_registry

            return load_pi_registry().get_agent(self.pi_agent_id)
        except Exception:
            return None

    def get_effective_system_prompt(self) -> str:
        """Return PI-composed prompt when `use_pi_prompt=True`, else `self.system_prompt`."""
        return self.pi_system_prompt if self.use_pi_prompt else self.system_prompt

    def run_pi_skill(
        self,
        context_or_state: Any = None,
        *,
        skill_name: Optional[str] = None,
        **extra_context: Any,
    ) -> Dict[str, Any]:
        """Execute this agent's `.pi/agents/06_reporting/skills/*.py` skill."""
        ctx: Dict[str, Any] = dict(context_or_state) if isinstance(context_or_state, dict) else (
            {"state": context_or_state} if context_or_state is not None else {}
        )
        ctx.setdefault("agent", self)
        ctx.setdefault("llm_provider", self.llm_provider)
        ctx.setdefault("system_prompt", self.pi_system_prompt)
        ctx.setdefault("rag_service", self.pi_rag_service or self._rag_kb)
        if extra_context:
            ctx.update(extra_context)
        try:
            from src.modules.pi.skill_executor import SkillExecutor

            return SkillExecutor().execute_skill(self.pi_agent_id, skill_name=skill_name, context=ctx)
        except Exception as exc:
            return {
                "status": "error",
                "agent_id": self.pi_agent_id,
                "skill": skill_name or "unknown",
                "state": ctx.get("state"),
                "data": {"error": str(exc)},
                "findings": [f"PI skill execution error ({self.pi_agent_id}): {exc}"],
                "rag_citations": [],
            }

    @property
    def llm_enabled(self) -> bool:
        return self.enable_llm

    @llm_enabled.setter
    def llm_enabled(self, value: bool) -> None:
        self.enable_llm = bool(value)

    @property
    def rag_kb(self) -> Optional[Any]:
        return self._rag_kb

    @rag_kb.setter
    def rag_kb(self, value: Optional[Any]) -> None:
        self._rag_kb = value

    @property
    def auto_send_email(self) -> bool:
        return self.auto_email_report

    @auto_send_email.setter
    def auto_send_email(self, value: bool) -> None:
        self.auto_email_report = bool(value)

    @property
    def soc_recipient_email(self) -> Optional[str]:
        return self.email_recipient

    @soc_recipient_email.setter
    def soc_recipient_email(self, value: Optional[str]) -> None:
        self.email_recipient = value

    def set_llm_provider(self, provider: Any) -> None:
        """Attach or replace the LLM provider used for executive advisory synthesis."""
        self.llm_provider = provider

    def _get_rag_kb(self) -> Optional[Any]:
        if not self.enable_rag:
            return None
        if self._rag_kb is None:
            try:
                from src.logic.rag_flow import RAGKnowledgeBaseTool

                self._rag_kb = RAGKnowledgeBaseTool()
            except Exception:
                self._rag_kb = None
        return self._rag_kb

    @classmethod
    def build_operational_metrics(
        cls,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> OperationalMetrics:
        """Compute grounded MTTA/MTTC/MTTR and SLA metrics from state timestamps."""
        return _build_op_metrics_mod(report, state)

    @classmethod
    def build_impact_assessment(
        cls,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> ImpactAssessment:
        """Build CIA and business impact assessment grounded in observed incident evidence."""
        return _build_impact_mod(report, state)

    @classmethod
    def build_deep_rca_breakdown(
        cls,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> DeepRCABreakdown:
        """Build structured 5-Whys and Ishikawa deep RCA breakdown."""
        return _build_deep_rca_mod(report, state)

    @classmethod
    def build_verification_gate(
        cls,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> List[VerificationGateItem]:
        """Build automated post-remediation verification gate items."""
        return _build_verif_gate_mod(report, state)

    @classmethod
    def build_capa_plan(
        cls,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
    ) -> List[CAPAItem]:
        """Build prioritized Corrective & Preventive Action (CAPA) plan items."""
        return _build_capa_plan_mod(report, state)

    @classmethod
    def export_markdown(
        cls,
        report: IncidentReport,
        state: Optional[Union[IncidentState, str]] = None,
        organization_name: Optional[str] = None,
    ) -> str:
        """Render `IncidentReport` as structured GitHub-Flavored Markdown."""
        return markdown_exporter.export_markdown(
            report,
            state=state,
            organization_name=organization_name,
        )

    @classmethod
    def export_json(cls, report: IncidentReport) -> str:
        """Serialize `IncidentReport` into formatted JSON."""
        return delivery.export_json(report)

    @classmethod
    def export_docx(
        cls,
        report: IncidentReport,
        state: Optional[Union[IncidentState, str]] = None,
        organization_name: Optional[str] = None,
    ) -> bytes:
        """Render `IncidentReport` into a styled Microsoft Word `.docx` binary payload."""
        return docx_exporter.export_docx(
            report,
            state=state,
            organization_name=organization_name,
        )

    @classmethod
    def generate_docx_report(
        cls,
        report: IncidentReport,
        state: Optional[Union[IncidentState, str]] = None,
        organization_name: Optional[str] = None,
    ) -> bytes:
        """Backward-compatible alias for `export_docx`."""
        return docx_exporter.generate_docx_report(
            report,
            state=state,
            organization_name=organization_name,
        )

    def send_report_to_soc(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
        recipient: Optional[str] = None,
        notifier: Optional[Any] = None,
    ) -> Any:
        """Deliver incident report with `.docx`/`.md` attachments to configured SOC recipient."""
        return delivery.send_report_to_soc(
            report,
            state=state,
            recipient=recipient,
            notifier=notifier or self.email_notifier,
            default_recipient=self.email_recipient,
        )

    def send_report_to_discord(
        self,
        report: IncidentReport,
        state: Optional[IncidentState] = None,
        webhook_url: Optional[str] = None,
        notifier: Optional[Any] = None,
    ) -> Any:
        """Deliver incident report embed & `.md` attachment to configured Discord Webhook."""
        return delivery.send_report_to_discord(
            report,
            state=state,
            webhook_url=webhook_url,
            notifier=notifier or self.discord_notifier,
            default_webhook_url=self.discord_webhook_url,
        )

    @staticmethod
    def _extract_scope(state: IncidentState) -> Tuple[List[str], List[str]]:
        """Extract impacted hosts and users from incident events."""
        return extract_scope(state)

    @staticmethod
    def _extract_mitre_mapping(state: IncidentState) -> List[str]:
        """Extract MITRE ATT&CK techniques mapped to the incident state."""
        return extract_mitre_mapping(state)

    @staticmethod
    def _build_ioc_table(state: IncidentState) -> List[IoCItem]:
        """Build deduplicated IoC table from threat intel or raw events."""
        return build_ioc_table(state)

    @staticmethod
    def _build_action_plan(state: IncidentState) -> List[RecommendedAction]:
        """Extract recommended containment actions from incident state."""
        return build_action_plan(state)

    @staticmethod
    def _resolve_severity(state: IncidentState) -> str:
        """Resolve normalized severity label for reporting."""
        return metrics_impact.resolve_severity(state)

    @staticmethod
    def _resolve_status_display(state: IncidentState) -> str:
        """Resolve human-readable incident status display label."""
        return metrics_impact.resolve_status_display(state)

    @staticmethod
    def _is_benign_context(report: Optional[IncidentReport], state: Optional[IncidentState] = None) -> bool:
        """Check whether the report/state represents a benign or false-positive case."""
        return is_benign_context(report, state)

    @staticmethod
    def _is_action_rolled_back(action: RecommendedAction) -> bool:
        """Return True if `action` has been marked as rolled back."""
        return is_action_rolled_back(action)

    @staticmethod
    def _apply_cia_rationale(
        impact: ImpactAssessment,
        cia_rationale: Optional[Dict[str, str]],
    ) -> ImpactAssessment:
        """Apply grounded CIA rationale onto an `ImpactAssessment`."""
        return apply_cia_rationale(impact, cia_rationale)

    @staticmethod
    def _append_evidence_citations(detailed_findings: str, citations: List[str]) -> str:
        """Append grounded evidence citations to `detailed_findings`."""
        return append_evidence_citations(detailed_findings, citations)

    def _build_executive_summary(
        self,
        state: IncidentState,
        severity: str,
        status_display: str,
        hosts: List[str],
        users: List[str],
        attack_type: Optional[str] = None,
    ) -> str:
        """Build baseline executive summary without LLM advisory."""
        return build_executive_summary(
            state,
            severity,
            status_display,
            hosts,
            users,
            attack_type=attack_type,
            organization_name=self.organization_name,
        )

    def _build_detailed_findings(self, state: IncidentState) -> str:
        """Build technical detailed findings section 2.1-2.6."""
        return build_detailed_findings(state, include_raw_logs=self.include_raw_logs)

    def _build_llm_reporting_prompt(
        self,
        state: IncidentState,
        base_summary: str,
        attack_type: str,
        severity: str,
    ) -> Tuple[str, List[Dict[str, str]]]:
        """Build SecurityGuard-wrapped prompt and guard flags for Reporting LLM synthesis."""
        return build_llm_reporting_prompt(
            state,
            base_summary,
            attack_type,
            severity,
            enable_security_guard=self.enable_security_guard,
            rag_kb=self._get_rag_kb(),
        )

    @staticmethod
    def _validate_llm_grounding(
        synthesis: Any,
        state: Optional[IncidentState],
        rag_kb: Optional[Any] = None,
    ) -> Tuple[bool, List[str]]:
        """Validate LLM synthesis against state/RAG entities and currency rules."""
        return validate_llm_grounding(synthesis, state, rag_kb=rag_kb)

    def _generate_llm_executive_summary(
        self,
        state: IncidentState,
        base_summary: str,
        attack_type: str,
        severity: str,
    ) -> str:
        """Generate grounded LLM executive summary with safe fallback to `base_summary`."""
        return generate_llm_executive_summary(
            state,
            base_summary,
            attack_type,
            severity,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm,
            enable_security_guard=self.enable_security_guard,
            rag_kb=self._get_rag_kb(),
            system_prompt=self.system_prompt,
        )

    def generate_report(self, state: IncidentState, run_llm: bool = True) -> IncidentReport:
        """Generate a complete grounded `IncidentReport` from an investigated `IncidentState`."""
        if state is None or not getattr(state, "incident_id", None) or not str(state.incident_id).strip():
            raise ValueError("IncidentState không hợp lệ hoặc thiếu incident_id để sinh báo cáo.")

        hosts, users = extract_scope(state)
        severity = metrics_impact.resolve_severity(state)
        status_display = metrics_impact.resolve_status_display(state)
        triage = state.triage_result
        rca = state.rca_result

        attack_type = (
            (rca.confirmed_attack_type if rca and rca.confirmed_attack_type else None)
            or (triage.attack_type if triage and triage.attack_type else None)
            or state.attack_type
            or "Security Event"
        )
        attack_category = (
            str(triage.attack_category.value if hasattr(triage.attack_category, "value") else triage.attack_category)
            if triage and triage.attack_category is not None
            else None
        )
        confidence_level = (
            float(triage.confidence_score)
            if triage and triage.confidence_score is not None
            else None
        )
        is_incident = (
            bool(triage.is_incident)
            if triage is not None
            else (state.status != IncidentStatus.CLOSED_FALSE_POSITIVE)
        )

        base_summary = build_executive_summary(
            state,
            severity,
            status_display,
            hosts,
            users,
            attack_type=attack_type,
            organization_name=self.organization_name,
        )
        detailed_findings = build_detailed_findings(state, include_raw_logs=self.include_raw_logs)

        exec_summary, synthesis, llm_grounded, grounding_warnings, security_flags = synthesize_with_llm(
            state,
            base_summary,
            attack_type,
            severity,
            llm_provider=self.llm_provider,
            llm_enabled=self.enable_llm and run_llm,
            enable_security_guard=self.enable_security_guard,
            rag_kb=self._get_rag_kb(),
            system_prompt=self.system_prompt,
        )
        self._last_security_flags = list(security_flags)
        self._last_grounding_violations = list(grounding_warnings)
        self._last_grounded_synthesis = synthesis if llm_grounded else None

        if grounding_warnings or security_flags:
            state.execution_metrics["reporting_guard"] = {
                "grounding_warnings": grounding_warnings,
                "security_flags": security_flags,
            }

        if synthesis is not None and getattr(synthesis, "evidence_citations", None):
            detailed_findings = append_evidence_citations(detailed_findings, synthesis.evidence_citations)

        trigger_snap = extract_trigger_snapshot(state)
        title_suffix = f" ({trigger_snap['title_suffix']})" if trigger_snap.get("title_suffix") else ""
        report = IncidentReport(
            report_id=f"REP-{state.incident_id}",
            incident_title=f"[{severity}] Báo cáo Điều tra Sự cố An ninh - {state.incident_id}: {attack_type}{title_suffix}",
            executive_summary=exec_summary,
            detailed_findings=detailed_findings,
            mitre_attack_matrix_mapping=extract_mitre_mapping(state),
            ioc_table=build_ioc_table(state),
            action_plan=build_action_plan(state),
            attack_type=attack_type,
            attack_category=attack_category,
            confidence_level=confidence_level,
            severity=severity,
            incident_status=status_display,
            is_incident=is_incident,
            organization_name=self.organization_name,
            response_strategy_summary=getattr(state, "response_strategy_summary", None),
            llm_grounded=llm_grounded,
        )

        report.operational_metrics = self.build_operational_metrics(report, state)
        impact = self.build_impact_assessment(report, state)
        if synthesis is not None and getattr(synthesis, "cia_rationale", None):
            impact = apply_cia_rationale(impact, synthesis.cia_rationale)
        report.impact_assessment = impact

        deep_rca = self.build_deep_rca_breakdown(report, state)
        if synthesis is not None and is_incident:
            if getattr(synthesis, "five_whys", None):
                deep_rca.five_whys = list(synthesis.five_whys)
                clean_whys = [
                    re.sub(r"^Why\s*\d+\s*(?:\([^)]*\))?\s*:\s*", "", str(w or ""), flags=re.IGNORECASE).strip()
                    for w in deep_rca.five_whys
                    if str(w or "").strip()
                ]
                if clean_whys:
                    if len(clean_whys[0]) >= 20:
                        deep_rca.proximate_cause = clean_whys[0]
                    if len(clean_whys) >= 2 and len(clean_whys[-1]) >= 20:
                        deep_rca.root_cause = clean_whys[-1]
            if getattr(synthesis, "ishikawa_factors", None):
                normalized_ishikawa: List[Dict[str, str]] = []
                for item in synthesis.ishikawa_factors:
                    d = dict(item) if isinstance(item, dict) else item.model_dump()
                    if not d.get("finding") and d.get("weakness"):
                        d["finding"] = d["weakness"]
                    normalized_ishikawa.append({k: str(v) for k, v in d.items() if v is not None})
                deep_rca.ishikawa_factors = normalized_ishikawa
        report.deep_rca_breakdown = deep_rca

        gate_items = self.build_verification_gate(report, state)
        report.verification_gate = gate_items
        report.verification_checklist = gate_items

        capa_items = self.build_capa_plan(report, state)
        if synthesis is not None and is_incident and getattr(synthesis, "capa_recommendations", None):
            validated_capas: List[CAPAItem] = []
            for extra in synthesis.capa_recommendations:
                if isinstance(extra, CAPAItem):
                    validated_capas.append(extra)
                elif isinstance(extra, dict):
                    validated_capas.append(CAPAItem.model_validate(extra))
                else:
                    validated_capas.append(CAPAItem.model_validate(extra.model_dump()))
            if validated_capas:
                capa_items = validated_capas
        report.capa_plan = capa_items
        return report

    def process_state(
        self,
        state: IncidentState,
        run_llm: bool = True,
        send_email: Optional[bool] = None,
        send_discord: Optional[bool] = None,
    ) -> IncidentState:
        """Generate `state.final_report`, finalize metrics, and dispatch Gmail/Discord notifications."""
        rep_t0 = time.perf_counter()
        now_utc = datetime.now(timezone.utc)
        if state.status != IncidentStatus.CLOSED_FALSE_POSITIVE:
            state.status = IncidentStatus.RESOLVED
            state.execution_metrics.setdefault("timing", {})["resolved_at"] = now_utc.isoformat()
        state.updated_at = now_utc

        report = self.generate_report(state, run_llm=run_llm)
        state.final_report = report

        state.record_transition(
            node="reporting",
            to_status=state.status,
            message=f"Đã tổng hợp và hoàn tất báo cáo sự cố `{report.report_id}`.",
            metadata={
                "report_id": report.report_id,
                "llm_grounded": report.llm_grounded,
                "grounding_violations": list(self._last_grounding_violations),
                "security_guard_flags": list(self._last_security_flags),
                "ioc_count": len(report.ioc_table),
                "action_count": len(report.action_plan),
                "mitre_count": len(report.mitre_attack_matrix_mapping),
                "organization": self.organization_name,
            },
        )
        rep_elapsed_ms = round((time.perf_counter() - rep_t0) * 1000.0, 2)
        state.record_workflow_telemetry(
            node="reporting",
            latency_ms=rep_elapsed_ms,
            status=state.status.value if hasattr(state.status, "value") else str(state.status),
        )

        report.operational_metrics = self.build_operational_metrics(report, state)
        refreshed_impact = self.build_impact_assessment(report, state)
        if self._last_grounded_synthesis is not None and getattr(self._last_grounded_synthesis, "cia_rationale", None):
            refreshed_impact = apply_cia_rationale(refreshed_impact, self._last_grounded_synthesis.cia_rationale)
        report.impact_assessment = refreshed_impact
        refreshed_gate = self.build_verification_gate(report, state)
        report.verification_gate = refreshed_gate
        report.verification_checklist = refreshed_gate

        should_email = self.auto_email_report if send_email is None else bool(send_email)
        should_discord = self.auto_discord_report if send_discord is None else bool(send_discord)
        if should_email or should_discord:
            delivery.dispatch_report_notifications(
                report,
                state=state,
                send_email=should_email,
                send_discord=should_discord,
                force_email=(send_email is True),
                force_discord=(send_discord is True),
                default_email_recipient=self.email_recipient,
                email_notifier=self.email_notifier,
                default_discord_webhook_url=self.discord_webhook_url,
                discord_notifier=self.discord_notifier,
            )
        return state

    def process(
        self,
        state: IncidentState,
        run_llm: bool = True,
        send_email: Optional[bool] = None,
        send_discord: Optional[bool] = None,
    ) -> IncidentState:
        """Alias for `process_state`."""
        return self.process_state(
            state,
            run_llm=run_llm,
            send_email=send_email,
            send_discord=send_discord,
        )


__all__ = [
    "DEFAULT_ORGANIZATION_NAME",
    "DEFAULT_DOCX_ORGANIZATION_NAME",
    "UNMEASURED_METRIC_LABEL",
    "ReportingAgent",
]
