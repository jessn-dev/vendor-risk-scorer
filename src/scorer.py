"""Weighted vendor risk scoring engine combining CAIQ controls, data sensitivity & live threat feeds."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import (
    ControlGap,
    DomainScore,
    RiskAssessment,
    ThreatIntelReport,
    VendorQuestionnaire,
)


@dataclass(frozen=True)
class ControlDefinition:
    """Metadata and scoring rule for a single CSA CAIQ / SIG Lite security control."""

    control_id: str
    domain: str
    weight: float
    severity: str  # Critical | High | Medium
    expected_value: str
    framework_refs: tuple[str, ...]
    remediation_guidance: str
    kind: str = "tristate"  # tristate | max_hours
    full_credit_max_hours: float = 72.0
    partial_credit_max_hours: float = 120.0


# 15 high-impact CSA CAIQ v4 / Shared Assessments SIG Lite controls
CONTROL_CATALOG: tuple[ControlDefinition, ...] = (
    # Domain 1: Compliance & Governance (4 controls)
    ControlDefinition(
        control_id="soc2_type2",
        domain="compliance_and_governance",
        weight=0.30,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ A&A-01", "SOC 2 CC1.1", "NIST SP 800-53 CA-2"),
        remediation_guidance=(
            "Request a current SOC 2 Type II report (last 12 months) or establish a "
            "contractual milestone to complete an independent audit."
        ),
    ),
    ControlDefinition(
        control_id="iso27001_certified",
        domain="compliance_and_governance",
        weight=0.20,
        severity="Medium",
        expected_value="yes",
        framework_refs=("CSA CAIQ GRC-01", "ISO/IEC 27001:2022"),
        remediation_guidance=(
            "Verify active ISO/IEC 27001 certification or collect compensating ISMS documentation."
        ),
    ),
    ControlDefinition(
        control_id="annual_pentest",
        domain="compliance_and_governance",
        weight=0.25,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ TVM-06", "SOC 2 CC4.1", "NIST SP 800-53 CA-8"),
        remediation_guidance=(
            "Obtain an executive summary of an independent penetration test conducted "
            "within the past 12 months along with remediation attestation."
        ),
    ),
    ControlDefinition(
        control_id="vulnerability_management_sla",
        domain="compliance_and_governance",
        weight=0.25,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ TVM-02", "NIST SP 800-53 RA-5", "SOC 2 CC7.1"),
        remediation_guidance=(
            "Confirm documented patch SLAs (e.g., Critical <= 7d, High <= 30d) and "
            "continuous automated vulnerability scanning across production systems."
        ),
    ),
    # Domain 2: Identity & Access Management (3 controls)
    ControlDefinition(
        control_id="sso_saml_supported",
        domain="identity_and_access",
        weight=0.30,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ IAM-09", "SOC 2 CC6.1", "NIST SP 800-53 IA-2"),
        remediation_guidance=(
            "Enable SAML 2.0 / OIDC SSO integration with enterprise identity provider "
            "for centralized authentication and SCIM deprovisioning."
        ),
    ),
    ControlDefinition(
        control_id="mfa_enforced_all_staff",
        domain="identity_and_access",
        weight=0.45,
        severity="Critical",
        expected_value="yes",
        framework_refs=("CSA CAIQ IAM-14", "SOC 2 CC6.1", "NIST SP 800-53 IA-2(1)"),
        remediation_guidance=(
            "Require vendor attestation that phishing-resistant MFA is enforced across all "
            "production, administrative, employee, and contractor accounts."
        ),
    ),
    ControlDefinition(
        control_id="rbac_least_privilege",
        domain="identity_and_access",
        weight=0.25,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ IAM-05", "SOC 2 CC6.3", "NIST SP 800-53 AC-6"),
        remediation_guidance=(
            "Implement role-based access control (RBAC) and quarterly privileged access reviews."
        ),
    ),
    # Domain 3: Data Protection & Monitoring (4 controls)
    ControlDefinition(
        control_id="encryption_at_rest",
        domain="data_protection",
        weight=0.30,
        severity="Critical",
        expected_value="yes",
        framework_refs=("CSA CAIQ CEK-03", "SOC 2 CC6.7", "NIST SP 800-53 SC-28"),
        remediation_guidance=(
            "Enforce AES-256 encryption at rest for all databases, backups, and object storage."
        ),
    ),
    ControlDefinition(
        control_id="encryption_in_transit_tls12_plus",
        domain="data_protection",
        weight=0.30,
        severity="Critical",
        expected_value="yes",
        framework_refs=("CSA CAIQ CEK-03", "SOC 2 CC6.7", "NIST SP 800-53 SC-8"),
        remediation_guidance=(
            "Enforce TLS 1.2+ (prefer TLS 1.3) for all external and internal data transmission."
        ),
    ),
    ControlDefinition(
        control_id="data_retention_deletion_sla",
        domain="data_protection",
        weight=0.20,
        severity="Medium",
        expected_value="yes",
        framework_refs=("CSA CAIQ DSP-16", "GDPR Art. 17", "ISO 27001 A.8.10"),
        remediation_guidance=(
            "Define contractual data retention limits and verifiable cryptographic erasure "
            "upon contract termination."
        ),
    ),
    ControlDefinition(
        control_id="centralized_logging_siem",
        domain="data_protection",
        weight=0.20,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ LOG-01", "SOC 2 CC7.2", "NIST SP 800-53 AU-6"),
        remediation_guidance=(
            "Ensure tamper-evident centralized audit logging with 24/7 SIEM alerting and "
            "minimum 12-month log retention."
        ),
    ),
    # Domain 4: Incident Response & Business Continuity (4 controls)
    ControlDefinition(
        control_id="incident_response_plan_tested",
        domain="incident_response_and_resilience",
        weight=0.25,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ SEF-02", "SOC 2 CC7.4", "NIST SP 800-53 IR-3"),
        remediation_guidance=(
            "Provide evidence of annual incident response tabletop exercises and lessons learned."
        ),
    ),
    ControlDefinition(
        control_id="breach_notification_sla_hours",
        domain="incident_response_and_resilience",
        weight=0.30,
        severity="Critical",
        expected_value="<= 72 hours",
        framework_refs=("CSA CAIQ SEF-04", "GDPR Art. 33", "NIST SP 800-53 IR-6"),
        remediation_guidance=(
            "Amend the Data Processing Agreement (DPA) to guarantee security breach "
            "notification within 72 hours (24-48 hours for High sensitivity vendors)."
        ),
        kind="max_hours",
        full_credit_max_hours=72.0,
        partial_credit_max_hours=120.0,
    ),
    ControlDefinition(
        control_id="rto_hours",
        domain="incident_response_and_resilience",
        weight=0.20,
        severity="High",
        expected_value="<= 24 hours",
        framework_refs=("CSA CAIQ BCR-02", "SOC 2 A1.2", "NIST SP 800-53 CP-2"),
        remediation_guidance=(
            "Establish contractual Recovery Time Objective (RTO <= 24h) and Recovery Point "
            "Objective (RPO) targets aligned with business criticality."
        ),
        kind="max_hours",
        full_credit_max_hours=24.0,
        partial_credit_max_hours=72.0,
    ),
    ControlDefinition(
        control_id="disaster_recovery_tested",
        domain="incident_response_and_resilience",
        weight=0.25,
        severity="High",
        expected_value="yes",
        framework_refs=("CSA CAIQ BCR-07", "SOC 2 A1.2", "NIST SP 800-53 CP-4"),
        remediation_guidance=(
            "Submit results from the most recent annual DR/BCP failover test verifying RTO/RPO."
        ),
    ),
)


def load_scoring_config(config_path: str | Path) -> dict[str, Any]:
    """Load scoring weights, penalties, and thresholds from JSON config."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Scoring config file not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


class VendorRiskScorer:
    """Calculates weighted security/risk scores for vendors."""

    def __init__(
        self,
        config: dict[str, Any],
        *,
        threshold_override: float | None = None,
        reference_date: datetime | None = None,
    ) -> None:
        self.config = config
        self.threshold_override = threshold_override
        self.reference_date = reference_date or datetime.now(timezone.utc)

    def _evaluate_control(self, control: ControlDefinition, value: Any) -> float:
        """Return earned credit ratio in {0.0, 0.5, 1.0} for a control."""
        if control.kind == "tristate":
            norm = str(value).strip().lower()
            if norm in {"yes", "true", "1"}:
                return 1.0
            if norm == "partial":
                return 0.5
            return 0.0
        if control.kind == "max_hours":
            hours = float(value)
            if hours <= control.full_credit_max_hours:
                return 1.0
            if hours <= control.partial_credit_max_hours:
                return 0.5
            return 0.0
        raise ValueError(f"Unsupported control kind: {control.kind}")

    def _score_questionnaire(
        self, vendor: VendorQuestionnaire
    ) -> tuple[float, list[DomainScore], list[ControlGap]]:
        domain_weights: dict[str, float] = self.config["questionnaire_domain_weights"]
        controls_by_domain: dict[str, list[ControlDefinition]] = {}
        for ctrl in CONTROL_CATALOG:
            controls_by_domain.setdefault(ctrl.domain, []).append(ctrl)

        domain_scores: list[DomainScore] = []
        control_gaps: list[ControlGap] = []
        weighted_total = 0.0
        total_domain_weight = sum(domain_weights.values()) or 1.0

        for domain, domain_weight in domain_weights.items():
            controls = controls_by_domain.get(domain, [])
            if not controls:
                continue
            ctrl_weight_sum = sum(c.weight for c in controls) or 1.0
            earned_weight = 0.0
            passed_count = 0
            partial_count = 0

            for ctrl in controls:
                observed = vendor.responses.get(ctrl.control_id)
                credit = self._evaluate_control(ctrl, observed)
                earned_weight += ctrl.weight * credit
                if credit >= 1.0:
                    passed_count += 1
                else:
                    if credit > 0.0:
                        partial_count += 1
                    control_gaps.append(
                        ControlGap(
                            control_id=ctrl.control_id,
                            domain=domain,
                            severity=ctrl.severity,
                            status="Partial" if credit > 0.0 else "Failed",
                            observed_value=observed,
                            expected_value=ctrl.expected_value,
                            framework_refs=list(ctrl.framework_refs),
                            remediation_guidance=ctrl.remediation_guidance,
                        )
                    )

            domain_pct = round((earned_weight / ctrl_weight_sum) * 100.0, 2)
            normalized_domain_weight = domain_weight / total_domain_weight
            weighted_contribution = round(domain_pct * normalized_domain_weight, 2)
            weighted_total += domain_pct * normalized_domain_weight

            domain_scores.append(
                DomainScore(
                    domain=domain,
                    score=domain_pct,
                    weight=round(normalized_domain_weight, 4),
                    weighted_contribution=weighted_contribution,
                    passed_controls=passed_count,
                    partial_controls=partial_count,
                    total_controls=len(controls),
                )
            )

        return round(weighted_total, 2), domain_scores, control_gaps

    def _score_data_sensitivity(self, vendor: VendorQuestionnaire) -> float:
        sensitivity_scores = self.config.get(
            "data_sensitivity_scores", {"low": 100.0, "medium": 70.0, "high": 40.0}
        )
        return float(sensitivity_scores.get(vendor.data_sensitivity, 70.0))

    def _is_recent_breach(self, breach_date_str: str, recent_days: int) -> bool:
        if not breach_date_str:
            return False
        try:
            parsed = datetime.strptime(breach_date_str[:10], "%Y-%m-%d").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return False
        delta = self.reference_date - parsed
        return 0 <= delta.days <= recent_days

    def _score_threat_intel(
        self, threat_intel: ThreatIntelReport
    ) -> tuple[float, dict[str, float]]:
        penalties_cfg = self.config["threat_penalties"]

        # 1. CISA KEV active exploitation penalties
        raw_kev_penalty = len(threat_intel.kev_findings) * float(
            penalties_cfg["cisa_kev_per_hit"]
        )
        kev_penalty = min(raw_kev_penalty, float(penalties_cfg["cisa_kev_max_penalty"]))

        # 2. NVD CVE penalties (avoid double-counting CVEs already penalized in CISA KEV)
        kev_ids = {k.cve_id for k in threat_intel.kev_findings}
        raw_cve_penalty = 0.0
        for cve in threat_intel.cve_findings:
            if cve.cve_id in kev_ids:
                continue
            if cve.severity == "CRITICAL":
                raw_cve_penalty += float(penalties_cfg["nvd_critical_cve_per_hit"])
            elif cve.severity == "HIGH":
                raw_cve_penalty += float(penalties_cfg["nvd_high_cve_per_hit"])
        cve_penalty = min(raw_cve_penalty, float(penalties_cfg["nvd_cve_max_penalty"]))

        # 3. Historical public data breach penalties (HIBP)
        raw_breach_penalty = 0.0
        recent_days = int(penalties_cfg.get("breach_recent_days", 730))
        for breach in threat_intel.breach_findings:
            raw_breach_penalty += float(penalties_cfg["breach_per_incident"])
            if self._is_recent_breach(breach.breach_date, recent_days):
                raw_breach_penalty += float(penalties_cfg["breach_recent_bonus_penalty"])
        breach_penalty = min(raw_breach_penalty, float(penalties_cfg["breach_max_penalty"]))

        # 4. External Attack Surface penalties (TLS cert + DNS SPF/DMARC)
        raw_surface_penalty = 0.0
        surface = threat_intel.attack_surface
        if surface is not None:
            if surface.tls_valid is False:
                raw_surface_penalty += float(
                    penalties_cfg.get("tls_invalid_or_expired_penalty", 20.0)
                )
            elif (
                surface.tls_valid is True
                and surface.tls_days_remaining is not None
                and surface.tls_days_remaining
                <= int(penalties_cfg.get("tls_expiring_soon_days", 30))
            ):
                raw_surface_penalty += float(
                    penalties_cfg.get("tls_expiring_soon_penalty", 8.0)
                )

            if surface.dmarc_present is False:
                raw_surface_penalty += float(penalties_cfg.get("missing_dmarc_penalty", 10.0))
            if surface.spf_present is False:
                raw_surface_penalty += float(penalties_cfg.get("missing_spf_penalty", 8.0))

        attack_surface_penalty = min(
            raw_surface_penalty, float(penalties_cfg.get("attack_surface_max_penalty", 30.0))
        )

        total_penalty = kev_penalty + cve_penalty + breach_penalty + attack_surface_penalty
        threat_score = round(max(0.0, 100.0 - total_penalty), 2)

        penalty_breakdown = {
            "cisa_kev_penalty": round(kev_penalty, 2),
            "nvd_cve_penalty": round(cve_penalty, 2),
            "breach_penalty": round(breach_penalty, 2),
            "attack_surface_penalty": round(attack_surface_penalty, 2),
            "total_penalty": round(total_penalty, 2),
        }
        return threat_score, penalty_breakdown

    def _determine_threshold(self) -> float:
        if self.threshold_override is not None:
            return float(self.threshold_override)
        return float(self.config.get("default_threshold", 65.0))

    def _determine_risk_tier(self, composite_score: float) -> str:
        tiers = sorted(
            self.config["risk_tiers"], key=lambda item: float(item["min_score"]), reverse=True
        )
        for tier in tiers:
            if composite_score >= float(tier["min_score"]):
                return str(tier["name"])
        return "CRITICAL"

    def assess(
        self, vendor: VendorQuestionnaire, threat_intel: ThreatIntelReport
    ) -> RiskAssessment:
        """Produce a complete weighted risk assessment for a vendor."""
        q_score, domain_scores, control_gaps = self._score_questionnaire(vendor)
        s_score = self._score_data_sensitivity(vendor)
        t_score, penalty_breakdown = self._score_threat_intel(threat_intel)

        comp_weights = self.config["component_weights"]
        q_weight = float(comp_weights["questionnaire"])
        s_weight = float(comp_weights["data_sensitivity"])
        t_weight = float(comp_weights["threat_intel"])
        weight_sum = (q_weight + s_weight + t_weight) or 1.0

        composite_score = round(
            ((q_score * q_weight) + (s_score * s_weight) + (t_score * t_weight)) / weight_sum,
            2,
        )
        threshold = self._determine_threshold()
        risk_tier = self._determine_risk_tier(composite_score)
        requires_remediation = composite_score < threshold or risk_tier in {"HIGH", "CRITICAL"}
        shortfall = round(max(0.0, threshold - composite_score), 2)

        return RiskAssessment(
            vendor_id=vendor.vendor_id,
            vendor_name=vendor.vendor_name,
            domain=vendor.domain,
            data_sensitivity=vendor.data_sensitivity,
            data_classification=vendor.data_classification,
            security_contact=vendor.security_contact,
            assessed_at=self.reference_date.strftime("%Y-%m-%dT%H:%M:%SZ"),
            questionnaire_score=q_score,
            data_sensitivity_score=s_score,
            threat_intel_score=t_score,
            composite_score=composite_score,
            risk_threshold=threshold,
            risk_tier=risk_tier,
            requires_remediation=requires_remediation,
            score_shortfall=shortfall,
            domain_scores=domain_scores,
            control_gaps=control_gaps,
            threat_penalties=penalty_breakdown,
            threat_intel=threat_intel,
            parsed_text_notes=dict(vendor.parsed_text_notes),
        )
