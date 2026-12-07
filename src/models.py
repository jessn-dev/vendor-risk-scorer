"""Domain data models for the Automated Third-Party Vendor Risk Scorer."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class VendorQuestionnaire:
    """Normalized vendor security questionnaire record (CSA CAIQ / SIG Lite aligned)."""

    vendor_id: str
    vendor_name: str
    domain: str
    product_keywords: list[str]
    data_sensitivity: str  # low | medium | high
    data_classification: str
    security_contact: str
    responses: dict[str, Any]
    parsed_text_notes: dict[str, str] = field(default_factory=dict)


@dataclass
class KevFinding:
    """Vulnerability matched in the CISA Known Exploited Vulnerabilities catalog."""

    cve_id: str
    vendor_project: str
    product: str
    date_added: str
    short_description: str


@dataclass
class CveFinding:
    """CVE matched from the NIST National Vulnerability Database (NVD)."""

    cve_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    cvss_score: float
    published: str
    description: str


@dataclass
class BreachFinding:
    """Public data breach matched for a vendor's domain (HIBP / breach feeds)."""

    name: str
    domain: str
    breach_date: str
    pwn_count: int
    data_classes: list[str]
    is_verified: bool = True


@dataclass
class AttackSurfaceReport:
    """External attack surface telemetry (TLS certificate + DNS SPF/DMARC)."""

    domain: str
    tls_valid: bool | None = None
    tls_version: str | None = None
    tls_expires_at: str | None = None
    tls_days_remaining: int | None = None
    tls_error: str | None = None
    spf_present: bool | None = None
    spf_record: str | None = None
    dmarc_present: bool | None = None
    dmarc_policy: str | None = None
    dmarc_record: str | None = None
    dns_error: str | None = None


@dataclass
class ThreatIntelReport:
    """Aggregated external threat, breach, and attack surface intelligence for a vendor."""

    vendor_id: str
    source_mode: str  # live | offline | live_with_fallback
    kev_findings: list[KevFinding] = field(default_factory=list)
    cve_findings: list[CveFinding] = field(default_factory=list)
    breach_findings: list[BreachFinding] = field(default_factory=list)
    attack_surface: AttackSurfaceReport | None = None
    feed_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ControlGap:
    """Failed or partially satisfied questionnaire security control."""

    control_id: str
    domain: str
    severity: str  # Critical | High | Medium
    status: str  # Failed | Partial
    observed_value: Any
    expected_value: str
    framework_refs: list[str]
    remediation_guidance: str


@dataclass
class DomainScore:
    """Weighted score breakdown for a single questionnaire domain."""

    domain: str
    score: float  # 0.0 - 100.0
    weight: float
    weighted_contribution: float
    passed_controls: int
    partial_controls: int
    total_controls: int


@dataclass
class RiskAssessment:
    """Complete risk scoring result for a vendor."""

    vendor_id: str
    vendor_name: str
    domain: str
    data_sensitivity: str
    data_classification: str
    security_contact: str
    assessed_at: str
    questionnaire_score: float
    data_sensitivity_score: float
    threat_intel_score: float
    composite_score: float
    risk_threshold: float
    risk_tier: str  # LOW | MEDIUM | HIGH | CRITICAL
    requires_remediation: bool
    score_shortfall: float
    domain_scores: list[DomainScore]
    control_gaps: list[ControlGap]
    threat_penalties: dict[str, float]
    threat_intel: ThreatIntelReport
    parsed_text_notes: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationAction:
    """Individual actionable remediation step inside a remediation ticket."""

    category: str  # Control Gap | Known Exploited Vulnerability | Critical/High CVE | Public Data Breach | External Attack Surface
    priority: str  # Critical | High | Medium
    title: str
    details: str
    framework_refs: list[str] = field(default_factory=list)


@dataclass
class RemediationTicket:
    """Auto-generated remediation ticket for a vendor failing the risk threshold."""

    ticket_id: str
    created_at: str
    due_date: str
    priority: str
    status: str
    vendor_id: str
    vendor_name: str
    vendor_domain: str
    vendor_contact: str
    data_sensitivity: str
    composite_score: float
    risk_threshold: float
    score_shortfall: float
    risk_tier: str
    summary: str
    actions: list[RemediationAction]
    external_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
