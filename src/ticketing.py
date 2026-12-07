"""Automated remediation ticket generation, mock Jira/GitHub payloads, and MD/HTML executive reports."""

from __future__ import annotations

import base64
import html
import json
import logging
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import RemediationAction, RemediationTicket, RiskAssessment

LOGGER = logging.getLogger(__name__)

PRIORITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _sanitize_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")


def _lookup_tier_sla(config: dict[str, Any], risk_tier: str) -> tuple[str, int]:
    for tier in config.get("risk_tiers", []):
        if str(tier.get("name", "")).upper() == risk_tier.upper():
            return str(tier.get("ticket_priority", "High")), int(tier.get("sla_days", 30))
    return "High", 30


def build_remediation_ticket(
    assessment: RiskAssessment,
    config: dict[str, Any],
    *,
    now: datetime | None = None,
) -> RemediationTicket:
    """Build a structured remediation ticket from a High/Critical or below-threshold RiskAssessment."""
    timestamp = now or datetime.now(timezone.utc)
    priority, sla_days = _lookup_tier_sla(config, assessment.risk_tier)
    due_dt = timestamp + timedelta(days=sla_days)

    clean_vendor_id = re.sub(r"[^A-Za-z0-9]", "", assessment.vendor_id).upper()
    ticket_id = f"TPRM-{timestamp.strftime('%Y%m%d')}-{clean_vendor_id}"

    actions: list[RemediationAction] = []

    # 1. Active CISA KEV findings (Critical)
    for kev in assessment.threat_intel.kev_findings:
        actions.append(
            RemediationAction(
                category="Known Exploited Vulnerability",
                priority="Critical",
                title=f"Verify patch status for CISA KEV {kev.cve_id} ({kev.product})",
                details=(
                    f"CISA added {kev.cve_id} ({kev.vendor_project} {kev.product}) to the KEV "
                    f"catalog on {kev.date_added}. Obtain vendor patch attestation and compensating "
                    f"controls immediately. Summary: {kev.short_description}"
                ),
                framework_refs=["CISA KEV", "NIST SP 800-53 SI-2"],
            )
        )

    # 2. Historical public data breach findings
    for breach in assessment.threat_intel.breach_findings:
        data_classes = ", ".join(breach.data_classes[:6]) if breach.data_classes else "Unspecified"
        actions.append(
            RemediationAction(
                category="Public Data Breach",
                priority="Critical" if assessment.data_sensitivity == "high" else "High",
                title=f"Review vendor breach incident '{breach.name}' ({breach.breach_date})",
                details=(
                    f"Public breach recorded for domain {breach.domain} affecting ~{breach.pwn_count:,} "
                    f"records (data classes: {data_classes}). Request root-cause analysis (RCA), "
                    f"confirmation of non-impact to customer data, and remediation verification."
                ),
                framework_refs=["SOC 2 CC7.4", "NIST SP 800-53 IR-4"],
            )
        )

    # 3. External Attack Surface findings (TLS cert / DNS SPF & DMARC)
    surface = assessment.threat_intel.attack_surface
    if surface is not None:
        if surface.tls_valid is False:
            actions.append(
                RemediationAction(
                    category="External Attack Surface",
                    priority="Critical",
                    title=f"Remediate invalid or expired TLS certificate on {surface.domain}",
                    details=(
                        f"Public HTTPS probe flagged invalid/expired TLS certificate "
                        f"(detail: {surface.tls_error or 'expired'}). Request immediate renewal "
                        f"and automated certificate lifecycle monitoring."
                    ),
                    framework_refs=["CSA CAIQ CEK-03", "NIST SP 800-53 SC-8"],
                )
            )
        elif (
            surface.tls_valid is True
            and surface.tls_days_remaining is not None
            and surface.tls_days_remaining <= 30
        ):
            actions.append(
                RemediationAction(
                    category="External Attack Surface",
                    priority="Medium",
                    title=f"TLS certificate expiring soon on {surface.domain} ({surface.tls_days_remaining}d left)",
                    details=(
                        f"Certificate expires on {surface.tls_expires_at}. Verify automated renewal "
                        f"is active to prevent service outage."
                    ),
                    framework_refs=["CSA CAIQ CEK-03"],
                )
            )
        if surface.dmarc_present is False:
            actions.append(
                RemediationAction(
                    category="External Attack Surface",
                    priority="High",
                    title=f"Missing DMARC DNS record on {surface.domain}",
                    details=(
                        f"No TXT record found at _dmarc.{surface.domain}. Without DMARC enforcement, "
                        f"attackers can spoof vendor emails for phishing/BEC."
                    ),
                    framework_refs=["NIST SP 800-177", "CISA BOD 18-01"],
                )
            )
        if surface.spf_present is False:
            actions.append(
                RemediationAction(
                    category="External Attack Surface",
                    priority="Medium",
                    title=f"Missing SPF DNS record on {surface.domain}",
                    details=(
                        f"No v=spf1 TXT record found for {surface.domain}. Publish an authorized "
                        f"SPF policy to restrict unauthorized outbound mail servers."
                    ),
                    framework_refs=["NIST SP 800-177"],
                )
            )

    # 4. Critical & High NVD CVEs (excluding already-listed KEVs)
    kev_ids = {k.cve_id for k in assessment.threat_intel.kev_findings}
    for cve in assessment.threat_intel.cve_findings:
        if cve.cve_id in kev_ids:
            continue
        actions.append(
            RemediationAction(
                category="Critical/High CVE",
                priority="Critical" if cve.severity == "CRITICAL" else "High",
                title=f"Assess exposure to {cve.cve_id} ({cve.severity}, CVSS {cve.cvss_score})",
                details=(
                    f"Published {cve.published}. Confirm whether hosted/deployed vendor product "
                    f"versions are affected and provide remediation ETA. Details: {cve.description}"
                ),
                framework_refs=["NIST SP 800-53 RA-5", "SOC 2 CC7.1"],
            )
        )

    # 5. Failed / partial questionnaire security controls
    for gap in assessment.control_gaps:
        actions.append(
            RemediationAction(
                category="Control Gap",
                priority=gap.severity,
                title=f"Remediate {gap.status.lower()} control: {gap.control_id} ({gap.domain})",
                details=(
                    f"Status: {gap.status} | Observed: {gap.observed_value!r} | Expected: {gap.expected_value}. "
                    f"{gap.remediation_guidance}"
                ),
                framework_refs=gap.framework_refs,
            )
        )

    actions.sort(key=lambda item: PRIORITY_ORDER.get(item.priority, 99))

    summary = (
        f"[TPRM Remediation] {assessment.vendor_name} ({assessment.vendor_id}) scored "
        f"{assessment.composite_score:.2f}/100 (threshold: {assessment.risk_threshold:.2f}, "
        f"risk: {assessment.risk_tier})"
    )

    return RemediationTicket(
        ticket_id=ticket_id,
        created_at=timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        due_date=due_dt.strftime("%Y-%m-%d"),
        priority=priority,
        status="OPEN",
        vendor_id=assessment.vendor_id,
        vendor_name=assessment.vendor_name,
        vendor_domain=assessment.domain,
        vendor_contact=assessment.security_contact,
        data_sensitivity=assessment.data_sensitivity,
        composite_score=assessment.composite_score,
        risk_threshold=assessment.risk_threshold,
        score_shortfall=assessment.score_shortfall,
        risk_tier=assessment.risk_tier,
        summary=summary,
        actions=actions,
    )


def render_ticket_markdown(ticket: RemediationTicket) -> str:
    """Render a RemediationTicket as a clean Markdown issue body."""
    lines = [
        f"# {ticket.ticket_id}: {ticket.vendor_name} Vendor Risk Remediation",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Ticket ID** | `{ticket.ticket_id}` |",
        f"| **Status** | `{ticket.status}` |",
        f"| **Priority** | **{ticket.priority}** |",
        f"| **Due Date (SLA)** | `{ticket.due_date}` |",
        f"| **Vendor** | {ticket.vendor_name} (`{ticket.vendor_id}`) |",
        f"| **Vendor Domain** | `{ticket.vendor_domain}` |",
        f"| **Security Contact** | `{ticket.vendor_contact}` |",
        f"| **Data Sensitivity** | `{ticket.data_sensitivity.upper()}` |",
        f"| **Composite Score** | **{ticket.composite_score:.2f} / 100** |",
        f"| **Required Threshold** | `{ticket.risk_threshold:.2f}` (Shortfall: `-{ticket.score_shortfall:.2f}`) |",
        f"| **Risk Rating** | `{ticket.risk_tier}` |",
        "",
        "## Prioritized Remediation Actions",
        "",
    ]

    if not ticket.actions:
        lines.append("_No specific findings recorded._")
    else:
        for idx, action in enumerate(ticket.actions, start=1):
            refs = ", ".join(action.framework_refs) if action.framework_refs else "N/A"
            lines.extend(
                [
                    f"### {idx}. [{action.priority}] {action.title}",
                    f"- **Category:** {action.category}",
                    f"- **Framework Mapping:** {refs}",
                    f"- **Action Required:** {action.details}",
                    "",
                ]
            )

    if ticket.external_ref:
        lines.extend(["---", f"**External Tracker Reference:** {ticket.external_ref}", ""])

    return "\n".join(lines)


def build_jira_issue_payload(
    ticket: RemediationTicket, markdown_body: str, project_key: str = "TPRM"
) -> dict[str, Any]:
    """Construct a Jira Cloud REST API v3 issue JSON payload."""
    return {
        "fields": {
            "project": {"key": project_key},
            "summary": ticket.summary,
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": markdown_body[:30000]}],
                    }
                ],
            },
            "issuetype": {"name": "Task"},
            "priority": {"name": ticket.priority},
            "duedate": ticket.due_date,
            "labels": [
                "tprm",
                "vendor-risk",
                f"risk-{ticket.risk_tier.lower()}",
                f"sensitivity-{ticket.data_sensitivity.lower()}",
            ],
        }
    }


def build_github_issue_payload(
    ticket: RemediationTicket, markdown_body: str
) -> dict[str, Any]:
    """Construct a GitHub Issues REST API JSON payload."""
    return {
        "title": ticket.summary,
        "body": markdown_body,
        "labels": [
            "tprm",
            "vendor-risk",
            f"risk:{ticket.risk_tier.lower()}",
            f"priority:{ticket.priority.lower()}",
        ],
    }


class TicketDispatcher:
    """Writes local ticket artifacts (MD + canonical/Jira/GitHub JSON) and optionally posts live."""

    def __init__(self, output_dir: str | Path, provider: str = "local") -> None:
        self.output_dir = Path(output_dir)
        self.tickets_dir = self.output_dir / "tickets"
        self.provider = provider.lower().strip()

    def _dispatch_jira(self, payload: dict[str, Any]) -> str | None:
        base_url = os.environ.get("JIRA_BASE_URL", "").rstrip("/")
        email = os.environ.get("JIRA_EMAIL", "")
        token = os.environ.get("JIRA_API_TOKEN", "")
        if not all([base_url, email, token]):
            raise RuntimeError(
                "Jira provider requires JIRA_BASE_URL, JIRA_EMAIL, and JIRA_API_TOKEN env vars."
            )

        auth = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            f"{base_url}/rest/api/3/issue",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Basic {auth}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            issue_key = data.get("key")
            return f"{base_url}/browse/{issue_key}" if issue_key else None

    def _dispatch_github(self, payload: dict[str, Any]) -> str | None:
        token = os.environ.get("GITHUB_TOKEN", "")
        repo = os.environ.get("GITHUB_REPO", "")
        if not all([token, repo]):
            raise RuntimeError(
                "GitHub provider requires GITHUB_TOKEN and GITHUB_REPO (owner/repo) env vars."
            )

        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/issues",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "TechnicalGRC-VendorRiskScorer/2.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("html_url")

    def emit(self, ticket: RemediationTicket) -> dict[str, Path]:
        """Persist ticket artifacts locally (JSON, MD, mock Jira JSON, mock GitHub JSON)."""
        self.tickets_dir.mkdir(parents=True, exist_ok=True)
        markdown_body = render_ticket_markdown(ticket)

        jira_project = os.environ.get("JIRA_PROJECT_KEY", "TPRM")
        jira_payload = build_jira_issue_payload(ticket, markdown_body, project_key=jira_project)
        github_payload = build_github_issue_payload(ticket, markdown_body)

        if self.provider == "jira":
            try:
                ticket.external_ref = self._dispatch_jira(jira_payload)
            except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
                LOGGER.error("Jira dispatch failed for %s: %s", ticket.ticket_id, exc)
        elif self.provider == "github":
            try:
                ticket.external_ref = self._dispatch_github(github_payload)
            except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
                LOGGER.error("GitHub dispatch failed for %s: %s", ticket.ticket_id, exc)
        elif self.provider != "local":
            raise ValueError(f"Unsupported ticket provider: {self.provider!r}")

        if ticket.external_ref:
            markdown_body = render_ticket_markdown(ticket)
            jira_payload = build_jira_issue_payload(ticket, markdown_body, project_key=jira_project)
            github_payload = build_github_issue_payload(ticket, markdown_body)

        stem = _sanitize_filename(ticket.ticket_id)
        paths = {
            "json": self.tickets_dir / f"{stem}.json",
            "markdown": self.tickets_dir / f"{stem}.md",
            "jira_payload": self.tickets_dir / f"{stem}_jira.json",
            "github_payload": self.tickets_dir / f"{stem}_github.json",
        }

        paths["json"].write_text(json.dumps(ticket.to_dict(), indent=2), encoding="utf-8")
        paths["markdown"].write_text(markdown_body, encoding="utf-8")
        paths["jira_payload"].write_text(json.dumps(jira_payload, indent=2), encoding="utf-8")
        paths["github_payload"].write_text(json.dumps(github_payload, indent=2), encoding="utf-8")
        return paths


def _format_surface_summary(a: RiskAssessment) -> str:
    s = a.threat_intel.attack_surface
    if s is None:
        return "Skipped"
    tls = "TLS:OK" if s.tls_valid is True else ("TLS:FAIL" if s.tls_valid is False else "TLS:N/A")
    spf = "SPF:OK" if s.spf_present is True else ("SPF:MISS" if s.spf_present is False else "SPF:N/A")
    dmarc = (
        f"DMARC:{s.dmarc_policy or 'OK'}"
        if s.dmarc_present is True
        else ("DMARC:MISS" if s.dmarc_present is False else "DMARC:N/A")
    )
    return f"{tls} / {spf} / {dmarc}"


def _render_html_report(
    assessments: list[RiskAssessment],
    tickets: list[RemediationTicket],
    generated_at: str,
) -> str:
    ticket_by_vendor = {t.vendor_id: t for t in tickets}
    total = len(assessments)
    remediation_count = sum(1 for a in assessments if a.requires_remediation)
    critical_count = sum(1 for a in assessments if a.risk_tier == "CRITICAL")
    high_count = sum(1 for a in assessments if a.risk_tier == "HIGH")
    avg_score = round(sum(a.composite_score for a in assessments) / total, 2) if total else 0.0

    rows_html: list[str] = []
    details_html: list[str] = []

    for a in assessments:
        t = ticket_by_vendor.get(a.vendor_id)
        tier_cls = a.risk_tier.lower()
        ticket_badge = (
            f'<span class="badge badge-{t.priority.lower()}">{html.escape(t.ticket_id)} ({html.escape(t.priority)})</span>'
            if t
            else '<span class="badge badge-pass">PASS</span>'
        )
        surface_str = html.escape(_format_surface_summary(a))
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(a.vendor_id)}</code></td>"
            f"<td><strong>{html.escape(a.vendor_name)}</strong><br><small>{html.escape(a.domain)}</small></td>"
            f"<td><span class='pill pill-{html.escape(a.data_sensitivity)}'>{html.escape(a.data_sensitivity.upper())}</span></td>"
            f"<td class='num'>{a.questionnaire_score:.1f}</td>"
            f"<td class='num'>{a.data_sensitivity_score:.1f}</td>"
            f"<td class='num'>{a.threat_intel_score:.1f}</td>"
            f"<td class='num'><strong>{a.composite_score:.2f}</strong></td>"
            f"<td><span class='badge badge-{tier_cls}'>{html.escape(a.risk_tier)}</span></td>"
            f"<td><small>{len(a.threat_intel.kev_findings)} KEV · {len(a.threat_intel.cve_findings)} CVE · {len(a.threat_intel.breach_findings)} Breach<br>{surface_str}</small></td>"
            f"<td>{ticket_badge}</td>"
            "</tr>"
        )

        # Vendor detail block
        gap_items = "".join(
            f"<li><strong>[{html.escape(g.severity)} / {html.escape(g.status)}]</strong> "
            f"<code>{html.escape(g.control_id)}</code> (observed: <code>{html.escape(str(g.observed_value))}</code>, expected: <code>{html.escape(g.expected_value)}</code>) — {html.escape(g.remediation_guidance)}</li>"
            for g in a.control_gaps
        ) or "<li>No questionnaire control gaps detected.</li>"

        threat_items_list: list[str] = []
        for k in a.threat_intel.kev_findings:
            threat_items_list.append(
                f"<li><strong>[CISA KEV]</strong> <code>{html.escape(k.cve_id)}</code> ({html.escape(k.vendor_project)} {html.escape(k.product)}) — {html.escape(k.short_description)}</li>"
            )
        for b in a.threat_intel.breach_findings:
            threat_items_list.append(
                f"<li><strong>[HIBP Breach]</strong> {html.escape(b.name)} ({html.escape(b.breach_date)}, ~{b.pwn_count:,} records)</li>"
            )
        for c in a.threat_intel.cve_findings[:5]:
            threat_items_list.append(
                f"<li><strong>[NVD {html.escape(c.severity)}]</strong> <code>{html.escape(c.cve_id)}</code> (CVSS {c.cvss_score}) — {html.escape(c.description)}</li>"
            )
        threat_items = "".join(threat_items_list) or "<li>No external KEV, Critical/High CVE, or breach records matched.</li>"

        notes_items = "".join(
            f"<li><code>{html.escape(k)}</code>: {html.escape(v)}</li>"
            for k, v in a.parsed_text_notes.items()
        )
        notes_section = (
            f"<h4>Unstructured Narrative Parsing Audit</h4><ul>{notes_items}</ul>"
            if notes_items
            else ""
        )

        details_html.append(
            f"<details class='vendor-card'>"
            f"<summary><strong>{html.escape(a.vendor_name)}</strong> ({html.escape(a.vendor_id)}) — "
            f"Composite Score: <strong>{a.composite_score:.2f}</strong> · Risk: <span class='badge badge-{tier_cls}'>{html.escape(a.risk_tier)}</span></summary>"
            f"<div class='card-body'>"
            f"<h4>Control Gaps ({len(a.control_gaps)})</h4><ul>{gap_items}</ul>"
            f"<h4>External Threat & Breach Signals</h4><ul>{threat_items}</ul>"
            f"{notes_section}"
            f"</div></details>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Third-Party Vendor Risk Assessment Dashboard</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#f1f5f9; --border:#334155; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; line-height: 1.5; }}
  .container {{ max-width: 1280px; margin: 0 auto; }}
  h1, h2 {{ margin-top: 0; }}
  .subtitle {{ color: var(--muted); margin-bottom: 1.5rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
  .kpi .label {{ color: var(--muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.8rem; font-weight: 700; margin-top: 0.25rem; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border-radius: 10px; overflow: hidden; margin-bottom: 2rem; }}
  th, td {{ padding: 0.75rem 0.85rem; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ background: #0b1220; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  td.num, th.num {{ text-align: right; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
  .badge-low, .badge-pass {{ background: #14532d; color: #86efac; }}
  .badge-medium {{ background: #713f12; color: #fde047; }}
  .badge-high {{ background: #7c2d12; color: #fdba74; }}
  .badge-critical {{ background: #7f1d1d; color: #fca5a5; }}
  .pill {{ display: inline-block; padding: 0.15rem 0.45rem; border-radius: 6px; font-size: 0.75rem; font-weight: 600; background: #334155; }}
  .pill-high {{ background: #4c1d95; color: #ddd6fe; }}
  .pill-medium {{ background: #1e3a8a; color: #bfdbfe; }}
  .pill-low {{ background: #1e293b; color: #cbd5e1; border: 1px solid #475569; }}
  code {{ background: #0b1220; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.85em; }}
  .vendor-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 0.75rem; padding: 0.75rem 1rem; }}
  .vendor-card summary {{ cursor: pointer; }}
  .card-body {{ margin-top: 0.75rem; padding-top: 0.75rem; border-top: 1px solid var(--border); }}
  ul {{ padding-left: 1.25rem; }}
  li {{ margin-bottom: 0.35rem; }}
</style>
</head>
<body>
<div class="container">
  <h1>Automated Third-Party Vendor Risk Assessment</h1>
  <p class="subtitle">Generated UTC: <code>{html.escape(generated_at)}</code> · Weights: 40% CAIQ Controls / 30% Data Sensitivity / 30% Threat &amp; Attack Surface Intel</p>

  <div class="kpis">
    <div class="kpi"><div class="label">Vendors Evaluated</div><div class="val">{total}</div></div>
    <div class="kpi"><div class="label">Average Score</div><div class="val">{avg_score:.1f} / 100</div></div>
    <div class="kpi"><div class="label">Critical / High Risk</div><div class="val">{critical_count} / {high_count}</div></div>
    <div class="kpi"><div class="label">Tickets Generated</div><div class="val">{remediation_count}</div></div>
  </div>

  <h2>Vendor Risk Scorecard</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th><th>Vendor</th><th>Data Sens.</th>
        <th class="num">Controls (40%)</th><th class="num">Sens. (30%)</th><th class="num">Threat (30%)</th>
        <th class="num">Composite</th><th>Risk Tier</th><th>External Signals</th><th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>

  <h2>Detailed Vendor Findings &amp; Narrative Parsing Audit</h2>
  {"".join(details_html)}
</div>
</body>
</html>
"""


def write_summary_reports(
    assessments: list[RiskAssessment],
    tickets: list[RemediationTicket],
    output_dir: str | Path,
) -> dict[str, Path]:
    """Write consolidated JSON, Markdown, and HTML executive risk reports."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    json_report_path = out_path / "risk_report.json"
    md_report_path = out_path / "risk_report.md"
    html_report_path = out_path / "risk_report.html"

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ticket_by_vendor = {t.vendor_id: t for t in tickets}

    report_payload = {
        "generated_at": generated_at,
        "total_vendors": len(assessments),
        "vendors_below_threshold": sum(1 for a in assessments if a.requires_remediation),
        "tickets_generated": len(tickets),
        "assessments": [a.to_dict() for a in assessments],
        "tickets": [t.to_dict() for t in tickets],
    }
    json_report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

    lines = [
        "# Third-Party Vendor Risk Executive Summary",
        "",
        f"- **Generated (UTC):** `{generated_at}`",
        f"- **Scoring Weights:** `40%` CAIQ Questionnaire Controls · `30%` Data Sensitivity · `30%` Live Threat & Attack Surface Intel",
        f"- **Vendors Evaluated:** `{report_payload['total_vendors']}`",
        f"- **High/Critical or Below Threshold:** `{report_payload['vendors_below_threshold']}`",
        f"- **Remediation Tickets Generated:** `{report_payload['tickets_generated']}` (Markdown + Jira & GitHub Issue JSON payloads)",
        "",
        "## Vendor Risk Scorecard",
        "",
        "| Vendor ID | Vendor Name | Domain | Data Sens. | Controls (40%) | Sens. (30%) | Threat (30%) | Composite | Risk Tier | External Signals | Remediation Ticket |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- | :--- |",
    ]

    for a in assessments:
        ticket = ticket_by_vendor.get(a.vendor_id)
        ticket_col = f"`{ticket.ticket_id}` ({ticket.priority})" if ticket else "None (Pass)"
        signals = (
            f"{len(a.threat_intel.kev_findings)} KEV, "
            f"{len(a.threat_intel.cve_findings)} CVE, "
            f"{len(a.threat_intel.breach_findings)} Breach, "
            f"{_format_surface_summary(a)}"
        )
        lines.append(
            f"| `{a.vendor_id}` | {a.vendor_name} | `{a.domain}` | {a.data_sensitivity.upper()} | "
            f"{a.questionnaire_score:.1f} | {a.data_sensitivity_score:.1f} | "
            f"{a.threat_intel_score:.1f} | **{a.composite_score:.2f}** | "
            f"`{a.risk_tier}` | {signals} | {ticket_col} |"
        )

    # Add messy-text parsing audit summary if any narratives were parsed
    parsed_vendors = [a for a in assessments if a.parsed_text_notes]
    if parsed_vendors:
        lines.extend(["", "## Unstructured Vendor Narrative Parsing Audit", ""])
        for a in parsed_vendors:
            lines.append(f"### {a.vendor_name} (`{a.vendor_id}`)")
            for field_name, note in a.parsed_text_notes.items():
                lines.append(f"- **`{field_name}`**: {note}")
            lines.append("")

    md_report_path.write_text("\n".join(lines), encoding="utf-8")
    html_report_path.write_text(
        _render_html_report(assessments, tickets, generated_at), encoding="utf-8"
    )

    return {
        "json": json_report_path,
        "markdown": md_report_path,
        "html": html_report_path,
    }
