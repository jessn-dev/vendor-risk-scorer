#!/usr/bin/env python3
"""Automated Third-Party Vendor Risk Scorer CLI.

Ingests CSA CAIQ / SIG Lite vendor security questionnaires (JSON or CSV, including
Yes/No/Partial and unstructured narrative responses), enriches each vendor with
live public threat, breach, and external attack surface intelligence (HIBP /breaches,
NIST NVD CVE API v2.0, CISA KEV catalog, TLS cert & DNS SPF/DMARC checks),
calculates a weighted composite risk score (40% controls / 30% data sensitivity /
30% external threat intel), generates Markdown + HTML executive summaries, and
auto-generates mock Jira/GitHub Issue remediation payloads for High/Critical vendors.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from src.ingest import load_questionnaires
from src.models import RemediationTicket, RiskAssessment, ThreatIntelReport, VendorQuestionnaire
from src.scorer import VendorRiskScorer, load_scoring_config
from src.threat_feeds import ThreatFeedClient
from src.ticketing import (
    TicketDispatcher,
    build_remediation_ticket,
    write_summary_reports,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_INPUT = BASE_DIR / "data" / "vendors.json"
DEFAULT_CONFIG = BASE_DIR / "config" / "scoring_weights.json"
DEFAULT_MOCK_FEEDS = BASE_DIR / "data" / "mock_threat_feeds.json"
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Calculate weighted third-party vendor risk scores from CAIQ/SIG Lite questionnaires "
            "and public threat/breach/attack-surface feeds, auto-generating Markdown/HTML reports "
            "and Jira/GitHub remediation ticket payloads for High/Critical vendors."
        )
    )
    parser.add_argument(
        "-i",
        "--input",
        default=str(DEFAULT_INPUT),
        help=f"Path to vendor questionnaire file (.json or .csv) (default: {DEFAULT_INPUT}).",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=str(DEFAULT_CONFIG),
        help=f"Path to scoring weights/threshold JSON config (default: {DEFAULT_CONFIG}).",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help=f"Directory for executive reports and remediation tickets (default: {DEFAULT_OUTPUT_DIR}).",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=float,
        default=None,
        help="Override global minimum acceptable composite score (0-100) for all vendors.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use local mock threat/breach/attack-surface feeds instead of calling live APIs.",
    )
    parser.add_argument(
        "--fallback-offline",
        action="store_true",
        help="If a live external API call fails, fall back to local mock feeds.",
    )
    parser.add_argument(
        "--skip-attack-surface",
        action="store_true",
        help="Skip TLS certificate and DNS SPF/DMARC checks.",
    )
    parser.add_argument(
        "--mock-feeds",
        default=str(DEFAULT_MOCK_FEEDS),
        help=f"Path to local mock threat feed JSON (default: {DEFAULT_MOCK_FEEDS}).",
    )
    parser.add_argument(
        "--export-feeds-snapshot",
        default=None,
        help="Optional path to save collected threat/breach/attack-surface telemetry as a reusable JSON snapshot (e.g., for Stlite on GitHub Pages).",
    )
    parser.add_argument(
        "--ticket-provider",
        choices=("local", "jira", "github"),
        default="local",
        help="Ticketing backend for remediation tickets (default: local mock payloads).",
    )
    parser.add_argument(
        "--fail-on-threshold-breach",
        action="store_true",
        help="Exit with code 2 if one or more vendors require remediation (CI/CD gate).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose logging.",
    )
    return parser


def _print_scorecard(
    assessments: list[RiskAssessment], tickets: list[RemediationTicket]
) -> None:
    ticket_map = {t.vendor_id: t for t in tickets}
    header = (
        f"{'ID':<8} {'VENDOR NAME':<24} {'SENS.':<7} "
        f"{'CTRL40':>6} {'SENS30':>6} {'THRT30':>6} {'SCORE':>7} "
        f"{'RISK':<9} {'TICKET'}"
    )
    print("\n" + header)
    print("-" * len(header))
    for a in assessments:
        ticket = ticket_map.get(a.vendor_id)
        ticket_str = f"{ticket.ticket_id} [{ticket.priority}]" if ticket else "PASS"
        print(
            f"{a.vendor_id:<8} {a.vendor_name[:24]:<24} {a.data_sensitivity.upper():<7} "
            f"{a.questionnaire_score:>6.1f} {a.data_sensitivity_score:>6.1f} "
            f"{a.threat_intel_score:>6.1f} {a.composite_score:>7.2f} "
            f"{a.risk_tier:<9} {ticket_str}"
        )
    print()


def _export_feeds_snapshot(
    vendors: list[VendorQuestionnaire],
    reports: dict[str, ThreatIntelReport],
    snapshot_path: str | Path,
) -> Path:
    """Serialize collected threat/breach/attack-surface telemetry for browser/Stlite consumption."""
    kev_by_id: dict[str, dict[str, str]] = {}
    nvd_cves: dict[str, list[dict[str, object]]] = {}
    breaches: dict[str, list[dict[str, object]]] = {}
    attack_surface: dict[str, dict[str, object]] = {}

    for vendor in vendors:
        rep = reports[vendor.vendor_id]
        for k in rep.kev_findings:
            kev_by_id[k.cve_id] = {
                "cveID": k.cve_id,
                "vendorProject": k.vendor_project,
                "product": k.product,
                "dateAdded": k.date_added,
                "shortDescription": k.short_description,
            }
        if rep.cve_findings and vendor.product_keywords:
            primary_kw = vendor.product_keywords[0]
            nvd_cves[primary_kw] = [
                {
                    "cve_id": c.cve_id,
                    "severity": c.severity,
                    "cvss_score": c.cvss_score,
                    "published": c.published,
                    "description": c.description,
                }
                for c in rep.cve_findings
            ]
        if rep.breach_findings:
            breaches[vendor.domain] = [
                {
                    "name": b.name,
                    "domain": b.domain,
                    "breach_date": b.breach_date,
                    "pwn_count": b.pwn_count,
                    "data_classes": b.data_classes,
                    "is_verified": b.is_verified,
                }
                for b in rep.breach_findings
            ]
        if rep.attack_surface is not None:
            s = rep.attack_surface
            attack_surface[vendor.domain] = {
                "tls_valid": s.tls_valid,
                "tls_version": s.tls_version,
                "tls_expires_at": s.tls_expires_at,
                "tls_days_remaining": s.tls_days_remaining,
                "tls_error": s.tls_error,
                "spf_present": s.spf_present,
                "spf_record": s.spf_record,
                "dmarc_present": s.dmarc_present,
                "dmarc_policy": s.dmarc_policy,
                "dmarc_record": s.dmarc_record,
                "dns_error": s.dns_error,
            }

    payload = {
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cisa_kev": list(kev_by_id.values()),
        "nvd_cves": nvd_cves,
        "breaches": breaches,
        "attack_surface": attack_surface,
    }
    dest = Path(snapshot_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    config = load_scoring_config(args.config)
    vendors = load_questionnaires(args.input)

    feed_client = ThreatFeedClient(
        offline=args.offline,
        mock_feeds_path=args.mock_feeds,
        fallback_to_offline=args.fallback_offline,
        check_attack_surface=not args.skip_attack_surface,
    )
    scorer = VendorRiskScorer(config, threshold_override=args.threshold)
    dispatcher = TicketDispatcher(args.output_dir, provider=args.ticket_provider)

    assessments: list[RiskAssessment] = []
    tickets: list[RemediationTicket] = []
    threat_reports: dict[str, ThreatIntelReport] = {}

    for vendor in vendors:
        threat_report = feed_client.collect(vendor)
        threat_reports[vendor.vendor_id] = threat_report
        assessment = scorer.assess(vendor, threat_report)
        assessments.append(assessment)

        if assessment.requires_remediation:
            ticket = build_remediation_ticket(assessment, config)
            dispatcher.emit(ticket)
            tickets.append(ticket)

    if args.export_feeds_snapshot:
        snap = _export_feeds_snapshot(vendors, threat_reports, args.export_feeds_snapshot)
        print(f"Threat feed snapshot exported to: {snap}")

    report_paths = write_summary_reports(assessments, tickets, args.output_dir)
    _print_scorecard(assessments, tickets)

    print(
        "Executive reports written to:\n"
        f"  - HTML Dashboard : {report_paths['html']}\n"
        f"  - Markdown Report: {report_paths['markdown']}\n"
        f"  - JSON Report    : {report_paths['json']}"
    )
    if tickets:
        print(
            f"Generated {len(tickets)} remediation ticket bundle(s) "
            f"(Markdown + Jira & GitHub Issue JSON payloads) in: {Path(args.output_dir) / 'tickets'}"
        )
    else:
        print("All evaluated vendors met the required risk threshold. No tickets generated.")

    if args.fail_on_threshold_breach and tickets:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
