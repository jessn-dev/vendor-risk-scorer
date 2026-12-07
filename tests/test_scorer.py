"""Unit tests for the Automated Third-Party Vendor Risk Scorer."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import vendor_risk_scorer
from src.ingest import load_questionnaires
from src.models import (
    AttackSurfaceReport,
    BreachFinding,
    CveFinding,
    KevFinding,
    ThreatIntelReport,
)
from src.scorer import VendorRiskScorer, load_scoring_config
from src.text_parser import parse_hours_response, parse_tristate_response
from src.threat_feeds import ThreatFeedClient
from src.ticketing import TicketDispatcher, build_remediation_ticket, write_summary_reports

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT_DIR / "config" / "scoring_weights.json"
VENDORS_JSON = ROOT_DIR / "data" / "vendors.json"
VENDORS_CSV = ROOT_DIR / "data" / "vendors.csv"
MOCK_FEEDS = ROOT_DIR / "data" / "mock_threat_feeds.json"


class TestTextParser(unittest.TestCase):
    def test_tristate_narrative_parsing(self) -> None:
        val, note = parse_tristate_response(
            "Yes, hardware MFA is enforced for all staff and admin accounts.",
            "mfa_enforced_all_staff",
        )
        self.assertEqual(val, "yes")
        self.assertIsNotNone(note)

        val, note = parse_tristate_response(
            "Hardware MFA is enforced for engineering, though contractors are migrating by Q3.",
            "mfa_enforced_all_staff",
        )
        self.assertEqual(val, "partial")
        self.assertIsNotNone(note)

        val, note = parse_tristate_response(
            "We currently hold a SOC 2 Type I report only and are working toward Type II.",
            "soc2_type2",
        )
        self.assertEqual(val, "partial")

        val, note = parse_tristate_response(
            "We do not currently hold ISO 27001 certification and have no plans this year.",
            "iso27001_certified",
        )
        self.assertEqual(val, "no")

        val, _ = parse_tristate_response(
            "No, MFA is optional and not enforced across legacy administrative portals.",
            "mfa_enforced_all_staff",
        )
        self.assertEqual(val, "no")

    def test_hours_narrative_parsing(self) -> None:
        hrs, note = parse_hours_response("We notify within 48 hours of confirmation.", "breach_notification_sla_hours")
        self.assertEqual(hrs, 48.0)
        self.assertIsNotNone(note)

        hrs, _ = parse_hours_response("Within 5 business days following triage.", "breach_notification_sla_hours")
        self.assertEqual(hrs, 120.0)

        hrs, _ = parse_hours_response("Contractual 4-hour RTO for core APIs.", "rto_hours")
        self.assertEqual(hrs, 4.0)

        hrs, _ = parse_hours_response("No formal SLA is defined; best-effort only.", "breach_notification_sla_hours")
        self.assertEqual(hrs, 999.0)


class TestVendorRiskScorer(unittest.TestCase):
    def setUp(self) -> None:
        self.config = load_scoring_config(CONFIG_PATH)
        self.ref_date = datetime(2026, 6, 1, tzinfo=timezone.utc)

    def test_json_and_csv_ingestion_parity(self) -> None:
        json_vendors = load_questionnaires(VENDORS_JSON)
        csv_vendors = load_questionnaires(VENDORS_CSV)
        self.assertEqual(len(json_vendors), 7)
        self.assertEqual(len(csv_vendors), 7)
        for jv, cv in zip(json_vendors, csv_vendors):
            self.assertEqual(jv, cv)

        # Verify messy narratives were parsed and recorded
        v4 = next(v for v in json_vendors if v.vendor_id == "VND-004")
        self.assertEqual(v4.responses["soc2_type2"], "partial")
        self.assertEqual(v4.responses["iso27001_certified"], "no")
        self.assertEqual(v4.responses["breach_notification_sla_hours"], 999.0)
        self.assertIn("soc2_type2", v4.parsed_text_notes)

    def test_invalid_input_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "bad.json"
            bad_json.write_text(json.dumps([{"vendor_name": "Missing ID"}]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_questionnaires(bad_json)

            bad_ext = Path(tmp) / "vendors.yaml"
            bad_ext.write_text("vendors: []", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_questionnaires(bad_ext)

    def test_weighted_40_30_30_scoring_and_attack_surface(self) -> None:
        vendors = load_questionnaires(VENDORS_JSON)
        client = ThreatFeedClient(offline=True, mock_feeds_path=MOCK_FEEDS)
        scorer = VendorRiskScorer(self.config, reference_date=self.ref_date)

        results = {v.vendor_id: scorer.assess(v, client.collect(v)) for v in vendors}

        # VND-001: Low sensitivity (100), perfect controls (100), clean threat/surface (100) -> 100.0
        v1 = results["VND-001"]
        self.assertEqual(v1.questionnaire_score, 100.0)
        self.assertEqual(v1.data_sensitivity_score, 100.0)
        self.assertEqual(v1.threat_intel_score, 100.0)
        self.assertEqual(v1.composite_score, 100.0)
        self.assertEqual(v1.risk_tier, "LOW")
        self.assertFalse(v1.requires_remediation)

        # VND-004: High sensitivity (40), weak controls, KEV + Critical CVE + Breach + expired TLS + missing DMARC -> CRITICAL
        v4 = results["VND-004"]
        self.assertEqual(v4.risk_tier, "CRITICAL")
        self.assertTrue(v4.requires_remediation)
        self.assertEqual(v4.threat_penalties["attack_surface_penalty"], 30.0)  # 20 expired TLS + 10 missing DMARC
        self.assertLess(v4.composite_score, 45.0)

        # VND-003: High sensitivity, weak controls, KEV + High CVE + expiring TLS -> CRITICAL/HIGH
        v3 = results["VND-003"]
        self.assertTrue(v3.requires_remediation)
        self.assertEqual(v3.threat_penalties["attack_surface_penalty"], 8.0)  # TLS expiring in 14d

    def test_kev_and_cve_no_double_penalty(self) -> None:
        vendors = load_questionnaires(VENDORS_JSON)
        v1 = vendors[0]
        threat = ThreatIntelReport(
            vendor_id=v1.vendor_id,
            source_mode="offline",
            kev_findings=[
                KevFinding("CVE-2025-0001", "Acme", "Storage", "2025-05-01", "Exploited bug")
            ],
            cve_findings=[
                CveFinding("CVE-2025-0001", "CRITICAL", 9.8, "2025-05-01", "Same CVE"),
                CveFinding("CVE-2025-0002", "CRITICAL", 9.1, "2025-05-02", "Different CVE"),
            ],
            breach_findings=[
                BreachFinding("OldBreach", v1.domain, "2020-01-01", 1000, ["Emails"], True)
            ],
            attack_surface=AttackSurfaceReport(
                domain=v1.domain,
                tls_valid=True,
                tls_version="TLSv1.3",
                tls_days_remaining=120,
                spf_present=False,
                dmarc_present=False,
            ),
        )
        scorer = VendorRiskScorer(self.config, reference_date=self.ref_date)
        assessment = scorer.assess(v1, threat)
        self.assertEqual(assessment.threat_penalties["cisa_kev_penalty"], 20.0)
        self.assertEqual(assessment.threat_penalties["nvd_cve_penalty"], 8.0)
        self.assertEqual(assessment.threat_penalties["breach_penalty"], 15.0)
        self.assertEqual(assessment.threat_penalties["attack_surface_penalty"], 18.0)  # 10 DMARC + 8 SPF
        self.assertEqual(assessment.threat_intel_score, 39.0)

    def test_cli_outputs_html_md_json_and_jira_github_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exit_code = vendor_risk_scorer.main(
                [
                    "--input",
                    str(VENDORS_CSV),
                    "--output-dir",
                    tmp,
                    "--offline",
                    "--fail-on-threshold-breach",
                ]
            )
            self.assertEqual(exit_code, 2)

            out_dir = Path(tmp)
            self.assertTrue((out_dir / "risk_report.json").exists())
            self.assertTrue((out_dir / "risk_report.md").exists())
            self.assertTrue((out_dir / "risk_report.html").exists())
            self.assertIn("Vendor Risk Assessment", (out_dir / "risk_report.html").read_text(encoding="utf-8"))

            tickets_dir = out_dir / "tickets"
            jira_files = list(tickets_dir.glob("*_jira.json"))
            github_files = list(tickets_dir.glob("*_github.json"))
            md_files = list(tickets_dir.glob("*.md"))

            self.assertGreaterEqual(len(jira_files), 2)
            self.assertEqual(len(jira_files), len(github_files))
            self.assertEqual(len(jira_files), len(md_files))

            # Validate Jira and GitHub payload structures
            jira_payload = json.loads(jira_files[0].read_text(encoding="utf-8"))
            self.assertIn("fields", jira_payload)
            self.assertIn("summary", jira_payload["fields"])

            gh_payload = json.loads(github_files[0].read_text(encoding="utf-8"))
            self.assertIn("title", gh_payload)
            self.assertIn("body", gh_payload)
            self.assertIn("labels", gh_payload)

    def test_ticket_builder_includes_attack_surface_actions(self) -> None:
        vendors = load_questionnaires(VENDORS_JSON)
        client = ThreatFeedClient(offline=True, mock_feeds_path=MOCK_FEEDS)
        scorer = VendorRiskScorer(self.config, reference_date=self.ref_date)
        v4 = next(v for v in vendors if v.vendor_id == "VND-004")
        assessment = scorer.assess(v4, client.collect(v4))

        ticket = build_remediation_ticket(assessment, self.config, now=self.ref_date)
        self.assertEqual(ticket.priority, "Critical")
        self.assertEqual(ticket.due_date, "2026-06-08")
        categories = {a.category for a in ticket.actions}
        self.assertIn("External Attack Surface", categories)
        self.assertIn("Known Exploited Vulnerability", categories)

        with tempfile.TemporaryDirectory() as tmp:
            dispatcher = TicketDispatcher(tmp, provider="local")
            paths = dispatcher.emit(ticket)
            for p in paths.values():
                self.assertTrue(p.exists())
            reports = write_summary_reports([assessment], [ticket], tmp)
            for p in reports.values():
                self.assertTrue(p.exists())


    def test_export_feeds_snapshot_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_path = Path(tmp) / "live_threat_feeds.json"
            exit_code = vendor_risk_scorer.main(
                [
                    "--input",
                    str(VENDORS_JSON),
                    "--output-dir",
                    tmp,
                    "--offline",
                    "--export-feeds-snapshot",
                    str(snap_path),
                ]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(snap_path.exists())

            snap_data = json.loads(snap_path.read_text(encoding="utf-8"))
            self.assertIn("captured_at", snap_data)
            self.assertIn("cisa_kev", snap_data)
            self.assertIn("attack_surface", snap_data)

            # Verify the exported snapshot reloads cleanly in ThreatFeedClient
            vendors = load_questionnaires(VENDORS_JSON)
            reloaded_client = ThreatFeedClient(offline=True, mock_feeds_path=snap_path)
            v4 = next(v for v in vendors if v.vendor_id == "VND-004")
            rep = reloaded_client.collect(v4)
            self.assertGreaterEqual(len(rep.kev_findings), 1)
            self.assertIsNotNone(rep.attack_surface)
            self.assertFalse(rep.attack_surface.tls_valid)


if __name__ == "__main__":
    unittest.main()
