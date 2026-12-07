"""Interactive Streamlit Dashboard for the Automated Third-Party Vendor Risk Scorer.

Run locally:
    streamlit run app.py

Deploy free on Streamlit Community Cloud:
    Point to `vendor-risk-scorer/app.py` with `vendor-risk-scorer/requirements.txt`.
"""

from __future__ import annotations

import copy
import html
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from src.ingest import load_questionnaires
from src.models import RiskAssessment, ThreatIntelReport, VendorQuestionnaire
from src.scorer import VendorRiskScorer, load_scoring_config
from src.threat_feeds import ThreatFeedClient
from src.ticketing import (
    build_github_issue_payload,
    build_jira_issue_payload,
    build_remediation_ticket,
    render_ticket_markdown,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_JSON = BASE_DIR / "data" / "vendors.json"
DEFAULT_CSV = BASE_DIR / "data" / "vendors.csv"
DEFAULT_CONFIG = BASE_DIR / "config" / "scoring_weights.json"
DEFAULT_MOCK_FEEDS = BASE_DIR / "data" / "mock_threat_feeds.json"
DEFAULT_LIVE_SNAPSHOT = BASE_DIR / "data" / "live_threat_feeds.json"
IS_BROWSER_WASM = sys.platform == "emscripten"

RISK_BADGE_COLORS = {
    "LOW": "background-color: #14532d; color: #86efac; font-weight: 700;",
    "MEDIUM": "background-color: #713f12; color: #fde047; font-weight: 700;",
    "HIGH": "background-color: #7c2d12; color: #fdba74; font-weight: 700;",
    "CRITICAL": "background-color: #7f1d1d; color: #fca5a5; font-weight: 700;",
}


@st.cache_data(ttl=1800, show_spinner="Querying threat, breach, and attack-surface feeds...")
def collect_threat_intel_cached(
    vendors_signature: tuple[tuple[str, str, tuple[str, ...]], ...],
    offline: bool,
    fallback_offline: bool,
    check_attack_surface: bool,
    feeds_file: str,
) -> dict[str, ThreatIntelReport]:
    """Cache external threat intel calls per vendor for 30 minutes to respect public API rate limits."""
    client = ThreatFeedClient(
        offline=offline,
        mock_feeds_path=feeds_file,
        fallback_to_offline=fallback_offline,
        check_attack_surface=check_attack_surface,
    )
    reports: dict[str, ThreatIntelReport] = {}
    for vendor_id, domain, keywords in vendors_signature:
        stub = VendorQuestionnaire(
            vendor_id=vendor_id,
            vendor_name=vendor_id,
            domain=domain,
            product_keywords=list(keywords),
            data_sensitivity="medium",
            data_classification="",
            security_contact="",
            responses={},
        )
        reports[vendor_id] = client.collect(stub)
    return reports


def _read_snapshot_timestamp(path: Path) -> str | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get("captured_at")
    except Exception:
        return None


def _load_uploaded_vendors(uploaded_file: Any) -> list[VendorQuestionnaire]:
    suffix = Path(uploaded_file.name).suffix.lower() or ".json"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(uploaded_file.getvalue())
        tmp_path = Path(tmp.name)
    try:
        return load_questionnaires(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _format_surface(assessment: RiskAssessment) -> str:
    s = assessment.threat_intel.attack_surface
    if s is None:
        return "Skipped"
    tls = "TLS OK" if s.tls_valid is True else ("TLS FAIL" if s.tls_valid is False else "TLS N/A")
    spf = "SPF OK" if s.spf_present is True else ("SPF MISS" if s.spf_present is False else "SPF N/A")
    dmarc = (
        f"DMARC ({s.dmarc_policy or 'ok'})"
        if s.dmarc_present is True
        else ("DMARC MISS" if s.dmarc_present is False else "DMARC N/A")
    )
    return f"{tls} · {spf} · {dmarc}"


def _build_failure_summary(assessment: RiskAssessment) -> str:
    reasons: list[str] = []
    failed_gaps = [g for g in assessment.control_gaps if g.status == "Failed"]
    partial_gaps = [g for g in assessment.control_gaps if g.status == "Partial"]
    if failed_gaps:
        top_names = ", ".join(g.control_id for g in failed_gaps[:3])
        extra = f" (+{len(failed_gaps) - 3} more)" if len(failed_gaps) > 3 else ""
        reasons.append(f"{len(failed_gaps)} failed control(s): {top_names}{extra}")
    if partial_gaps:
        reasons.append(f"{len(partial_gaps)} partial control(s)")
    if assessment.threat_intel.kev_findings:
        reasons.append(f"{len(assessment.threat_intel.kev_findings)} active CISA KEV CVE(s)")
    if assessment.threat_intel.cve_findings:
        reasons.append(f"{len(assessment.threat_intel.cve_findings)} Critical/High NVD CVE(s)")
    if assessment.threat_intel.breach_findings:
        reasons.append(f"{len(assessment.threat_intel.breach_findings)} historical breach(es)")

    surface = assessment.threat_intel.attack_surface
    if surface is not None:
        if surface.tls_valid is False:
            reasons.append("invalid/expired TLS certificate")
        if surface.dmarc_present is False:
            reasons.append("missing DMARC record")
        if surface.spf_present is False:
            reasons.append("missing SPF record")

    return " + ".join(reasons) if reasons else "Elevated inherent data sensitivity risk."


def _style_risk_cell(val: str) -> str:
    return RISK_BADGE_COLORS.get(str(val).upper(), "")


def _show_loading_overlay(placeholder: Any, title: str, subtitle: str) -> None:
    """Render a full-viewport translucent loading screen while vendor parameters are processed."""
    placeholder.markdown(
        f"""
        <style>
        @keyframes tprm-spin {{
          0% {{ transform: rotate(0deg); }}
          100% {{ transform: rotate(360deg); }}
        }}
        .tprm-loading-backdrop {{
          position: fixed;
          inset: 0;
          z-index: 999999;
          background: rgba(15, 23, 42, 0.72);
          backdrop-filter: blur(4px);
          display: flex;
          align-items: center;
          justify-content: center;
        }}
        .tprm-loading-card {{
          background: #1e293b;
          border: 1px solid #38bdf8;
          border-radius: 14px;
          padding: 1.75rem 2.25rem;
          text-align: center;
          box-shadow: 0 20px 50px rgba(0, 0, 0, 0.55);
          max-width: 440px;
        }}
        .tprm-spinner {{
          width: 44px;
          height: 44px;
          border: 4px solid rgba(56, 189, 248, 0.25);
          border-top-color: #38bdf8;
          border-radius: 50%;
          animation: tprm-spin 0.8s linear infinite;
          margin: 0 auto 1rem auto;
        }}
        .tprm-loading-title {{
          color: #f8fafc;
          font-size: 1.05rem;
          font-weight: 700;
          margin-bottom: 0.35rem;
        }}
        .tprm-loading-sub {{
          color: #94a3b8;
          font-size: 0.88rem;
        }}
        </style>
        <div class="tprm-loading-backdrop">
          <div class="tprm-loading-card">
            <div class="tprm-spinner"></div>
            <div class="tprm-loading-title">{html.escape(title)}</div>
            <div class="tprm-loading-sub">{html.escape(subtitle)}</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    time.sleep(0.05)


def main() -> None:
    st.set_page_config(
        page_title="Automated Third-Party Vendor Risk Scorer",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("🛡️ Automated Third-Party Vendor Risk Scorer")
    st.caption(
        "CSA CAIQ / SIG Lite questionnaire ingestion + live public threat intelligence "
        "(HIBP, NIST NVD CVE v2.0, CISA KEV, TLS/SPF/DMARC) + automated Jira/GitHub remediation ticketing."
    )

    base_config = load_scoring_config(DEFAULT_CONFIG)

    # ------------------------------------------------------------------
    # Sidebar Configuration
    # ------------------------------------------------------------------
    with st.sidebar:
        st.header("⚙️ Assessment Controls")

        dataset_choice = st.radio(
            "Vendor Questionnaire Source",
            options=("Built-in vendors.json (7 vendors)", "Built-in vendors.csv (7 vendors)", "Upload custom JSON/CSV"),
            index=0,
        )
        uploaded_file = None
        if dataset_choice == "Upload custom JSON/CSV":
            uploaded_file = st.file_uploader("Upload questionnaire file", type=["json", "csv"])

        st.divider()
        snapshot_ts = _read_snapshot_timestamp(DEFAULT_LIVE_SNAPSHOT)
        if IS_BROWSER_WASM:
            st.caption("🌐 Running serverless in-browser via **Stlite (WebAssembly)** on GitHub Pages.")
            if snapshot_ts:
                feed_options = (
                    f"CI Live API Snapshot ({snapshot_ts})",
                    "Deterministic Demo Feeds",
                )
            else:
                feed_options = ("Deterministic Demo Feeds",)
            feed_mode = st.radio(
                "Threat & Attack-Surface Telemetry",
                options=feed_options,
                index=0,
                help=(
                    "GitHub Actions fetches live HIBP, NIST NVD, CISA KEV, TLS, and SPF/DMARC "
                    "telemetry on every push & weekly schedule, bypassing browser CORS limits."
                ),
            )
            offline_mode = True
            feeds_file = (
                str(DEFAULT_LIVE_SNAPSHOT)
                if feed_mode.startswith("CI Live API Snapshot")
                else str(DEFAULT_MOCK_FEEDS)
            )
            fallback_offline = True
        else:
            live_opts = ["Offline Demo Feeds (Instant)", "Live Public APIs (HIBP + NVD + KEV + TLS/DNS)"]
            if snapshot_ts:
                live_opts.insert(0, f"CI Live API Snapshot ({snapshot_ts})")
            feed_mode = st.radio(
                "Threat & Attack-Surface Mode",
                options=tuple(live_opts),
                index=0,
                help="Offline/Snapshot mode is instant. Live mode queries public APIs in real time.",
            )
            if feed_mode.startswith("Live Public APIs"):
                offline_mode = False
                feeds_file = str(DEFAULT_MOCK_FEEDS)
            elif feed_mode.startswith("CI Live API Snapshot"):
                offline_mode = True
                feeds_file = str(DEFAULT_LIVE_SNAPSHOT)
            else:
                offline_mode = True
                feeds_file = str(DEFAULT_MOCK_FEEDS)
            fallback_offline = st.checkbox("Fallback to offline mock on API timeout", value=True)

        check_surface = st.checkbox("Include External Attack Surface (TLS + SPF/DMARC)", value=True)
        if IS_BROWSER_WASM:
            st.markdown("[📄 Open Static Executive Report](./report.html)")

        st.divider()
        st.subheader("Weighted Scoring Tuning")
        w_controls = st.slider("Questionnaire Controls Weight", 0.10, 0.80, 0.40, 0.05)
        w_sensitivity = st.slider("Data Sensitivity Weight", 0.10, 0.60, 0.30, 0.05)
        w_threat = st.slider("Live Threat & Surface Weight", 0.10, 0.60, 0.30, 0.05)
        w_sum = w_controls + w_sensitivity + w_threat
        st.caption(
            f"Normalized weights: **Controls {w_controls / w_sum:.0%}** · "
            f"**Sensitivity {w_sensitivity / w_sum:.0%}** · **Threat {w_threat / w_sum:.0%}**"
        )
        threshold = st.slider("Minimum Acceptable Score Threshold", 40.0, 90.0, 65.0, 1.0)

        st.divider()
        st.subheader("Table Filters")
        selected_tiers = st.multiselect(
            "Risk Tiers",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )
        selected_sens = st.multiselect(
            "Data Sensitivity",
            options=["high", "medium", "low"],
            default=["high", "medium", "low"],
        )

    # ------------------------------------------------------------------
    # Load Questionnaires & Enrich
    # ------------------------------------------------------------------
    try:
        if dataset_choice == "Upload custom JSON/CSV":
            if uploaded_file is None:
                st.info("Upload a `.json` or `.csv` vendor questionnaire file in the sidebar to begin.")
                st.stop()
            vendors = _load_uploaded_vendors(uploaded_file)
        elif dataset_choice.startswith("Built-in vendors.csv"):
            vendors = load_questionnaires(DEFAULT_CSV)
        else:
            vendors = load_questionnaires(DEFAULT_JSON)
    except Exception as exc:
        st.error(f"Failed to load vendor questionnaires: {exc}")
        st.stop()

    tuned_config = copy.deepcopy(base_config)
    tuned_config["component_weights"] = {
        "questionnaire": round(w_controls / w_sum, 4),
        "data_sensitivity": round(w_sensitivity / w_sum, 4),
        "threat_intel": round(w_threat / w_sum, 4),
    }

    vendors_sig = tuple((v.vendor_id, v.domain, tuple(v.product_keywords)) for v in vendors)

    loading_overlay = st.empty()
    _show_loading_overlay(
        loading_overlay,
        "Processing Submitted Parameters…",
        f"Evaluating {len(vendors)} vendor(s) with updated risk weights and threshold ({threshold:.0f}).",
    )
    t_start = time.perf_counter()
    try:
        threat_reports = collect_threat_intel_cached(
            vendors_sig,
            offline=offline_mode,
            fallback_offline=fallback_offline,
            check_attack_surface=check_surface,
            feeds_file=feeds_file,
        )

        scorer = VendorRiskScorer(tuned_config, threshold_override=threshold)
        assessments: list[RiskAssessment] = [
            scorer.assess(v, threat_reports[v.vendor_id]) for v in vendors
        ]
        assessments.sort(key=lambda a: a.composite_score)
    finally:
        loading_overlay.empty()
    elapsed = time.perf_counter() - t_start

    run_sig = (
        vendors_sig,
        tuned_config["component_weights"]["questionnaire"],
        tuned_config["component_weights"]["data_sensitivity"],
        tuned_config["component_weights"]["threat_intel"],
        threshold,
        offline_mode,
        check_surface,
        feeds_file,
    )
    if st.session_state.get("last_tprm_sig") and st.session_state["last_tprm_sig"] != run_sig:
        st.toast(f"Scored {len(assessments)} vendors in {elapsed:.2f}s", icon="✅")
    st.session_state["last_tprm_sig"] = run_sig

    st.caption(
        f"✅ **Parameters processed** — {len(assessments)} vendors scored in `{elapsed:.2f}s` "
        f"(Threshold `{threshold:.0f}` · Weights `{w_controls / w_sum:.0%}/{w_sensitivity / w_sum:.0%}/{w_threat / w_sum:.0%}`)"
    )

    # ------------------------------------------------------------------
    # Top-Level Executive KPI Row
    # ------------------------------------------------------------------
    total_vendors = len(assessments)
    critical_count = sum(1 for a in assessments if a.risk_tier == "CRITICAL")
    high_count = sum(1 for a in assessments if a.risk_tier == "HIGH")
    total_kevs = sum(len(a.threat_intel.kev_findings) for a in assessments)
    tickets_needed = sum(1 for a in assessments if a.requires_remediation)
    avg_score = round(sum(a.composite_score for a in assessments) / total_vendors, 1) if total_vendors else 0.0

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Total Vendors", total_vendors, f"Avg Score: {avg_score}/100")
    kpi2.metric("Critical Risk Vendors", critical_count, f"{high_count} High Risk", delta_color="inverse")
    kpi3.metric("Active CISA KEV Matches", total_kevs, "Exploited in the wild", delta_color="inverse")
    kpi4.metric("Remediation Tickets Triggered", tickets_needed, f"Threshold < {threshold:.0f}", delta_color="inverse")

    st.divider()

    # ------------------------------------------------------------------
    # Interactive Color-Coded Vendor Risk Table
    # ------------------------------------------------------------------
    filtered = [
        a
        for a in assessments
        if a.risk_tier in selected_tiers and a.data_sensitivity in selected_sens
    ]

    st.subheader("📊 Vendor Risk Scorecard")
    if not filtered:
        st.warning("No vendors match the current sidebar filters.")
        st.stop()

    table_rows = [
        {
            "Vendor ID": a.vendor_id,
            "Vendor Name": a.vendor_name,
            "Domain": a.domain,
            "Data Sensitivity": a.data_sensitivity.upper(),
            "Controls": a.questionnaire_score,
            "Sensitivity": a.data_sensitivity_score,
            "Threat Intel": a.threat_intel_score,
            "Composite Score": a.composite_score,
            "Risk Tier": a.risk_tier,
            "CISA KEVs": len(a.threat_intel.kev_findings),
            "NVD CVEs": len(a.threat_intel.cve_findings),
            "Breaches": len(a.threat_intel.breach_findings),
            "Attack Surface": _format_surface(a),
            "Remediation": "Ticket Required" if a.requires_remediation else "Pass",
        }
        for a in filtered
    ]
    df = pd.DataFrame(table_rows)

    try:
        styled_df = (
            df.style.map(_style_risk_cell, subset=["Risk Tier"])
            .format(
                {
                    "Controls": "{:.1f}",
                    "Sensitivity": "{:.1f}",
                    "Threat Intel": "{:.1f}",
                    "Composite Score": "{:.2f}",
                }
            )
        )
        st.dataframe(styled_df, use_container_width=True, hide_index=True)
    except Exception:
        st.dataframe(df, use_container_width=True, hide_index=True)

    # Visual Composite Score Comparison
    with st.expander("📈 Composite Score Breakdown Chart", expanded=False):
        chart_df = df.set_index("Vendor Name")[["Controls", "Sensitivity", "Threat Intel", "Composite Score"]]
        st.bar_chart(chart_df, horizontal=True)

    st.divider()

    # ------------------------------------------------------------------
    # Vendor Drill-Down Panel & Mock Jira / GitHub Ticket Export
    # ------------------------------------------------------------------
    st.subheader("🔍 Vendor Risk Drill-Down & Remediation Export")
    vendor_options = {
        f"{a.vendor_id} — {a.vendor_name} ({a.risk_tier} · {a.composite_score:.2f}/100)": a
        for a in filtered
    }
    selected_label = st.selectbox("Select a vendor to inspect", list(vendor_options.keys()), index=0)
    selected: RiskAssessment = vendor_options[selected_label]

    failure_reason = _build_failure_summary(selected)
    if selected.requires_remediation:
        st.error(
            f"**Remediation Required ({selected.risk_tier} Risk — Score {selected.composite_score:.2f} / "
            f"Threshold {selected.risk_threshold:.2f}):** {failure_reason}"
        )
    else:
        st.success(
            f"**Vendor Approved ({selected.risk_tier} Risk — Score {selected.composite_score:.2f} / "
            f"Threshold {selected.risk_threshold:.2f}):** Meets risk threshold. Notable observations: {failure_reason}"
        )

    tab_gaps, tab_threats, tab_nlp, tab_ticket = st.tabs(
        [
            f"Control Gaps ({len(selected.control_gaps)})",
            "Live Threat Intel & Attack Surface",
            f"Narrative Parsing Audit ({len(selected.parsed_text_notes)})",
            "Remediation Ticket & Jira Export",
        ]
    )

    with tab_gaps:
        dcols = st.columns(len(selected.domain_scores) or 1)
        for col, d in zip(dcols, selected.domain_scores):
            label = d.domain.replace("_", " ").title()
            col.metric(label, f"{d.score:.1f}%", f"{d.passed_controls}/{d.total_controls} passed")

        if selected.control_gaps:
            gap_df = pd.DataFrame(
                [
                    {
                        "Severity": g.severity,
                        "Status": g.status,
                        "Control": g.control_id,
                        "Observed": str(g.observed_value),
                        "Expected": g.expected_value,
                        "Framework Mapping": ", ".join(g.framework_refs),
                        "Remediation Guidance": g.remediation_guidance,
                    }
                    for g in selected.control_gaps
                ]
            )
            st.dataframe(gap_df, use_container_width=True, hide_index=True)
        else:
            st.success("All 15 CSA CAIQ / SIG Lite questionnaire controls passed.")

    with tab_threats:
        p1, p2, p3, p4 = st.columns(4)
        p1.metric("CISA KEV Penalty", f"-{selected.threat_penalties.get('cisa_kev_penalty', 0):.0f}")
        p2.metric("NVD CVE Penalty", f"-{selected.threat_penalties.get('nvd_cve_penalty', 0):.0f}")
        p3.metric("HIBP Breach Penalty", f"-{selected.threat_penalties.get('breach_penalty', 0):.0f}")
        p4.metric("Attack Surface Penalty", f"-{selected.threat_penalties.get('attack_surface_penalty', 0):.0f}")

        if selected.threat_intel.kev_findings:
            st.markdown("#### 🚨 Active CISA KEV Vulnerabilities")
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "CVE ID": k.cve_id,
                            "Vendor / Project": k.vendor_project,
                            "Product": k.product,
                            "Date Added": k.date_added,
                            "Summary": k.short_description,
                        }
                        for k in selected.threat_intel.kev_findings
                    ]
                ),
                use_container_width=True,
                hide_index=True,
            )

        if selected.threat_intel.breach_findings:
            st.markdown("#### 🔓 Historical Public Data Breaches (HIBP)")
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Breach": b.name,
                            "Date": b.breach_date,
                            "Exposed Records": f"{b.pwn_count:,}",
                            "Data Classes": ", ".join(b.data_classes[:6]),
                        }
                        for b in selected.threat_intel.breach_findings
                    ]
                ),
                use_container_width=True,
                hide_index=True,
            )

        if selected.threat_intel.cve_findings:
            st.markdown("#### 🧩 Critical & High NVD CVEs")
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "CVE ID": c.cve_id,
                            "Severity": c.severity,
                            "CVSS": c.cvss_score,
                            "Published": c.published,
                            "Description": c.description,
                        }
                        for c in selected.threat_intel.cve_findings[:15]
                    ]
                ),
                use_container_width=True,
                hide_index=True,
            )

        surface = selected.threat_intel.attack_surface
        if surface is not None:
            st.markdown("#### 🌐 External Attack Surface (TLS & Email DNS)")
            s1, s2, s3 = st.columns(3)
            s1.info(
                f"**TLS Certificate**\n\n"
                f"Valid: `{surface.tls_valid}` · Version: `{surface.tls_version or 'N/A'}`\n\n"
                f"Expires: `{surface.tls_expires_at or 'N/A'}` ({surface.tls_days_remaining}d)"
            )
            s2.info(
                f"**SPF Record**\n\nPresent: `{surface.spf_present}`\n\n`{surface.spf_record or 'Not found'}`"
            )
            s3.info(
                f"**DMARC Record**\n\nPresent: `{surface.dmarc_present}` · Policy: `{surface.dmarc_policy or 'None'}`\n\n`{surface.dmarc_record or 'Not found'}`"
            )

        if selected.threat_intel.feed_errors:
            with st.expander("Feed Warnings / Fallback Notes"):
                for err in selected.threat_intel.feed_errors:
                    st.warning(err)

    with tab_nlp:
        if selected.parsed_text_notes:
            st.markdown("Unstructured free-text responses automatically normalized into structured control scores:")
            for field_name, note in selected.parsed_text_notes.items():
                st.markdown(f"- **`{field_name}`**: {note}")
        else:
            st.info("This vendor used structured Yes/No/Partial questionnaire answers (no unstructured paragraphs).")

    with tab_ticket:
        ticket = build_remediation_ticket(selected, tuned_config)
        md_body = render_ticket_markdown(ticket)
        jira_payload = build_jira_issue_payload(ticket, md_body)
        github_payload = build_github_issue_payload(ticket, md_body)

        if not selected.requires_remediation:
            st.info(
                "This vendor currently passes the risk threshold, so a ticket is not auto-triggered. "
                "You can still preview or export a proactive remediation ticket below."
            )

        b1, b2, b3 = st.columns(3)
        b1.download_button(
            label="📥 Export Mock Jira Issue JSON",
            data=json.dumps(jira_payload, indent=2),
            file_name=f"{ticket.ticket_id}_jira.json",
            mime="application/json",
            use_container_width=True,
            type="primary",
        )
        b2.download_button(
            label="📥 Export GitHub Issue JSON",
            data=json.dumps(github_payload, indent=2),
            file_name=f"{ticket.ticket_id}_github.json",
            mime="application/json",
            use_container_width=True,
        )
        b3.download_button(
            label="📥 Export Markdown Ticket",
            data=md_body,
            file_name=f"{ticket.ticket_id}.md",
            mime="text/markdown",
            use_container_width=True,
        )

        with st.expander("Preview Mock Jira Cloud REST API v3 Payload", expanded=False):
            st.json(jira_payload)

        st.markdown(md_body)


if __name__ == "__main__":
    main()
