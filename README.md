# Automated Third-Party Vendor Risk Scorer

**Continuous TPRM & Compliance-as-Code Engine** — combining CSA CAIQ / SIG Lite security questionnaires with live public threat, breach, and attack-surface telemetry to automate weighted vendor risk scoring and remediation ticketing.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](vendor_risk_scorer.py)
[![Continuous Risk Monitor](https://github.com/jessn-dev/vendor-risk-scorer/actions/workflows/vendor-risk-monitor.yml/badge.svg)](https://github.com/jessn-dev/vendor-risk-scorer/actions/workflows/vendor-risk-monitor.yml)
[![Streamlit on GitHub Pages](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages%20(Stlite)-FF4B4B?logo=streamlit&logoColor=white)](https://jessn-dev.github.io/vendor-risk-scorer/)
[![Static Risk Report](https://img.shields.io/badge/Executive%20Report-HTML%20Dashboard-0EA5E9)](https://jessn-dev.github.io/vendor-risk-scorer/report.html)

> **Live Demo:** Launch the interactive Streamlit dashboard directly in your browser at **[jessn-dev.github.io/vendor-risk-scorer](https://jessn-dev.github.io/vendor-risk-scorer/)** (powered by serverless Stlite / WebAssembly with weekly & on-push live threat snapshots), or view the instant static executive summary at **[jessn-dev.github.io/vendor-risk-scorer/report.html](https://jessn-dev.github.io/vendor-risk-scorer/report.html)**.

![Automated Third-Party Vendor Risk Scorer — Live Interactive Demo](docs/dashboard_demo.gif)

<details>
<summary><strong>📸 View Static Dashboard Screenshots (KPI Scorecard · Vendor Drill-Down · Jira Export)</strong></summary>

| Executive KPIs & Color-Coded Scorecard | Vendor Risk Drill-Down |
| :---: | :---: |
| ![Executive KPIs & Scorecard](docs/vendor_risk_kpis.png) | ![Vendor Risk Drill-Down](docs/vendor_risk_drilldown.png) |

**Automated Remediation Ticket & Mock Jira Cloud JSON Export**
![Mock Jira JSON Export](docs/vendor_risk_jira_export.png)

</details>

---

## 1. Business Problem & GRC Alignment

### The Problem
Traditional Third-Party Risk Management (TPRM) relies on point-in-time spreadsheets (SIG Lite / CAIQ) reviewed once a year. That manual workflow is slow, inconsistent when vendors return unstructured narrative paragraphs, and completely blind to real-world security events—such as an actively exploited CISA KEV vulnerability, a newly disclosed critical CVE, an expired TLS certificate, or a public breach—occurring between annual assessments.

This engine bridges static governance attestations and live threat intelligence into a repeatable, auditable **Compliance-as-Code** workflow.

### Framework Mapping

| Tool Capability | NIST CSF 2.0 | SOC 2 Trust Services Criteria | ISO/IEC 27001:2022 |
| :--- | :--- | :--- | :--- |
| **Vendor questionnaire ingestion, narrative normalization & data tiering** | `GV.SC-01`, `GV.SC-04` | `CC9.2` (Vendor & Business Partner Risk) | `A.5.19` (Information Security in Supplier Relationships) |
| **Continuous CVE & CISA KEV active exploitation monitoring** | `ID.RA-01`, `DE.CM-09` | `CC7.1` (Vulnerability Detection & Monitoring) | `A.5.21` (Managing Information Security in ICT Supply Chain) |
| **External attack-surface verification (TLS expiry, SPF & DMARC)** | `ID.AM-02`, `PR.DS-02` | `CC6.7` (Transmission & Boundary Protection) | `A.8.20`, `A.8.24` (Network Security & Cryptography) |
| **Automated SLA-driven remediation ticket generation (Jira / GitHub)** | `RS.MI-02` | `CC7.4` (Incident & Risk Response) | `A.5.22` (Monitoring, Review & Change Management of Supplier Services) |

---

## 2. Risk Scoring Methodology

Each vendor receives a transparent **Composite Security Score from `0` to `100`** (higher = stronger security posture), calculated from three weighted pillars configured in [config/scoring_weights.json](config/scoring_weights.json):

$$\text{Composite Score} = 0.40 \times \text{Control Posture} + 0.30 \times \text{Data Sensitivity} + 0.30 \times \text{Live Threat and Surface}$$

| Pillar | Weight | Plain-English Scoring Logic |
| :--- | :---: | :--- |
| **1. Control Questionnaire Posture** | **40%** | Evaluates **15 high-impact CSA CAIQ / SIG Lite controls** across 4 equal domains (*Compliance & Governance*, *IAM*, *Data Protection & SIEM*, *IR & Business Continuity*). Structured answers score `Yes = 100%`, `Partial = 50%`, `No = 0%`; SLA/RTO hours evaluate against contractual targets (`<= 72h` breach notification, `<= 24h` RTO). Unstructured vendor response paragraphs are automatically normalized by [src/text_parser.py](src/text_parser.py) with an audit trail. |
| **2. Inherent Data Sensitivity** | **30%** | Reflects business impact of data shared with the vendor: `Low` (Internal/Public) = `100`, `Medium` (Confidential) = `70`, `High` (Restricted PII/PHI/PCI/Credentials) = `40`. High-sensitivity vendors naturally require stronger controls and cleaner external signals to pass. |
| **3. Live External Threat & Attack Surface** | **30%** | Starts at `100` and applies capped deductions so a single noisy feed cannot overwhelm verified controls: **CISA KEV** (`-20` each, max `-50`), **NIST NVD Critical/High CVEs** (`-8`/`-4`, deduplicated against KEV, max `-25`), **HIBP Breaches** (`-15` + `-10` if within 24 months, max `-35`), and **TLS/DNS** (`-20` expired/invalid TLS, `-8` expiring `<= 30d`, `-10` missing DMARC, `-8` missing SPF, max `-30`). |

### Risk Tiers & Automated SLA Triggers

| Composite Score | Risk Tier | Approval Decision | Automated Action & SLA |
| :---: | :--- | :--- | :--- |
| **`80 – 100`** | **LOW** | Approved | Standard annual review (90-day advisory SLA if gaps exist) |
| **`65 – 79.99`** | **MEDIUM** | Approved with Monitoring | Continuous monitoring; optional proactive remediation (60-day SLA) |
| **`45 – 64.99`** | **HIGH** | **Below Threshold (`< 65`)** | Auto-generates **High** priority Jira/GitHub remediation ticket (**30-day SLA**) |
| **`0 – 44.99`** | **CRITICAL** | **Blocking / Escalation** | Auto-generates **Critical** priority blocking Jira/GitHub ticket (**7-day SLA**) & escalates to Security Leadership / CISO |

> **Model Tuning & Justification:** See [analysis/scoring_calibration.ipynb](analysis/scoring_calibration.ipynb) for the weight sensitivity comparison (`60/20/20` vs. `40/30/30` vs. `30/20/50` vs. `35/45/20`) and threshold calibration sweep.

---

## 3. Architecture & Data Sources

```mermaid
flowchart LR
    A["vendors.json / vendors.csv<br/>(15 CAIQ Controls + Narrative Text)"] --> D["Ingestion & Text Parser<br/>(src/ingest.py, src/text_parser.py)"]
    B["Live Threat & Breach APIs<br/>(HIBP /breaches, NIST NVD v2.0, CISA KEV)"] --> E["Enrichment Engine<br/>(src/threat_feeds.py)"]
    C["External Attack Surface<br/>(TLS Cert Probe + DNS SPF/DMARC)"] --> E
    D --> F["Weighted Scoring Engine<br/>(40% Controls / 30% Sens / 30% Threat)"]
    E --> F
    F --> G["Interactive Streamlit Dashboard<br/>(app.py via Stlite on GitHub Pages)"]
    F --> H["HTML / Markdown / JSON<br/>Executive Reports"]
    F --> I["Mock Jira v3 & GitHub Issue<br/>Remediation Payloads"]
```

### External Data Sources & Rate-Limit Handling

| Source | Endpoint / Method | Auth & Rate-Limit Handling |
| :--- | :--- | :--- |
| **Have I Been Pwned (HIBP)** | `GET /api/v3/breaches?domain=<domain>` | Public & unauthenticated; optional `HIBP_API_KEY` header supported. Gracefully handles 404/rate limits. |
| **NIST NVD CVE API v2.0** | `GET /rest/json/cves/2.0?keywordSearch=<product>` | Public (5 req/30s without key); supports optional `NVD_API_KEY` env var for 50 req/30s. |
| **CISA KEV Catalog** | `known_exploited_vulnerabilities.json` | Completely public, zero auth; fetched once and cached in memory per run. |
| **TLS & Email Security (DNS)** | Python `ssl`/`socket` (`:443`) + DNS-over-HTTPS (`dns.google`) | Zero paid keys or external packages; probes live TLS expiry and SPF/DMARC TXT records. |
| **Offline / CI Snapshot Fallback** | `data/mock_threat_feeds.json` & `live_threat_feeds.json` | `--offline` for deterministic demos/tests; `--fallback-offline` prevents API outages from breaking CI pipelines; GitHub Actions exports `live_threat_feeds.json` for serverless browser rendering. |

---

## 4. Quickstart & Local Setup

### Run the Interactive Streamlit Dashboard Locally
```bash
git clone https://github.com/jessn-dev/vendor-risk-scorer.git
cd vendor-risk-scorer
pip install -r requirements.txt
streamlit run app.py
```

### Preview the Serverless GitHub Pages App (No Installs Required)
```bash
python3 -m http.server 8000
# Open http://localhost:8000/ in your browser
```

### Run the Zero-Dependency CLI & Unit Tests
```bash
python3 -m unittest discover -s tests -v
python3 vendor_risk_scorer.py --input data/vendors.json --fallback-offline
```

### Continuous Monitoring Automation (GitHub Actions + GitHub Pages)
The workflow in [`.github/workflows/vendor-risk-monitor.yml`](.github/workflows/vendor-risk-monitor.yml) automatically runs on a **weekly schedule (Mondays 06:00 UTC)** and on **every push** to `vendors.json`, `scoring_weights.json`, `src/`, or `app.py`:
1. Executes the unit test suite (`tests/test_scorer.py`).
2. Queries live public threat, breach, and TLS/DNS feeds using the zero-dependency Python CLI (`--fallback-offline`) and exports `live_threat_feeds.json`.
3. Publishes the Markdown scorecard to the GitHub Actions Job Summary and uploads all remediation ticket bundles (`*_jira.json`, `*_github.json`, `*.md`) as artifacts.
4. Deploys the live interactive **Streamlit (Stlite)** dashboard (`/`) and static executive HTML report (`/report.html`) directly to **GitHub Pages**.

*(Optional)* Add `NVD_API_KEY` or `HIBP_API_KEY` under **Repository Settings → Secrets and variables → Actions** for higher API rate limits, and enable **Settings → Pages → Source: GitHub Actions**.

---

## License & Disclaimer

Licensed under the [MIT License](LICENSE).

> **Disclaimer:** This project is built for portfolio demonstration, security engineering experimentation, and educational purposes. It uses synthetic vendor questionnaire profiles alongside public third-party threat and vulnerability feeds. Output risk scores, control mappings, and remediation tickets do **not** constitute legal, regulatory, or formal audit advice and should not be relied upon as the sole basis for procurement or compliance decisions.
