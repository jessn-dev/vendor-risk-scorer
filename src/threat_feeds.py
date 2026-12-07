"""Public threat, breach, and external attack surface clients.

Free/public sources integrated (zero paid dependencies):
1. Have I Been Pwned (HIBP) v3 `/breaches` endpoint (public, unauthenticated)
2. NIST NVD CVE API v2.0 (`?keywordSearch=...`)
3. CISA Known Exploited Vulnerabilities (KEV) raw JSON catalog
4. External Attack Surface: Python `ssl`/`socket` TLS cert inspection + DNS-over-HTTPS SPF/DMARC checks
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import (
    AttackSurfaceReport,
    BreachFinding,
    CveFinding,
    KevFinding,
    ThreatIntelReport,
    VendorQuestionnaire,
)

LOGGER = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HIBP_BREACHES_URL = "https://haveibeenpwned.com/api/v3/breaches"
DOH_DNS_URL = "https://dns.google/resolve"
DEFAULT_USER_AGENT = "TechnicalGRC-VendorRiskScorer/2.0"


class ThreatFeedClient:
    """Fetches external vulnerability, breach, and attack surface telemetry for vendors."""

    def __init__(
        self,
        *,
        offline: bool = False,
        mock_feeds_path: str | Path | None = None,
        timeout_seconds: int = 12,
        nvd_api_key: str | None = None,
        hibp_api_key: str | None = None,
        fallback_to_offline: bool = False,
        check_attack_surface: bool = True,
    ) -> None:
        self.offline = offline
        self.fallback_to_offline = fallback_to_offline
        self.check_attack_surface = check_attack_surface
        self.timeout_seconds = timeout_seconds
        self.nvd_api_key = nvd_api_key or os.environ.get("NVD_API_KEY")
        self.hibp_api_key = hibp_api_key or os.environ.get("HIBP_API_KEY")
        self.mock_feeds_path = Path(mock_feeds_path) if mock_feeds_path else None

        self._kev_cache: list[dict[str, Any]] | None = None
        self._mock_data: dict[str, Any] | None = None

        if self.offline or self.fallback_to_offline:
            self._load_mock_data()

    def _load_mock_data(self) -> None:
        if not self.mock_feeds_path or not self.mock_feeds_path.exists():
            self._mock_data = {
                "cisa_kev": [],
                "nvd_cves": {},
                "breaches": {},
                "attack_surface": {},
            }
            return
        with self.mock_feeds_path.open("r", encoding="utf-8") as handle:
            self._mock_data = json.load(handle)

    def _http_get_json(self, url: str, headers: dict[str, str] | None = None) -> Any:
        req_headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        request = urllib.request.Request(url, headers=req_headers, method="GET")
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
            body = response.read().decode("utf-8")
            return json.loads(body)

    # ------------------------------------------------------------------
    # 1. CISA KEV Catalog (Raw JSON feed, no auth required)
    # ------------------------------------------------------------------
    def _get_kev_catalog_live(self) -> list[dict[str, Any]]:
        if self._kev_cache is None:
            LOGGER.info("Fetching live CISA KEV catalog from %s", CISA_KEV_URL)
            payload = self._http_get_json(CISA_KEV_URL)
            self._kev_cache = payload.get("vulnerabilities", [])
        return self._kev_cache

    @staticmethod
    def _match_kev_entries(
        entries: list[dict[str, Any]],
        keywords: list[str],
        known_cve_ids: set[str] | None = None,
    ) -> list[KevFinding]:
        lowered_keywords = [kw.lower() for kw in keywords if len(kw.strip()) >= 3]
        cve_set = known_cve_ids or set()
        matched: dict[str, KevFinding] = {}

        for item in entries:
            cve_id = str(item.get("cveID", "UNKNOWN"))
            vendor_proj = str(item.get("vendorProject", ""))
            product = str(item.get("product", ""))
            haystack = f"{vendor_proj} {product}".lower()

            if cve_id in cve_set or any(kw in haystack for kw in lowered_keywords):
                matched[cve_id] = KevFinding(
                    cve_id=cve_id,
                    vendor_project=vendor_proj,
                    product=product,
                    date_added=str(item.get("dateAdded", "")),
                    short_description=str(item.get("shortDescription", "")),
                )
        return list(matched.values())

    def _query_cisa_kev(
        self,
        vendor: VendorQuestionnaire,
        known_cve_ids: set[str],
        errors: list[str],
    ) -> list[KevFinding]:
        if self.offline:
            entries = (self._mock_data or {}).get("cisa_kev", [])
            return self._match_kev_entries(entries, vendor.product_keywords, known_cve_ids)

        try:
            entries = self._get_kev_catalog_live()
            return self._match_kev_entries(entries, vendor.product_keywords, known_cve_ids)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            msg = f"CISA KEV feed error: {exc}"
            LOGGER.warning("%s", msg)
            errors.append(msg)
            if self.fallback_to_offline and self._mock_data:
                return self._match_kev_entries(
                    self._mock_data.get("cisa_kev", []), vendor.product_keywords, known_cve_ids
                )
            return []

    # ------------------------------------------------------------------
    # 2. NIST NVD CVE API v2.0
    # ------------------------------------------------------------------
    @staticmethod
    def _extract_cvss(cve_obj: dict[str, Any]) -> tuple[str, float]:
        metrics = cve_obj.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30"):
            metric_list = metrics.get(key)
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                severity = str(cvss_data.get("baseSeverity", "UNKNOWN")).upper()
                score = float(cvss_data.get("baseScore", 0.0))
                return severity, score
        v2_list = metrics.get("cvssMetricV2")
        if v2_list:
            severity = str(v2_list[0].get("baseSeverity", "UNKNOWN")).upper()
            score = float(v2_list[0].get("cvssData", {}).get("baseScore", 0.0))
            return severity, score
        return "UNKNOWN", 0.0

    def _offline_cves_for(self, keywords: list[str]) -> list[CveFinding]:
        nvd_map = (self._mock_data or {}).get("nvd_cves", {})
        deduped: dict[str, CveFinding] = {}
        for kw in keywords:
            for item in nvd_map.get(kw, []):
                cve_id = str(item.get("cve_id", ""))
                if cve_id:
                    deduped[cve_id] = CveFinding(
                        cve_id=cve_id,
                        severity=str(item.get("severity", "UNKNOWN")).upper(),
                        cvss_score=float(item.get("cvss_score", 0.0)),
                        published=str(item.get("published", "")),
                        description=str(item.get("description", "")),
                    )
        return list(deduped.values())

    def _query_nvd_cves(self, vendor: VendorQuestionnaire, errors: list[str]) -> list[CveFinding]:
        if self.offline:
            return self._offline_cves_for(vendor.product_keywords)

        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else None
        deduped: dict[str, CveFinding] = {}
        for kw in vendor.product_keywords:
            query = urllib.parse.urlencode({"keywordSearch": kw, "resultsPerPage": 20})
            url = f"{NVD_CVE_API_URL}?{query}"
            try:
                payload = self._http_get_json(url, headers=headers)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                msg = f"NVD CVE feed error for '{kw}': {exc}"
                LOGGER.warning("%s", msg)
                errors.append(msg)
                if self.fallback_to_offline and self._mock_data:
                    for finding in self._offline_cves_for([kw]):
                        deduped[finding.cve_id] = finding
                continue

            for wrapper in payload.get("vulnerabilities", []):
                cve_obj = wrapper.get("cve", {})
                cve_id = str(cve_obj.get("id", ""))
                if not cve_id:
                    continue
                severity, score = self._extract_cvss(cve_obj)
                if severity not in {"CRITICAL", "HIGH"}:
                    continue
                descriptions = cve_obj.get("descriptions", [])
                en_desc = next(
                    (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                    "",
                )
                deduped[cve_id] = CveFinding(
                    cve_id=cve_id,
                    severity=severity,
                    cvss_score=score,
                    published=str(cve_obj.get("published", ""))[:10],
                    description=str(en_desc)[:240],
                )
        return list(deduped.values())

    # ------------------------------------------------------------------
    # 3. Have I Been Pwned (HIBP) v3 `/breaches` (Public, Unauthenticated)
    # ------------------------------------------------------------------
    def _offline_breaches_for(self, domain: str) -> list[BreachFinding]:
        raw_list = (self._mock_data or {}).get("breaches", {}).get(domain, [])
        return [
            BreachFinding(
                name=str(item.get("name", "Unknown")),
                domain=str(item.get("domain", domain)),
                breach_date=str(item.get("breach_date", "")),
                pwn_count=int(item.get("pwn_count", 0)),
                data_classes=list(item.get("data_classes", [])),
                is_verified=bool(item.get("is_verified", True)),
            )
            for item in raw_list
        ]

    def _query_hibp_breaches(
        self, vendor: VendorQuestionnaire, errors: list[str]
    ) -> list[BreachFinding]:
        if self.offline:
            return self._offline_breaches_for(vendor.domain)

        query = urllib.parse.urlencode({"domain": vendor.domain})
        url = f"{HIBP_BREACHES_URL}?{query}"
        headers = {"hibp-api-key": self.hibp_api_key} if self.hibp_api_key else None
        try:
            payload = self._http_get_json(url, headers=headers)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return []
            msg = f"HIBP breach feed HTTP {exc.code} for '{vendor.domain}': {exc.reason}"
            LOGGER.warning("%s", msg)
            errors.append(msg)
            if self.fallback_to_offline and self._mock_data:
                return self._offline_breaches_for(vendor.domain)
            return []
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            msg = f"HIBP breach feed error for '{vendor.domain}': {exc}"
            LOGGER.warning("%s", msg)
            errors.append(msg)
            if self.fallback_to_offline and self._mock_data:
                return self._offline_breaches_for(vendor.domain)
            return []

        findings: list[BreachFinding] = []
        for item in payload or []:
            findings.append(
                BreachFinding(
                    name=str(item.get("Name", "Unknown")),
                    domain=str(item.get("Domain", vendor.domain)),
                    breach_date=str(item.get("BreachDate", "")),
                    pwn_count=int(item.get("PwnCount", 0)),
                    data_classes=list(item.get("DataClasses", [])),
                    is_verified=bool(item.get("IsVerified", True)),
                )
            )
        return findings

    # ------------------------------------------------------------------
    # 4. External Attack Surface: TLS Certificate + DNS SPF/DMARC
    # ------------------------------------------------------------------
    def _offline_attack_surface_for(self, domain: str) -> AttackSurfaceReport:
        raw = (self._mock_data or {}).get("attack_surface", {}).get(domain)
        if not raw:
            return AttackSurfaceReport(
                domain=domain,
                tls_valid=True,
                tls_version="TLSv1.3",
                tls_expires_at="2027-06-01",
                tls_days_remaining=180,
                spf_present=True,
                spf_record="v=spf1 -all",
                dmarc_present=True,
                dmarc_policy="reject",
                dmarc_record="v=DMARC1; p=reject;",
            )
        return AttackSurfaceReport(
            domain=domain,
            tls_valid=raw.get("tls_valid"),
            tls_version=raw.get("tls_version"),
            tls_expires_at=raw.get("tls_expires_at"),
            tls_days_remaining=raw.get("tls_days_remaining"),
            tls_error=raw.get("tls_error"),
            spf_present=raw.get("spf_present"),
            spf_record=raw.get("spf_record"),
            dmarc_present=raw.get("dmarc_present"),
            dmarc_policy=raw.get("dmarc_policy"),
            dmarc_record=raw.get("dmarc_record"),
            dns_error=raw.get("dns_error"),
        )

    def _inspect_tls(self, domain: str) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((domain, 443), timeout=min(self.timeout_seconds, 6)) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    not_after_raw = cert.get("notAfter") if cert else None
                    expires_at: str | None = None
                    days_remaining: int | None = None
                    tls_valid = True
                    if not_after_raw:
                        expiry_dt = datetime.strptime(
                            not_after_raw, "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=timezone.utc)
                        expires_at = expiry_dt.strftime("%Y-%m-%d")
                        days_remaining = (expiry_dt - datetime.now(timezone.utc)).days
                        if days_remaining < 0:
                            tls_valid = False
                    return {
                        "tls_valid": tls_valid,
                        "tls_version": tls_version,
                        "tls_expires_at": expires_at,
                        "tls_days_remaining": days_remaining,
                        "tls_error": None,
                    }
        except ssl.SSLCertVerificationError as exc:
            return {
                "tls_valid": False,
                "tls_version": None,
                "tls_expires_at": None,
                "tls_days_remaining": None,
                "tls_error": f"Certificate verification failed: {exc}",
            }
        except (OSError, TimeoutError, ssl.SSLError) as exc:
            return {
                "tls_valid": None,
                "tls_version": None,
                "tls_expires_at": None,
                "tls_days_remaining": None,
                "tls_error": f"TLS probe failed: {exc}",
            }

    def _query_dns_txt(self, hostname: str) -> list[str]:
        query = urllib.parse.urlencode({"name": hostname, "type": "TXT"})
        payload = self._http_get_json(f"{DOH_DNS_URL}?{query}")
        answers = payload.get("Answer", []) or []
        records: list[str] = []
        for ans in answers:
            if ans.get("type") == 16 and ans.get("data"):
                cleaned = str(ans["data"]).strip().strip('"').replace('" "', "")
                records.append(cleaned)
        return records

    def _inspect_dns_email_security(self, domain: str) -> dict[str, Any]:
        try:
            root_txt = self._query_dns_txt(domain)
            dmarc_txt = self._query_dns_txt(f"_dmarc.{domain}")
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return {
                "spf_present": None,
                "spf_record": None,
                "dmarc_present": None,
                "dmarc_policy": None,
                "dmarc_record": None,
                "dns_error": f"DNS lookup failed: {exc}",
            }

        spf_record = next((r for r in root_txt if "v=spf1" in r.lower()), None)
        dmarc_record = next((r for r in dmarc_txt if "v=dmarc1" in r.lower()), None)
        dmarc_policy: str | None = None
        if dmarc_record:
            match = re.search(r"\bp=([a-zA-Z]+)", dmarc_record)
            if match:
                dmarc_policy = match.group(1).lower()

        return {
            "spf_present": spf_record is not None,
            "spf_record": spf_record,
            "dmarc_present": dmarc_record is not None,
            "dmarc_policy": dmarc_policy,
            "dmarc_record": dmarc_record,
            "dns_error": None,
        }

    def _query_attack_surface(
        self, vendor: VendorQuestionnaire, errors: list[str]
    ) -> AttackSurfaceReport | None:
        if not self.check_attack_surface:
            return None
        if self.offline:
            return self._offline_attack_surface_for(vendor.domain)

        tls_info = self._inspect_tls(vendor.domain)
        dns_info = self._inspect_dns_email_security(vendor.domain)

        if tls_info.get("tls_error"):
            errors.append(f"TLS check ({vendor.domain}): {tls_info['tls_error']}")
        if dns_info.get("dns_error"):
            errors.append(f"DNS check ({vendor.domain}): {dns_info['dns_error']}")

        if (
            self.fallback_to_offline
            and self._mock_data
            and tls_info.get("tls_valid") is None
            and dns_info.get("spf_present") is None
        ):
            return self._offline_attack_surface_for(vendor.domain)

        return AttackSurfaceReport(
            domain=vendor.domain,
            tls_valid=tls_info["tls_valid"],
            tls_version=tls_info["tls_version"],
            tls_expires_at=tls_info["tls_expires_at"],
            tls_days_remaining=tls_info["tls_days_remaining"],
            tls_error=tls_info["tls_error"],
            spf_present=dns_info["spf_present"],
            spf_record=dns_info["spf_record"],
            dmarc_present=dns_info["dmarc_present"],
            dmarc_policy=dns_info["dmarc_policy"],
            dmarc_record=dns_info["dmarc_record"],
            dns_error=dns_info["dns_error"],
        )

    def collect(self, vendor: VendorQuestionnaire) -> ThreatIntelReport:
        """Collect all configured external threat, breach, and attack surface feeds."""
        errors: list[str] = []
        cve_findings = self._query_nvd_cves(vendor, errors)
        known_cve_ids = {c.cve_id for c in cve_findings}
        kev_findings = self._query_cisa_kev(vendor, known_cve_ids, errors)
        breach_findings = self._query_hibp_breaches(vendor, errors)
        attack_surface = self._query_attack_surface(vendor, errors)

        if self.offline:
            mode = "offline"
        elif errors and self.fallback_to_offline:
            mode = "live_with_fallback"
        else:
            mode = "live"

        return ThreatIntelReport(
            vendor_id=vendor.vendor_id,
            source_mode=mode,
            kev_findings=kev_findings,
            cve_findings=cve_findings,
            breach_findings=breach_findings,
            attack_surface=attack_surface,
            feed_errors=errors,
        )
