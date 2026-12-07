"""Ingestion and normalization of vendor security questionnaires (JSON & CSV)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .models import VendorQuestionnaire
from .text_parser import parse_hours_response, parse_tristate_response

REQUIRED_METADATA_FIELDS = ("vendor_id", "vendor_name", "domain")

# 13 tri-state (Yes / Partial / No) + 2 numeric (hours) = 15 CSA CAIQ / SIG Lite controls
TRISTATE_RESPONSE_FIELDS = {
    "soc2_type2",
    "iso27001_certified",
    "annual_pentest",
    "vulnerability_management_sla",
    "sso_saml_supported",
    "mfa_enforced_all_staff",
    "rbac_least_privilege",
    "encryption_at_rest",
    "encryption_in_transit_tls12_plus",
    "data_retention_deletion_sla",
    "centralized_logging_siem",
    "incident_response_plan_tested",
    "disaster_recovery_tested",
}

HOURS_RESPONSE_FIELDS = {
    "breach_notification_sla_hours",
    "rto_hours",
}

ALL_RESPONSE_FIELDS = TRISTATE_RESPONSE_FIELDS | HOURS_RESPONSE_FIELDS
VALID_DATA_SENSITIVITIES = {"low", "medium", "high"}

# Legacy alias mapping for backwards compatibility
LEGACY_TIER_MAP = {
    "critical": "high",
    "standard": "low",
}


def _normalize_keywords(raw_keywords: Any, vendor_name: str) -> list[str]:
    if raw_keywords is None:
        return [vendor_name]
    if isinstance(raw_keywords, list):
        cleaned = [str(item).strip() for item in raw_keywords if str(item).strip()]
        return cleaned or [vendor_name]
    if isinstance(raw_keywords, str):
        delimiter = ";" if ";" in raw_keywords else "|"
        cleaned = [part.strip() for part in raw_keywords.split(delimiter) if part.strip()]
        return cleaned or [vendor_name]
    raise ValueError(f"Invalid product_keywords format: {raw_keywords!r}")


def _normalize_record(raw: dict[str, Any], index: int) -> VendorQuestionnaire:
    for req in REQUIRED_METADATA_FIELDS:
        if not str(raw.get(req, "")).strip():
            raise ValueError(f"Record #{index} is missing required field '{req}'.")

    vendor_id = str(raw["vendor_id"]).strip()
    vendor_name = str(raw["vendor_name"]).strip()
    domain = str(raw["domain"]).strip().lower()

    raw_sensitivity = raw.get("data_sensitivity") or raw.get("criticality_tier") or "medium"
    sensitivity = str(raw_sensitivity).strip().lower()
    sensitivity = LEGACY_TIER_MAP.get(sensitivity, sensitivity)
    if sensitivity not in VALID_DATA_SENSITIVITIES:
        raise ValueError(
            f"Vendor '{vendor_id}' has unsupported data_sensitivity '{sensitivity}'. "
            f"Expected one of {sorted(VALID_DATA_SENSITIVITIES)}."
        )

    default_classification = {
        "high": "Restricted (PII/PHI/PCI)",
        "medium": "Confidential",
        "low": "Internal / Public",
    }[sensitivity]
    data_classification = (
        str(raw.get("data_classification", default_classification)).strip()
        or default_classification
    )
    security_contact = (
        str(raw.get("security_contact", f"security@{domain}")).strip()
        or f"security@{domain}"
    )
    product_keywords = _normalize_keywords(raw.get("product_keywords"), vendor_name)

    raw_responses = raw.get("responses")
    source_responses = raw_responses if isinstance(raw_responses, dict) else raw

    normalized_responses: dict[str, Any] = {}
    parsed_text_notes: dict[str, str] = {}

    for field_name in sorted(TRISTATE_RESPONSE_FIELDS):
        if field_name in source_responses:
            norm_val, note = parse_tristate_response(source_responses[field_name], field_name)
            normalized_responses[field_name] = norm_val
            if note:
                parsed_text_notes[field_name] = note
        else:
            normalized_responses[field_name] = "no"

    for field_name in sorted(HOURS_RESPONSE_FIELDS):
        if field_name in source_responses:
            hours_val, note = parse_hours_response(source_responses[field_name], field_name)
            normalized_responses[field_name] = hours_val
            if note:
                parsed_text_notes[field_name] = note
        else:
            normalized_responses[field_name] = 999.0

    return VendorQuestionnaire(
        vendor_id=vendor_id,
        vendor_name=vendor_name,
        domain=domain,
        product_keywords=product_keywords,
        data_sensitivity=sensitivity,
        data_classification=data_classification,
        security_contact=security_contact,
        responses=normalized_responses,
        parsed_text_notes=parsed_text_notes,
    )


def load_questionnaires(input_path: str | Path) -> list[VendorQuestionnaire]:
    """Load and validate vendor security questionnaires from a JSON or CSV file."""
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Questionnaire input file not found: {path}")

    suffix = path.suffix.lower()
    if suffix == ".json":
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict) and "vendors" in payload:
            records = payload["vendors"]
        elif isinstance(payload, list):
            records = payload
        else:
            raise ValueError("JSON questionnaire file must be a list of vendors or {'vendors': [...]}.")
        return [_normalize_record(rec, idx + 1) for idx, rec in enumerate(records)]

    if suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise ValueError(f"CSV file '{path}' has no header row.")
            records = list(reader)
        return [_normalize_record(rec, idx + 1) for idx, rec in enumerate(records)]

    raise ValueError(f"Unsupported input format '{suffix}'. Please provide a .json or .csv file.")
