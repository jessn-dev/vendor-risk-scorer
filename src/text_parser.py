"""Normalizer for structured (Yes/No/Partial) and unstructured free-text vendor responses."""

from __future__ import annotations

import re
from typing import Any

# Patterns indicating a control is NOT implemented
NEGATIVE_PATTERNS = (
    r"\bdo\s+not\b",
    r"\bdoes\s+not\b",
    r"\bdon't\b",
    r"\bnot\s+currently\b",
    r"\bnot\s+yet\b",
    r"\bnot\s+supported\b",
    r"\bnot\s+enforced\b",
    r"\bnot\s+implemented\b",
    r"\bnot\s+certified\b",
    r"\bnot\s+tested\b",
    r"\bnot\s+conducted\b",
    r"\bno\s+formal\b",
    r"\bno\s+plans\b",
    r"\bno\s+current\b",
    r"\bno\s+active\b",
    r"\bno\s+dedicated\b",
    r"\bunavailable\b",
    r"\bdisabled\b",
    r"\blacks?\b",
    r"\bwithout\b",
    r"\bnone\b",
    r"\bnever\b",
)

# Patterns indicating partial coverage, exceptions, or roadmap commitments
PARTIAL_PATTERNS = (
    r"\bpartial(?:ly)?\b",
    r"\bin\s+progress\b",
    r"\bon\s+the\s+roadmap\b",
    r"\broadmap\b",
    r"\bplanned\s+for\b",
    r"\bscheduled\s+for\b",
    r"\bworking\s+toward\b",
    r"\bmigrating\b",
    r"\brolling\s+out\b",
    r"\brollout\b",
    r"\bexcept\b",
    r"\bexclud(?:es|ing|ed)\b",
    r"\bnot\s+all\b",
    r"\bonly\s+for\b",
    r"\bonly\s+on\b",
    r"\bsubset\b",
    r"\bmost\s+(?:staff|employees|systems|services)\b",
    r"\boptional\b",
    r"\bcontractors?\s+(?:are\s+)?(?:still|not|exempt)\b",
    r"\blegacy\s+(?:systems?|endpoints?|modules?)\s+(?:are\s+)?(?:still|not|exempt)\b",
    r"\bhowever\b",
    r"\balthough\b",
    r"\bthough\b",
    r"\bby\s+q[1-4]\b",
    r"\btype\s*i\b(?!\s*i)",  # SOC 2 Type I only (not Type II)
    r"\btype\s*1\b",
    r"\binformal\b",
    r"\bad[\s-]hoc\b",
    r"\bmanual(?:ly)?\b",
)

# Patterns indicating affirmative implementation
AFFIRMATIVE_PATTERNS = (
    r"^\s*yes\b",
    r"\benforced\b",
    r"\bcertified\b",
    r"\bimplemented\b",
    r"\bmandatory\b",
    r"\ball\s+(?:staff|employees|users|systems|data|databases|storage)\b",
    r"\baes[\s-]?256\b",
    r"\btls\s*1\.[23]\b",
    r"\bsaml\s*2\.0\b",
    r"\boidc\b",
    r"\bsso\b",
    r"\bsoc\s*2\s*type\s*(?:ii|2)\b",
    r"\biso[\s/iec-]*27001\b",
    r"\bannual(?:ly)?\b",
    r"\bquarterly\b",
    r"\btested\b",
    r"\bactive\b",
    r"\bsiem\b",
    r"\b24/7\b",
    r"\bsupported\b",
    r"\bcompliant\b",
    r"\bcompleted\b",
    r"\bautomated\b",
)


def parse_tristate_response(value: Any, field_name: str) -> tuple[str, str | None]:
    """Normalize structured or messy free-text control answers into 'yes', 'partial', or 'no'.

    Returns:
        (normalized_value, parse_note_or_none)
    """
    if isinstance(value, bool):
        return ("yes" if value else "no"), None
    if isinstance(value, (int, float)) and value in (0, 1):
        return ("yes" if value == 1 else "no"), None
    if value is None:
        return "no", None

    if not isinstance(value, str):
        raise ValueError(f"Unsupported value type for '{field_name}': {value!r}")

    raw = value.strip()
    lowered = raw.lower()

    # Exact structured shorthand values
    if lowered in {"yes", "y", "true", "1", "pass", "implemented"}:
        return "yes", None
    if lowered in {"partial", "partially", "in_progress", "in progress", "planned"}:
        return "partial", None
    if lowered in {"no", "n", "false", "0", "fail", "none", "n/a", ""}:
        return "no", None

    # Unstructured / messy narrative text normalization
    has_negative = any(re.search(pat, lowered) for pat in NEGATIVE_PATTERNS)
    has_partial = any(re.search(pat, lowered) for pat in PARTIAL_PATTERNS)
    has_affirmative = any(re.search(pat, lowered) for pat in AFFIRMATIVE_PATTERNS)

    # Leading explicit "No," or "No." with no partial migration plan
    starts_no = bool(re.match(r"^\s*no\b", lowered))

    if starts_no:
        normalized = "no"
        reason = "detected explicit leading 'No' in narrative response"
    elif has_partial:
        normalized = "partial"
        reason = "detected partial coverage, exception, or roadmap caveat in narrative response"
    elif has_negative:
        normalized = "no"
        reason = "detected negation / non-implementation in narrative response"
    elif has_affirmative:
        normalized = "yes"
        reason = "detected affirmative control attestation in narrative response"
    else:
        normalized = "no"
        reason = "unrecognized ambiguous text; conservatively scored as 'no'"

    snippet = raw if len(raw) <= 100 else raw[:97] + "..."
    note = f"Parsed narrative -> '{normalized}' ({reason}): \"{snippet}\""
    return normalized, note


def parse_hours_response(
    value: Any, field_name: str, default_hours: float = 999.0
) -> tuple[float, str | None]:
    """Normalize numeric or messy free-text duration responses (e.g. 'within 48 hours', '3 days') into hours."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value), None
    if value is None:
        return default_hours, None

    if not isinstance(value, str):
        raise ValueError(f"Unsupported duration value for '{field_name}': {value!r}")

    raw = value.strip()
    if raw == "":
        return default_hours, None

    # Plain numeric string
    try:
        return float(raw), None
    except ValueError:
        pass

    lowered = raw.lower()

    # Negative / undefined SLA phrases
    if any(re.search(pat, lowered) for pat in (r"\bno\s+(?:formal\s+)?(?:sla|rto|guarantee)\b", r"\bbest[\s-]effort\b", r"\bundefined\b", r"\bnone\b")):
        snippet = raw if len(raw) <= 100 else raw[:97] + "..."
        return default_hours, f"Parsed narrative -> {default_hours}h (no formal SLA/RTO commitment): \"{snippet}\""

    # Look for time quantities: e.g., "4 hours", "4-hour", "72h", "3 business days", "30 minutes"
    # Extract all matches and pick the conservative (largest) commitment in the statement
    candidates: list[float] = []

    for match in re.finditer(r"(\d+(?:\.\d+)?)\s*(?:-\s*)?(?:business\s+|calendar\s+)?(days?|d\b|hours?|hrs?|h\b|minutes?|mins?)", lowered):
        amount = float(match.group(1))
        unit = match.group(2)
        if unit.startswith("d"):
            candidates.append(amount * 24.0)
        elif unit.startswith("m"):
            candidates.append(round(amount / 60.0, 2))
        else:
            candidates.append(amount)

    if candidates:
        extracted = max(candidates)
        snippet = raw if len(raw) <= 100 else raw[:97] + "..."
        return extracted, f"Parsed narrative -> {extracted:g}h: \"{snippet}\""

    snippet = raw if len(raw) <= 100 else raw[:97] + "..."
    return default_hours, f"Could not extract duration from narrative; defaulted to {default_hours}h: \"{snippet}\""
