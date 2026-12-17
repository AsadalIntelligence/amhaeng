"""Offline place checks. No geocoding service is called."""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.rules_loader import load_engine_rules

_SOURCE = "rules/regional_reference.json"
_ADDRESS = re.compile(
    r"(?i)\b\d{1,5}\s+[A-Za-z0-9.\- ]{3,40}\b"
    r"(?:street|st\.|avenue|ave\.|road|rd\.|drive|dr\.|로|길)"
    r".{0,48}(?:\b\d{5}(?:-\d{4})?\b)"
)
_IMPOSSIBLE_STREET = re.compile(
    r"(?i)\b(?:0|1\d{5,})\s+[A-Za-z0-9.\- ]{3,40}\b"
    r"(?:street|st\.|avenue|ave\.|road|rd\.|drive|dr\.|로|길)"
)
_UK_POSTCODE = re.compile(r"\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b")
_US_ZIP4 = re.compile(r"\b\d{5}-\d{4}\b")
_FIVE_DIGIT = re.compile(r"\b\d{5}\b")


def scan_regional(text: str, claimed_location: str) -> list[dict[str, Any]]:
    if not text or not claimed_location.strip():
        return []
    data = load_engine_rules("regional_reference.json")
    found: list[dict[str, Any]] = []
    city = _match_city(claimed_location, data["cities"])
    lowered = text.casefold()
    if city is not None:
        key, info = city
        foreign = [name for name in info.get("not_local") or [] if str(name).casefold() in lowered]
        if foreign:
            found.append(
                _item(
                    "regional_inconsistency",
                    f"{foreign[0]} is not in the bundled list for {key}",
                    18,
                    "The text names a landmark the bundled list does not place in the claimed city. "
                    "A quotation or a recent move is a benign explanation. "
                    "Ask which city that landmark is in. This is not an origin finding.",
                )
            )
        phone = _phone_country(text)
        expected = info.get("country")
        if phone and expected and phone != expected:
            found.append(
                _item(
                    "regional_inconsistency",
                    f"phone {phone} vs claimed {expected}",
                    12,
                    "The phone country code does not match the claimed place in the bundled dial plan. "
                    "A second number for family abroad is a benign explanation. "
                    "Ask which number rings the device in the claimed city.",
                )
            )
        foreign_district = _foreign_label(text, key, data["cities"], "districts")
        if foreign_district:
            found.append(
                _item(
                    "regional_inconsistency",
                    f"district {foreign_district} is not bundled for {key}",
                    14,
                    "The text names a district the bundled list places in a different city. "
                    "A former address is a benign explanation. Ask which city that district is in.",
                )
            )
        holiday = _first_present(text, info.get("not_holidays") or [])
        if holiday:
            found.append(
                _item(
                    "regional_inconsistency",
                    f"holiday {holiday} is not bundled for {key}",
                    12,
                    "The text names a holiday the bundled list does not treat as local to the claimed city. "
                    "A family celebration from another country is a benign explanation. "
                    "Ask when that holiday falls on the local calendar.",
                )
            )
        money = _first_present(text, info.get("not_currency") or [])
        if money:
            found.append(
                _item(
                    "regional_inconsistency",
                    f"currency {money} vs claimed {key}",
                    10,
                    "The text names a currency the bundled list does not treat as local. "
                    "An overseas account is a benign explanation. Ask which currency pays the rent.",
                )
            )
        postal = _postal_mismatch(text, str(expected or ""))
        if postal:
            found.append(
                _item(
                    "regional_inconsistency",
                    postal,
                    12,
                    "A postal token does not match the bundled format for the claimed country. "
                    "A forwarding address is a benign explanation. Ask which city that code serves. "
                    "This check does not call a geocoder.",
                )
            )
    if _IMPOSSIBLE_STREET.search(text):
        found.append(
            _item(
                "regional_inconsistency",
                "street number is outside the bundled range",
                12,
                "The street number is 0 or longer than five digits. That shape is not a usable address in the bundled list. "
                "A typo is a benign explanation. Ask for the building number without reading the line back.",
            )
        )
    for name, campus in (data.get("universities") or {}).items():
        if name.casefold() not in lowered and name not in text:
            continue
        window = _window(text, name).casefold()
        for other in data["cities"]:
            if other == campus:
                continue
            if re.search(rf"\b{re.escape(other)}\b", window):
                found.append(
                    _item(
                        "regional_inconsistency",
                        f"{name} named with {other}; bundled campus is {campus}",
                        18,
                        "The city written next to the school is not the bundled campus city. "
                        "A branch campus the person can name is a benign explanation. "
                        "Ask for the campus city and one building.",
                    )
                )
                break
    if _ADDRESS.search(text) and re.search(r"(?i)\bapt\.?\s*\d+", text):
        found.append(
            _item(
                "rehearsed_address",
                "street, postal code, and apartment appear together",
                14,
                "A full street, postal code, and apartment appear together unsolicited. "
                "A form that required the full address is a benign explanation. "
                "Ask for the nearest intersection without reading the line back.",
            )
        )
    compact = " ".join(text.split())
    match = _ADDRESS.search(compact)
    if match and compact.count(match.group(0)) >= 2:
        found.append(
            _item(
                "rehearsed_address",
                "the same street line is repeated",
                12,
                "The same full address line is copied more than once. "
                "A shared template is a benign explanation. Ask them to describe the building without the line.",
            )
        )
    return found


def _item(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {"category": category, "evidence": evidence[:80], "weight": weight, "source": _SOURCE, "description": description}


def _match_city(claimed: str, cities: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    lowered = claimed.casefold()
    for name, info in cities.items():
        if name in lowered:
            return name, info
    return None


def _window(text: str, needle: str) -> str:
    index = text.casefold().find(needle.casefold())
    if index < 0:
        return ""
    return text[max(0, index - 48) : index + len(needle) + 48]


def address_fingerprints(text: str) -> list[str]:
    """Return full street lines. Used to see the same line in two documents."""
    compact = " ".join(text.split())
    return [match.group(0).casefold() for match in _ADDRESS.finditer(compact)]


def repeated_across(texts: list[str]) -> list[dict[str, Any]]:
    """Score one indicator when the same full address appears in two documents."""
    counts: dict[str, int] = {}
    for text in texts:
        for fingerprint in set(address_fingerprints(text)):
            counts[fingerprint] = counts.get(fingerprint, 0) + 1
    if any(count >= 2 for count in counts.values()):
        return [
            _item(
                "rehearsed_address",
                "the same street line appears in more than one document",
                12,
                "The same street, postal code, and apartment line is copied across supplied documents. "
                "A form that required the full address is a benign explanation. "
                "Ask them to describe the building without the line.",
            )
        ]
    return []


def _foreign_label(text: str, claimed_key: str, cities: dict[str, Any], field: str) -> str:
    claimed = {str(item).casefold() for item in (cities.get(claimed_key) or {}).get(field) or []}
    for other_name, info in cities.items():
        if other_name == claimed_key:
            continue
        for label in info.get(field) or []:
            if str(label).casefold() in claimed:
                continue
            if _contains(text, str(label)):
                return str(label)
    return ""


def _first_present(text: str, labels: list[str]) -> str:
    for label in labels:
        if _contains(text, str(label)):
            return str(label)
    return ""


def _contains(text: str, label: str) -> bool:
    if re.fullmatch(r"[A-Za-z0-9 .'-]+", label):
        return re.search(rf"(?i)\b{re.escape(label)}\b", text) is not None
    return re.search(rf"(?<![가-힣]){re.escape(label)}(?![가-힣])", text) is not None


def _postal_mismatch(text: str, country: str) -> str:
    if _UK_POSTCODE.search(text) and country != "GB":
        return f"postal code shape is GB vs claimed {country}"
    if _US_ZIP4.search(text) and country != "US":
        return f"postal code shape is US vs claimed {country}"
    if _FIVE_DIGIT.search(text) and country not in {"US", "KR"}:
        return f"postal code shape is a 5-digit code vs claimed {country}"
    return ""


def _phone_country(text: str) -> str | None:
    if re.search(r"\+82\b|\b010[-\s]?\d{4}", text):
        return "KR"
    if re.search(r"\+44\b", text):
        return "GB"
    if re.search(r"\+1[\s\-]?\d{3}|\(\d{3}\)\s*\d{3}", text):
        return "US"
    return None
