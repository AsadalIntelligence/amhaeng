"""Iran and Russia script checks. The script alone never scores.

Persian letters, Persian digits, a Solar Hijri year, or UTC+3:30 score only
against an explicit non-Iranian origin. Russian-only letters, a Windows-1251
or KOI8-R name, or a wrong-keyboard string such as ghbdtn score only against
an explicit Ukraine claim or another explicit non-Russian origin.
Cyrillic lookalikes inside Latin words stay a document-integrity lead in
linguistic_unicode. This module does not score them a second time.
"""

from __future__ import annotations

import re
from typing import Any

_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_PERSIAN_LETTERS = set("پچژگ") | {"\u06cc", "\u06a9"}
_PERSIAN_DIGITS = {chr(code) for code in range(0x06F0, 0x06FA)}
_RU_ONLY = set("ыэъёЫЭЪЁ")
_NON_IRAN = re.compile(
    r"(?i)(born in (?:egypt|cairo|dubai|riyadh|baghdad|amman|beirut|damascus)|"
    r"i am (?:an? )?(?:arab|egyptian|saudi|iraqi|emirati|lebanese|syrian)|"
    r"native arabic|from (?:egypt|the uae|saudi arabia|iraq|jordan|lebanon)|"
    r"location\s*:\s*(?:cairo|dubai|riyadh|baghdad|amman|beirut)|"
    r"i live in (?:cairo|dubai|riyadh|baghdad|amman|beirut))"
)
_IRAN = re.compile(
    r"(?i)(\biran\b|tehran|테헤란|이란|born in tehran|i live in tehran|i am from iran|"
    r"location\s*:\s*(?:tehran|iran))"
)
_UKRAINE = re.compile(
    r"(?i)(ukraine|ukrainian|kyiv|kiev|lviv|kharkiv|odesa|odessa|"
    r"우크라이나|키이우|키예프|Україна|Київ)"
)
_RUSSIA = re.compile(
    r"(?i)(\brussia\b|\brussian\b|moscow|모스크바|러시아|born in moscow|"
    r"i live in moscow|i am from russia|location\s*:\s*(?:moscow|russia))"
)
_NON_RUSSIA = re.compile(
    r"(?i)(?:i live in|based in|born in|i am from|location\s*:)\s*"
    r"(austin|the united states|united states|new york|london|seoul|berlin|paris|"
    r"taipei|taiwan|cairo|dubai|서울|런던)"
)
_HIJRI_WORD = re.compile(r"(?i)solar hijri|هجری شمسی")
_HIJRI_YEAR = re.compile(r"(?<!\d)1[34]\d{2}(?!\d)")
_IRAN_OFFSET = re.compile(r"(?i)utc\s*\+\s*3\s*:\s*30|gmt\s*\+\s*3\s*:\s*30|\birst\b")
_ENCODING = re.compile(r"(?i)(?<![A-Za-z0-9])(windows-1251|cp1251|koi8-r|koi8r)(?![A-Za-z0-9])")
_KEYBOARD = re.compile(r"(?i)(?<![A-Za-z])ghbdtn(?![A-Za-z])")

SCORED_CATEGORIES = frozenset({"iran_script_contradiction", "ru_script_contradiction"})


def scan_script_variants(text: str) -> list[dict[str, Any]]:
    """Return weight-0 watches, plus one claim check when the claim contradicts."""
    if not text or not text.strip():
        return []
    found: list[dict[str, Any]] = []
    found.extend(_iran(text))
    found.extend(_russia(text))
    return found


def _iran(text: str) -> list[dict[str, Any]]:
    letters = _collect(text, _PERSIAN_LETTERS)
    digits = sum(1 for char in text if char in _PERSIAN_DIGITS)
    hijri = _hijri(text)
    offset = _IRAN_OFFSET.search(text) is not None
    if not letters and not digits and not hijri and not offset:
        return []
    parts = []
    if letters:
        parts.append("U+" + " U+".join(f"{ord(char):04X}" for char in letters[:4]))
    if digits:
        parts.append(f"U+06F0 digits ×{digits}")
    if hijri:
        parts.append("solar hijri year")
    if offset:
        parts.append("UTC+3:30")
    evidence = "; ".join(parts)
    if _IRAN.search(text):
        return [_watch("iran_script_watch", evidence)]
    if _NON_IRAN.search(text):
        return [_score("iran_script_contradiction", evidence, _iran_text())]
    return [_watch("iran_script_watch", evidence)]


def _russia(text: str) -> list[dict[str, Any]]:
    letters = _collect(text, _RU_ONLY)
    encoding = _ENCODING.search(text)
    keyboard = _KEYBOARD.search(text)
    if not letters and encoding is None and keyboard is None:
        return []
    parts = []
    if letters:
        parts.append("U+" + " U+".join(f"{ord(char):04X}" for char in letters[:4]))
    if encoding:
        parts.append(encoding.group(1))
    if keyboard:
        parts.append("ghbdtn")
    evidence = "; ".join(parts)
    if _RUSSIA.search(text) and _UKRAINE.search(text) is None:
        return [_watch("ru_script_watch", evidence)]
    contradicts = _UKRAINE.search(text) is not None or (
        _NON_RUSSIA.search(text) is not None and _RUSSIA.search(text) is None
    )
    if contradicts:
        return [_score("ru_script_contradiction", evidence, _russia_text())]
    return [_watch("ru_script_watch", evidence)]


def _hijri(text: str) -> bool:
    if _HIJRI_WORD.search(text):
        return True
    for match in _HIJRI_YEAR.finditer(text):
        window = text[max(0, match.start() - 40) : match.end() + 40]
        if any(char in _PERSIAN_LETTERS or char in _PERSIAN_DIGITS for char in window):
            return True
    return False


def _collect(text: str, wanted: set[str]) -> list[str]:
    seen: list[str] = []
    for char in text:
        if char in wanted and char not in seen:
            seen.append(char)
    return seen


def _score(category: str, evidence: str, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": 28,
        "source": _IC3,
        "description": description,
    }


def _watch(category: str, evidence: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": 0,
        "source": _IC3,
        "description": (
            "A script variant was observed. It is not scored unless it contradicts an explicit claim "
            "about origin or residence. The letters alone are not a score and not an origin finding."
        ),
    }


def _iran_text() -> str:
    return (
        "Letters used in Iran and not in Arabic, digits in U+06F0-U+06F9, a Solar Hijri year, or UTC+3:30 "
        "sit beside an explicit claim of origin outside Iran. This is a claim check, not an origin finding. "
        "A quotation, a bilingual note, or a file the person was asked to translate is a benign explanation."
    )


def _russia_text() -> str:
    return (
        "A Russian-only letter, a Windows-1251 or KOI8-R name, or a wrong-keyboard string sits beside "
        "an explicit Ukraine claim or another explicit non-Russian origin. "
        "This is a claim check, not an origin finding. A quotation is a benign explanation. "
        "A Cyrillic lookalike inside a Latin word is handled as document integrity, not here."
    )
