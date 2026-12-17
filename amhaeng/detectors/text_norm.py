"""Normalize candidate text before matching.

NFC folds decomposed Hangul back into syllables. Default-ignorable
characters other than ZWNJ and ZWJ are removed so a zero-width space cannot
split a token. ZWNJ and ZWJ stay, because script tests still observe them.
"""

from __future__ import annotations

import re
import unicodedata

_KEEP_FORMAT = {0x200C, 0x200D}
_EVIDENCE_LIMIT = 80
MAX_SCAN_CHARS = 200_000
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"\+?\d[\d\-\s().]{7,}\d")


def prepare_text(text: str) -> str:
    """Return NFC text with evasion format characters removed."""
    if not isinstance(text, str) or text == "":
        return text
    normalized = unicodedata.normalize("NFC", text)
    kept: list[str] = []
    for char in normalized:
        if unicodedata.category(char) == "Cf" and ord(char) not in _KEEP_FORMAT:
            continue
        kept.append(char)
    return "".join(kept)


def bound_for_scan(text: str) -> str:
    """NFC-normalize and keep at most ``MAX_SCAN_CHARS`` characters.

    Scanners run on this prefix. A longer résumé cannot stall the server.
    """
    prepared = prepare_text(text if isinstance(text, str) else "")
    if len(prepared) <= MAX_SCAN_CHARS:
        return prepared
    return prepared[:MAX_SCAN_CHARS]


def cap_evidence(text: str, *, limit: int = _EVIDENCE_LIMIT) -> str:
    """Drop control characters and keep evidence inside ``limit``."""
    cleaned = []
    for char in str(text):
        if char in {"\n", "\t"}:
            cleaned.append(" ")
            continue
        if unicodedata.category(char)[0] == "C":
            continue
        cleaned.append(char)
    compact = " ".join("".join(cleaned).split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."


def scrub_secrets(text: str) -> str:
    """Redact tokens, emails, and phone-like numbers."""
    from amhaeng.detectors.path_guard import mask_secrets

    masked = mask_secrets(text)
    masked = _EMAIL.sub("[redacted-email]", masked)
    return _PHONE.sub("[redacted-phone]", masked)
