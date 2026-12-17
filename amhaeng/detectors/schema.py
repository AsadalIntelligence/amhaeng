"""Shared result schema for every amhaeng detector.

The analyst-facing fields are risk_score, severity, matched_indicators,
timezone_and_metadata_summary, and recommended_verification_actions.
engine, status, rules_version, and todo are bookkeeping so a stub cannot be
mistaken for a finished scan.
"""

from __future__ import annotations

from typing import Any


def script_summary_shell() -> dict[str, int]:
    return {
        "hangul_chars": 0,
        "latin_chars": 0,
        "cyrillic_chars": 0,
        "arabic_script_chars": 0,
        "cjk_ideograph_chars": 0,
        "fullwidth_chars": 0,
        "zwnj_count": 0,
        "zwj_count": 0,
    }


def empty_timezone_summary() -> dict[str, Any]:
    return {
        "timezones_mentioned": [],
        "profiles_matched": [],
        "contradictions": [],
        "metadata_notes": [],
        "script_summary": script_summary_shell(),
    }


def not_scanned_result(
    engine: str,
    reason: str,
    *,
    rules_version: str | None = None,
    path: str = "",
) -> dict[str, Any]:
    """A file or tree that was not read. This is not a clearance.

    ``risk_score`` is null. Severity is UNKNOWN. Priority is not P3.
    """
    from amhaeng.detectors.text_norm import scrub_secrets

    shown = scrub_secrets(_strip_controls(path))[:180]
    result: dict[str, Any] = {
        "engine": engine,
        "status": "not_scanned",
        "rules_version": rules_version,
        "risk_score": None,
        "severity": "UNKNOWN",
        "verification_priority": None,
        "matched_indicators": [],
        "timezone_and_metadata_summary": empty_timezone_summary(),
        "recommended_verification_actions": [],
    }
    result["timezone_and_metadata_summary"]["metadata_notes"].append(
        f"Not scanned ({reason}). A missing score is not a clearance. Path: {shown}."
    )
    return result


def _strip_controls(value: str) -> str:
    import unicodedata

    return "".join(char for char in value if unicodedata.category(char)[0] != "C")


def empty_result(
    engine: str,
    *,
    todo: str | None = None,
    rules_version: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "engine": engine,
        "status": "not_implemented" if todo else "ok",
        "rules_version": rules_version,
        "risk_score": 0,
        "severity": "LOW",
        "matched_indicators": [],
        "timezone_and_metadata_summary": empty_timezone_summary(),
        "recommended_verification_actions": [],
    }
    if todo:
        result["todo"] = todo
    return result


REQUIRED_RESULT_KEYS = (
    "engine",
    "status",
    "risk_score",
    "severity",
    "matched_indicators",
    "timezone_and_metadata_summary",
    "recommended_verification_actions",
)

INDICATOR_KEYS = (
    "category",
    "evidence",
    "weight",
    "description",
    "confidence",
    "benign_explanations",
    "source",
    "evasion_resistance",
    "untrusted_excerpt",
    "counter_evidence",
    "why_this_matters",
    "what_would_clear",
    "origin",
)
