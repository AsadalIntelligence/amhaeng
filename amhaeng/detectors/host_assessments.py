"""Host-model judgments. A quote must occur in the supplied text before it can score."""

from __future__ import annotations

import unicodedata
from typing import Any

from amhaeng.detectors.indicator_guide import indicator_weight, scoring_indicator_ids
from amhaeng.detectors.report import finalize_report

_SOURCES = {"resume", "chat", "linkedin", "github", "dependencies", "other"}
_CONFIDENCE = {"high": 1.0, "medium": 0.6, "low": 0.0}
_PUNCT = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201a": "'",
        "\u201b": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u201e": '"',
        "\u201f": '"',
        "\u00ab": '"',
        "\u00bb": '"',
        "\u300c": '"',
        "\u300d": '"',
        "\u300e": '"',
        "\u300f": '"',
        "\u3002": ".",
        "\uff0e": ".",
        "\u3001": ",",
        "\uff0c": ",",
        "\uff01": "!",
        "\uff1f": "?",
        "\uff1a": ":",
        "\uff1b": ";",
        "\u00b7": " ",
        "\u30fb": " ",
        "\u318d": " ",
        "\u2024": ".",
        "\u2026": "...",
        "\uff5e": "-",
        "\u301c": "-",
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
    }
)


def normalize_span(text: str) -> str:
    """Fold case, width, curly quotes, and Korean punctuation before a quote check."""
    value = unicodedata.normalize("NFKC", str(text)).translate(_PUNCT)
    return " ".join(value.casefold().split())


def finalize_with_host(
    result: dict[str, Any],
    assessments: list[dict[str, Any]] | None,
    corpora: dict[str, str],
    *,
    calibration_token: str = "",
) -> dict[str, Any]:
    """Merge verified host rows, then run the normal report finalizer."""
    from amhaeng.detectors.calibration import apply_host_review, plan_for_call

    plan = plan_for_call(calibration_token, assessments is not None)
    watches: list[dict[str, Any]] = []
    if assessments is not None:
        watches = merge_host_assessments(result, assessments, corpora, demote=bool(plan["demote"]))
    apply_host_review(result, calibration_token, assessments is not None)
    out = finalize_report(result)
    if watches:
        block = out.setdefault("watch_items", {"items": [], "summary_en": "", "summary_ko": ""})
        items = list(block.get("items") or [])
        items.extend(watches)
        block["items"] = items
        block["summary_en"] = f"{len(items)} item(s) of note. Not a score."
        block["summary_ko"] = f"참고 {len(items)}건. 점수가 아님."
        block.setdefault("title_en", "Items of note")
        block.setdefault("title_ko", "눈여겨볼 사항")
    return out


def merge_host_assessments(
    result: dict[str, Any],
    assessments: list[Any],
    corpora: dict[str, str],
    *,
    demote: bool = False,
) -> list[dict[str, Any]]:
    """Return low-confidence watch rows. Accepted rows are added to the result."""
    indicators = [dict(item) for item in result.get("matched_indicators") or []]
    for item in indicators:
        item.setdefault("origin", "pattern")
    unverified: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    watches: list[dict[str, Any]] = []
    deduped: list[dict[str, Any]] = []
    known = scoring_indicator_ids()
    for raw in assessments:
        if not isinstance(raw, dict):
            rejected.append({"status": "rejected", "reason": "not_an_object"})
            continue
        indicator_id = str(raw.get("indicator_id") or raw.get("category") or "").strip()
        source = str(raw.get("source") or "").strip().casefold()
        quote = str(raw.get("quote") or "")
        rationale = str(raw.get("rationale") or "").strip()
        confidence = str(raw.get("confidence") or "").strip().casefold()
        base = {
            "indicator_id": indicator_id,
            "source": source,
            "quote": quote,
            "rationale": rationale,
            "confidence": confidence,
        }
        if indicator_id not in known:
            rejected.append({**base, "status": "rejected", "reason": "unknown_indicator"})
            continue
        if source not in _SOURCES:
            rejected.append({**base, "status": "rejected", "reason": "unknown_source"})
            continue
        if confidence not in _CONFIDENCE:
            rejected.append({**base, "status": "rejected", "reason": "unknown_confidence"})
            continue
        corpus = _corpus_for(source, corpora)
        if corpus is None:
            rejected.append({**base, "status": "rejected", "reason": "missing_input"})
            continue
        if indicator_id == "written_spoken_gap":
            parts = [part.strip() for part in quote.replace(" | ", "\n").splitlines() if part.strip()]
            folded = normalize_span(corpus)
            if len(parts) < 2 or any(normalize_span(part) not in folded for part in parts):
                rejected.append({**base, "status": "rejected", "reason": "needs_both_quotes"})
                continue
        elif not quote.strip() or normalize_span(quote) not in normalize_span(corpus):
            unverified.append({**base, "status": "unverified_assessment", "reason": "quote_not_in_input"})
            continue
        weight = int(round(indicator_weight(indicator_id) * _CONFIDENCE[confidence]))
        if demote:
            watches.append(
                {
                    "attention": "note",
                    "marker": indicator_id,
                    "scored": False,
                    "summary_en": (rationale or quote)[:160],
                    "summary_ko": (rationale or quote)[:160],
                }
            )
            continue
        if confidence == "low" or weight <= 0:
            shown = quote.strip()
            if rationale and rationale not in shown:
                shown = f"{shown} — {rationale}" if shown else rationale
            watches.append(
                {
                    "attention": "note",
                    "marker": indicator_id,
                    "scored": False,
                    "quote": quote.strip(),
                    "summary_en": shown,
                    "summary_ko": shown,
                }
            )
            continue
        row = {
            "category": indicator_id,
            "evidence": quote.strip(),
            "weight": weight,
            "origin": "host_inference",
            "evidence_source": "chat" if source == "chat" else source,
            "host_rationale": rationale,
            "host_confidence": confidence,
            "description": rationale,
        }
        indicators, note = _dedupe_same_indicator(indicators, row)
        if note is not None:
            deduped.append(note)
    result["matched_indicators"] = indicators
    result["unverified_assessments"] = unverified
    result["rejected_assessments"] = rejected
    result["host_deduped"] = deduped
    return watches


def _corpus_for(source: str, corpora: dict[str, str]) -> str | None:
    if source == "other":
        parts = [text for text in corpora.values() if str(text or "").strip()]
        if not parts:
            return None
        return "\n".join(parts)
    if source not in corpora:
        return None
    text = str(corpora.get(source) or "")
    if not text.strip():
        return None
    return text


def _dedupe_same_indicator(
    indicators: list[dict[str, Any]],
    host: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Keep the heavier of a pattern hit and a host hit on the same indicator and span or source."""
    quote = normalize_span(host.get("evidence") or "")
    category = host.get("category")
    source = str(host.get("evidence_source") or "")
    for index, item in enumerate(indicators):
        if item.get("category") != category:
            continue
        if str(item.get("origin") or "pattern") == "host_inference":
            other = normalize_span(item.get("evidence") or "")
            if quote and other and (quote in other or other in quote):
                return _keep_heavier(indicators, index, host, quote)
            continue
        other = normalize_span(item.get("evidence") or "")
        same_span = bool(quote and other and (quote in other or other in quote))
        same_source = source and str(item.get("evidence_source") or source) == source
        if same_span or same_source:
            return _keep_heavier(indicators, index, host, quote)
    indicators.append(host)
    return indicators, None


def _keep_heavier(
    indicators: list[dict[str, Any]],
    index: int,
    host: dict[str, Any],
    span: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    current = indicators[index]
    host_weight = int(host.get("weight") or 0)
    current_weight = int(current.get("weight") or 0)
    if host_weight > current_weight:
        indicators[index] = host
        kept, dropped = "host_inference", str(current.get("origin") or "pattern")
    else:
        kept, dropped = str(current.get("origin") or "pattern"), "host_inference"
    return indicators, {
        "category": host.get("category"),
        "span": span[:80],
        "kept": kept,
        "dropped": dropped,
    }
