"""Host-model judgments. A quote must occur in the supplied text before it can score."""

from __future__ import annotations

import unicodedata
from typing import Any

from amhaeng.detectors.indicator_guide import indicator_weight, scoring_indicator_ids
from amhaeng.detectors.report import CONTEXT_CATEGORIES, finalize_report
from amhaeng.detectors.review_lexicon import FAMILY_IDS, INDICATOR_FAMILY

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
    return cap_host_only(out)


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
    notes = _review_notes(result)
    findings = _rule_findings(result)
    host_family = ""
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
        family = INDICATOR_FAMILY.get(indicator_id, indicator_id)
        weight = int(round(indicator_weight(indicator_id) * _CONFIDENCE[confidence]))
        scoring_row = (not demote) and confidence != "low" and weight > 0
        if scoring_row:
            review_reason = _review_gate(indicator_id, quote, notes, findings)
            if review_reason:
                rejected.append({**base, "status": "rejected", "reason": review_reason})
                continue
        if demote:
            watches.append(
                {
                    "attention": "note",
                    "marker": indicator_id,
                    "scored": False,
                    "quote": quote.strip(),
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
        if host_family and family != host_family:
            rejected.append({**base, "status": "rejected", "reason": "host_family_cap"})
            continue
        host_family = family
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


def cap_host_only(result: dict[str, Any]) -> dict[str, Any]:
    """Host points alone cannot pass MEDIUM. HIGH needs a rule finding."""
    scored = [item for item in result.get("matched_indicators") or [] if int(item.get("weight") or 0) > 0]
    host_rows = [item for item in scored if str(item.get("origin") or "") == "host_inference"]
    rule_rows = [item for item in scored if str(item.get("origin") or "pattern") != "host_inference"]
    if not host_rows or rule_rows:
        return result
    score = int(result.get("risk_score") or 0)
    if score < 50:
        if result.get("severity") in {"HIGH", "CRITICAL"}:
            result["severity"] = "MEDIUM" if score >= 25 else "LOW"
        return result
    result["risk_score"] = 49
    result["severity"] = "MEDIUM"
    caps = list(result.get("caps_applied") or [])
    caps.append({"reason": "host points alone stay at MEDIUM", "detail": "ceiling 49"})
    result["caps_applied"] = caps
    return result


def _review_notes(result: dict[str, Any]) -> list[dict[str, Any]]:
    notes = []
    for item in list(result.get("matched_indicators") or []) + list(result.get("context_observations") or []):
        if str(item.get("category") or "") == "host_review_needed":
            notes.append(item)
    return notes


def _rule_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for item in result.get("matched_indicators") or []:
        category = str(item.get("category") or "")
        if category in CONTEXT_CATEGORIES or category == "host_review_needed":
            continue
        if str(item.get("origin") or "pattern") == "host_inference":
            continue
        if int(item.get("weight") or 0) <= 0:
            continue
        found.append(item)
    return found


def _overlaps(quote: str, evidence: str) -> bool:
    left = normalize_span(quote)
    right = normalize_span(evidence)
    return bool(left and right and (left in right or right in left))


def _family_of(indicator_id: str) -> str:
    return INDICATOR_FAMILY.get(indicator_id, indicator_id)


def _review_gate(
    indicator_id: str,
    quote: str,
    notes: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> str:
    if indicator_id == "written_spoken_gap":
        return ""
    matched_note = None
    for note in notes:
        if _overlaps(quote, str(note.get("evidence") or note.get("quote") or "")):
            matched_note = note
            break
    if matched_note is not None:
        proposed = str(matched_note.get("suggested_indicator") or "")
        allowed = FAMILY_IDS.get(proposed, frozenset({proposed}))
        if indicator_id not in allowed and _family_of(indicator_id) != _family_of(proposed):
            return "indicator_not_in_family"
        return ""
    for finding in findings:
        if not _overlaps(quote, str(finding.get("evidence") or "")):
            continue
        category = str(finding.get("category") or "")
        if indicator_id == category or _family_of(indicator_id) == _family_of(category):
            return ""
        return "indicator_not_in_family"
    return "quote_not_reviewable"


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
