"""Curated Korean anchors. They score only against an explicit southern claim.

Spacing by itself is a watch item. A surname, a literary 동무, a colloquial 일없다,
an ordinary spacing slip, and a quotation of a northern source do not score.
The host generalizes from the anchors and must quote the supplied text.
"""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.rules_loader import load_engine_rules

_CLAIM = re.compile(
    r"(서울\s*에서\s*태어|서울\s*출신|서울\s*토박이|모국어\s*는\s*한국어|"
    r"born in seoul|raised in seoul|native korean|location\s*:\s*seoul|서울에서 대학|"
    r"i live in seoul|based in seoul)",
    re.IGNORECASE,
)
_SOURCE = "https://www.gyeoremal.or.kr/"
_NORM = "https://kornorms.korean.go.kr/regltn/regltnView.do?regltn_code=0002"
_LAW = "https://www.nk-law.kr/"
_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_HANGUL = r"가-힣"
_SUFFIX = "(?:으로|에서|까지|부터|을|를|이|가|은|는|와|과|도|에|의|로|만|요)?"
_SEASHORE = re.compile(rf"(?<![{_HANGUL}])바다가(?=(?:에서|까지|부터|에|의|를|로|와|과|도|는))")
_DONGJI = re.compile(
    rf"(?<![{_HANGUL}])[{_HANGUL}]{{2,8}}[ \t]+동지(?!날|섣|팥)(?:들|께서|께)?(?![{_HANGUL}])"
)
_FULLWIDTH_DIGIT = re.compile(r"[\uFF10-\uFF19]")
_HANGUL_CHAR = re.compile(rf"[{_HANGUL}]")
_IDEOGRAPHIC = re.compile(rf"[{_HANGUL}]\u3000[{_HANGUL}]")
_KPS = re.compile(r"(?i)kps\s*9566")
_ROMAN = re.compile(r"(?<![A-Za-z])(Ri|Ryu|Choe)\s+[A-Z][a-z]{1,12}(?![A-Za-z])")
_QUOTES = re.compile(r"「[^」]{0,500}」|『[^』]{0,500}』|《[^》]{0,500}》|“[^”]{0,500}”|\"[^\"\n]{0,500}\"")
_ATTR = re.compile(
    r"인용|따르면|보도했|보도에|로동신문|조선중앙통신|민주조선|"
    r"according to|quoted from|quotation",
    re.IGNORECASE,
)
_GROUP_CATEGORY = {
    "initial_rieul_nieun": "nk_initial_sound_law",
    "yeo_eo": "nk_orthography",
    "sai_sieot_omission": "nk_orthography",
    "loanwords": "nk_munhwaeo_vocabulary",
    "vocabulary": "nk_munhwaeo_vocabulary",
    "it_vocabulary": "nk_munhwaeo_vocabulary",
    "address_forms": "nk_address_form",
    "typography": "nk_typography",
    "artifacts": "nk_artifact_trace",
}
_SCORING_GROUPS = (
    "initial_rieul_nieun",
    "yeo_eo",
    "sai_sieot_omission",
    "loanwords",
    "vocabulary",
    "it_vocabulary",
    "address_forms",
)


def scan_korean(text: str) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Return weight-0 observations and the anchor groups that were seen."""
    if not text:
        return [], {}
    data = load_engine_rules("korean_markers.json")
    found: dict[str, list[str]] = {}
    indicators: list[dict[str, Any]] = []
    for key in (
        "initial_rieul_nieun",
        "yeo_eo",
        "sai_sieot_omission",
        "loanwords",
        "vocabulary",
        "it_vocabulary",
    ):
        hits = _hits(text, data.get(key) or [])
        if hits:
            found[key] = hits
            indicators.append(_watch(_GROUP_CATEGORY[key], f"{key}: {hits[0]}", _source_for(key)))
    spacing = _hits(text, data.get("spacing") or [])
    if spacing:
        found["spacing"] = spacing
        indicators.append(_watch("dprk_spacing_watch", f"spacing: {spacing[0]}", _NORM))
    if _DONGJI.search(text):
        found["address_forms"] = ["동지"]
        indicators.append(
            _watch(
                "nk_address_form",
                "address: 동지",
                _LAW,
            )
        )
    typography = _typography(text)
    if typography:
        found["typography"] = typography
        indicators.append(_watch("nk_typography", f"typography: {typography[0]}", _NORM))
    artifacts = _artifacts(text)
    if artifacts:
        found["artifacts"] = artifacts
        indicators.append(_watch("nk_artifact_trace", f"artifact: {artifacts[0]}", _NORM))
    scoring = [key for key in _SCORING_GROUPS if found.get(key) and _group_counts(data, key, found[key])]
    if spacing and scoring:
        scoring = scoring + ["spacing"]
    claim = _CLAIM.search(text) is not None
    quoted = _scoring_terms_are_quoted(text, found, scoring)
    if claim and len(scoring) >= 2 and not quoted:
        weight = 28
        evidence = "seoul claim vs " + ", ".join(scoring)
        if _has_double_angle(text):
            weight += _double_angle_amplifier()
            evidence += " Double angle brackets co-occur and raise this claim check."
        indicators.append(
            {
                "category": "claim_language_contradiction",
                "evidence": evidence,
                "weight": weight,
                "source": _IC3,
                "description": (
                    "An explicit Seoul or native-Korean claim sits beside two or more contrastive Korean anchor types. "
                    "This is a claim check, not an origin finding. "
                    "A resettled person, a quotation, or a researcher is a benign explanation. "
                    "Spacing alone does not score. A surname, literary 동무, and colloquial 일없다 do not score. "
                    "Ask whether the span is a quotation."
                ),
            }
        )
    return indicators, found


def examples_are_quoted(text: str, examples: list[str]) -> bool:
    """True when every Hangul term in the examples sits in a quote or an attribution."""
    terms: list[str] = []
    for example in examples:
        terms.extend(re.findall(rf"[{_HANGUL}]{{2,}}", str(example).split("×")[0]))
    if not terms:
        return False
    return all(_term_is_quoted(text, term) for term in terms)


def _group_counts(data: dict[str, Any], key: str, hits: list[str]) -> bool:
    rows = {str(row.get("term") or ""): row for row in (data.get(key) or []) if isinstance(row, dict)}
    return any(not bool(rows.get(hit, {}).get("watch_only")) for hit in hits)


def _scoring_terms_are_quoted(text: str, found: dict[str, list[str]], scoring: list[str]) -> bool:
    terms = [term for key in scoring if key != "spacing" for term in found.get(key, [])]
    if not terms:
        return False
    return all(_term_is_quoted(text, term) for term in terms)


def _term_is_quoted(text: str, term: str) -> bool:
    if not term or term not in text:
        return False
    quotes = [(match.start(), match.end()) for match in _QUOTES.finditer(text)]
    sentences = _sentences(text)
    found = False
    start = 0
    while True:
        index = text.find(term, start)
        if index < 0:
            break
        found = True
        in_quote = any(begin <= index < end for begin, end in quotes)
        sentence = next((chunk for begin, end, chunk in sentences if begin <= index < end), "")
        if not in_quote and _ATTR.search(sentence) is None:
            return False
        start = index + len(term)
    return found


def _sentences(text: str) -> list[tuple[int, int, str]]:
    parts: list[tuple[int, int, str]] = []
    start = 0
    for match in re.finditer(r"[.!?。]\s*|\n+", text):
        parts.append((start, match.end(), text[start : match.end()]))
        start = match.end()
    if start < len(text):
        parts.append((start, len(text), text[start:]))
    return parts


def _hits(text: str, rows: list[dict[str, Any]]) -> list[str]:
    hits: list[str] = []
    for row in rows:
        term = str(row.get("term") or "")
        if not term:
            continue
        if row.get("place_only"):
            if _SEASHORE.search(text) is None:
                continue
        elif not _bounded(text, term):
            continue
        south = str(row.get("south") or "")
        if south and south in text and term in south:
            continue
        hits.append(term)
    return hits


def _bounded(text: str, term: str) -> bool:
    pattern = re.compile(rf"(?<![{_HANGUL}]){re.escape(term)}{_SUFFIX}(?![{_HANGUL}])")
    return pattern.search(text) is not None


def _typography(text: str) -> list[str]:
    found: list[str] = []
    for match in _FULLWIDTH_DIGIT.finditer(text):
        window = text[max(0, match.start() - 24) : match.end() + 24]
        if _HANGUL_CHAR.search(window):
            found.append("fullwidth digit")
            break
    if _IDEOGRAPHIC.search(text):
        found.append("ideographic space")
    if "《" in text or "》" in text:
        found.append("《》")
    if "≪" in text or "≫" in text:
        found.append("≪≫")
    return found


def _artifacts(text: str) -> list[str]:
    found: list[str] = []
    if _KPS.search(text):
        found.append("KPS 9566")
    roman = _ROMAN.search(text)
    if roman:
        found.append(roman.group(1))
    return found


def _has_double_angle(text: str) -> bool:
    return "《" in text or "》" in text


def _double_angle_amplifier() -> int:
    try:
        from amhaeng.detectors.rules_loader import load_rules

        block = load_rules()["engines"]["linguistic_unicode"].get("double_angle_amplifier") or {}
        return int(block.get("weight") or 0)
    except (KeyError, TypeError, ValueError):
        return 0


def _source_for(key: str) -> str:
    if key in {"initial_rieul_nieun", "yeo_eo", "sai_sieot_omission", "spacing"}:
        return _NORM
    return _SOURCE


def _watch(category: str, evidence: str, source: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": 0,
        "source": source,
        "description": (
            "A contrastive Korean anchor was observed. It is not scored unless an explicit Seoul or native-Korean claim "
            "is also present and at least two anchor types co-occur. "
            "A resettled person often writes this way. That is a benign explanation, not a score. "
            "Spacing alone is a watch item. A surname, a quotation, literary 동무, and colloquial 일없다 do not score."
        ),
    }
