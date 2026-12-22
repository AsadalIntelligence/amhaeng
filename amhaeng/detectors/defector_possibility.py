"""Non-scoring notice when northern Korean markers sit beside a southern claim.

The flag does not add points and does not change severity. It tells the reviewer
not to treat the language features as suspicion by themselves.
"""

from __future__ import annotations

import re
from typing import Any

NOTICE_KO = (
    "탈북민 가능성 있음. 북한식 언어 특징과 한국 거주 또는 한국인 주장이 함께 확인됨. "
    "언어 특징만으로 판단 금지. 신원·경력·지급 증거 함께 확인 필요."
)
NOTICE_EN = (
    "Possible North Korean defector. Northern Korean language features appear together with a claim "
    "of residence in South Korea or of being Korean. The person may have resettled in South Korea. "
    "Do not judge from the language features alone. Check identity, career, and payment evidence together."
)

GUIDE_EN = (
    "If northern Korean language features appear together with a claim of living in South Korea "
    "or of being Korean, state that defector possibility. The flag adds no points and must not be used "
    "to raise suspicion. Tell the reviewer to check identity, career, and payment evidence instead of judging from language alone."
)
GUIDE_KO = (
    "북한식 언어 특징과 한국 거주 또는 한국인 주장이 함께 있으면 탈북민 가능성을 밝힐 것. "
    "이 표시는 점수가 아니며 의심을 높이는 데 쓰지 말 것. "
    "언어 특징만으로 판단하지 말고 신원·경력·지급 증거를 함께 보라고 적을 것."
)

_MARKER_CATEGORIES = frozenset(
    {
        "nk_munhwaeo_vocabulary",
        "nk_initial_sound_law",
        "nk_orthography",
        "nk_institutional_lexicon",
        "nk_bracket_punctuation",
        "nk_address_form",
        "dprk_spacing_watch",
    }
)
_CLAIM = re.compile(
    r"(?i)(?:"
    r"seoul[-\s]?born|born in seoul|raised in seoul|"
    r"i am(?: a)? (?:south )?korean|i'm(?: a)? (?:south )?korean|"
    r"south korean|"
    r"(?:i )?live in (?:seoul|south korea)|"
    r"based in (?:seoul|south korea)|"
    r"location\s*:\s*(?:seoul|south korea)|"
    r"서울\s*(?:에서\s*)?태어|서울\s*출생|서울\s*출신|서울\s*토박이|"
    r"한국인|한국\s*사람|"
    r"한국에\s*(?:살|거주)|서울에\s*살|한국\s*거주|대한민국에\s*(?:살|거주)"
    r")"
)
_DISCLOSURE = re.compile(
    r"북한이탈주민|북한이탈|탈북|하나원|새터민|평양\s*출신|북한\s*출신|(?i:\bdefector\b)"
)
_LOCATION = re.compile(
    r"(?i)^(?:seoul|south korea|republic of korea|대한민국|서울|한국)$"
)


def attach_defector_possibility(result: dict[str, Any]) -> None:
    """Set ``defector_possibility`` without changing the score."""
    score = result.get("risk_score")
    severity = result.get("severity")
    raw = result.get("raw_sum")
    text = result.get("_victim_source_text")
    if not isinstance(text, str):
        text = ""
    location = str(result.get("claimed_location") or "")
    disclosed = _DISCLOSURE.search(text) is not None
    quote = _claim_quote(text, location)
    if disclosed and not quote:
        match = _DISCLOSURE.search(text)
        quote = " ".join(text[max(0, match.start() - 24) : match.end() + 24].split())[:180] if match else ""
    markers = _marker_evidence(result, text)
    # A residence address alone is not a birthplace claim. Self-disclosure is.
    present = bool(quote) and (bool(markers) or disclosed)
    result["defector_possibility"] = {
        "present": present,
        "scored": False,
        "weight": 0,
        "claim_quote": quote if present else "",
        "marker_evidence": markers if present else [],
        "notice_en": NOTICE_EN if present else "",
        "notice_ko": NOTICE_KO if present else "",
    }
    result["risk_score"] = score
    result["severity"] = severity
    if raw is not None:
        result["raw_sum"] = raw


def _claim_quote(text: str, location: str) -> str:
    match = _CLAIM.search(text)
    if match is not None:
        start = text.rfind("\n", 0, match.start()) + 1
        end = len(text)
        for mark in (".", "。", "!", "?", "\n"):
            found = text.find(mark, match.end())
            if found != -1:
                end = min(end, found + (0 if mark == "\n" else 1))
        snippet = " ".join(text[start:end].split())
        return snippet[:180]
    if _LOCATION.search(location.strip()):
        return location.strip()
    located = _CLAIM.search(location)
    if located is not None:
        return " ".join(location.split())[:180]
    return ""


def _marker_evidence(result: dict[str, Any], text: str) -> list[str]:
    found: list[str] = []
    buckets = [result.get("matched_indicators") or [], result.get("context_observations") or []]
    for bucket in buckets:
        for item in bucket:
            if not isinstance(item, dict):
                continue
            if str(item.get("category") or "") not in _MARKER_CATEGORIES:
                continue
            evidence = " ".join(str(item.get("evidence") or "").split())
            if evidence and evidence not in found:
                found.append(evidence[:80])
    if ("《" in text or "》" in text) and "《》" not in found:
        found.append("《》")
    return found[:8]
