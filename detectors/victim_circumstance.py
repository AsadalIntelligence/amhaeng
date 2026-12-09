"""Non-scoring flag for people who may be in exploitative conditions.

Existing indicator weights are left as they are. This flag does not add points.
"""

from __future__ import annotations

import re
from typing import Any

NOTICE_EN = (
    "The work of defending freedom includes identifying those who do harm, and it includes "
    "helping the person caught in that shadow. This person may be in forced-labor or exploitative "
    "conditions and may need help. Public exposure can put them in danger. Consider a report to "
    "law enforcement, a human-rights support body, or asadalintelligence@gmail.com. "
    "Do not forward this briefing casually. Review what you send, and remove sensitive details "
    "so the person is not exposed."
)
NOTICE_KO = (
    "자유 수호의 여정에는 가해자를 가려내는 일만큼, 그 그늘에 갇힌 사람을 구하는 일도 있습니다. "
    "이 사람은 강제노동·착취 환경에 있어 도움이 필요할 수 있습니다. "
    "공개 노출은 당사자를 위험에 빠뜨릴 수 있으니, 수사기관·인권 지원기관 또는 "
    "asadalintelligence@gmail.com 으로 제보를 검토해 주세요."
)

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "passport_confiscation",
        re.compile(
            r"(?i)passport (?:was |is )?confiscated|they took my passport|"
            r"i (?:do not|don't) have my passport|여권을?\s*(?:맡|압수|빼앗)|여권\s*빼앗"
        ),
    ),
    (
        "wage_theft",
        re.compile(
            r"(?i)wage theft|unpaid wages|withheld (?:my )?(?:pay|wages)|"
            r"they withheld|급여를 못|임금 체불|임금을?\s*못|월급을?\s*못|임금을 주지"
        ),
    ),
    (
        "forced_labor",
        re.compile(r"(?i)forced labor|forced to work|강제\s*노동|강제로\s*일"),
    ),
    (
        "coercion",
        re.compile(r"(?i)\bcoerc(?:ed|ion)\b|they threatened me|협박|강요"),
    ),
    (
        "wish_to_escape",
        re.compile(r"(?i)i want to escape|wish to escape|i want to get out|탈출하고 싶|도망가고 싶"),
    ),
)
_CATEGORY_REASONS = {
    "passport_control_claim": "passport_confiscation",
    "payment_victim_statement": "wage_theft",
}


def reasons_in_text(text: str) -> list[str]:
    if not text:
        return []
    return [name for name, pattern in _PATTERNS if pattern.search(text)]


def attach_victim_circumstance(result: dict[str, Any]) -> None:
    """Set ``victim_circumstance`` without changing ``risk_score`` or weights."""
    source = result.pop("_victim_source_text", "")
    reasons: list[str] = []
    existing = result.get("victim_circumstance")
    if isinstance(existing, dict):
        reasons.extend(str(item) for item in existing.get("reasons") or [])
    for bucket in (result.get("matched_indicators") or [], result.get("context_observations") or []):
        for item in bucket:
            category = str(item.get("category") or "")
            mapped = _CATEGORY_REASONS.get(category)
            if mapped:
                reasons.append(mapped)
            reasons.extend(reasons_in_text(str(item.get("evidence") or "")))
    if isinstance(source, str):
        reasons.extend(reasons_in_text(source))
    ordered: list[str] = []
    for reason in reasons:
        if reason not in ordered:
            ordered.append(reason)
    present = bool(ordered)
    result["victim_circumstance"] = {
        "present": present,
        "scored": False,
        "weight": 0,
        "reasons": ordered,
        "notice_en": NOTICE_EN if present else "",
        "notice_ko": NOTICE_KO if present else "",
    }
