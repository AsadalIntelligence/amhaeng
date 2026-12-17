"""Heuristics for text that reads like a language-model draft.

A tell alone is a watch item. It gains a small score only beside another
inconsistency. Non-native speakers and company templates are benign.
"""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.regional_knowledge import scan_regional

_CNN = "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html"
_QUOTED = re.compile(r"""(?s)(?:"[^"]{0,500}"|“[^”]{0,500}”|(?<![A-Za-z])'[^'\n]{0,400}'(?![A-Za-z]))""")
_TEMPLATE = re.compile(
    r"(?i)highly motivated|results-driven|proven track record|dynamic professional|"
    r"passionate about leveraging|in today's fast-paced"
)
_SUPER = re.compile(r"(?i)\b(world-class|cutting-edge|best-in-class|synergy|best of breed)\b")
_PAIRS = (
    ("cobol", "kubernetes"),
    ("fortran", "react"),
    ("assembly", "tailwind"),
    ("rpg", "next.js"),
)


_SAME_PHENOMENON = frozenset(
    {
        "ai_template_phrasing",
        "ai_generic_superlative",
        "ai_hallucinated_combo",
        "ai_uniform_structure",
        "ai_with_inconsistency",
        "template_cliche",
    }
)


def has_independent_inconsistency(indicators: list[dict[str, Any]]) -> bool:
    """True when some other scored row is not itself a drafting-style tell."""
    return any(
        int(item.get("weight") or 0) > 0 and item.get("category") not in _SAME_PHENOMENON
        for item in indicators
    )


def scan_ai_tells(
    text: str,
    *,
    paired_inconsistency: bool = False,
    claimed_location: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    spoken = _QUOTED.sub(" ", text or "")
    watches: list[dict[str, Any]] = []
    if _TEMPLATE.search(spoken):
        watches.append(_watch("ai_template_phrasing", "template phrasing"))
    if len(_SUPER.findall(spoken)) >= 3:
        watches.append(_watch("ai_generic_superlative", "repeated generic superlatives"))
    combo = _combo(spoken)
    if combo:
        watches.append(_watch("ai_hallucinated_combo", combo))
    if _uniform(spoken):
        watches.append(_watch("ai_uniform_structure", "repeated sentence openings"))
    regional = scan_regional(spoken, claimed_location) if claimed_location.strip() else []
    scored: list[dict[str, Any]] = []
    if watches and (paired_inconsistency or regional):
        scored.append(
            {
                "category": "ai_with_inconsistency",
                "evidence": "model-like phrasing beside another inconsistency",
                "weight": 8,
                "source": _CNN,
                "description": (
                    "The text has a language-model tell and a separate inconsistency. "
                    "CNN (5 August 2025) reported operators using generated application text. "
                    "A non-native speaker using a drafting tool, or a company template, is a benign explanation. "
                    "The tell alone is not a score. Ask the person to explain one concrete line without the draft."
                ),
            }
        )
    return scored, watches


def _combo(text: str) -> str:
    lowered = text.casefold()
    for left, right in _PAIRS:
        if left in lowered and right in lowered:
            return f"{left} with {right}"
    return ""


def _uniform(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    openings = [" ".join(line.split()[:4]).casefold() for line in lines if len(line.split()) >= 4]
    if len(openings) < 4:
        return False
    return max(openings.count(item) for item in set(openings)) >= 4


def _watch(category: str, evidence: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence,
        "weight": 0,
        "source": _CNN,
        "description": (
            "The wording matches a common language-model pattern. It is not scored by itself. "
            "A non-native speaker, a résumé template, or an edited draft is a benign explanation. "
            "CNN (5 August 2025) described generated application text. This is not an origin finding. "
            "Ask whether the person can expand one line from memory."
        ),
    }
