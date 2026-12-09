"""Romanized slang in English chat.

One term is a watch item. Several distinct terms together are a score.
A gaming mention of a single word is not a score.
"""

from __future__ import annotations

import re
from typing import Any

_IC3 = "https://www.ic3.gov/"

_TERMS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("gosu", re.compile(r"(?i)(?<![a-z])gosu(?![a-z])")),
    ("bori", re.compile(r"(?i)(?<![a-z])bori(?![a-z])")),
    ("sobo", re.compile(r"(?i)(?<![a-z])sobo(?![a-z])")),
    ("jokja", re.compile(r"(?i)(?<![a-z])jokja(?![a-z])")),
    ("base fee", re.compile(r"(?i)(?<![a-z])base fee(?![a-z])")),
    ("fire meat", re.compile(r"(?i)(?<![a-z])fire meat(?![a-z])")),
    ("dong mu dul", re.compile(r"(?i)(?<![a-z])dong[\s-]?mu[\s-]?dul(?![a-z])")),
    ("jekja", re.compile(r"(?i)(?<![a-z])jek[\s-]?ja(?![a-z])")),
    ("gijibi", re.compile(r"(?i)(?<![a-z])gi[\s-]?ji[\s-]?bi(?![a-z])")),
    ("hanpan", re.compile(r"(?i)(?<![a-z])han[\s-]?pan(?![a-z])")),
    ("pachol", re.compile(r"(?i)(?<![a-z])pachol(?![a-z])")),
    ("byonjolja", re.compile(r"(?i)(?<![a-z])byonjolja(?![a-z])")),
    ("sabu", re.compile(r"(?i)(?<![a-z])sabu(?![a-z])")),
    ("ppalri", re.compile(r"(?i)(?<![a-z])ppal[\s-]?ri(?![a-z])")),
    ("injobab", re.compile(r"(?i)(?<![a-z])injobab(?![a-z])")),
    ("dububap", re.compile(r"(?i)(?<![a-z])dububap(?![a-z])")),
    ("saenghwal chonghwa", re.compile(r"(?i)(?<![a-z])saenghwal[\s-]?chonghwa(?![a-z])")),
    (
        "hara",
        re.compile(r"(?i)(?<![a-z])(?!(?:sahara|maharashtra)\b)[a-z]{2,}hara(?![a-z])"),
    ),
)
_SUPPORT = (
    ("eye water", re.compile(r"(?i)(?<![a-z])eye water(?![a-z])")),
    ("kkk", re.compile(r"(?i)(?<![a-z])kkk(?![a-z])")),
    ("ak", re.compile(r"(?i)(?<![a-z])ak(?![a-z])")),
    ("eng?", re.compile(r"(?i)(?<![a-z])eng\?(?![a-z])")),
    ("muhaha", re.compile(r"(?i)(?<![a-z])muhaha(?![a-z])")),
)


def scan_slang(text: str) -> list[dict[str, Any]]:
    """Return one scored row, one watch row, or nothing.

    Supporting words never score on their own. They count toward a cluster
    only when at least one core term is present.
    """
    if not text:
        return []
    found = [name for name, pattern in _TERMS if pattern.search(text)]
    support = [name for name, pattern in _SUPPORT if pattern.search(text)] if found else []
    if not found:
        return []
    listed = ", ".join(found + support)
    if len(found) + len(support) >= 3:
        return [
            {
                "category": "romanized_slang_cluster",
                "evidence": listed[:80],
                "weight": 12,
                "source": _IC3,
                "description": (
                    "Several distinct romanized slang terms appear in the same English text. "
                    "One term alone is only a watch item. A game nickname or a quoted article is a benign explanation. "
                    "Ask the person to say what each word means in this chat. This is not an origin finding."
                ),
            }
        ]
    return [
        {
            "category": "slang_term_watch",
            "evidence": listed[:80],
            "weight": 0,
            "source": _IC3,
            "description": (
                "One or two slang terms appeared. That is a watch item, not a score. "
                "A game discussion that uses a single word is a benign explanation."
            ),
        }
    ]
