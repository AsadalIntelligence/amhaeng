"""Explicit place claims used by the claim check.

A city named inside a job bullet is not a claim. A claim is the caller's
claimed-location line, a residence label, a citizenship phrase, or a place
written in the résumé header.
"""

from __future__ import annotations

import re

_HEADER_LINES = 8
_LABEL = re.compile(
    r"(?i)(?:claimed location|location|based in|i live in|located in|residing in|"
    r"거주지|현\s*거주지|주소)\s*[:：]\s*(.+)"
)
_CITIZEN = re.compile(r"(?i)u\.?\s*s\.?\s+citizen|미국\s*시민|미국\s*국적|citizen of the united states")

_US = (
    "austin",
    "dallas",
    "houston",
    "chicago",
    "boston",
    "denver",
    "atlanta",
    "miami",
    "phoenix",
    "portland",
    "seattle",
    "san francisco",
    "los angeles",
    "new york",
    "washington",
    "philadelphia",
    "san diego",
    "united states",
    "u.s.a",
    "usa",
    "texas",
    "california",
    "colorado",
    "illinois",
    "georgia",
    "florida",
    "arizona",
    "oregon",
    "massachusetts",
    "미국",
    "뉴욕",
    "시애틀",
    "텍사스",
    "캘리포니아",
)
_KR = (
    "seoul",
    "서울",
    "busan",
    "부산",
    "incheon",
    "인천",
    "daegu",
    "대구",
    "daejeon",
    "대전",
    "gwangju",
    "광주",
    "pangyo",
    "판교",
    "seongnam",
    "성남",
    "bundang",
    "분당",
    "songdo",
    "송도",
    "gangnam",
    "강남",
    "south korea",
    "대한민국",
    "경기도",
)
_JP = (
    "tokyo",
    "도쿄",
    "일본",
    "osaka",
    "오사카",
    "kyoto",
    "교토",
    "yokohama",
    "요코하마",
    "japan",
)
_PL = (
    "poland",
    "폴란드",
    "warsaw",
    "바르샤바",
    "krakow",
    "kraków",
    "크라쿠프",
    "wroclaw",
    "wrocław",
    "gdansk",
    "gdańsk",
    "그단스크",
)
_REGIONS = (
    ("united_states", _US),
    ("south_korea", _KR),
    ("japan", _JP),
    ("poland", _PL),
)


def header_blob(text: str) -> str:
    return "\n".join(str(text or "").splitlines()[:_HEADER_LINES])


def regions_in(text: str) -> set[str]:
    """Return region ids named in ``text``."""
    found: set[str] = set()
    for name, tokens in _REGIONS:
        for token in tokens:
            if _has_token(text, token):
                found.add(name)
                break
    return found


def explicit_regions(text: str) -> set[str]:
    """Regions the text claims, not regions it merely mentions later."""
    chunks = [header_blob(text)]
    for match in _LABEL.finditer(text or ""):
        chunks.append(match.group(0))
    if _CITIZEN.search(text or ""):
        chunks.append("united states")
    return regions_in("\n".join(chunks))


def _has_token(text: str, token: str) -> bool:
    if re.search(r"[A-Za-z]", token):
        return re.search(rf"(?i)(?<![A-Za-z]){re.escape(token)}(?![A-Za-z])", text) is not None
    return token in text
