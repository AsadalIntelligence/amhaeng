"""Claimed place to a UTC offset.

The most specific place wins: a city beats a state, and a state beats a country.
Multi-zone countries have no country-wide offset. Single-zone countries do.
When a message date is known, the IANA zone supplies the offset, including DST.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo

from amhaeng.detectors.rules_loader import load_engine_rules

_SOURCE = "rules/regional_reference.json"


@lru_cache(maxsize=1)
def _zones() -> list[dict[str, Any]]:
    data = load_engine_rules("regional_reference.json")
    rows = data.get("offset_zones")
    if isinstance(rows, list) and rows:
        return [row for row in rows if isinstance(row, dict)]
    return []


def claimed_offset(location: str, when: datetime | None = None) -> float | None:
    """Hours east of UTC for the most specific place named in ``location``."""
    match = _best_zone(location)
    if match is None:
        return None
    iana = str(match.get("iana") or "")
    if iana:
        resolved = _zone_offset(iana, when)
        if resolved is not None:
            return resolved
    fallback = match.get("offset")
    if isinstance(fallback, (int, float)):
        return float(fallback)
    return None


def claimed_zone_label(location: str, when: datetime | None = None) -> str:
    """Short label such as ``America/Los_Angeles (UTC-08:00)``."""
    match = _best_zone(location)
    if match is None:
        return ""
    offset = claimed_offset(location, when)
    iana = str(match.get("iana") or "")
    if offset is None:
        return iana
    return f"{iana} ({_format_offset(offset)})".strip()


def _best_zone(location: str) -> dict[str, Any] | None:
    text = location or ""
    if not text.strip():
        return None
    best: tuple[int, int, dict[str, Any]] | None = None
    for row in _zones():
        rank = int(row.get("rank") or 1)
        boundary = bool(row.get("boundary"))
        for name in row.get("names") or []:
            token = str(name)
            if not token:
                continue
            if not _hit(text, token, boundary=boundary or len(token) <= 3):
                continue
            # Higher rank is more specific. Longer names break ties inside a rank.
            key = (rank, len(token))
            if best is None or key > (best[0], best[1]):
                best = (rank, len(token), row)
    if best is None:
        return None
    return best[2]


def _hit(text: str, token: str, *, boundary: bool) -> bool:
    if re.search(r"[A-Za-z]", token):
        if boundary:
            return re.search(rf"(?i)(?<![A-Za-z]){re.escape(token)}(?![A-Za-z])", text) is not None
        return token.casefold() in text.casefold()
    return token in text


def _zone_offset(iana: str, when: datetime | None) -> float | None:
    try:
        zone = ZoneInfo(iana)
    except Exception:
        return None
    moment = when if isinstance(when, datetime) else None
    if moment is None:
        moment = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    elif moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    offset = moment.astimezone(zone).utcoffset()
    if offset is None:
        return None
    return offset.total_seconds() / 3600


def _format_offset(hours: float) -> str:
    sign = "+" if hours >= 0 else "-"
    total = abs(hours)
    whole = int(total)
    minutes = int(round((total - whole) * 60))
    if minutes == 60:
        whole += 1
        minutes = 0
    return f"UTC{sign}{whole:02d}:{minutes:02d}"
