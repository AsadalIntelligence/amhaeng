"""Hours patterns on timestamps the caller already has. No network calls.

Holiday silence is a watch item and scores 0. A repeated daily gap scores
only when another timing lead is already present.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

_IANA = "https://www.iana.org/time-zones"
_KST = timezone(timedelta(hours=9))
_HOLIDAYS = ((2, 16), (4, 15), (7, 27), (8, 28), (9, 9), (10, 10))
_TIMING = {
    "message_timezone",
    "commit_timezone",
    "header_timezone",
    "hours_outside_declaration",
    "timezone_profile",
    "prc_timezone_contradiction",
}


def _kst(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=_KST)
    return value.astimezone(_KST)


def _stamps(messages: list[dict[str, Any]]) -> list[datetime]:
    found: list[datetime] = []
    for item in messages:
        stamp = item.get("at")
        if isinstance(stamp, datetime):
            found.append(_kst(stamp))
    return found


def holiday_watch(messages: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Flag a drop on a few fixed dates when the history is long enough."""
    stamps = _stamps(messages)
    if len(stamps) < 30:
        return None
    dates = sorted({item.date() for item in stamps})
    if len(dates) < 12 or (dates[-1] - dates[0]).days < 45:
        return None
    counts: dict[Any, int] = {}
    for item in stamps:
        counts[item.date()] = counts.get(item.date(), 0) + 1
    holidays, minimum = _holiday_config()
    special = _special_dates(dates[0], dates[-1], holidays)
    if len(special) < 2:
        return None
    ordinary = [counts.get(day, 0) for day in dates if day not in special]
    if len(ordinary) < 10:
        return None
    ordered = sorted(ordinary)
    median = ordered[len(ordered) // 2]
    if median < 2:
        return None
    quiet = []
    for day in sorted(special):
        if dates[0] <= day <= dates[-1] and counts.get(day, 0) <= max(0, int(median * 0.25)):
            quiet.append(day.isoformat())
    if len(quiet) < minimum:
        return None
    december = _december_drop(counts, dates[0], dates[-1], median)
    if december:
        quiet.append(december)
    return {
        "category": "holiday_absence_watch",
        "evidence": ", ".join(quiet[:6]),
        "weight": 0,
        "source": _IANA,
        "description": (
            "Activity on the supplied timestamps drops on more than one notable date, "
            "compared with this person's other days. There is enough history to compare. "
            "This is a watch item and adds no points. Leave, illness, and a local holiday "
            "are benign explanations. Ask what those dates were. This is not an origin finding."
        ),
    }


def daily_gap(messages: list[dict[str, Any]], indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A meal-shaped quiet hour at 07, 12, and 19 KST, repeated across days."""
    stamps = _stamps(messages)
    if not stamps:
        return []
    by_day: dict[Any, set[int]] = {}
    for item in stamps:
        by_day.setdefault(item.date(), set()).add(item.hour)
    matched = 0
    working = 0
    for hours in by_day.values():
        if len(hours) < 4:
            continue
        working += 1
        if _framed(hours, 7) and _framed(hours, 12) and _framed(hours, 19):
            matched += 1
    if working < 10 or matched < 8 or matched / working < 0.4:
        return []
    evidence = f"{matched}/{working} days quiet near 07, 12, and 19 KST"
    timed = any(
        str(item.get("category") or "") in _TIMING and int(item.get("weight") or 0) > 0 for item in indicators
    )
    if not timed:
        return [
            {
                "category": "daily_gap_watch",
                "evidence": evidence,
                "weight": 0,
                "source": _IANA,
                "description": (
                    "The same three hours go quiet on many days. No other timing lead is present, "
                    "so this is a watch item and adds no points. A normal meal break is a benign explanation."
                ),
            }
        ]
    return [
        {
            "category": "daily_gap_pattern",
            "evidence": evidence,
            "weight": 6,
            "source": _IANA,
            "description": (
                "The same three hours go quiet on many days, and another timing lead is already present. "
                "The weight stays low. A scheduled break the employer knows about is a benign explanation. "
                "Ask the person to walk through one of those days. This is not an origin finding."
            ),
        }
    ]


def _framed(hours: set[int], target: int) -> bool:
    if target in hours:
        return False
    before = any(hour in hours for hour in (target - 2, target - 1))
    after = any(hour in hours for hour in (target + 1, target + 2))
    return before and after


def _holiday_config() -> tuple[tuple[tuple[int, int], ...], int]:
    """Fixed dates, plus 16 November when config or the environment turns it on."""
    holidays = list(_HOLIDAYS)
    minimum = 3
    try:
        from amhaeng.detectors.rules_loader import load_engine_rules

        rules = load_engine_rules("timing.json")
    except (OSError, ValueError, KeyError):
        rules = {}
    listed = rules.get("holidays") if isinstance(rules, dict) else None
    if isinstance(listed, list) and listed:
        holidays = [(int(pair[0]), int(pair[1])) for pair in listed if isinstance(pair, list) and len(pair) == 2]
    for row in (rules.get("optional_holidays") if isinstance(rules, dict) else None) or []:
        if isinstance(row, dict) and row.get("enabled"):
            holidays.append((int(row["month"]), int(row["day"])))
    if isinstance(rules, dict) and rules.get("quiet_minimum"):
        minimum = int(rules["quiet_minimum"])
    extra = os.environ.get("AMHAENG_OPTIONAL_HOLIDAYS", "").strip().casefold()
    if extra in {"1", "true", "yes", "11-16"} or "11-16" in extra:
        if (11, 16) not in holidays:
            holidays.append((11, 16))
    return tuple(holidays), max(3, minimum)


def _special_dates(start: Any, end: Any, holidays: tuple[tuple[int, int], ...] | None = None) -> set[Any]:
    found = set()
    pairs = holidays if holidays is not None else _HOLIDAYS
    for year in range(start.year, end.year + 1):
        for month, day in pairs:
            found.add(datetime(year, month, day).date())
    return found


def _december_drop(counts: dict[Any, int], start: Any, end: Any, median: int) -> str:
    for year in range(start.year, end.year + 1):
        window = [datetime(year, 12, day).date() for day in range(25, 32)]
        window = [day for day in window if start <= day <= end]
        if len(window) < 5:
            continue
        average = sum(counts.get(day, 0) for day in window) / len(window)
        if average <= median * 0.25:
            return f"{year}-12-25..31"
    return ""
