"""Turn raw indicator weights into a capped, corroborated score.

One sentence keeps its highest weight. Later hits in the same category
shrink. One source type cannot reach CRITICAL.
"""

from __future__ import annotations

import math
import re
from typing import Any

from amhaeng.detectors.rules_loader import load_engine_rules

_ENGINE_SOURCE = {
    "resume_ttp_matcher": "resume",
    "conversation_analysis": "chat",
    "linkedin_export": "linkedin",
    "github_forensics": "github",
    "supply_chain_ioc": "dependencies",
    "slack_export": "chat",
    "linguistic_unicode": "text",
    "infra_traces": "infra",
    "employer_verification": "registry",
    "public_profile_crosscheck": "profiles",
}


def apply_score(result: dict[str, Any]) -> None:
    rules = load_engine_rules("score_inflation.json")
    indicators = [item for item in result.get("matched_indicators") or [] if int(item.get("weight") or 0) > 0]
    raw = sum(int(item.get("weight") or 0) for item in indicators)
    kept, deduped = _dedupe(indicators)
    families = rules.get("families") or {}
    grouped: dict[str, list[tuple[str, int]]] = {}
    for item in kept:
        family = str(families.get(str(item.get("category") or ""), "other"))
        grouped.setdefault(family, []).append((str(item.get("category") or ""), int(item.get("weight") or 0)))
    default_cap = int(rules.get("category_cap") or 35)
    family_caps = rules.get("category_caps") or {}
    contributions: dict[str, int] = {}
    caps: list[dict[str, str]] = []
    for family, rows in grouped.items():
        rows.sort(key=lambda pair: (pair[1], 1 if pair[0] == "payee_identity_mismatch" else 0), reverse=True)
        diminished = 0.0
        for index, (_category, weight) in enumerate(rows):
            factor = 1.0 if index == 0 else 0.5 if index == 1 else 0.25
            diminished += weight * factor
        cap = int(family_caps.get(family, default_cap))
        limited = min(cap, int(round(diminished)))
        if diminished > cap:
            caps.append({"reason": f"{family} category cap {cap}", "detail": f"diminished {int(round(diminished))}"})
        contributions[family] = limited
    adjusted = sum(contributions.values())
    sources = _sources(indicators, str(result.get("engine") or ""))
    categories = [name for name, value in contributions.items() if value > 0]
    if len(sources) >= 2 and len(categories) >= 2:
        bonus = min(
            int(rules.get("corroboration_cap") or 12),
            (len(sources) - 1) * int(rules.get("corroboration_per_extra_source") or 4)
            + (len(categories) - 1) * int(rules.get("corroboration_per_extra_category") or 2),
        )
        if bonus:
            adjusted += bonus
            caps.append({"reason": "corroboration bonus", "detail": f"+{bonus} from {len(sources)} sources and {len(categories)} categories"})
    k = float(rules.get("saturation_k") or 36)
    if adjusted <= 74:
        saturated = adjusted
    else:
        saturated = int(round(74 + 25 * (1 - math.exp(-(adjusted - 74) / k))))
        saturated = min(99, saturated)
    saturated = max(0, min(99, saturated))
    if len(sources) < int(rules.get("critical_min_sources") or 2) or len(categories) < int(rules.get("critical_min_categories") or 3):
        ceiling = int(rules.get("single_source_score_ceiling") or 74)
        if saturated > ceiling:
            caps.append(
                {
                    "reason": "single-source or thin-category ceiling",
                    "detail": f"sources={len(sources)} categories={len(categories)} ceiling={ceiling}",
                }
            )
            saturated = ceiling
    if len(indicators) <= 1 and saturated >= 75:
        caps.append({"reason": "one indicator cannot be CRITICAL", "detail": "ceiling 74"})
        saturated = 74
    if kept and all(str(item.get("origin") or "pattern") == "host_inference" for item in kept):
        if saturated > 74:
            caps.append({"reason": "host inference only", "detail": "ceiling 74"})
            saturated = 74
    confidence = "low"
    if len(sources) >= 2 and len(categories) >= 3:
        confidence = "higher"
    elif len(sources) >= 2 or saturated >= 50:
        confidence = "medium"
    result["raw_sum"] = raw
    result["adjusted_score"] = adjusted
    result["risk_score"] = saturated
    result["category_contribution"] = contributions
    result["caps_applied"] = caps
    result["deduped_spans"] = deduped
    result["score_confidence"] = confidence
    result["score_sources"] = sorted(sources)
    if saturated >= 75:
        result["severity"] = "CRITICAL"
    elif saturated >= 50:
        result["severity"] = "HIGH"
    elif saturated >= 25:
        result["severity"] = "MEDIUM"
    else:
        result["severity"] = "LOW"


def _norm_evidence(text: str) -> str:
    return " ".join(str(text or "").casefold().split())


def _sentence_break(fragment: str, *, side: str) -> bool:
    text = fragment.strip()
    if side == "prefix":
        return re.search(r"\S[.!?。！？]", text) is not None
    return re.search(r"[.!?。！？]\S", text) is not None


def _same_sentence_overlap(left: str, right: str) -> bool:
    """Overlapping or substring quotes from one sentence."""
    if not left or not right:
        return left == right
    if left[:80] == right[:80]:
        return True
    longer, shorter = (left, right) if len(left) >= len(right) else (right, left)
    if len(shorter) >= 12:
        index = longer.find(shorter)
        if index >= 0:
            prefix = longer[:index]
            suffix = longer[index + len(shorter) :]
            return not _sentence_break(prefix, side="prefix") and not _sentence_break(suffix, side="suffix")
    limit = min(len(left), len(right))
    for size in range(limit, 11, -1):
        if left.endswith(right[:size]):
            return not _sentence_break(left[:-size], side="prefix") and not _sentence_break(right[size:], side="suffix")
        if right.endswith(left[:size]):
            return not _sentence_break(right[:-size], side="prefix") and not _sentence_break(left[size:], side="suffix")
    return False


def _dedupe(indicators: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    notes: list[dict[str, Any]] = []
    for item in indicators:
        placed = False
        for index, current in enumerate(kept):
            if str(item.get("evidence_source") or "") != str(current.get("evidence_source") or ""):
                continue
            left = _norm_evidence(item.get("evidence") or "")
            right = _norm_evidence(current.get("evidence") or "")
            if not _same_sentence_overlap(left, right):
                continue
            span = (left or right)[:80]
            item_weight = int(item.get("weight") or 0)
            current_weight = int(current.get("weight") or 0)
            if item_weight > current_weight:
                notes.append(
                    {
                        "kept": str(item.get("category") or ""),
                        "dropped": str(current.get("category") or ""),
                        "span": span,
                    }
                )
                kept[index] = item
            else:
                notes.append(
                    {
                        "kept": str(current.get("category") or ""),
                        "dropped": str(item.get("category") or ""),
                        "span": span,
                    }
                )
            placed = True
            break
        if not placed:
            kept.append(item)
    return kept, notes


def _sources(indicators: list[dict[str, Any]], engine: str) -> set[str]:
    found = set()
    for item in indicators:
        source = str(item.get("evidence_source") or "")
        if source:
            found.add(source)
    if found:
        return found
    fallback = _ENGINE_SOURCE.get(engine)
    return {fallback} if fallback else set()
