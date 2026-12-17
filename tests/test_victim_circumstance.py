"""The victim-circumstance flag does not change weights."""

from __future__ import annotations

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.published_tradecraft import scan_tradecraft


def test_passport_weight_stays_and_the_flag_is_set():
    raw = scan_tradecraft("They took my passport.")
    assert raw[0]["category"] == "passport_control_claim"
    assert raw[0]["weight"] == 18
    result = scan_linguistic("They took my passport.")
    passport = [item for item in result["matched_indicators"] if item["category"] == "passport_control_claim"]
    assert passport[0]["weight"] == 18
    assert result["risk_score"] == 18
    flag = result["victim_circumstance"]
    assert flag["present"] is True
    assert flag["scored"] is False
    assert flag["weight"] == 0
    assert "passport_confiscation" in flag["reasons"]
    assert "asadalintelligence@gmail.com" in flag["notice_en"]
    assert "강제노동" in flag["notice_ko"]
    assert not any(item["category"] == "victim_circumstance" for item in result["matched_indicators"])


def test_wage_theft_stays_unscored_and_still_flags():
    result = scan_linguistic("They never paid me. This was wage theft.")
    assert result["risk_score"] == 0
    assert result["victim_circumstance"]["present"] is True
    assert "wage_theft" in result["victim_circumstance"]["reasons"]


def test_forced_labor_and_escape_do_not_add_points():
    result = scan_linguistic("I was in forced labor. I want to escape. They threatened me.")
    assert result["risk_score"] == 0
    reasons = result["victim_circumstance"]["reasons"]
    assert "forced_labor" in reasons
    assert "wish_to_escape" in reasons
    assert "coercion" in reasons
    assert result["victim_circumstance"]["weight"] == 0


def test_ordinary_text_is_not_flagged():
    result = scan_linguistic("I build Python services and join the team standup.")
    assert result["victim_circumstance"]["present"] is False
    assert result["victim_circumstance"]["reasons"] == []
    assert result["victim_circumstance"]["notice_en"] == ""
