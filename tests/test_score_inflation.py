"""Caps, diminishing returns, and the single-source ceiling."""

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.schema import empty_result
from amhaeng.detectors.score_inflation import apply_score


def _result(indicators: list[dict], engine: str = "conversation_analysis") -> dict:
    result = empty_result(engine)
    result["matched_indicators"] = indicators
    result["status"] = "ok"
    apply_score(result)
    return result


def _row(category: str, evidence: str, weight: int, source: str = "chat") -> dict:
    return {
        "category": category,
        "evidence": evidence,
        "weight": weight,
        "evidence_source": source,
    }


def test_same_span_keeps_only_the_heavier_row():
    result = _result(
        [
            _row("major_coin_salary", "pay me in usdt", 28),
            _row("crypto_salary", "pay me in usdt", 16),
        ]
    )
    assert result["raw_sum"] == 44
    assert result["deduped_spans"]
    assert result["category_contribution"]["payment"] == 28


def test_diminishing_returns_and_category_cap():
    result = _result(
        [
            _row("paypal_salary", "one", 30),
            _row("major_coin_salary", "two", 30),
            _row("crypto_salary", "three", 30),
            _row("gift_card_salary", "four", 30),
        ]
    )
    assert result["category_contribution"]["payment"] <= 35
    assert any(item["reason"].startswith("payment") for item in result["caps_applied"])


def test_one_major_coin_request_is_not_critical():
    result = analyze_conversation("Full-time role. I prefer to be paid in USDT on TRON.")
    assert any(item["category"] == "major_coin_salary" and item["weight"] == 28 for item in result["matched_indicators"])
    assert result["severity"] in {"MEDIUM", "HIGH"}
    assert result["severity"] != "CRITICAL"
    assert result["risk_score"] < 75


def test_single_source_cannot_be_critical_and_two_sources_can():
    heavy = [
        _row("install_hook", "hook", 40, "dependencies"),
        _row("obfuscated_loader", "loader", 40, "dependencies"),
        _row("dead_drop_execution", "drop", 40, "dependencies"),
    ]
    one = _result(heavy, engine="supply_chain_ioc")
    assert one["severity"] != "CRITICAL"
    assert one["risk_score"] <= 74
    mixed = _result(
        heavy
        + [
            _row("major_coin_salary", "usdt salary", 28, "resume"),
            _row("device_redirect", "ship laptop", 16, "chat"),
        ],
        engine="full_vetting_report",
    )
    assert mixed["severity"] == "CRITICAL"
    assert mixed["risk_score"] < 100
    assert mixed["raw_sum"] > mixed["risk_score"]
