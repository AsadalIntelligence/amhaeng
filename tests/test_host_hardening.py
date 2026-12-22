"""Host rows need a token, a subject quote, and a matching note or rule finding."""

from __future__ import annotations

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.host_assessments import finalize_with_host
from amhaeng.detectors.schema import empty_result
from tests.conftest import calibration_token

QUOTE = "Could this month's share land with my uncle?"


def _row(indicator: str, quote: str, confidence: str = "high", source: str = "chat") -> dict[str, str]:
    return {
        "indicator_id": indicator,
        "source": source,
        "quote": quote,
        "rationale": "Please check who receives the pay.",
        "confidence": confidence,
    }


def test_missing_token_shows_the_row_and_scores_zero() -> None:
    result = analyze_conversation(QUOTE, host_assessments=[_row("payee_identity_mismatch", QUOTE)])
    assert result["risk_score"] == 0
    assert all(item.get("category") != "payee_identity_mismatch" for item in result["matched_indicators"])
    assert result["host_review"]["host_rows_demoted"] is True


def test_unknown_indicator_is_rejected() -> None:
    result = analyze_conversation(
        QUOTE,
        host_assessments=[_row("not_a_real_indicator", QUOTE)],
        calibration_token=calibration_token(),
    )
    assert result["rejected_assessments"][0]["reason"] == "unknown_indicator"
    assert result["risk_score"] == 0


def test_unknown_source_is_rejected() -> None:
    result = analyze_conversation(
        QUOTE,
        host_assessments=[_row("payee_identity_mismatch", QUOTE, source="fax")],
        calibration_token=calibration_token(),
    )
    assert result["rejected_assessments"][0]["reason"] == "unknown_source"


def test_unknown_confidence_is_rejected() -> None:
    result = analyze_conversation(
        QUOTE,
        host_assessments=[_row("payee_identity_mismatch", QUOTE, confidence="sure")],
        calibration_token=calibration_token(),
    )
    assert result["rejected_assessments"][0]["reason"] == "unknown_confidence"


def test_quote_outside_the_note_is_rejected() -> None:
    text = QUOTE + " I also like hiking on Sundays."
    result = analyze_conversation(
        text,
        host_assessments=[_row("payee_identity_mismatch", "I also like hiking on Sundays.")],
        calibration_token=calibration_token(),
    )
    assert result["rejected_assessments"][0]["reason"] == "quote_not_reviewable"
    assert result["risk_score"] == 0


def test_wrong_family_is_rejected() -> None:
    result = analyze_conversation(
        QUOTE,
        host_assessments=[_row("major_coin_salary", QUOTE)],
        calibration_token=calibration_token(),
    )
    assert result["rejected_assessments"][0]["reason"] == "indicator_not_in_family"
    assert result["risk_score"] == 0


def test_recruiter_quote_is_not_scored() -> None:
    text = (
        "[Recruiter] [오전 10:00] Could this month's share land with my uncle?\n"
        "[Mina Cho] [오전 10:01] Monday is fine.\n"
    )
    result = analyze_conversation(
        text,
        subject="Mina Cho",
        host_assessments=[_row("payee_identity_mismatch", QUOTE)],
        calibration_token=calibration_token(),
    )
    assert result["risk_score"] == 0
    assert result["unverified_assessments"] or result["rejected_assessments"]


def test_one_host_family_cap() -> None:
    text = QUOTE + " USDT is easier for me."
    result = analyze_conversation(
        text,
        host_assessments=[
            _row("payee_identity_mismatch", QUOTE),
            _row("major_coin_salary", "USDT is easier for me."),
        ],
        calibration_token=calibration_token(),
    )
    scored = [item for item in result["matched_indicators"] if int(item.get("weight") or 0) > 0]
    families = {item.get("category") for item in scored}
    assert families <= {"payee_identity_mismatch"}
    assert any(item.get("reason") == "host_family_cap" for item in result["rejected_assessments"])
    assert result["severity"] in {"LOW", "MEDIUM"}


def test_host_points_alone_cannot_pass_medium() -> None:
    result = empty_result("conversation_analysis")
    result["status"] = "ok"
    result["matched_indicators"] = [
        {
            "category": "host_review_needed",
            "suggested_indicator": "payee_identity_mismatch",
            "evidence": QUOTE,
            "weight": 0,
        },
        {
            "category": "host_review_needed",
            "suggested_indicator": "shared_account_use",
            "evidence": "The guy I live with handles the company VPN.",
            "weight": 0,
        },
    ]
    judged = finalize_with_host(
        result,
        [
            _row("payee_identity_mismatch", QUOTE),
            _row("shared_account_use", "The guy I live with handles the company VPN."),
        ],
        {"chat": QUOTE + " The guy I live with handles the company VPN."},
        calibration_token=calibration_token(),
    )
    assert judged["severity"] in {"LOW", "MEDIUM"}
    assert int(judged["risk_score"] or 0) < 50


def test_high_needs_a_rule_finding() -> None:
    rule = analyze_conversation(
        "Please pay my salary in USDT on TRON.",
        claimed_location="Austin",
    )
    assert "major_coin_salary" in {item.get("category") for item in rule["matched_indicators"]}
    mixed = analyze_conversation(
        "Please pay my salary in USDT on TRON. " + QUOTE,
        claimed_location="Austin",
        host_assessments=[_row("payee_identity_mismatch", QUOTE)],
        calibration_token=calibration_token(),
    )
    assert any(item.get("origin") != "host_inference" for item in mixed["matched_indicators"] if int(item.get("weight") or 0) > 0)
    host_only = analyze_conversation(
        QUOTE,
        host_assessments=[_row("payee_identity_mismatch", QUOTE)],
        calibration_token=calibration_token(),
    )
    assert host_only["severity"] in {"LOW", "MEDIUM"}
    assert int(host_only["risk_score"] or 0) < 50
