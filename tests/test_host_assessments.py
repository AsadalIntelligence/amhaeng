"""Host judgments score only when the quote is in the input."""

from __future__ import annotations

import json

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.host_assessments import finalize_with_host
from amhaeng.detectors.html_briefing import generate_briefing
from amhaeng.detectors.indicator_guide import guide_view, scoring_indicator_ids
from amhaeng.detectors.schema import empty_result
from tests.conftest import calibration_token


def _row(indicator: str, quote: str, confidence: str = "high", source: str = "chat") -> dict[str, str]:
    return {
        "indicator_id": indicator,
        "source": source,
        "quote": quote,
        "rationale": "The pay would go to someone else.",
        "confidence": confidence,
    }


def test_guide_covers_every_scoring_indicator_in_both_languages():
    document = guide_view()
    assert document["may_generalize"] is True
    assert "not listed" in document["instruction_en"]
    indicators = document["indicators"]
    assert set(indicators) == scoring_indicator_ids()
    for row in indicators.values():
        assert row["intent_en"] and row["intent_ko"]
        assert len(row["examples_en"]) >= 3
        assert len(row["examples_ko"]) >= 3
        assert any("가" <= char <= "힣" for char in " ".join(row["examples_ko"]))
        assert len(row["counterexamples_en"]) >= 2
        assert len(row["counterexamples_ko"]) >= 2
        assert row["what_would_clear_en"] and row["what_would_clear_ko"]
        assert row["may_generalize"] is True
    one = guide_view(category="third_party_paycheck", language="en")
    assert "nephew" in " ".join(one["indicators"]["third_party_paycheck"]["examples"])


def test_paraphrase_only_the_host_can_score():
    text = "Could this month's share land with my uncle?"
    alone = analyze_conversation(text, claimed_location="Austin")
    assert all(item.get("category") != "payee_identity_mismatch" for item in alone["matched_indicators"])
    notes = [item for item in alone.get("watch_items", {}).get("items") or [] if item.get("marker") == "host_review_needed"]
    assert notes
    quote = str(notes[0].get("quote") or text)
    base = int(alone["risk_score"] or 0)
    judged = analyze_conversation(
        text,
        claimed_location="Austin",
        host_assessments=[_row("payee_identity_mismatch", quote)],
        calibration_token=calibration_token(),
    )
    host = [item for item in judged["matched_indicators"] if item.get("category") == "payee_identity_mismatch"]
    assert len(host) == 1
    assert host[0]["origin"] == "host_inference"
    assert host[0]["weight"] == 26
    assert judged["risk_score"] == base + 26
    assert judged["unverified_assessments"] == []


def test_quote_not_in_input_is_unverified():
    text = "Hello from Austin."
    result = analyze_conversation(
        text,
        host_assessments=[_row("third_party_paycheck", "HALLUCINATED-QUOTE-9f3")],
    )
    assert result["risk_score"] == 0
    assert result["unverified_assessments"][0]["status"] == "unverified_assessment"
    assert result["unverified_assessments"][0]["reason"] == "quote_not_in_input"
    missing = analyze_conversation("", host_assessments=[_row("third_party_paycheck", "hello")])
    assert missing["rejected_assessments"][0]["reason"] == "missing_input"


def test_low_confidence_is_watch_only():
    text = "Could this month's share land with my uncle?"
    result = analyze_conversation(
        text,
        host_assessments=[_row("payee_identity_mismatch", text, confidence="low")],
        calibration_token=calibration_token(),
    )
    assert result["risk_score"] == 0
    assert all(item.get("category") != "third_party_paycheck" for item in result["matched_indicators"])
    blob = json.dumps(result["watch_items"])
    assert "someone else" in blob


def test_host_does_not_double_count_a_pattern_hit():
    text = "Please send the paycheck to my cousin."
    alone = analyze_conversation(text)
    pattern = [item for item in alone["matched_indicators"] if item.get("category") == "payee_identity_mismatch"]
    assert pattern and pattern[0]["weight"] == 26
    judged = analyze_conversation(
        text,
        host_assessments=[_row("payee_identity_mismatch", text, confidence="medium")],
        calibration_token=calibration_token(),
    )
    rows = [item for item in judged["matched_indicators"] if item.get("category") == "payee_identity_mismatch"]
    assert len(rows) == 1
    assert rows[0]["origin"] == "pattern"
    assert rows[0]["weight"] == 26
    assert judged["risk_score"] == alone["risk_score"]
    assert judged["host_deduped"]


def test_inference_only_cannot_be_critical():
    quotes = {
        "resume": "Ship the laptop to a different address for this job.",
        "chat": "my nephew handles my banking, please send it to him",
        "linkedin": "my colleague will take the call and use this passport copy",
        "github": "the install script fetches and runs something remote",
    }
    assessments = [
        _row("device_redirect", quotes["resume"], source="resume"),
        _row("laptop_farm_shipping", "the machines sit at my partner's house", source="resume"),
        _row("third_party_paycheck", quotes["chat"], source="chat"),
        _row("major_coin_salary", "please pay the salary in USDT on TRON", source="chat"),
        _row("paypal_salary", "could you just PayPal the salary each month", source="chat"),
        _row("proxy_interview", quotes["linkedin"], source="linkedin"),
        _row("passport_control_claim", "you do not need to see the passport, someone else holds it", source="linkedin"),
        _row("install_hook", quotes["github"], source="github"),
        _row("dead_drop_execution", "it downloads a script and executes it", source="github"),
        _row("managed_stack_refusal", "I will not install the company VPN", source="other"),
    ]
    # The resume corpus has to contain every resume quote. Build corpora to match.
    corpora = {
        "resume": quotes["resume"] + " the machines sit at my partner's house",
        "chat": " ".join(
            [
                quotes["chat"],
                "please pay the salary in USDT on TRON",
                "could you just PayPal the salary each month",
            ]
        ),
        "linkedin": quotes["linkedin"] + " you do not need to see the passport, someone else holds it",
        "github": quotes["github"] + " it downloads a script and executes it",
        "other": "I will not install the company VPN",
    }
    result = empty_result("full_vetting_report", rules_version="2026-12-05")
    result["matched_indicators"] = [
        {
            "category": "host_review_needed",
            "suggested_indicator": "device_redirect",
            "evidence": quotes["resume"],
            "weight": 0,
        },
        {
            "category": "host_review_needed",
            "suggested_indicator": "payee_identity_mismatch",
            "evidence": quotes["chat"],
            "weight": 0,
        },
        {
            "category": "host_review_needed",
            "suggested_indicator": "major_coin_salary",
            "evidence": "please pay the salary in USDT on TRON",
            "weight": 0,
        },
        {
            "category": "host_review_needed",
            "suggested_indicator": "proxy_interview",
            "evidence": quotes["linkedin"],
            "weight": 0,
        },
        {
            "category": "host_review_needed",
            "suggested_indicator": "install_hook",
            "evidence": quotes["github"],
            "weight": 0,
        },
    ]
    result["status"] = "ok"
    judged = finalize_with_host(result, assessments, corpora, calibration_token=calibration_token())
    assert judged["risk_score"] <= 49
    assert judged["severity"] in {"LOW", "MEDIUM"}
    scored = [item for item in judged["matched_indicators"] if int(item.get("weight") or 0) > 0]
    assert scored
    assert all(item.get("origin") == "host_inference" for item in scored)


def test_briefing_tags_host_inference_and_hides_rejected_quotes(tmp_path):
    text = "Could this month's share land with my uncle?"
    judged = analyze_conversation(
        text,
        host_assessments=[
            _row("payee_identity_mismatch", text),
            _row("paypal_salary", "HALLUCINATED-QUOTE-9f3"),
        ],
        calibration_token=calibration_token(),
    )
    path = tmp_path / "host.html"
    generate_briefing(str(path), result=judged, language="en", conversation_text=text)
    page = path.read_text(encoding="utf-8")
    assert "AI inference" in page
    assert "The pay would go to someone else" in page
    assert "HALLUCINATED-QUOTE-9f3" not in page
    assert "third_party_paycheck" not in page
    korean = tmp_path / "host-ko.html"
    generate_briefing(str(korean), result=judged, language="ko", conversation_text=text)
    assert "AI 추론" in korean.read_text(encoding="utf-8")
