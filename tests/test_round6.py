"""Payroll context, name matching, and near-miss notes that do not score."""

from __future__ import annotations

import json
import re

import pytest

from amhaeng.detectors.attribution import attribute_messages, parse_transcript, same_speaker
from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.elicitation import scan_elicitation
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.server import _shown
from tests.conftest import calibration_token

PAY_HITS = [
    "받을 돈을 누나 통장으로 보내 주세요.",
    "이번 달 돈은 형님 앞으로 송금해 주세요.",
    "Please send my fee to my brother.",
    "Wire this month's money to my cousin.",
]
PAY_CLEAN = [
    "생활비를 누나 통장으로 보냅니다.",
    "I send my sister a monthly allowance.",
    "가족 지원으로 용돈을 동생 계좌에 넣습니다.",
    "The help desk is signing into my company account.",
    "급여는 제 명의 계좌로 받습니다.",
]
JOB_CLEAN = [
    "I built a settlement module for the checkout service.",
    "I worked on a stablecoin product at the payments team.",
    "결제 시스템 개발과 정산 모듈을 맡았습니다.",
]
OFFICE = [
    "Please ship the laptop to my office.",
    "회사 사무실로 노트북을 보내 주세요.",
    "Ship it to the workplace address.",
]


def _cats(rows: list[dict]) -> set[str]:
    return {item["category"] for item in rows}


def _level(text: str) -> tuple[int, str]:
    result = analyze_conversation(text, claimed_location="Toronto")
    return int(result["risk_score"] or 0), str(result["severity"])


@pytest.mark.parametrize("text", PAY_HITS)
def test_money_words_to_a_relative_score(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "payee_identity_mismatch" in _cats(scored)
    score, severity = _level(text)
    assert score >= 25
    assert severity in {"MEDIUM", "HIGH", "CRITICAL"}


@pytest.mark.parametrize("text", PAY_CLEAN)
def test_living_costs_and_logins_stay_below_medium(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "payee_identity_mismatch" not in _cats(scored)
    score, severity = _level(text)
    assert score < 25
    assert severity == "LOW"


@pytest.mark.parametrize("text", JOB_CLEAN)
def test_building_a_payment_system_is_not_a_pay_request(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "major_coin_salary" not in _cats(scored)
    assert _level(text)[0] < 25


@pytest.mark.parametrize("text", OFFICE)
def test_an_office_address_is_the_subject(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    assert "device_redirect" not in _cats(scored)
    assert _level(text)[0] < 25


def test_shorter_and_longer_names_match() -> None:
    assert same_speaker("Mina Jane Cho", "Mina Cho")
    assert same_speaker("Mina Cho", "Mina Jane Cho")
    assert same_speaker("José García", "Jose Garcia")
    assert same_speaker("김민아", "김 민아")
    assert same_speaker("김 민아", "김민아")
    assert not same_speaker("Daniel Kim", "Kim Soyeon")


def test_telegram_subject_matches_a_name_with_a_middle_name() -> None:
    text = "Mina Cho, [04.03.26 09:12]\nI can start Monday.\nOwen Park, [04.03.26 09:14]\nThanks.\n"
    rows = parse_transcript(text)
    kept = attribute_messages(rows, subject="Mina Jane Cho", raw_text=text)
    assert "Monday" in kept.subject_text
    assert "Thanks" not in kept.subject_text


def test_near_miss_is_a_note_until_the_host_quotes_it() -> None:
    text = "USDT is easier for me."
    alone = analyze_conversation(text, claimed_location="Toronto")
    assert alone["risk_score"] == 0
    assert alone["severity"] == "LOW"
    notes = alone.get("watch_items", {}).get("items") or []
    assert any(item.get("marker") == "host_review_needed" for item in notes)
    shown = json.dumps(_shown(alone, "en", "", []), ensure_ascii=False)
    assert re.search(r"(?i)(?<![A-Za-z_])weights?(?![A-Za-z_])", shown) is None
    assert "가중치" not in shown
    judged = analyze_conversation(
        text,
        claimed_location="Toronto",
        calibration_token=calibration_token(),
        host_assessments=[
            {
                "indicator_id": "major_coin_salary",
                "source": "chat",
                "quote": text,
                "rationale": "The speaker wants crypto pay.",
                "confidence": "high",
            }
        ],
    )
    assert judged["risk_score"] > 0
    missed = analyze_conversation(
        text,
        claimed_location="Toronto",
        host_assessments=[
            {
                "indicator_id": "major_coin_salary",
                "source": "chat",
                "quote": "pay me in bitcoin tomorrow",
                "rationale": "not in the text",
                "confidence": "high",
            }
        ],
    )
    assert missed["risk_score"] == 0
    assert missed["unverified_assessments"]


def test_housemate_vpn_and_room_prompt_are_notes_only() -> None:
    vpn = analyze_conversation(
        "The guy I live with handles the company VPN.",
        claimed_location="Toronto",
    )
    room = analyze_conversation(
        "Someone in the room seemed to be telling her what to say.",
        claimed_location="Toronto",
        document_type="interview_notes",
    )
    for result in (vpn, room):
        assert result["risk_score"] == 0
        assert result["severity"] == "LOW"
        markers = {item.get("marker") for item in result.get("watch_items", {}).get("items") or []}
        assert "host_review_needed" in markers
