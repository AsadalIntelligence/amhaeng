"""Offline HTML briefing: no redaction, no send, victim notice replaces the appeal."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mcp.server.elicitation import AcceptedElicitation, DeclinedElicitation

from amhaeng.detectors.html_briefing import SHARE_KO, BriefingLanguageChoice, generate_briefing
from amhaeng.detectors.victim_circumstance import NOTICE_EN, NOTICE_KO
from amhaeng.server import amhaeng_generate_briefing


def _result(score: int, *, victim: bool = False) -> dict:
    hours = [0] * 24
    hours[3] = 4
    hours[14] = 2
    return {
        "engine": "full_vetting_report",
        "status": "ok",
        "rules_version": "1.1.0",
        "risk_score": score,
        "severity": "CRITICAL" if score >= 75 else "LOW",
        "verification_priority": "P1" if score >= 75 else "P3",
        "claimed_location": "Austin, United States",
        "matched_indicators": [
            {
                "category": "payment_rail_request",
                "evidence": "payment request (account)",
                "weight": 18,
                "benign_explanations": ["a quotation of a public case"],
            }
        ]
        if score
        else [],
        "watch_items": {
            "title_en": "Items of note",
            "title_ko": "눈여겨볼 사항",
            "summary_en": "2 item(s) of note. Not a score.",
            "summary_ko": "눈여겨볼 사항 2건. 점수가 아님.",
            "items": [
                {"marker": "payment_victim_statement", "summary_en": "wage statement"},
                {"marker": "《》", "summary_en": "Double angle brackets were observed."},
            ],
        },
        "evidence_coverage": {
            "sources_supplied": ["resume", "conversation"],
            "source_count": 2,
            "confidence": "moderate",
            "note_en": "Two sources were supplied.",
            "note_ko": "출처가 둘임.",
        },
        "reference_context": {
            "summary_en": "Orthography was observed and was not scored.",
            "summary_ko": "철자 관찰은 점수에 넣지 않음.",
        },
        "recommended_verification_actions": [
            {"en": "Ask whether ordinary payroll is acceptable.", "ko": "본인 명의 급여가 가능한지 확인할 것."}
        ],
        "timezone_and_metadata_summary": {"commit_time": {"hour_of_day_local": hours, "hour_of_day_utc": [1] * 24}},
        "victim_circumstance": {
            "present": victim,
            "scored": False,
            "weight": 0,
            "reasons": ["wage_theft"] if victim else [],
            "notice_en": NOTICE_EN if victim else "",
            "notice_ko": NOTICE_KO if victim else "",
        },
    }


def test_high_score_briefing_is_local_and_unredacted(tmp_path: Path):
    path = tmp_path / "case.html"
    chat = "\n".join(
        [
            "Name: Riley Example",
            "Employer: Initech Global",
            "Email: riley@example.com",
            "[2024-03-02T03:10:00-06:00] Riley: working",
            "Working hours are 9-18.",
        ]
    )
    written = generate_briefing(
        str(path),
        result=_result(82),
        case_id="CASE-82",
        conversation_text=chat,
        declared_hours="9-18",
        language="en",
    )
    page = path.read_text(encoding="utf-8")
    assert written["status"] == "ok"
    assert written["share_appeal"] is True
    assert written["case_id"] == "CASE-82"
    assert "payment request (account)" in page
    assert "Initech Global" not in page
    assert "riley@example.com" not in page
    assert "s***@" not in page
    assert "Reported cases help improve detection" in page
    assert SHARE_KO not in page
    assert "mailto:asadalintelligence@gmail.com?subject=" in page
    assert page.count("asadalintelligence@gmail.com") >= 1
    assert "1 inconsistency · P1 verification required" in page
    assert "불일치 1건" not in page
    assert "state-linked IT worker" not in page
    assert "DPRK-linked" not in page
    assert "Asked for a pay method other than ordinary payroll" in page
    assert "payment_rail_request" not in page
    assert "https://" not in page
    assert "Why the score changed" not in page
    assert "Points" not in page
    assert "Added points" not in page
    assert "payment request (account)" in page
    assert "Ask whether ordinary payroll is acceptable" in page
    assert "Report a case" in page
    assert "Stand with Asadal" not in page
    assert "권위주의" not in page
    assert "mailto:asadalintelligence@gmail.com?subject=" in page
    assert "CASE-82" not in page.split("mailto:", 1)[1].split('"', 1)[0]
    assert 'fill="#58111A"' in page
    assert "<svg" in page
    marker_angle = page.index("《》")
    marker_other = page.index("Describes unpaid wages")
    assert marker_angle < marker_other
    assert "Not a score. Not a finding about origin." in page
    assert "Confidence" in page
    assert written["generated_at"].endswith("+09:00")
    assert len(written["input_hash"]) == 64
    assert len(written["rules_hash"]) == 64
    assert "<link" not in page.lower()
    assert "src=\"http" not in page.lower()
    assert "url(http" not in page.lower()
    assert "fetch(" not in page
    assert "smtp" not in page.lower()
    assert "cdn" not in page.lower()
    assert "<style>" in page
    assert "printBriefing" in page


def test_victim_notice_replaces_the_share_appeal(tmp_path: Path):
    path = tmp_path / "victim.html"
    written = generate_briefing(str(path), result=_result(90, victim=True), case_id="CASE-V", language="en")
    page = path.read_text(encoding="utf-8")
    assert written["share_appeal"] is False
    assert written["victim_circumstance"]["present"] is True
    assert NOTICE_EN in page
    assert NOTICE_KO not in page
    assert "asadalintelligence@gmail.com" in page
    assert "Stand with Asadal" not in page
    assert "이 사례 공유하기" not in page
    assert "mailto:" not in page
    assert "Do not forward this record casually." in page


def test_low_score_has_watch_items_and_no_appeal(tmp_path: Path):
    path = tmp_path / "low.html"
    result = _result(0)
    result["watch_items"] = {
        "title_en": "Items of note",
        "title_ko": "눈여겨볼 사항",
        "items": [],
        "summary_en": "None observed.",
        "summary_ko": "관찰된 사항 없음.",
    }
    written = generate_briefing(str(path), result=result, language="en")
    page = path.read_text(encoding="utf-8")
    assert written["share_appeal"] is False
    assert "Stand with Asadal" not in page
    assert "None observed." in page
    assert "0 inconsistencies · P3 verification required" in page
    assert "확인된 불일치 없음" not in page
    assert written["watch_items"]["title"] == "Items of note"
    assert "title_ko" not in written["watch_items"]


def test_missing_language_asks_and_writes_nothing(tmp_path: Path):
    path = tmp_path / "ask.html"
    pending = generate_briefing(str(path), result=_result(10), conversation_text="Hello from Austin.")
    assert pending["status"] == "language_confirmation_needed"
    assert pending["detected_language"] == "en"
    assert pending["options"] == ["ko", "en"]
    assert pending["question_en"] == "This looks like English. Generate the briefing in English, or another language?"
    assert "한국어로 보이는데" not in pending["question_ko"]
    assert not path.exists()
    korean = generate_briefing(str(path), result=_result(10), conversation_text="서울에서 일합니다. 급여를 확인해 주세요.")
    assert korean["detected_language"] == "ko"
    assert korean["question_ko"] == "한국어로 보이는데 한국어로 브리핑을 만들까요? 다른 언어를 원하시면 알려주세요."
    assert not path.exists()


def test_explicit_language_writes_the_file(tmp_path: Path):
    path = tmp_path / "explicit.html"
    written = generate_briefing(str(path), result=_result(10), language="ko")
    assert written["status"] == "ok"
    assert written["language"] == "ko"
    assert path.is_file()
    assert "확인 우선순위" in path.read_text(encoding="utf-8")


def test_elicit_accept_writes_and_decline_does_not(tmp_path: Path):
    schema = BriefingLanguageChoice.model_json_schema()
    assert schema["properties"]["language"]["enum"] == ["ko", "en"]
    path = tmp_path / "asked.html"

    class Accept:
        async def elicit(self, message, model):
            assert "English" in message
            return AcceptedElicitation(data=model(language="ko"))

    class Decline:
        async def elicit(self, message, model):
            return DeclinedElicitation()

    class Broken:
        async def elicit(self, message, model):
            raise RuntimeError("client has no elicitation")

    accepted = asyncio.run(
        amhaeng_generate_briefing(
            str(path),
            result_json=json.dumps(_result(12)),
            conversation_text="Hello from Austin.",
            ctx=Accept(),
        )
    )
    assert accepted["status"] == "ok"
    assert accepted["language"] == "ko"
    assert path.is_file()
    page = path.read_text(encoding="utf-8")
    assert "확인 우선순위" in page
    path.unlink()

    declined = asyncio.run(
        amhaeng_generate_briefing(
            str(path),
            result_json=json.dumps(_result(12)),
            conversation_text="Hello from Austin.",
            ctx=Decline(),
        )
    )
    assert declined["status"] == "language_confirmation_needed"
    assert not path.exists()
    failed = asyncio.run(
        amhaeng_generate_briefing(
            str(path),
            result_json=json.dumps(_result(12)),
            conversation_text="Hello from Austin.",
            ctx=Broken(),
        )
    )
    assert failed["status"] == "language_confirmation_needed"
    assert failed["options"] == ["ko", "en"]
    assert not path.exists()


def test_outside_allowlist_does_not_write(tmp_path: Path):
    denied = generate_briefing("/etc/amhaeng-briefing.html", result=_result(10), language="en")
    assert denied["status"] == "error"
    assert denied["watch_items"]["title"] == "Items of note"
    assert not Path("/etc/amhaeng-briefing.html").exists()
