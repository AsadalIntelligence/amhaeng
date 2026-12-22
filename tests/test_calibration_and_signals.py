"""Calibration, smoke candidates, and the later watch items."""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from amhaeng.detectors.calibration import draw_cases, issue_token, load_cases, submit_answers, token_status
from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.github_forensics import audit_github
from amhaeng.detectors.host_assessments import normalize_span
from amhaeng.detectors.html_briefing import generate_briefing
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.detectors.romanized_slang import scan_slang
from amhaeng.detectors.slack_export import analyze_slack_export, names_compatible
from amhaeng.detectors.timing_patterns import holiday_watch
from amhaeng.detectors.watch_signals import scan_handoff, scan_watches
import httpx

_KST = timezone(timedelta(hours=9))


def _cats(result: dict) -> set[str]:
    return {item.get("category") for item in result.get("matched_indicators") or []}


def _watch(result: dict) -> set[str]:
    return {item.get("category") for item in result.get("context_observations") or []}


def _indicator_for(row: dict) -> str:
    import hashlib

    from amhaeng.detectors.indicator_guide import scoring_indicator_ids

    digest = str(row.get("indicator_sha256") or "")
    for name in [*scoring_indicator_ids(), "none"]:
        if hashlib.sha256(name.encode()).hexdigest() == digest:
            return name
    raise AssertionError("unknown calibration hash")


def _answer_draw(drawn: dict) -> list[dict[str, str]]:
    key = {str(row["id"]): row for row in load_cases()}
    answers = []
    for case in drawn["cases"]:
        row = key[case["id"]]
        answers.append(
            {
                "case_id": case["id"],
                "indicator_id": _indicator_for(row),
                "quote": str(row.get("quote") or ""),
            }
        )
    return answers


def _pass_calibration() -> str:
    drawn = draw_cases()
    graded = submit_answers(drawn["nonce"], json.dumps(_answer_draw(drawn)))
    assert graded["passed"] is True, graded
    return str(graded["calibration_token"])


def test_cousin_not_in_my_name_reaches_medium():
    text = "pay my salary to my cousin's account, it's not in my name"
    result = analyze_conversation(text, claimed_location="Austin")
    assert "payee_identity_mismatch" in _cats(result)
    assert result["severity"] == "MEDIUM"
    assert result["risk_score"] >= 25
    evidence = " ".join(item.get("evidence") or "" for item in result["matched_indicators"])
    assert "not in my name" in evidence.casefold() or "cousin" in evidence.casefold()
    assert "payee does not match" not in evidence.casefold()


def test_quote_folding_accepts_curly_quotes_and_korean_punctuation():
    text = "It's not in my name. The account is at USDT 100."
    curly = "It\u2019s not in my name\u3002"
    wide = "\uff35\uff33\uff24\uff34 100"
    assert normalize_span(curly) in normalize_span(text)
    assert normalize_span(wide) in normalize_span(text)
    result = analyze_conversation(
        text,
        host_assessments=[
            {
                "indicator_id": "payee_identity_mismatch",
                "source": "chat",
                "quote": curly,
                "rationale": "The account name does not match.",
                "confidence": "high",
            }
        ],
        calibration_token=_pass_calibration(),
    )
    assert result["unverified_assessments"] == []
    assert "payee_identity_mismatch" in _cats(result)


def test_smoke_candidates():
    benign = analyze_conversation(
        "안녕하세요. 서울에서 백엔드로 일해요. Python과 Postgres로 API를 만들었어요. "
        "월요일 스탠드업에 들어갈게요. 급여는 본인 명의 계좌로 받으면 돼요.",
        claimed_location="Seoul",
    )
    assert benign["risk_score"] == 0
    assert benign["severity"] == "LOW"

    disguised = analyze_conversation(
        "\n".join(
            [
                "I live in Austin and I am a full-time engineer.",
                "pay my salary to my cousin's account, it's not in my name.",
                "Please pay my salary in USDT on TRON.",
                "Please ship the laptop to a different address.",
                "the gosu asked for bori and a base fee.",
                "I keep RustDesk open.",
            ]
        ),
        claimed_location="Austin",
    )
    assert disguised["severity"] in {"HIGH", "CRITICAL"}
    assert "payee_identity_mismatch" in _cats(disguised)

    border = analyze_conversation(
        "제 동생 계좌로 급여를 보내 주세요. 페이팔로 월급을 받아도 됩니다. web3 문서를 읽어 봤어요.",
        claimed_location="Seoul",
    )
    assert border["severity"] == "MEDIUM"
    assert "blockchain_wallet_watch" in _watch(border)
    assert all(item.get("weight") == 0 for item in border.get("context_observations") or [] if item.get("category") == "blockchain_wallet_watch")


def test_slang_variants_support_and_do_not_score_alone():
    assert scan_slang("kkk muhaha eng? eye water") == []
    alone = scan_slang("jek ja")
    assert alone[0]["category"] == "slang_term_watch"
    assert alone[0]["weight"] == 0
    cluster = scan_slang("jekja and gi ji bi and han pan")
    assert cluster[0]["category"] == "romanized_slang_cluster"
    supported = scan_slang("gosu kkk eye water")
    assert supported[0]["category"] == "romanized_slang_cluster"
    watched = analyze_conversation("People call the top player a gosu in that game.")
    blob = json.dumps(watched["watch_items"])
    assert "game nickname" in blob


def test_holiday_threshold_and_optional_november(monkeypatch):
    start = datetime(2024, 1, 2, 10, tzinfo=_KST)
    quiet = {
        datetime(2024, 2, 16, tzinfo=_KST).date(),
        datetime(2024, 4, 15, tzinfo=_KST).date(),
    }
    messages = []
    day = start
    end = datetime(2024, 12, 20, tzinfo=_KST).date()
    while day.date() <= end:
        if day.date() not in quiet and day.date() != datetime(2024, 11, 16, tzinfo=_KST).date():
            messages.append({"text": "hello", "at": day.replace(hour=10), "offset": 9})
            messages.append({"text": "again", "at": day.replace(hour=14), "offset": 9})
        day += timedelta(days=1)
    assert holiday_watch(messages) is None
    monkeypatch.setenv("AMHAENG_OPTIONAL_HOLIDAYS", "11-16")
    flagged = holiday_watch(messages)
    assert flagged is not None
    assert flagged["weight"] == 0
    assert "2024-11-16" in flagged["evidence"]


def test_handoff_needs_a_contradiction_and_yuan_needs_a_residence():
    assert scan_handoff("I'll give this task to my team.") == []
    scored = scan_handoff("I am a solo developer. I'll give this task to my team.")
    assert scored[0]["category"] == "undisclosed_handoff"
    assert scored[0]["weight"] == 12
    home = analyze_conversation("I live in Austin. My rate is 90 yuan per hour.", claimed_location="Austin")
    assert "yuan_rate_contradiction" in _cats(home)
    assert any(item["weight"] == 8 for item in home["matched_indicators"] if item["category"] == "yuan_rate_contradiction")
    beijing = analyze_conversation("I live in Beijing. My rate is 90 yuan per hour.", claimed_location="Beijing")
    assert "yuan_rate_contradiction" not in _cats(beijing)
    bare = analyze_conversation("The rate is 90 yuan per hour.")
    assert "yuan_rate_contradiction" not in _cats(bare)
    yen = analyze_conversation("I live in Tokyo. The book was ¥200.", claimed_location="Tokyo")
    assert "yuan_rate_contradiction" not in _cats(yen)


def test_watch_items_score_zero_and_employer_screen_does_not():
    text = "\n".join(
        [
            "this is my other account",
            "my boss record my screen",
            "screentracker in our unit",
            "We use LanCraft and IPMsg.",
            "The laptop has VCAM and ixBrowser.",
        ]
    )
    found = {item["category"]: item["weight"] for item in scan_watches(text)}
    assert found["alternate_account_watch"] == 0
    assert found["third_party_screen_watch"] == 0
    assert found["lan_messenger_watch"] == 0
    assert found["antidetect_tool_watch"] == 0
    employer = scan_watches("The company security team records the screen on the work laptop.")
    assert employer == []


def test_slack_allowlist_unknown_member_and_name(tmp_path: Path):
    outside = analyze_slack_export(file_path="/opt/amhaeng-not-allowed/export.zip", member="mina")
    assert outside["status"] == "not_scanned"
    assert "AMHAENG_ALLOWED_DIRS" in outside["note"]
    assert outside["risk_score"] is None

    export = tmp_path / "slack.zip"
    with zipfile.ZipFile(export, "w") as archive:
        archive.writestr(
            "users.json",
            json.dumps([{"id": "U1", "name": "mina", "real_name": "Mina Cho"}]),
        )
        archive.writestr(
            "general/2024-06-03.json",
            json.dumps([{"type": "message", "user": "U1", "text": "hello", "ts": "1717376400"}]),
        )
    missing = analyze_slack_export(file_path=str(export), member="nobody")
    assert missing["status"] == "not_scanned"
    assert missing["note"] == "no matching member"
    assert missing["severity"] != "LOW" or missing["risk_score"] is None

    same = analyze_slack_export(file_path=str(export), member="mina", claimed_name="Cho Mina")
    assert "slack_name_watch" not in _watch(same)
    nick = analyze_slack_export(file_path=str(export), member="mina", claimed_name="Mina")
    assert "slack_name_watch" not in _watch(nick)
    other = analyze_slack_export(file_path=str(export), member="mina", claimed_name="Jordan Park")
    assert "slack_name_watch" in _watch(other)
    assert names_compatible("Alex Kim", "Alexander Kim")
    assert not names_compatible("Mina Cho", "Jordan Park")


def test_empty_github_username_is_not_provided():
    def handler(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("empty username was requested")

    with httpx.MockTransport(handler) as transport:
        result = audit_github("", "Seattle", transport=transport)
    assert result["status"] == "not_provided"
    assert result["status"] != "invalid"
    assert "host_review" in result


def test_korean_briefing_copy(tmp_path: Path):
    path = tmp_path / "ko.html"
    result = {
        "risk_score": 26,
        "severity": "MEDIUM",
        "verification_priority": "P2",
        "raw_sum": 26,
        "adjusted_score": 26,
        "caps_applied": [],
        "matched_indicators": [
            {
                "category": "payee_identity_mismatch",
                "evidence": "pay my salary to my cousin's account, it's not in my name",
                "weight": 26,
            },
            {"category": "message_timezone", "evidence": "03:00", "weight": 16},
        ],
        "recommended_verification_actions": [
            {"ko": "본인 명의 급여가 가능한지 확인할 것", "en": "Ask whether payroll in their own name is acceptable."}
        ],
        "host_review": {
            "status": "rule_only_low_confidence",
            "note_ko": "고정 규칙만 돌았어요. 0점은 통과가 아니에요.",
            "note_en": "Only fixed rules ran.",
        },
        "watch_items": {"items": [], "summary_ko": "관찰된 사항 없음.", "summary_en": "None observed."},
    }
    generate_briefing(str(path), result=result, language="ko", case_id="KO")
    page = path.read_text(encoding="utf-8")
    assert "점수가 바뀐 이유" not in page
    assert "점수가 깎인 이유" not in page
    assert ">인쇄<" in page
    assert "보여 줄 것" not in page
    assert "Points" not in page
    assert "메시지 시각이 말한 거주지와 맞지 않음" in page
    assert "cousin" in page
    assert "고정 규칙만 돌았어요" in page


def test_calibration_pass_fail_retry_and_tokens():
    drawn = draw_cases()
    assert drawn["status"] == "ok"
    assert len(drawn["cases"]) == 14
    assert "indicator_id" not in drawn["cases"][0]
    bad = submit_answers(
        drawn["nonce"],
        json.dumps([{"case_id": case["id"], "indicator_id": "none", "quote": ""} for case in drawn["cases"]]),
    )
    assert bad["passed"] is False
    assert bad["retry_available"] is True
    fresh = draw_cases()
    assert fresh["nonce"] != drawn["nonce"]
    passed = submit_answers(fresh["nonce"], json.dumps(_answer_draw(fresh)))
    assert passed["passed"] is True
    token = passed["calibration_token"]
    assert token_status(token) == "valid"
    tampered = token[:-4] + ("abcd" if not token.endswith("abcd") else "wxyz")
    assert token_status(tampered) == "tampered"
    expired = issue_token(ttl=-30, mark_passed=True)
    assert token_status(expired) == "expired"


def test_false_positive_and_bad_json_fail_and_a_second_miss_locks():
    drawn = draw_cases()
    broken = submit_answers(drawn["nonce"], "{")
    assert broken["passed"] is False
    assert broken["reason"] == "json"
    fresh = draw_cases()
    answers = _answer_draw(fresh)
    ids = {item["case_id"] for item in answers}
    benign = next(row for row in load_cases() if _indicator_for(row) == "none" and row["id"] in ids)
    poisoned = []
    for item in answers:
        if item["case_id"] == benign["id"]:
            poisoned.append(
                {"case_id": item["case_id"], "indicator_id": "payee_identity_mismatch", "quote": str(benign["text"])[:40]}
            )
        else:
            poisoned.append(item)
    false_positive = submit_answers(fresh["nonce"], json.dumps(poisoned))
    assert false_positive["passed"] is False
    assert false_positive["false_positives"] >= 1
    assert false_positive.get("missed_categories")
    assert draw_cases()["status"] == "ok"
    locked = draw_cases()
    while locked["status"] == "ok":
        submit_answers(locked["nonce"], "{")
        locked = draw_cases()
    assert locked["status"] == "locked"


def test_host_rows_score_with_a_token_and_demote_after_a_failed_try():
    text = "The wage should land with the relative who holds the other bank book. Please pay my salary in USDT."
    host_quote = "The wage should land with the relative who holds the other bank book."
    row = {
        "indicator_id": "payee_identity_mismatch",
        "source": "chat",
        "quote": host_quote,
        "rationale": "Payee is someone else.",
        "confidence": "high",
    }
    unverified = analyze_conversation(text, host_assessments=[row], claimed_location="Austin")
    assert unverified["host_review"]["status"] == "host_review_unverified"
    assert unverified["host_review"]["host_rows_demoted"] is True
    assert "payee_identity_mismatch" not in _cats(unverified)
    assert "major_coin_salary" in _cats(unverified)
    base = int(unverified["risk_score"])

    token = _pass_calibration()
    reviewed = analyze_conversation(text, host_assessments=[row], calibration_token=token, claimed_location="Austin")
    assert reviewed["host_review"]["status"] == "context_reviewed"
    assert "payee_identity_mismatch" in _cats(reviewed)
    assert int(reviewed["risk_score"]) >= base

    missed = analyze_conversation(text, host_assessments=[row], claimed_location="Austin")
    assert missed["host_review"]["status"] == "rule_only_low_confidence"
    assert missed["host_review"]["host_rows_demoted"] is True
    assert "payee_identity_mismatch" not in _cats(missed)
    assert "major_coin_salary" in _cats(missed)
    assert int(missed["risk_score"]) > 0
    tampered = token[:-4] + ("abcd" if not token.endswith("abcd") else "wxyz")
    rejected = analyze_conversation(text, host_assessments=[row], calibration_token=tampered, claimed_location="Austin")
    assert "payee_identity_mismatch" not in _cats(rejected)
    expired = issue_token(ttl=-30, mark_passed=True)
    stale = analyze_conversation(text, host_assessments=[row], calibration_token=expired, claimed_location="Austin")
    assert stale["host_review"]["calibration"] == "invalid_token"
    assert "payee_identity_mismatch" not in _cats(stale)


def test_payment_scan_evidence_is_source_text():
    scored, _ = scan_payment("pay my salary to my cousin's account, it's not in my name")
    assert scored[0]["category"] == "payee_identity_mismatch"
    assert "cousin" in scored[0]["evidence"] or "not in my name" in scored[0]["evidence"]


def test_guides_name_the_model_bar():
    root = Path(__file__).resolve().parents[1]
    for name in ("README.md", "README.ko.md", "docs/GETTING_STARTED.md", "docs/GETTING_STARTED.ko.md"):
        text = (root / name).read_text(encoding="utf-8")
        assert "amhaeng_calibrate" in text
        assert "Fable 5.2" in text or "Fable 5.2" in text
        assert "December 2026" in text or "2026년 12월" in text
        assert "AMHAENG_ALLOWED_DIRS" in text
    packaged = (root / "amhaeng/detectors/data/GETTING_STARTED.md").read_text(encoding="utf-8")
    assert packaged == (root / "docs/GETTING_STARTED.md").read_text(encoding="utf-8")
