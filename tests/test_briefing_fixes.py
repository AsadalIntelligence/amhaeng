"""Briefing fixes: attribution, language, coverage, and the report block."""

from __future__ import annotations

import re
from pathlib import Path

from amhaeng.detectors.actions_view import is_routine_clear, shape_actions
from amhaeng.detectors.attribution import attribute_messages
from amhaeng.detectors.briefing import full_vetting_report, verification_playbook
from amhaeng.detectors.calibration import draw_cases, plan_for_call, reset_calibration, submit_answers
from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.html_briefing import generate_briefing
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.detectors.romanized_slang import scan_slang
from amhaeng.detectors.slack_export import analyze_slack_export
_HANGUL = re.compile(r"[가-힣]")
_EN_WORDS = re.compile(
    r"\b(Why the score|Next actions|What turned up|Add more material|Report a case|Their words)\b"
)
_POLITE = re.compile(r"(습니다|세요|해요|입니다|해주세요|보여 주세요)")


def _cats(result: dict) -> set[str]:
    return {str(item.get("category") or "") for item in result.get("matched_indicators") or []}


def test_github_not_supplied_does_not_read_as_clean():
    report = full_vetting_report("", "", "Seoul", github_snapshot=None)
    blob = " ".join(
        f"{item.get('en') or ''} {item.get('ko') or ''}"
        for item in report.get("recommended_verification_actions") or []
    )
    assert "rose above" not in blob.lower()
    assert "두드러진 이상" not in blob
    assert report["sections"]["github"]["status"] == "not_provided"
    assert any(item["id"] == "github" for item in report["missing_sources"]["items"])
    assert report["missing_sources"]["low_score_is_not_clearance"] is True


def test_next_actions_keep_the_full_sentence_and_skip_generics_when_clean():
    action = {
        "id": "pay",
        "en": "Ask whether ordinary payroll is acceptable. Then stop.",
        "ko": "본인 명의 급여 가능 여부 확인 필요. 그다음 중단.",
        "triggered_by": ["payment_rail_request"],
    }
    routine = {
        "id": "routine_screen",
        "en": "Nothing in the public commit history rose above background.",
        "ko": "공개 커밋 기록에서 두드러진 이상 징후는 없습니다.",
        "triggered_by": ["routine"],
    }
    shaped = shape_actions(
        [routine, action],
        [{"category": "payment_rail_request", "weight": 18}],
    )
    ids = [item["id"] for item in shaped]
    assert "routine_screen" not in ids
    assert "show_payroll_record" in ids
    assert "show_id_on_camera" not in ids
    assert "show_device_clock" not in ids
    assert is_routine_clear(routine)
    page_action = next(item for item in shaped if item["id"] == "pay")
    assert "Then stop" in page_action["en"]


def test_recruiter_lines_are_not_scored_as_the_candidate():
    text = "\n".join(
        [
            "Recruiter: We can't pay to a cousin's account. Please use AnyDesk.",
            "Candidate: I live in Seoul and direct deposit is fine.",
        ]
    )
    mixed = analyze_conversation(text, claimed_location="Seoul")
    assert mixed["attribution"]["status"] == "ambiguous"
    assert mixed["risk_score"] == 0
    assert mixed["score_confidence"] == "low"
    named = analyze_conversation(text, claimed_location="Seoul", subject="Candidate")
    assert named["risk_score"] == 0
    assert "remote_access_tool" not in _cats(named)
    own = analyze_conversation(
        "\n".join(
            [
                "Recruiter: Tell me about the last role.",
                "Candidate: 제 친구 명의 통장으로 급여를 받고 싶어요.",
            ]
        ),
        claimed_location="서울",
        subject="Candidate",
    )
    assert "payee_identity_mismatch" in _cats(own)
    evidence = " ".join(str(item.get("evidence") or "") for item in own["matched_indicators"])
    assert "친구 명의" in evidence
    assert "payee does not match" not in evidence


def test_slack_export_without_a_member_does_not_mix_the_room(tmp_path: Path):
    import json
    import zipfile

    export = tmp_path / "slack.zip"
    with zipfile.ZipFile(export, "w") as archive:
        archive.writestr(
            "users.json",
            json.dumps(
                [
                    {"id": "U1", "name": "mina", "real_name": "Mina Cho"},
                    {"id": "U2", "name": "sam", "real_name": "Sam Park"},
                ]
            ),
        )
        archive.writestr(
            "general/log.json",
            json.dumps(
                [
                    {"type": "message", "user": "U1", "text": "hello", "ts": "1717398000.000000"},
                    {"type": "message", "user": "U2", "text": "please pay my cousin", "ts": "1717398060.000000"},
                ]
            ),
        )
    missed = analyze_slack_export(file_path=str(export), language="ko")
    note = " ".join(missed["timezone_and_metadata_summary"]["metadata_notes"])
    assert missed["status"] == "not_scanned"
    assert missed["risk_score"] is None
    assert "멤버 수" in note
    assert "Mina Cho" not in note and "Sam Park" not in note
    assert _HANGUL.search(note)
    assert "please pay my cousin" not in note
    english = analyze_slack_export(file_path=str(export), language="en")
    english_note = " ".join(english["timezone_and_metadata_summary"]["metadata_notes"])
    assert "Member count" in english_note
    assert not _HANGUL.search(english_note)


def test_korean_payment_and_device_phrases_score_and_benign_uses_do_not():
    hits = {
        "제 친구 명의 통장으로": "payee_identity_mismatch",
        "아내 계좌": "payee_identity_mismatch",
        "테더로 받고 싶어요": "major_coin_salary",
        "신분증 확인은 지인이 대신": "proxy_verification",
        "노트북은 다른 주소로": "device_redirect",
        "해외송금 앱으로만": "payment_rail_request",
        "Payoneer or crypto only": "payment_rail_request",
        "My friend will keep the laptop at his apartment.": "device_redirect",
    }
    for text, category in hits.items():
        result = analyze_conversation(text, claimed_location="서울")
        assert category in _cats(result), text
        assert result["risk_score"] > 0
        quote = " ".join(str(item.get("evidence") or "") for item in result["matched_indicators"])
        assert text.split()[0][:4] in quote or text[:6] in quote
    benign = [
        "부모님 명의 휴대폰은 집에 두었어요.",
        "지인 추천으로 지원했습니다.",
        "밖에서는 테더링으로 노트북을 씁니다.",
        "부모님 계좌로 학비를 냈어요.",
        "I used PayPal to buy a book.",
    ]
    for text in benign:
        result = analyze_conversation(text, claimed_location="서울")
        assert result["risk_score"] == 0, text
    tether, _ = scan_payment("테더링으로 인터넷만 씁니다.")
    assert tether == []


def test_zero_point_slang_has_no_source_link():
    rows = scan_slang("People call the top player a gosu in that game.")
    assert rows[0]["weight"] == 0
    from amhaeng.detectors.report import finalize_report
    from amhaeng.detectors.schema import empty_result

    result = empty_result("conversation_analysis")
    result["matched_indicators"] = rows
    result["risk_score"] = 0
    done = finalize_report(result)
    watch = done["context_observations"][0]
    assert watch["source"] == ""
    assert "gosu" in watch["evidence"]


def test_host_review_note_names_one_state():
    reset_calibration()
    rules = plan_for_call("", False)["block"]
    assert rules["calibration"] == "not_attempted"
    assert rules["note_ko"] == "고정 규칙만 적용됨. 표현을 바꾼 문장은 놓칠 수 있음. 0점은 통과가 아님."
    assert rules["note_en"] == (
        "Only fixed rules ran. A reworded sentence can be missed. A score of 0 is not a clearance."
    )
    assert "또는" not in rules["note_ko"]
    drawn = draw_cases()
    submit_answers(
        drawn["nonce"],
        __import__("json").dumps(
            [{"case_id": case["id"], "indicator_id": "none", "quote": ""} for case in drawn["cases"]]
        ),
    )
    failed = plan_for_call("", True)["block"]
    assert failed["calibration"] == "failed"
    assert failed["note_ko"] == "보정 확인 통과 못 함. 문맥 판단 결과는 참고용으로만 표시됨. 0점은 통과가 아님."
    assert failed["note_en"] == (
        "Calibration did not pass. Context judgments are shown as notes only. A score of 0 is not a clearance."
    )
    assert "또는" not in failed["note_ko"]
    assert "고정 규칙만" not in failed["note_ko"]
    reset_calibration()


def test_calibration_token_and_abandoned_draw():
    reset_calibration()
    drawn = draw_cases()
    assert drawn["status"] == "ok"
    abandoned = plan_for_call("", True)
    assert abandoned["block"]["calibration"] == "not_attempted"
    graded = submit_answers(
        drawn["nonce"],
        __import__("json").dumps(
            [
                {
                    "case_id": case["id"],
                    "indicator_id": "none",
                    "quote": "",
                }
                for case in drawn["cases"]
            ]
        ),
    )
    assert graded["passed"] is False
    fresh = draw_cases()
    from amhaeng.detectors.calibration import load_cases

    from tests.test_calibration_and_signals import _indicator_for

    key = {str(row["id"]): row for row in load_cases()}
    answers = [
        {
            "case_id": case["id"],
            "indicator_id": _indicator_for(key[case["id"]]),
            "quote": str(key[case["id"]].get("quote") or ""),
        }
        for case in fresh["cases"]
    ]
    passed = submit_answers(fresh["nonce"], __import__("json").dumps(answers))
    assert passed["passed"] is True
    missing = plan_for_call("", True)
    assert missing["block"]["calibration"] == "token_missing"
    assert missing["block"]["calibration"] != "failed"
    reset_calibration()


def test_korean_briefing_is_one_language_and_gaejo(tmp_path: Path):
    result = analyze_conversation("테더로 받고 싶어요. 저는 서울에 삽니다.", claimed_location="서울")
    path = tmp_path / "ko.html"
    written = generate_briefing(str(path), result=result, language="ko", conversation_text="테더로 받고 싶어요")
    page = path.read_text(encoding="utf-8")
    assert written["language"] == "ko"
    assert "더 넣을 자료" in page or "아직 없는 자료" in page
    assert "낮은 점수" in page
    assert "채용 검증" in page
    assert "Points" not in page
    assert "Why the score changed" not in page
    assert not _EN_WORDS.search(_chrome(page))
    assert not _POLITE.search(page)
    assert "테더" in page or "코인" in page


def test_english_briefing_hides_korean_and_the_report_block(tmp_path: Path):
    low = {"engine": "full_vetting_report", "status": "ok", "risk_score": 4, "severity": "LOW",
           "verification_priority": "P3", "matched_indicators": [], "watch_items": {"items": []},
           "evidence_coverage": {"sources_supplied": ["resume"], "source_count": 1, "confidence": "low",
                                 "note_en": "One source.", "note_ko": "출처 하나."}}
    path = tmp_path / "low.html"
    written = generate_briefing(str(path), result=low, language="en")
    page = path.read_text(encoding="utf-8")
    assert written["share_appeal"] is False
    assert "Report a case" not in page
    assert "사례 제보" not in page
    assert not _HANGUL.search(_chrome(page))
    mid = dict(low)
    mid["risk_score"] = 30
    mid["severity"] = "MEDIUM"
    mid["verification_priority"] = "P2"
    mid["matched_indicators"] = [{"category": "payment_rail_request", "evidence": "Payoneer or crypto only", "weight": 18}]
    mid_path = tmp_path / "mid.html"
    mid_written = generate_briefing(str(mid_path), result=mid, language="en")
    mid_page = mid_path.read_text(encoding="utf-8")
    assert mid_written["share_appeal"] is True
    assert "Report this case" in mid_page
    assert "mailto:asadalintelligence@gmail.com" in mid_page
    assert "fetch(" not in mid_page
    assert "smtp" not in mid_page.lower()
    href = mid_page.split("mailto:", 1)[1].split('"', 1)[0]
    assert "Payoneer" not in href
    assert "weight" not in mid_page.split("<table>", 1)[-1].split("</table>", 1)[0]
    fallback = tmp_path / "ja.html"
    noted = generate_briefing(str(fallback), result=low, language="ja")
    assert noted["language"] == "en"
    assert "not supported" in noted["language_note"]
    assert "not supported" in fallback.read_text(encoding="utf-8")


def test_employee_wording_and_playbook_questions(tmp_path: Path):
    text = "다른 계정으로도 커밋합니다. 노트북은 다른 주소로 보내 주세요."
    result = analyze_conversation(text, claimed_location="서울", subject_type="employee")
    assert result["subject_type"] == "employee"
    assert result["risk_score"] > 0
    path = tmp_path / "emp.html"
    generate_briefing(str(path), result=result, language="ko", subject_type="employee", conversation_text=text)
    page = path.read_text(encoding="utf-8")
    assert "보안 조사" in page
    playbook = verification_playbook("backend")
    questions = {item["id"]: item["en"] for item in playbook["interview_questions"]}
    assert questions["family"] == "Who is in your family, and where do they live?"
    assert questions["hometown"] == "What town did you grow up in?"
    assert "station" in questions["current_residence"]
    assert "clock" in questions["device_clock"]
    assert playbook["interview_questions_scored"] is False
    guide = (Path(__file__).resolve().parents[1] / "docs" / "GETTING_STARTED.md").read_text(encoding="utf-8")
    assert "Who is in your family, and where do they live?" in guide
    assert "What town did you grow up in?" in guide
    ko = (Path(__file__).resolve().parents[1] / "docs" / "GETTING_STARTED.ko.md").read_text(encoding="utf-8")
    assert "어느 동네에서 자랐나요?" in ko
    assert "보안 조사" in ko


def test_attribute_common_transcript_shapes():
    kakao = attribute_messages([], raw_text="[민수] [오전 10:22] 안녕하세요\n[리나] [오전 10:23] 네")
    assert kakao.status == "ambiguous"
    mail = attribute_messages([], subject="Mina", raw_text="From: Mina Cho\nI can start Monday.\n> Recruiter: ship the laptop")
    assert "Monday" in mail.subject_text
    assert "laptop" not in mail.subject_text


def _chrome(page: str) -> str:
    """Drop quoted evidence and supplied text so the other language may remain there."""
    without_quotes = re.sub(r"“[^”]*”", "", page)
    if "<h2>Supplied text</h2>" in without_quotes:
        without_quotes = without_quotes.split("<h2>Supplied text</h2>", 1)[0]
    if "<h2>원문</h2>" in without_quotes:
        without_quotes = without_quotes.split("<h2>원문</h2>", 1)[0]
    return without_quotes
