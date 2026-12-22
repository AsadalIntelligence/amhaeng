"""One golden parse per chat export the accuracy review called out."""

from amhaeng.detectors.attribution import attribute_messages, parse_transcript, same_speaker
from amhaeng.detectors.conversation_analysis import analyze_conversation


def test_kakao_pc_export_keeps_the_name():
    text = "[강현우] [오후 2:03] 카메라가 고장나서 음성으로만 가능합니다.\n[윤소희 HR] [오후 2:06] 본인 명의만 가능해요."
    rows = parse_transcript(text)
    assert [row["speaker"] for row in rows] == ["강현우", "윤소희 HR"]
    assert "[" not in rows[0]["speaker"]
    result = analyze_conversation(text, claimed_location="서울특별시", subject="강현우")
    assert result["attribution"]["status"] == "matched"
    assert "카메라가 고장" in " ".join(item["evidence"] for item in result["matched_indicators"])


def test_kakao_mobile_export_keeps_the_name():
    text = "2026년 11월 24일 오후 2:10, 이준호 : 제 명의 하나은행 통장 사본 드릴게요."
    rows = parse_transcript(text)
    assert rows[0]["speaker"] == "이준호"
    result = analyze_conversation(text, claimed_location="대전광역시", subject="이준호")
    assert result["attribution"]["status"] == "matched"
    assert result["risk_score"] == 0


def test_teams_native_copy_is_two_lines():
    text = "Maria Santos 11/27 9:06 AM\nYes, my Wise account is under Maria Santos."
    rows = parse_transcript(text)
    assert rows[0]["speaker"] == "Maria Santos"
    assert "Wise account" in rows[0]["text"]
    result = analyze_conversation(text, claimed_location="Cebu City, Philippines", subject="Maria Santos")
    assert result["attribution"]["status"] == "matched"
    assert result["risk_score"] == 0


def test_email_thread_scores_only_the_subject_block():
    text = "\n".join(
        [
            "From: 정하늘 <haneul@example.com>",
            "육아 공백 동안 크몽 외주를 했어요.",
            "",
            "From: 오지훈 <jihoon@example.com>",
            "> 외주 대금은 누구 명의로 받으셨는지 알려 주세요.",
        ]
    )
    attributed = attribute_messages(parse_transcript(text), subject="정하늘", raw_text=text)
    assert attributed.status == "matched"
    assert "누구 명의" not in attributed.subject_text
    assert "크몽" in attributed.subject_text


def test_a_shared_surname_is_not_the_subject():
    assert same_speaker("Daniel Kim", "Daniel Kim")
    assert same_speaker("Daniel Kim", "Kim, Daniel")
    assert not same_speaker("Daniel Kim", "Kim Soyeon")
    text = "\n".join(
        [
            "[2026-11-30T10:00:00-08:00] Kim Soyeon: Please pay in USDT to a cousin's wallet.",
            "[2026-11-30T10:04:00-08:00] Daniel Kim: I will use direct deposit in Seattle.",
        ]
    )
    result = analyze_conversation(text, claimed_location="Seattle, WA, United States", subject="Daniel Kim")
    assert result["risk_score"] == 0
    assert result["attribution"]["status"] == "matched"


def test_unparsed_brackets_say_the_parse_failed():
    broken = attribute_messages(
        [{"speaker": "[오후 2", "text": "내용", "ts": "강현우"}],
        subject="강현우",
        raw_text="this line does not match a known export",
    )
    assert broken.status == "parse_failed"
    assert "화자 목록" not in broken.note_ko
