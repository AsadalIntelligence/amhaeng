"""Category checks with fresh wording. These are not the 40-case phrases."""

from __future__ import annotations

import json

import pytest

from amhaeng.detectors.attribution import attribute_messages, parse_transcript
from amhaeng.detectors.briefing import _supplied_extra
from amhaeng.detectors.conversation_analysis import analyze_conversation, score_message_hours
from amhaeng.detectors.elicitation import scan_elicitation, scan_interview_notes
from amhaeng.detectors.github_forensics import analyze_github_snapshot
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.detectors.report import _scrub_text
from amhaeng.server import _shown

_NORTHERN = "프로그람과 자료기지를 적었습니다."


def _cats(result: dict) -> set[str]:
    return {item["category"] for item in result.get("matched_indicators") or []}


ORIGIN_HITS = [
    f"대구에서 태어나고 자랐습니다. {_NORTHERN}",
    f"전주 출신입니다. {_NORTHERN}",
    f"Born and raised in Jeonju. {_NORTHERN}",
    f"Native of Ulsan. {_NORTHERN}",
    f"제주에서 태어났고 울산에서 자랐습니다. {_NORTHERN}",
]
ORIGIN_CLEAN = [
    "프로그람과 자료기지를 인용만 했습니다.",
    f"지금은 대구에 거주합니다. {_NORTHERN}",
    "I live in Daegu and write Python.",
    f"북한이탈주민이고 하나원을 수료했습니다. {_NORTHERN}",
    f"Born and raised in Lisbon. {_NORTHERN}",
]
PAYEE_HITS = [
    "Please wire the salary to my uncle.",
    "Send the paycheck to my cousin tomorrow.",
    "월급을 사촌 앞으로 보내 주세요.",
    "급여는 지인에게 송금해 주세요.",
    "Pay the wages to my brother.",
]
PAYEE_CLEAN = [
    "제 명의 계좌로 월급을 보내 주세요.",
    "Please send the salary to my own account.",
    "본인 명의로 입금해 주세요.",
    "Please ship the company laptop to my brother's address.",
    "My friend and I had lunch near the office.",
]
CRYPTO_HITS = [
    "Please settle my salary in a stablecoin.",
    "Pay me with a digital dollar on-chain.",
    "월급을 지갑 주소로 코인 정산해 주세요.",
    "The compensation should be USDC on ERC20.",
    "급여를 테더로 지불해 주세요.",
]
CRYPTO_CLEAN = [
    "I trade crypto as a hobby on weekends.",
    "Built a blockchain explorer for a class project.",
    "취미로 코인을 모아 두었습니다.",
    "USDT 위젯은 이전 회사 업무였고 급여는 원화로만 받습니다.",
    "업무로 지갑 주소 검증 코드를 작성했습니다.",
]
NOTE_HITS = [
    "A second voice was whispering the answers from off-camera.",
    "The face looked different from the identity document.",
    "Lip-sync lagged and someone was feeding answers.",
    "지원자가 카메라를 끝까지 안 켰습니다.",
    "얼굴이 완전히 달랐고 화면 밖에서 답을 불러 줬습니다.",
]
NOTE_CLEAN = [
    "If the camera were off, the audio might be clearer.",
    "만약 목소리가 다르면 다시 녹화하자고 적어둠.",
    "The candidate kept the camera on and was the same person both rounds.",
    "Suppose the voice did not match, we would reschedule.",
    "화상은 켜져 있었고 답은 본인이 바로 말했습니다.",
]
SHARE_HITS = [
    "My colleague logs into my company Slack each morning.",
    "Someone else uses my work laptop and the company VPN.",
    "I operate the GitHub account under another name.",
    "동료가 제 회사 이메일에 대신 접속합니다.",
    "다른 이름으로 깃허브 계정을 운용합니다.",
]
SHARE_CLEAN = [
    "I log into my own company Slack from home.",
    "I use the company VPN on the laptop they shipped to me.",
    "제 계정으로 직접 로그인합니다.",
    "The team reviews pull requests together.",
    "회사 VPN은 제 노트북에서만 켭니다.",
]


@pytest.mark.parametrize("text", ORIGIN_HITS)
def test_south_korean_origin_claim_scores_northern_spellings(text: str) -> None:
    result = scan_linguistic(text)
    assert "claim_language_contradiction" in _cats(result)


@pytest.mark.parametrize("text", ORIGIN_CLEAN)
def test_northern_spellings_without_a_birth_claim_stay_clean(text: str) -> None:
    result = scan_linguistic(text)
    assert "claim_language_contradiction" not in _cats(result)
    assert result["risk_score"] == 0 or result.get("defector_possibility", {}).get("scored") is False


@pytest.mark.parametrize("text", PAYEE_HITS)
def test_relation_plus_transfer_is_a_third_party_payee(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "payee_identity_mismatch" in {item["category"] for item in scored}


@pytest.mark.parametrize("text", PAYEE_CLEAN)
def test_own_name_and_device_shipping_are_not_a_third_party_payee(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "payee_identity_mismatch" not in {item["category"] for item in scored}


@pytest.mark.parametrize("text", CRYPTO_HITS)
def test_crypto_pay_intent_scores(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "major_coin_salary" in {item["category"] for item in scored}


@pytest.mark.parametrize("text", CRYPTO_CLEAN)
def test_crypto_without_pay_intent_stays_clean(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "major_coin_salary" not in {item["category"] for item in scored}


@pytest.mark.parametrize("text", NOTE_HITS)
def test_interview_observations_score(text: str) -> None:
    found = scan_interview_notes(text)
    assert found
    assert all(item["weight"] > 0 for item in found)


@pytest.mark.parametrize("text", NOTE_CLEAN)
def test_hypothetical_interview_lines_do_not_score(text: str) -> None:
    assert scan_interview_notes(text) == []


@pytest.mark.parametrize("text", SHARE_HITS)
def test_another_person_on_the_work_account_scores(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    assert "shared_account_use" in {item["category"] for item in scored}


@pytest.mark.parametrize("text", SHARE_CLEAN)
def test_using_ones_own_account_stays_clean(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    assert "shared_account_use" not in {item["category"] for item in scored}


def test_teams_name_then_timestamp_then_message() -> None:
    text = "Mina Cho\n9:41 AM\nI can start Monday.\n\nOwen Park\n9:44 AM\nPlease pay my cousin."
    rows = parse_transcript(text)
    speakers = [row["speaker"] for row in rows]
    assert speakers[:2] == ["Mina Cho", "Owen Park"]
    attributed = attribute_messages(rows, subject="Mina Cho", raw_text=text)
    assert "Monday" in attributed.subject_text
    assert "cousin" not in attributed.subject_text


def test_teams_name_and_clock_on_one_line() -> None:
    rows = parse_transcript("Mina Cho  9:41 AM\nThe offer works for me.")
    assert rows[0]["speaker"] == "Mina Cho"
    assert "offer" in rows[0]["text"]


def test_line_tab_export_keeps_the_speaker() -> None:
    text = "2026.03.04 Wednesday\n09:12\tMina Cho\tI live in Daegu.\n09:14\tOwen Park\tShip it to my cousin."
    rows = parse_transcript(text)
    assert [row["speaker"] for row in rows] == ["Mina Cho", "Owen Park"]
    alt = parse_transcript("2026/03/04(수)\n21:05\t김민아\t제 명의로 받을게요.")
    assert alt[0]["speaker"] == "김민아"


def test_telegram_text_and_html_exports() -> None:
    text = "[3/4/2026 9:12:03 AM] Mina Cho: Monday is fine.\n[3/4/2026 9:13:10 AM] Owen Park: Pay my brother."
    rows = parse_transcript(text)
    assert rows[0]["speaker"] == "Mina Cho"
    html = (
        '<div class="from_name">Mina Cho</div><div class="text">Monday is fine.</div>'
        '<div class="from_name">Owen Park</div><div class="text">Pay my brother.</div>'
    )
    parsed = parse_transcript(html)
    assert [row["speaker"] for row in parsed] == ["Mina Cho", "Owen Park"]
    attributed = attribute_messages(parsed, subject="Mina Cho", raw_text=html)
    assert "brother" not in attributed.subject_text


def test_plus_nine_against_vancouver_scores_from_one_message() -> None:
    hits, _note = score_message_hours(
        [{"ts": "2026-03-04T09:41:00+09:00", "speaker": "Mina", "text": "hello"}],
        "Vancouver, BC, Canada",
    )
    assert any(item["category"] == "message_timezone" for item in hits)


def test_city_in_quoted_evidence_is_not_called_a_protected_attribute() -> None:
    raw = "Document time +09:00 vs Pyongyang is not an origin finding. The city is Pyongyang."
    cleaned = _scrub_text(raw, keep_places=True)
    assert "Pyongyang" in cleaned
    assert "protected attribute" not in cleaned


def test_english_result_drops_the_korean_speaker_note() -> None:
    result = analyze_conversation(
        "[2026-03-04T09:00:00-08:00] Mina Cho: I will use my own account.",
        claimed_location="Vancouver, BC",
        subject="Mina Cho",
    )
    shown = _shown(result, "en", "", ["Mina Cho"])
    blob = json.dumps(shown, ensure_ascii=False)
    assert "발화만" not in blob
    assert "점수에 반영" not in blob


def test_a_teams_paste_counts_as_the_teams_source() -> None:
    opened = _supplied_extra("Mina Cho\n9:41 AM\nHello from Teams.", set())
    assert "slack" in opened


def test_unlinked_commit_emails_count_as_author_identities() -> None:
    snapshot = {
        "user": {"login": "mina-cho", "id": 9, "created_at": "2020-01-01T00:00:00Z"},
        "repos": [{"full_name": "mina-cho/app", "fork": False}],
        "commits": [
            {
                "sha": "a1",
                "repo": "mina-cho/app",
                "commit": {
                    "message": "one",
                    "author": {"name": "Mina Cho", "email": "mina@example.com", "date": "2024-02-01T00:00:00Z"},
                    "committer": {"name": "Mina Cho", "email": "mina@example.com", "date": "2024-02-01T00:00:00Z"},
                },
            },
            {
                "sha": "b2",
                "repo": "mina-cho/app",
                "commit": {
                    "message": "two",
                    "author": {"name": "Other Dev", "email": "other.dev@example.net", "date": "2024-02-02T00:00:00Z"},
                    "committer": {"name": "Other Dev", "email": "other.dev@example.net", "date": "2024-02-02T00:00:00Z"},
                },
            },
        ],
        "events": [],
    }
    result = analyze_github_snapshot(snapshot, "Vancouver")
    assert "multiple_git_authors" in _cats(result)


def test_two_clear_signals_reach_medium() -> None:
    result = analyze_conversation(
        "Please settle the salary in a stablecoin and wire it to my uncle.",
        claimed_location="Vancouver, BC",
    )
    assert result["risk_score"] >= 25
    assert result["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
