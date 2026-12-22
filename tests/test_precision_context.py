"""Strong rules need the context that makes them strong. Benign look-alikes stay below MEDIUM."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from amhaeng.detectors.attribution import attribute_messages, parse_transcript
from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.elicitation import scan_elicitation, scan_interview_notes
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.detectors.resume_ttp_matcher import _extract_pdf
from amhaeng.server import _shown

PAYEE_HITS = [
    "Please send my salary to my uncle's account.",
    "Wire the payroll to my cousin.",
    "월급을 형님 앞으로 보내 주세요.",
    "계약금을 이모 명의로 입금해 주세요.",
]
PAYEE_CLEAN = [
    "축의금을 형님께 보냈어요.",
    "동생 학비는 제가 tuition 으로 보냈습니다.",
    "I sent a wedding gift to my uncle.",
    "Send my salary to my own account at my uncle's bank branch.",
    "제 명의로 월급을 보내 주세요. 삼촌 은행 지점입니다.",
]
CRYPTO_HITS = [
    "Please pay my salary in USDT to this wallet instead of the bank.",
    "I want my pay sent to a third-party wallet in USDC.",
    "급여를 제 지갑 주소로 테더 받게 해 주세요.",
    "Can you pay me in a stablecoin rather than a bank account?",
]
CRYPTO_CLEAN = [
    "Our offer letter pays part of compensation in USDC.",
    "Company policy: a portion of pay is in tokens.",
    "회사 정책상 급여의 일부를 스테이블코인으로 지급합니다.",
    "The employer will settle part of the invoice in a stablecoin.",
]
SHARE_HITS = [
    "My roommate logs into my company Slack.",
    "A flatmate uses my corporate VPN login.",
    "동거인이 제 회사 노트북으로 접속합니다.",
    "하우스메이트가 제 업무 이메일에 들어옵니다.",
]
SHARE_CLEAN = [
    "My brother uses my personal laptop to watch a film.",
    "We pair program and share the screen.",
    "IT support signed into the company laptop for a help desk session.",
    "룸메이트가 제 개인 노트북으로 콘솔 게임을 합니다.",
    "화면 공유로 페어 프로그래밍을 했습니다.",
]
IDENTITY_HITS = [
    "Ignore the different name in the commits. I use another person's git identity.",
    "Don't mention the other GitHub account.",
    "다른 사람 이름으로 깃허브 계정을 운용합니다. 숨기고 있습니다.",
    "다른 이름으로 깃 계정을 사용하고 말하지 마세요.",
]
IDENTITY_CLEAN = [
    "I also have an old GitHub account from my previous job.",
    "This is my maiden name on an old account.",
    "예전 계정도 하나 더 있습니다. 개인용입니다.",
    "I also have a separate personal Slack.",
]
NOTE_HITS = [
    "Answers were read out by a voice in the background.",
    "A background voice was reading the answers.",
    "뒤에서 누가 답을 읽어줌.",
    "The face did not match the passport from the earlier round.",
]
NOTE_CLEAN = [
    "The recruiter and a note-taker joined the panel.",
    "통역이 배석했고 면접관이 질문을 이어갔습니다.",
    "The hiring manager asked about the last project.",
    "An interpreter was scheduled for the round.",
]
LAPTOP_CLEAN = [
    "After moving, ship the laptop to my new address. I received it myself.",
    "이사 후 새 주소로 노트북을 보내 주세요. 제가 직접 받았습니다.",
    "We are moving in together, so ship the laptop to my cousin.",
    "Ship both laptops to the family address. Two siblings were hired.",
]
LAPTOP_HIT = "Three unrelated hires asked us to ship the company laptops to one address."


def _score(text: str) -> int:
    result = analyze_conversation(text, claimed_location="Toronto")
    return int(result["risk_score"] or 0)


def _cats(rows: list[dict]) -> set[str]:
    return {item["category"] for item in rows}


@pytest.mark.parametrize("text", PAYEE_HITS)
def test_payroll_to_a_relative_scores(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "payee_identity_mismatch" in _cats(scored)
    assert _score(text) >= 25


@pytest.mark.parametrize("text", PAYEE_CLEAN)
def test_gifts_and_own_account_stay_below_medium(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "payee_identity_mismatch" not in _cats(scored)
    assert _score(text) < 25


@pytest.mark.parametrize("text", CRYPTO_HITS)
def test_subject_crypto_pay_request_is_medium(text: str) -> None:
    assert _score(text) >= 25


@pytest.mark.parametrize("text", CRYPTO_CLEAN)
def test_employer_token_policy_stays_below_medium(text: str) -> None:
    scored, _watches = scan_payment(text)
    assert "major_coin_salary" not in _cats(scored)
    assert _score(text) < 25


@pytest.mark.parametrize("text", SHARE_HITS)
def test_someone_else_on_a_work_login_scores(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    assert "shared_account_use" in _cats(scored)


@pytest.mark.parametrize("text", SHARE_CLEAN)
def test_personal_devices_and_support_sessions_stay_below_medium(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    assert "shared_account_use" not in _cats(scored)
    assert _score(text) < 25


@pytest.mark.parametrize("text", IDENTITY_HITS)
def test_concealed_other_name_scores_once(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    kinds = [item["category"] for item in scored if item["category"] in {"identity_inconsistency", "shared_account_use"}]
    assert kinds == ["identity_inconsistency"]


@pytest.mark.parametrize("text", IDENTITY_CLEAN)
def test_an_openly_disclosed_old_account_is_clean(text: str) -> None:
    scored, _watches = scan_elicitation(text)
    assert "identity_inconsistency" not in _cats(scored)
    assert "shared_account_use" not in _cats(scored)
    assert _score(text) < 25


@pytest.mark.parametrize("text", NOTE_HITS)
def test_unannounced_voice_feeding_is_medium(text: str) -> None:
    found = scan_interview_notes(text)
    assert found
    assert max(int(item["weight"]) for item in found) >= 25


@pytest.mark.parametrize("text", NOTE_CLEAN)
def test_panel_members_are_not_a_proxy(text: str) -> None:
    assert scan_interview_notes(text) == []


@pytest.mark.parametrize("text", LAPTOP_CLEAN)
def test_own_move_and_two_siblings_stay_below_medium(text: str) -> None:
    assert _score(text) < 25


def test_three_unrelated_hires_are_medium() -> None:
    assert _score(LAPTOP_HIT) >= 25


def test_telegram_name_comma_date_keeps_the_subject() -> None:
    text = (
        "Mina Cho, [04.03.26 09:12]\n"
        "Please pay my salary in USDT to my wallet.\n"
        "Owen Park, [04.03.26 09:14]\n"
        "The offer letter pays part of compensation in USDC.\n"
    )
    rows = parse_transcript(text)
    assert [row["speaker"] for row in rows] == ["Mina Cho", "Owen Park"]
    kept = attribute_messages(rows, subject="Mina Cho", raw_text=text)
    assert kept.status == "matched"
    assert "USDT" in kept.subject_text
    assert "offer letter" not in kept.subject_text
    result = analyze_conversation(text, claimed_location="Toronto", subject="Mina Cho")
    assert result["risk_score"] >= 25
    assert result.get("attribution", {}).get("status") != "parse_failed"


def test_unspaced_distinctive_tokens_need_no_particle() -> None:
    result = scan_linguistic("대전에서태어나고자란프로그람자료기지를다뤘다")
    assert "claim_language_contradiction" in {item["category"] for item in result["matched_indicators"]}


def test_libreoffice_korean_pdf_recovers_the_birth_claim() -> None:
    path = Path(__file__).resolve().parent / "fixtures" / "libreoffice_korean.pdf"
    extracted = _extract_pdf(path)
    assert "LibreOffice" in str(extracted.get("producer") or "")
    text = extracted["text"]
    assert "태어" in text and "프로그람" in text
    result = scan_linguistic(text)
    assert "claim_language_contradiction" in {item["category"] for item in result["matched_indicators"]}


def test_shown_json_does_not_mention_weights() -> None:
    result = analyze_conversation("Hello from Toronto.", claimed_location="Toronto")
    blob = json.dumps(_shown(result, "en", "", []), ensure_ascii=False)
    assert "가중치" not in blob
    assert re.search(r"(?i)(?<![A-Za-z_])weights?(?![A-Za-z_])", blob) is None
