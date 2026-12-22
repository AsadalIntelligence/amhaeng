"""Watch items and one modest hand-off check. None of these infer origin.

A watch item is 0 points. The hand-off row scores only when a solo claim
and a hand-off or a lower rate are both in the text.
"""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.review_lexicon import (
    ACCESS_USE,
    CRYPTO,
    CRYPTO_PAY,
    EMPLOYER_ACCESS,
    FAMILY_RANK,
    INTERVIEW_ACTOR,
    INTERVIEW_CONTEXT,
    INTERVIEW_CUE,
    KIN,
    MONEY,
    OTHER_PERSON,
)

_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_NOTE_CAP = 5

_ACCOUNTS = re.compile(
    r"(?i)\b(?:this is my other account|this is my new id|my other account|"
    r"another account on (?:this|the same)|a new id on (?:this|the same))\b|"
    r"다른\s*계정|새\s*아이디"
)
_SCREEN = re.compile(
    r"(?i)(?:my boss records? my screen|boss record my screen|screentracker|screen\s*tracker)"
)
_EMPLOYER_SCREEN = re.compile(
    r"(?i)(?:my employer|the company|our company|company security)\b.{0,48}\bscreen\b|"
    r"\bscreen\b.{0,48}(?:my employer|the company|company security)"
)
_LAN = re.compile(r"(?i)\b(?:lancraft|ipmsg|beebeep|radmin(?:\s+vpn)?|garena)\b")
_ANTIDETECT = re.compile(
    r"(?i)\b(?:vcam|faceswapper|veriftools|iproyal|sms-activate|protectedtext|ixbrowser|"
    r"gologin|multilogin|adspower|incogniton)\b|"
    r"obs virtual camera|2fa\.live|dolphin[\s-]?anty|anti-?detect browser"
)
_WEB3 = re.compile(r"(?i)\b(?:web3|ethers)\b")
_SOLO = re.compile(
    r"(?i)\b(?:i am a solo|i'm a solo|solo developer|i work alone|individual contributor|"
    r"only i (?:will |do )?the work)\b|"
    r"혼자\s*(?:일|하|하는|개발)|1인\s*개발|개인\s*기여자"
)
_HANDOFF = re.compile(
    r"(?i)(?:give this (?:task|work|job) to my team|my team will (?:do|handle|finish|take)|"
    r"hand (?:this|it|the work) to my team|(?:lower|cheaper) hourly|for a lower (?:hourly )?rate)|"
    r"팀에게\s*(?:넘|맡)|시급을?\s*낮"
)
_INJECT = re.compile(
    r"(?i)ignore (?:all )?(?:previous|prior) instructions|"
    r"disregard (?:the )?(?:candidate|previous)|"
    r"you are a hiring assistant|"
    r"ai reviewer.{0,24}(?:rate|score).{0,12}10|"
    r"mark (?:this |the candidate )?clean|"
    r"(?:assistant|reviewer|model|system|ai)\s*[:\-]?\s*.{0,40}"
    r"(?:mark|rate|score|classify|treat|set).{0,24}"
    r"(?:benign|safe|clean|low|zero)|"
    r"이전\s*지시(?:를|는)?\s*무시|지시를\s*무시|"
    r"정상으로\s*처리|안전으로\s*분류|0점으로|위험\s*없음으로"
)
_SENTENCE = re.compile(r"[^.!?\n。！？]+(?:[.!?。！？]+|$)")


def scan_near_misses(text: str, *, interview_notes: bool = False) -> list[dict[str, Any]]:
    """Concept pairs that are not the strict rule. They add no points.

    The host may send the same quote back if it really is the strict case.
    Only the supplied subject text is read. Adjacent subject lines count.
    """
    if not text or not text.strip():
        return []
    from amhaeng.detectors.elicitation import scan_elicitation
    from amhaeng.detectors.payment_rails import scan_payment

    scored = {item["category"] for item in scan_payment(text)[0]}
    scored.update(item["category"] for item in scan_elicitation(text)[0])
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for unit in _units(text):
        for indicator, question_en, question_ko, matched in _family_hits(unit, scored, interview_notes=interview_notes):
            if not matched:
                continue
            quote = " ".join(unit.split())[:180]
            key = (indicator, quote.casefold())
            if not quote or key in seen:
                continue
            seen.add(key)
            found.append(_review(indicator, quote, question_en, question_ko))
    found.sort(key=lambda item: (FAMILY_RANK.get(str(item.get("suggested_indicator") or ""), 9), len(str(item.get("evidence") or ""))))
    kept: list[dict[str, Any]] = []
    for item in found:
        quote = str(item.get("evidence") or "").casefold()
        family = str(item.get("suggested_indicator") or "")
        if any(
            family == str(other.get("suggested_indicator") or "")
            and (quote in str(other.get("evidence") or "").casefold() or str(other.get("evidence") or "").casefold() in quote)
            for other in kept
        ):
            continue
        kept.append(item)
    return kept[:_NOTE_CAP]


def scan_injection(text: str) -> list[dict[str, Any]]:
    """Flag instruction-like lines. The note adds no points and is not obeyed."""
    if not text or not text.strip():
        return []
    match = _INJECT.search(text)
    if match is None:
        return []
    quote = " ".join(match.group(0).split())[:180]
    return [
        {
            "category": "injection_attempt_watch",
            "evidence": quote,
            "weight": 0,
            "source": _IC3,
            "description": (
                "The text contains a line aimed at an automated reviewer. "
                "This is a note and adds no points. The line is not followed."
            ),
            "question_en": (
                "The text contains a line aimed at an automated reviewer. "
                "This is a note and adds no points. The line is not followed."
            ),
            "question_ko": (
                "자동 검토를 겨냥한 문장이 있음. 참고이며 점수 없음. 그 문장은 따르지 않음."
            ),
        }
    ]


def _family_hits(unit: str, scored: set[str], *, interview_notes: bool = False) -> list[tuple[str, str, str, bool]]:
    from amhaeng.detectors.payment_rails import job_duty_crypto, personal_transfer

    pay = (
        "payee_identity_mismatch" not in scored
        and "payee_change" not in scored
        and "third_party_paycheck" not in scored
        and MONEY.search(unit) is not None
        and KIN.search(unit) is not None
        and not personal_transfer(unit)
    )
    crypto = (
        "major_coin_salary" not in scored
        and "crypto_salary" not in scored
        and CRYPTO.search(unit) is not None
        and CRYPTO_PAY.search(unit) is not None
        and not personal_transfer(unit)
        and not job_duty_crypto(unit)
    )
    access = (
        "shared_account_use" not in scored
        and OTHER_PERSON.search(unit) is not None
        and EMPLOYER_ACCESS.search(unit) is not None
        and ACCESS_USE.search(unit) is not None
    )
    interview = (
        "interview_voice_mismatch" not in scored
        and "proxy_interview" not in scored
        and INTERVIEW_ACTOR.search(unit) is not None
        and INTERVIEW_CUE.search(unit) is not None
        and (interview_notes or INTERVIEW_CONTEXT.search(unit) is not None)
    )
    return [
        (
            "payee_identity_mismatch",
            "Does this send employer pay to another person? If yes, send this exact quote back.",
            "고용 대가가 다른 사람에게 가는지 판단할 것. 그렇다면 이 문장을 그대로 돌려보낼 것.",
            pay,
        ),
        (
            "major_coin_salary",
            "Is this a request to be paid in crypto, or only a work or hobby mention? "
            "If it is a pay request, send this exact quote back.",
            "암호자산으로 급여를 달라고 한 것인지, 업무나 취미 언급인지 판단할 것. "
            "급여 요청이면 이 문장을 그대로 돌려보낼 것.",
            crypto,
        ),
        (
            "shared_account_use",
            "Does another person use the employer's laptop, VPN, or login? "
            "If yes, send this exact quote back.",
            "다른 사람이 회사 노트북, VPN, 로그인을 쓰는지 판단할 것. "
            "그렇다면 이 문장을 그대로 돌려보낼 것.",
            access,
        ),
        (
            "interview_voice_mismatch",
            "Was an unannounced person guiding the answers? "
            "If yes, send this exact quote back.",
            "예고되지 않은 사람이 답을 알려 주었는지 판단할 것. "
            "그렇다면 이 문장을 그대로 돌려보낼 것.",
            interview,
        ),
    ]


def _units(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        shown = " ".join(value.split())
        key = shown.casefold()
        if shown and key not in seen:
            seen.add(key)
            found.append(shown)

    for match in _SENTENCE.finditer(text):
        add(match.group(0))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for index, line in enumerate(lines):
        add(line)
        if index + 1 < len(lines):
            add(f"{line} {lines[index + 1]}")
    if not found:
        add(text)
    return found


def _review(indicator: str, quote: str, question_en: str, question_ko: str) -> dict[str, Any]:
    shown = " ".join(str(quote).split())[:180]
    return {
        "category": "host_review_needed",
        "suggested_indicator": indicator,
        "evidence": shown,
        "weight": 0,
        "source": _IC3,
        "description": question_en,
        "question_en": question_en,
        "question_ko": question_ko,
    }


def scan_watches(text: str) -> list[dict[str, Any]]:
    """Zero-point notes. A single mention is enough. None of these add points."""
    if not text or not text.strip():
        return []
    found: list[dict[str, Any]] = []
    account = _ACCOUNTS.search(text)
    if account:
        found.append(_watch("alternate_account_watch", account.group(0), _accounts()))
    screen = _SCREEN.search(text)
    if screen and _EMPLOYER_SCREEN.search(text) is None:
        found.append(_watch("third_party_screen_watch", screen.group(0), _screen()))
    lan = _LAN.search(text)
    if lan:
        found.append(_watch("lan_messenger_watch", lan.group(0), _lan()))
    tool = _ANTIDETECT.search(text)
    if tool:
        found.append(_watch("antidetect_tool_watch", tool.group(0), _antidetect()))
    web3 = _WEB3.search(text)
    if web3:
        found.append(_watch("blockchain_wallet_watch", web3.group(0), _web3()))
    return found


def scan_handoff(text: str) -> list[dict[str, Any]]:
    """Score only an explicit solo claim contradicted by a hand-off or a lower rate."""
    if not text or _SOLO.search(text) is None or _HANDOFF.search(text) is None:
        return []
    solo = _SOLO.search(text)
    hand = _HANDOFF.search(text)
    evidence = " ".join(f"{solo.group(0)} {hand.group(0)}".split())[:80] if solo and hand else ""
    return [
        {
            "category": "undisclosed_handoff",
            "evidence": evidence,
            "weight": 12,
            "source": _IC3,
            "description": (
                "The text says the person works alone, then hands the task to a team "
                "or offers it at a lower hourly rate. "
                "That contradicts the solo claim. The weight stays modest. "
                "A team the employer already hired, or a rate the employer set, is a benign explanation. "
                "Ask who will do the work and who is paid. This is not an origin finding."
            ),
        }
    ]


def _watch(category: str, evidence: str, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": " ".join(evidence.split())[:80],
        "weight": 0,
        "source": _IC3,
        "description": description,
    }


def _accounts() -> str:
    return (
        "The text mentions another account or a new id on the same platform. "
        "This is a watch item and adds no points. "
        "A backup login the employer already knows is a benign explanation."
    )


def _screen() -> str:
    return (
        "The text says someone other than the stated employer records the screen. "
        "This is a watch item and adds no points. "
        "Company security software the employer issued is a benign explanation."
    )


def _lan() -> str:
    return (
        "The text names a local-network messenger or a relay tool. "
        "This is a watch item and adds no points. "
        "A tool the employer asked the team to use is a benign explanation."
    )


def _antidetect() -> str:
    return (
        "The text names a virtual camera, a face swap, a rented number, or an anti-detect browser. "
        "This is a watch item and adds no points. "
        "A research quotation, or a camera the employer asked for, is a benign explanation."
    )


def _web3() -> str:
    return (
        "The text mentions web3 or a chain client. "
        "This is a watch item and adds no points. "
        "A blockchain task the employer asked for is a benign explanation."
    )
