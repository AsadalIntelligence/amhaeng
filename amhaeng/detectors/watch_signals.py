"""Watch items and one modest hand-off check. None of these infer origin.

A watch item is 0 points. The hand-off row scores only when a solo claim
and a hand-off or a lower rate are both in the text.
"""

from __future__ import annotations

import re
from typing import Any

_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"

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


_CRYPTO_LOOSE = re.compile(r"(?i)\b(?:usdt|usdc|tether|stablecoin)\b|테더|스테이블")
_PREFER_LOOSE = re.compile(r"(?i)easier for me|i(?:'d| would) rather|more convenient|편해|편하|더\s*편")
_HOUSE_LOOSE = re.compile(
    r"(?i)guy i live with|person i live with|roommate|flatmate|housemate|룸메이트|동거|같이\s*사는"
)
_ACCESS_LOOSE = re.compile(r"(?i)company\s+vpn|corporate\s+vpn|work\s+vpn|company\s+login|회사\s*(?:vpn|계정|슬랙)")
_HANDLE_LOOSE = re.compile(r"(?i)handles|looks after|takes care of|관리|맡아")
_ROOM_LOOSE = re.compile(r"(?i)in the room|from the side|방에서|옆에서")
_TELL_LOOSE = re.compile(
    r"(?i)telling (?:her|him|them) what to say|seemed to be telling|what to say|답을\s*알려|뭐라고\s*하"
)
_STRICT_PAY = re.compile(
    r"(?i)\b(?:please|pay me|salary|payroll|paycheck)\b|급여|월급|받을\s*돈|이번\s*달\s*돈|제\s*몫"
)


def scan_near_misses(text: str) -> list[dict[str, Any]]:
    """Concept pairs that are not the strict rule. They add no points.

    The host may send the same quote back if it really is the strict case.
    """
    if not text or not text.strip():
        return []
    from amhaeng.detectors.elicitation import scan_elicitation, scan_interview_notes
    from amhaeng.detectors.evidence_quote import sentence_for_match
    from amhaeng.detectors.payment_rails import scan_payment

    scored = {item["category"] for item in scan_payment(text)[0]}
    scored.update(item["category"] for item in scan_elicitation(text)[0])
    scored.update(item["category"] for item in scan_interview_notes(text))
    found: list[dict[str, Any]] = []
    if "major_coin_salary" not in scored:
        prefer = _PREFER_LOOSE.search(text)
        coin = _CRYPTO_LOOSE.search(text)
        if prefer and coin and _STRICT_PAY.search(text) is None:
            quote = sentence_for_match(text, prefer) or prefer.group(0)
            found.append(
                _review(
                    "major_coin_salary",
                    quote,
                    "Is this a request to be paid in crypto, or only a preference? "
                    "If it is a pay request, send this exact quote back.",
                    "암호자산으로 급여를 달라고 한 것인지, 선호만 말한 것인지 판단할 것. "
                    "급여 요청이면 이 문장을 그대로 돌려보낼 것.",
                )
            )
    if "shared_account_use" not in scored:
        house = _HOUSE_LOOSE.search(text)
        access = _ACCESS_LOOSE.search(text)
        handle = _HANDLE_LOOSE.search(text)
        if house and access and handle:
            quote = sentence_for_match(text, house) or house.group(0)
            found.append(
                _review(
                    "shared_account_use",
                    quote,
                    "Does another person use the employer's VPN or login? "
                    "If yes, send this exact quote back.",
                    "다른 사람이 회사 VPN이나 로그인을 쓰는지 판단할 것. "
                    "그렇다면 이 문장을 그대로 돌려보낼 것.",
                )
            )
    if "interview_voice_mismatch" not in scored and "proxy_interview" not in scored:
        room = _ROOM_LOOSE.search(text)
        tell = _TELL_LOOSE.search(text)
        if room and tell:
            quote = sentence_for_match(text, tell) or tell.group(0)
            found.append(
                _review(
                    "interview_voice_mismatch",
                    quote,
                    "Was an unannounced person guiding the answers? "
                    "If yes, send this exact quote back.",
                    "예고되지 않은 사람이 답을 알려 주었는지 판단할 것. "
                    "그렇다면 이 문장을 그대로 돌려보낼 것.",
                )
            )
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
