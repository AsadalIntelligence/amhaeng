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
