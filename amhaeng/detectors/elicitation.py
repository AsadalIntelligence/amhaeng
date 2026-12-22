"""Subtle elicitation in chat the person wrote.

A quotation of a public case is not a score. A request or a refusal is.
"""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.evidence_quote import sentence_for_match

_QUOTED = re.compile(r"""(?s)(?:"[^"]{0,500}"|“[^”]{0,500}”|(?<![A-Za-z])'[^'\n]{0,400}'(?![A-Za-z]))""")
_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_MS = (
    "https://www.microsoft.com/en-us/security/blog/2025/06/30/"
    "jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/"
)
_CNN = "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html"

_RULES: tuple[dict[str, Any], ...] = (
    {
        "category": "interview_camera_evasion",
        "weight": 12,
        "source": _CNN,
        "pattern": re.compile(
            r"(?i)camera (?:is |was )?broken|camera (?:does not|doesn't|won't) work|"
            r"voice[\s-]?only|audio only|no video|postpone (?:the )?video|stay on text|"
            r"can't turn on (?:my )?camera|cannot do video|too slow for video|"
            r"prefer not to do video|not to do video|camera-off|face filter|"
            r"web\s*cam (?:is |was )?(?:broken|not working)|"
            r"카메라가\s*고장|음성만|음성으로만|화상은\s*나중|"
            r"화상(?:을|는)?\s*(?:거절|안\s*됨)|비디오(?:를)?\s*안|"
            r"얼굴\s*나오는\s*통화"
        ),
    },
    {
        "category": "device_redirect",
        "weight": 16,
        "source": _MS,
        "pattern": re.compile(
            r"(?i)ship (?:the |a )?laptop to|send (?:the |a )?laptop to|"
            r"forward (?:my |the |a )?laptop|"
            r"laptop (?:can be |to be )?shipped|"
            r"different (?:shipping )?address|use my own (?:laptop|device|computer)|"
            r"(?:cannot|can't|won't) accept (?:a )?company(?:-issued)? (?:laptop|device)|"
            r"don't send (?:a )?company (?:laptop|device)|회사\s*노트북\s*(?:은|는)?\s*(?:거절|거부|안)|"
            r"다른\s*주소로\s*배송|노트북.{0,24}다른\s*주소|다른\s*주소.{0,16}노트북|"
            r"(?:friend|cousin|relative).{0,40}(?:keep|hold|receiv\w*).{0,24}(?:laptop|notebook|computer)|"
            r"(?:ship|send|forward|deliver|mail).{0,32}(?:the |a |my )?(?:laptop|notebook|computer|device)|"
            r"(?:laptop|notebook|computer|device).{0,24}(?:be )?delivered|"
            r"delivered to.{0,40}(?:friend|cousin|relative|brother|sister)|"
            r"(?:laptop|notebook|computer).{0,40}(?:friend|cousin|relative)(?:'s)?\s+(?:place|house|address|apartment|flat)|"
            r"(?:relative|friend|cousin).{0,48}collect.{0,32}(?:work\s+)?(?:computer|laptop|notebook)|"
            r"collect the work computer|"
            r"(?:보내|배송|전달).{0,20}(?:회사\s*)?노트북|(?:회사\s*)?노트북.{0,32}(?:보내|배송)|"
            r"노트북.{0,36}(?:친구|사촌|친척|형).{0,12}(?:집|주소)|"
            r"(?:친구|사촌|친척|아는\s*형).{0,12}집.{0,16}노트북"
        ),
    },
    {
        "category": "third_party_paycheck",
        "weight": 14,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)paycheck to (?:my |a )?(?:cousin|friend|wife|husband|brother|sister|mother)|"
            r"pay (?:my )?(?:cousin|friend|wife|husband)|third[\s-]party (?:account|paycheck)|"
            r"다른 사람 계좌|급여를\s*다른"
        ),
    },
    {
        "category": "proxy_interview",
        "weight": 16,
        "source": _CNN,
        "pattern": re.compile(
            r"(?i)copy of (?:his|her|their|someone else's) (?:id|passport)|"
            r"send (?:me )?(?:a )?copy of .{0,24}passport|"
            r"my colleague will (?:join|take the call)|my friend will (?:take|join) the (?:interview|call)|"
            r"someone else will take the call|stand-in for the interview|"
            r"(?:use|borrow) (?:my friend's|someone else's) (?:id|passport)|"
            r"not my (?:id|passport)|proxy interview|동료가\s*면접|대신\s*면접|"
            r"다른\s*사람이\s*면접|친척\s*신분증|"
            r"다른\s*사람.{0,16}(?:이어서|대신\s*처리)|hand (?:the |this )?(?:task|work) to|"
            r"(?:colleague|friend) will (?:finish|complete|take over)|"
            r"joined the (?:first )?interview for me|"
            r"(?:brother|sister|friend).{0,24}(?:joined|stood in).{0,24}interview"
        ),
    },
    {
        "category": "off_platform_move",
        "weight": 10,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)(?:move|switch|talk|continue) (?:this )?(?:to|on) (?:telegram|whatsapp)|"
            r"add me on (?:telegram|whatsapp)|텔레그램|왓츠앱|카톡으로\s*하자"
        ),
    },
    {
        "category": "proxy_verification",
        "weight": 14,
        "source": _IC3,
        "pattern": re.compile(
            r"(?is)"
            r"(?:drug\s*test|background\s*check|id\s*check|identity\s*check|video\s*id|"
            r"약물\s*검사|마약\s*검사|신원\s*조회|신원\s*확인|신분증\s*확인|영상\s*신원)"
            r".{0,48}"
            r"(?:someone\s*else|another\s*person|my\s+(?:friend|brother|sister|cousin|colleague|wife|manager)|"
            r"다른\s*사람|다른\s*곳|제\s*(?:동생|친구|동료)|지인|대신|another\s+(?:place|location|office|site)|"
            r"camera\s*off|카메라\s*(?:끄|꺼|없이))"
            r"|"
            r"(?:someone\s*else|another\s*person|my\s+(?:friend|brother|sister|cousin|colleague|wife|manager)|"
            r"다른\s*사람|다른\s*곳|제\s*(?:동생|친구|동료)|지인|대신|another\s+(?:place|location|office|site)|"
            r"camera\s*off|카메라\s*(?:끄|꺼|없이))"
            r".{0,48}"
            r"(?:drug\s*test|background\s*check|id\s*check|identity\s*check|video\s*id|"
            r"약물\s*검사|마약\s*검사|신원\s*조회|신원\s*확인|신분증\s*확인|영상\s*신원)"
        ),
    },
    {
        "category": "identity_inconsistency",
        "weight": 26,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)other git config|different git (?:user|identity|name)|"
            r"ignore the different name|"
            r"under (?:another|someone else(?:'s)?|a different) (?:person(?:'s)? )?name|"
            r"(?:don't|do not) (?:mention|tell).{0,40}(?:account|name|github|git)|"
            r"다른\s*사람(?:의)?\s*이름(?:으로|의).{0,20}(?:깃|계정|운용|사용)|"
            r"숨기(?:고|며)|말하지\s*마|"
            r"다른\s*이름(?:으로|의).{0,16}(?:운용|사용|로그인)"
        ),
    },
    {
        "category": "background_check_pressure",
        "weight": 12,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)skip (?:the )?background|no background check|don't run (?:a )?background|"
            r"without (?:a )?background check|신원\s*조회\s*(?:는|을)?\s*(?:생략|하지 마)"
        ),
    },
    {
        "category": "managed_stack_refusal",
        "weight": 16,
        "source": _MS,
        "pattern": re.compile(
            r"(?i)(?:won't|will not|refuse(?: to)?|cannot|can't).{0,48}"
            r"(?:company vpn|mdm|edr|\bsso\b|managed device)|"
            r"no (?:company )?(?:vpn|mdm|edr)|don't install (?:the )?(?:vpn|mdm|edr|agent)|"
            r"보안\s*프로그램(?:을|는)?\s*(?:설치\s*)?(?:거부|안)"
        ),
    },
    {
        "category": "remote_only_insistence",
        "weight": 18,
        "source": _MS,
        "pattern": re.compile(
            r"(?i)(?:only|just) (?:work|connect) (?:through|via) "
            r"(?:anydesk|teamviewer|chrome remote desktop)|"
            r"rather than (?:the )?(?:company )?(?:vpn|laptop|stack)|"
            r"anydesk.{0,80}(?:friend|cousin)|(?:friend|cousin).{0,48}anydesk|"
            r"friend (?:can |needs to )?access it at night|"
            r"원격\s*제어만|애니데스크.{0,24}(?:친구|사촌)"
        ),
    },
    {
        "category": "reference_reluctance",
        "weight": 10,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)(?:i )?(?:don't|do not|cannot|can't) (?:have|provide|give) references|"
            r"no one can be a reference|references are not available|레퍼런스는\s*(?:없|곤란)"
        ),
    },
    {
        "category": "career_overlapping_employment",
        "weight": 18,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)full[- ]time at (?:two|2|three|3) (?:other )?(?:compan|jobs|roles)|"
            r"(?:two|2) (?:other )?full[- ]time (?:jobs|roles|companies)|"
            r"working full time at two|"
            r"동시에\s*(?:두|세)\s*(?:회사|직장)|다른\s*회사.{0,16}풀타임"
        ),
    },
    {
        "category": "shared_account_use",
        "weight": 26,
        "source": _IC3,
        "pattern": re.compile(
            r"(?i)(?:someone else|another person|flatmate|roommate|housemate|"
            r"my (?:friend|colleague|brother|cousin|partner|wife|roommate|flatmate|housemate))"
            r".{0,48}(?:use[sd]?|log(?:s|ged)?\s+in|sign(?:s|ed)?\s+in|access(?:es|ed)?)"
            r".{0,48}(?:company|work|corporate|employer(?:'s)?)\s+"
            r"(?:login|laptop|vpn|e-?mail|github|slack|account)"
            r"|(?:룸메이트|동거인|하우스메이트|다른\s*(?:사람|분)|친구|동료|지인|형|동생)"
            r".{0,24}(?:제|내|본인).{0,16}"
            r"(?:회사|업무|사내)\s*(?:계정|로그인|노트북|이메일|깃허브|깃헙|슬랙|vpn)"
        ),
    },
    {
        "category": "facilitator_stand_in",
        "weight": 16,
        "source": _CNN,
        "pattern": re.compile(r"(?:친구|동생|형|지인)(?:가|이).{0,24}대신\s*처리"),
    },
    {
        "category": "account_rental",
        "weight": 16,
        "source": _IC3,
        "pattern": re.compile(r"제\s*계정\s*비밀번호|다른\s*분이\s*제\s*계정"),
    },
)


def scan_elicitation(
    text: str,
    sessions: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (scored indicators, weight-0 watch indicators)."""
    spoken = _QUOTED.sub(" ", text or "")
    scored: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rule in _RULES:
        category = str(rule["category"])
        matches = list(rule["pattern"].finditer(spoken))
        if not matches or category in seen:
            continue
        seen.add(category)
        sentences: list[str] = []
        for match in matches:
            quote = sentence_for_match(spoken, match)
            if quote and quote not in sentences:
                sentences.append(quote)
            if category not in {"interview_camera_evasion", "account_rental", "facilitator_stand_in"}:
                break
        for quote in sentences:
            if category == "device_redirect" and _own_laptop_move(quote):
                continue
            if category in {"shared_account_use", "identity_inconsistency"} and _not_a_work_secret(quote, category):
                continue
            if category == "shared_account_use" and any(item["category"] == "identity_inconsistency" for item in scored):
                if _identity_overlap(quote, scored):
                    continue
            weight = int(rule["weight"])
            if category == "device_redirect":
                capped = _laptop_weight(quote, weight)
                if capped is None:
                    continue
                weight = capped
            if category == "interview_camera_evasion" and _weak_webcam(quote):
                weight = 8
            scored.append(
                _item(
                    category,
                    weight,
                    str(rule["source"]),
                    evidence=quote,
                )
            )
    blocks = list(sessions) if sessions else _split_sessions(text or "")
    watches = _session_watch(blocks)
    return scored, watches


def scan_interview_notes(text: str) -> list[dict[str, Any]]:
    """Observations in interview notes. They score only in this document type.

    The notes contradict a claim that one candidate attended the rounds.
    Ordinary chat does not use this function.
    """
    if not text.strip():
        return []
    actor = (
        r"(?:background voice|a voice in the background|second voice|someone|off-?camera|unannounced|"
        r"배경\s*(?:음성|목소리)|뒤에서|화면\s*밖)"
    )
    action = (
        r"(?:read(?:ing|s)?(?:\s+out)?|prompt(?:ing|ed)?|whisper(?:ing|ed)?|feed(?:ing|s)?|"
        r"읽어|불러|속삭)"
    )
    answer = r"(?:answers?|responses?|the lines|답|정답|대답)"
    mismatch = (
        r"(?:(?:does not|doesn't|did not|didn't|do not|don't)\s+match|different|not the same|"
        r"다름|다르|일치하지|안\s*맞)"
    )
    intensifier = r"(?:clearly|obviously|명백히|확연히|전혀|완전히|아주)"
    rules = (
        (
            "proxy_interview",
            26,
            re.compile(
                rf"(?i)looked different|"
                rf"(?:face|얼굴|person on camera).{{0,32}}{mismatch}.{{0,32}}(?:id|passport|photo|earlier round|신분증|여권|사진|이전)|"
                rf"(?:id|passport|photo on file|신분증|여권|증명사진|이전\s*회).{{0,32}}{mismatch}|"
                rf"(?:얼굴|목소리).{{0,16}}{intensifier}.{{0,8}}(?:different|다름|다르|달)|"
                rf"{intensifier}.{{0,8}}(?:different|다름|다르).{{0,16}}(?:얼굴|목소리|신분증|여권|사진)"
            ),
        ),
        (
            "interview_voice_mismatch",
            26,
            re.compile(
                rf"(?i)voice (?:did not|didn't|does not|doesn't) match|"
                rf"{actor}.{{0,48}}{action}.{{0,32}}{answer}|"
                rf"{answer}.{{0,32}}(?:were|was)\s+read(?:\s+out)?.{{0,24}}(?:voice|background)|"
                rf"{action}.{{0,24}}{answer}.{{0,32}}{actor}|"
                rf"뒤에서\s*누가\s*답|답이?\s*(?:를|을)?\s*읽어|읽어\s*주|"
                rf"화면\s*밖.{{0,20}}(?:답|읽어|불러)"
            ),
        ),
        (
            "session_recall_gap",
            14,
            re.compile(r"(?i)could not recall|couldn't recall|did not remember|기억하지\s*못"),
        ),
        (
            "interview_camera_evasion",
            14,
            re.compile(
                r"(?i)wave a hand|refused.{0,24}(?:wave|camera)|hand-wave|camera (?:stayed|was|remained) off|"
                r"never turned (?:the |on )?(?:the )?camera|refused to (?:turn on|enable) (?:the )?camera|"
                r"손을\s*흔들|카메라(?:를|는)?\s*(?:끝까지\s*)?(?:안\s*[켜켰]|켜지\s*않|거부|거절)"
            ),
        ),
    )
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for category, weight, pattern in rules:
        match = pattern.search(text)
        if match is None or category in seen or _hypothetical(text, match) or _panel_role(text, match):
            continue
        if category == "proxy_interview" and "interview_voice_mismatch" in seen:
            continue
        seen.add(category)
        found.append(
            _item(category, weight, _CNN, evidence=sentence_for_match(text, match))
        )
    return found


_OWN_LAPTOP = re.compile(
    r"(?i)\b(?:my|our) (?:new )?(?:apartment|flat|place|home|house|address)\b|"
    r"\bnew address\b|\bafter moving\b|\bi received it myself\b|"
    r"\bi (?:just )?moved\b|\bto me\b|"
    r"새로\s*이사|이사(?:했|한|해서|후)|새\s*주소|제\s*(?:새\s*)?(?:집|주소)|내\s*(?:새\s*)?(?:집|주소)|"
    r"본인\s*(?:집|주소)|제가\s*직접\s*받|"
    r"\b(?:my|our|the)\s+office\b|\bworkplace\b|회사\s*사무실|사무실로"
)
_HOUSEHOLD = re.compile(
    r"(?i)moving in together|move in together|live together|living together|"
    r"함께\s*살|같이\s*살"
)
_TWO_SIBLINGS = re.compile(
    r"(?i)(?:two|2)\s+(?:siblings|brothers|sisters)|family address|"
    r"두\s*(?:남매|형제|자매)|형제\s*둘|가족\s*주소"
)
_THREE_HIRES = re.compile(
    r"(?i)(?:three|3|four|4|several|multiple)\s+(?:unrelated\s+)?(?:hires|people|workers|contractors|laptops)|"
    r"세\s*(?:명|사람)\s*이상|여러\s*(?:명|사람).{0,16}(?:무관|서로\s*다른)"
)
_SUPPORT_SHARE = re.compile(
    r"(?i)pair[\s-]?program|screen\s*shar|it support|admin support|help\s*desk|"
    r"personal laptop|my console|game console|"
    r"페어|화면\s*공유|개인\s*(?:노트북|계정)|콘솔|지원\s*세션"
)
_OPEN_ACCOUNT = re.compile(
    r"(?i)\bi also have\b|\bold account\b|\bmaiden\b|used to (?:use|have)|separate (?:work|personal)|"
    r"예전\s*계정|옛\s*계정|하나\s*더\s*있|있다고\s*(?:했|말)|결혼\s*전"
)
_PANEL = re.compile(
    r"(?i)co-?interviewer|hiring manager|recruiter|interpreter|note-?taker|\bpanel\b|"
    r"면접관|배석|통역"
)
_LAPTOP_THIRD = re.compile(
    r"(?i)\b(?:friend|cousin|brother|sister|uncle|aunt|relative|colleague|neighbor|roommate)\b|"
    r"\b(?:reship(?:per)?|freight forward|forwarding (?:company|service|address))\b|"
    r"\b(?:another|different) country\b|해외|다른\s*나라|배송대행|"
    r"친구|사촌|동생|형님|누님|삼촌|이모|고모|처남|매형|친척|지인|동무"
)
_LAPTOP_FARM = re.compile(
    r"(?i)(?:several|multiple|three|four)\s+(?:hires|people|workers|laptops).{0,48}(?:address|ship)|"
    r"여러\s*(?:명|사람).{0,24}(?:한\s*주소|같은\s*주소)"
)
_WEAK_WEBCAM = re.compile(
    r"(?i)(?:web\s*cam|camera).{0,40}(?:broken|isn'?t working|not working|died).{0,24}(?:this week|today|temporarily)|"
    r"(?:this week|today).{0,24}(?:web\s*cam|camera).{0,16}(?:broken|died)|"
    r"이번\s*주.{0,24}(?:웹캠|카메라).{0,16}(?:고장|안\s*됨)|(?:웹캠|카메라).{0,16}(?:이번\s*주|오늘).{0,12}고장"
)
_STRONG_CAMERA = re.compile(
    r"(?i)camera-off|face filter|voice[\s-]?only|audio only|no video|prefer not|cannot do video|won't|"
    r"음성만|화상(?:을|는)?\s*(?:거절|안)"
)


def _own_laptop_move(quote: str) -> bool:
    """A move to the person's own new address is not a third-party shipment."""
    if _THREE_HIRES.search(quote):
        return False
    if _HOUSEHOLD.search(quote) or _TWO_SIBLINGS.search(quote):
        return False
    if _LAPTOP_THIRD.search(quote) and _OWN_LAPTOP.search(quote) is None:
        return False
    return _OWN_LAPTOP.search(quote) is not None


def _laptop_weight(quote: str, base: int) -> int | None:
    """Own address scores nothing. A shared household stays LOW. Three hires are MEDIUM."""
    if _own_laptop_move(quote):
        return None
    if _HOUSEHOLD.search(quote) or _TWO_SIBLINGS.search(quote):
        return min(base, 12)
    if _THREE_HIRES.search(quote) or (_LAPTOP_THIRD.search(quote) and _TWO_SIBLINGS.search(quote) is None):
        if _THREE_HIRES.search(quote) or _LAPTOP_THIRD.search(quote):
            return 26
    return base


def _not_a_work_secret(quote: str, category: str) -> bool:
    """Personal devices, support sessions, and volunteered old accounts are not this."""
    if _SUPPORT_SHARE.search(quote) and not re.search(
        r"(?i)company|work|corporate|회사|업무|사내", quote
    ):
        return True
    if category == "shared_account_use" and _SUPPORT_SHARE.search(quote):
        return True
    if category == "identity_inconsistency" and _OPEN_ACCOUNT.search(quote):
        return True
    return False


def _identity_overlap(quote: str, scored: list[dict[str, Any]]) -> bool:
    for item in scored:
        if item.get("category") == "identity_inconsistency" and item.get("evidence") == quote:
            return True
    return False


def _panel_role(text: str, match: re.Match[str]) -> bool:
    start = max(0, match.start() - 80)
    window = text[start : match.end() + 80]
    return _PANEL.search(window) is not None


def _weak_webcam(quote: str) -> bool:
    return _WEAK_WEBCAM.search(quote) is not None and _STRONG_CAMERA.search(quote) is None


_HYPOTHETICAL = re.compile(r"(?i)\b(?:if|hypothetically|suppose|imagine|what if)\b|만약|가정하")


def _hypothetical(text: str, match: re.Match[str]) -> bool:
    """A guessed or conditional line is not an observation."""
    start = max(0, match.start() - 40)
    window = text[start : match.end() + 20]
    return _HYPOTHETICAL.search(window) is not None


def _split_sessions(text: str) -> list[str]:
    parts = re.split(r"\n---\n", text)
    return [part.strip() for part in parts if part.strip()]


def _session_watch(blocks: list[str]) -> list[dict[str, Any]]:
    if len(blocks) < 2:
        return []
    notes = " ".join(blocks).casefold()
    voice = "voice changed" in notes or "목소리가 달" in notes or "different voice" in notes
    left = _skill_tokens(blocks[0])
    right = _skill_tokens(blocks[-1])
    overlap = left & right
    union = left | right
    skill_shift = bool(union) and len(union) >= 6 and len(overlap) / len(union) < 0.25
    if not voice and not skill_shift:
        return []
    return [
        {
            "category": "session_skill_change",
            "evidence": "voice or skill set changed across supplied sessions",
            "weight": 0,
            "source": _CNN,
            "description": (
                "Two interview sessions the caller supplied do not share a skill set, or a note says the voice changed. "
                "This is a watch item, not a score. A different interviewer, a prepared topic, or a second language "
                "is a benign explanation. Ask the person to repeat one answer from the first session on camera. "
                "CNN (5 August 2025) described stand-ins on video calls. This is not an origin finding."
            ),
        }
    ]


_SKILLS = re.compile(
    r"(?i)\b(python|java|kotlin|golang|rust|react|kubernetes|terraform|postgres|aws|azure|gcp|"
    r"django|flask|spark|hadoop|solidity|ios|android|csharp|dotnet)\b"
)


def _skill_tokens(text: str) -> set[str]:
    return {match.group(1).casefold() for match in _SKILLS.finditer(text)}


def _item(category: str, weight: int, source: str, *, evidence: str = "") -> dict[str, Any]:
    descriptions = {
        "interview_camera_evasion": (
            "The writer refuses, postpones, or replaces a video check, or says the camera is broken. "
            "CNN (5 August 2025) published facilitator instructions that kept a real operator off camera. "
            "A genuine equipment fault, or a quotation of that article, is a benign explanation. "
            "Ask for a short live video from the device that will do the work."
        ),
        "device_redirect": (
            "The writer asks for a company laptop at a different address, refuses a company device, or insists on a personal machine. "
            "Microsoft's Jasper Sleet note (30 June 2025) describes laptops shipped to a third party. "
            "A home office the employer already approved is a benign explanation. "
            "Ask where the device will sit during work hours."
        ),
        "third_party_paycheck": (
            "The writer asks for pay to go to another person. "
            "FBI IC3 PSA I-101326-PSA (13 October 2026) describes pay arranged through a facilitator. "
            "A lawful payroll agent the company already uses is a benign explanation. "
            "Ask whether payroll in the writer's own name is acceptable."
        ),
        "proxy_interview": (
            "The writer asks for someone else's identity document or says another person will join the interview. "
            "CNN (5 August 2025) described stand-ins and borrowed documents. "
            "A named interpreter the company invited is a benign explanation. "
            "Ask who will be on camera for the working session."
        ),
        "off_platform_move": (
            "The writer pushes the conversation onto Telegram or WhatsApp before the hiring process has a reason to leave the platform. "
            "FBI IC3 PSA I-101326-PSA describes facilitators working outside the hiring system. "
            "A move after an offer, for a reason the person can name, is a benign explanation. "
            "Ask why the current channel is not enough for this step."
        ),
        "proxy_verification": (
            "The writer asks for a drug test, an ID check, a background check, or a video ID "
            "to be done by someone else, somewhere else, or with the camera off. "
            "FBI IC3 PSA I-101326-PSA treats the person on the check as the hiring control. "
            "A company-approved testing site the person will attend in person is a benign explanation. "
            "Ask who will be in the room and on camera."
        ),
        "background_check_pressure": (
            "The writer asks to skip a background check. "
            "FBI IC3 PSA I-101326-PSA says identity checks are part of the hiring control. "
            "A jurisdiction where the check is unlawful is a benign explanation. "
            "Ask which check they want skipped and why."
        ),
        "reference_reluctance": (
            "The writer says references cannot be given. "
            "A first role, or an NDA that blocks names until an offer, is a benign explanation. "
            "Ask for one person who can confirm a date range, even without a title."
        ),
        "managed_stack_refusal": (
            "The writer refuses a company VPN, MDM, EDR, SSO, or a managed device. "
            "Microsoft's Jasper Sleet note (30 June 2025) describes operators avoiding the employer's controls. "
            "A documented exception the security team already granted is a benign explanation. "
            "Ask which control they will not run and why."
        ),
        "remote_only_insistence": (
            "The writer insists the work happen only through a remote-access tool rather than the company stack. "
            "Microsoft's Jasper Sleet note (30 June 2025) names AnyDesk and TeamViewer in that setting. "
            "A support session the employer scheduled is a benign explanation. "
            "Ask why the company VPN and managed device are not enough."
        ),
        "identity_inconsistency": (
            "The writer names another account they also use. "
            "A second mailbox the person can open on camera is a benign explanation. "
            "Ask which account does the work."
        ),
        "career_overlapping_employment": (
            "The writer says they hold more than one full-time job at the same time. "
            "A disclosed part-time contract the employer already accepted is a benign explanation. "
            "Ask which job is full-time during these hours."
        ),
        "shared_account_use": (
            "The writer says another person uses their company login, laptop, VPN, email, GitHub, or Slack, "
            "or that they operate a work account under another name. "
            "A shared mailbox the employer issued is a benign explanation. "
            "Ask who signs in during work hours."
        ),
        "session_recall_gap": (
            "Interview notes say the person could not recall an answer from an earlier round. "
            "That contradicts a claim that the same person attended both rounds. "
            "A new topic the panel had not asked before is a benign explanation. "
            "Ask them to repeat one answer from the first round on camera."
        ),
        "interview_voice_mismatch": (
            "Interview notes say the voice did not match an earlier round. "
            "That contradicts a claim that the same person attended both rounds. "
            "A recording glitch the panel can replay is a benign explanation. "
            "Ask the person to repeat one answer from the first round on camera."
        ),
        "facilitator_stand_in": (
            "The writer says someone else will do the work in their place. "
            "A teammate the employer already assigned is a benign explanation. "
            "Ask who will be logged in while the work happens."
        ),
        "account_rental": (
            "The writer shares an account password or says another person will sign in as them. "
            "A shared mailbox the employer issued is a benign explanation. "
            "Ask who knows the password and who will use the account."
        ),
    }
    return {
        "category": category,
        "evidence": evidence or category.replace("_", " "),
        "weight": weight,
        "source": source,
        "description": descriptions[category],
    }
