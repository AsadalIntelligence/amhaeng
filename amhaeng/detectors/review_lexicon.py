"""Shared word lists for pay, kin, crypto, access, and interview review.

Scoring rules and the zero-point review net read the same lists. A hit here
is a concept, not a score.
"""

from __future__ import annotations

import re

# Longer Korean kin first so 형님 is not cut to 형.
KIN_KO = (
    "외숙모",
    "외삼촌",
    "큰아버지",
    "작은아버지",
    "큰어머니",
    "작은어머니",
    "시어머니",
    "시아버지",
    "장인장모",
    "사촌형",
    "사촌누나",
    "사촌동생",
    "사촌언니",
    "사촌오빠",
    "지인분",
    "형님",
    "누님",
    "처남",
    "처제",
    "처형",
    "매형",
    "매제",
    "형부",
    "제부",
    "삼촌",
    "이모",
    "고모",
    "조카",
    "사촌",
    "동무",
    "친구",
    "지인",
    "동생",
    "누나",
    "언니",
    "오빠",
    "아내",
    "남편",
    "부모님",
    "가족",
    "친척",
    "매니저",
    "동료",
    "형",
)

KIN_EN = (
    "brother-in-law",
    "sister-in-law",
    "mother-in-law",
    "father-in-law",
    "business partner",
    "maternal uncle",
    "paternal uncle",
    "acquaintance",
    "relative",
    "sibling",
    "nephew",
    "niece",
    "cousin",
    "cousn",
    "uncle",
    "unlce",
    "aunt",
    "brother",
    "sister",
    "mother",
    "father",
    "parents",
    "partner",
    "friend",
    "buddy",
    "wife",
    "husband",
    "manager",
    "coworker",
    "colleague",
)

_KO_PARTICLE = r"(?:님|분)?(?:에게|한테|께|의|이|가|은|는|을|를|과|와|앞으로|쪽|댁)?"

KIN = re.compile(
    rf"(?<![가-힣])(?:{'|'.join(KIN_KO)}){_KO_PARTICLE}(?![가-힣])"
    rf"|(?i:\b(?:{'|'.join(re.escape(item) for item in KIN_EN)})\b)"
    r"|(?i:\b(?:their|his|her)\s+(?:account|wallet|bank)\b)"
    r"|(?:그|그녀|그분)(?:의)?\s*(?:계좌|통장|지갑)"
)

MONEY = re.compile(
    r"(?i)\b(?:salary|payroll|paycheck|pay(?:check|ment|roll)?|wages?|fee|share|"
    r"settle(?:ment)?|invoice|compensation|money|salry|sallary)\b|"
    r"급여|월급|임금|보수|대금|정산|이번\s*달\s*(?:돈|몫)|받을\s*돈|제\s*몫|몫|돈"
)

TRANSFER = re.compile(
    r"(?i)\b(?:send|sent|sending|pay|paid|paying|wire|wired|transfer|forward|"
    r"deposit|put|receive|received)\b|"
    r"보내|송금|입금|넣어|넣고|넣었|넣다|넣을|넣으|앞으로|명의|받"
)

CRYPTO = re.compile(
    r"(?i)(?<![A-Za-z])(?:crypto(?:currency)?|stable[\s-]?coins?|usdt|usdc|tether|tokens?|"
    r"coins?|wallet|bitcoin|btc|ethereum|eth|trc-?20)(?![A-Za-z])|"
    r"코인|테더(?!링)|지갑|스테이블|디지털\s*자산|암호\s*화폐|암호화폐|토큰"
)

CRYPTO_PAY = re.compile(
    r"(?i)\b(?:pay|paid|paying|salary|payroll|paycheck|settle|invoice|invoices|"
    r"receive|received|receiving|wage|wages|compensation|easier|convenient|"
    r"prefer|rather)\b|"
    r"급여|월급|정산|받|편|선호|대금|보수"
)

OTHER_PERSON = re.compile(
    r"(?i)\b(?:another person|someone(?: else)?|housemate|roommate|flatmate|"
    r"roomate|brother|friend|buddy|partner|guy i live with|person i live with|"
    r"share the flat|share an apartment|share a place|live with)\b|"
    r"누군가|다른\s*(?:사람|분)|동거인|룸메이트|하우스메이트|같이\s*사는|동생|친구|형|지인"
)

EMPLOYER_ACCESS = re.compile(
    r"(?i)\b(?:work laptop|company laptop|company vpn|corporate vpn|work vpn|"
    r"work account|company account|company login|work login|credentials|"
    r"company slack|work email)\b|"
    r"회사\s*(?:노트북|vpn|계정|로그인|슬랙|메일)|사내\s*(?:계정|망|시스템|vpn)|업무용\s*(?:노트북|계정|pc)"
)

ACCESS_USE = re.compile(
    r"(?i)\b(?:use[sd]?|using|keep(?:s|ing)?|online|handle[sd]?|handling|manag(?:e|es|ed|ing)|"
    r"log(?:s|ged|ging)?\s*in|looks after|takes care of|sign(?:s|ed|ing)?\s*in)\b|"
    r"접속|켜\s*두|켜\s*둡|관리|맡아|로그인|사용|쓰"
)

INTERVIEW_ACTOR = re.compile(
    r"(?i)\b(?:someone|person|voice|beside|off-?camera|in the room|from the side|"
    r"background)\b|"
    r"옆|뒤|누군가|누가|목소리|화면\s*밖|배경\s*(?:음성|목소리)|방\s*안|방에서"
)

INTERVIEW_CUE = re.compile(
    r"(?i)\b(?:cues?|cueing|prompt(?:s|ed|ing)?|tell(?:s|ing)?|feed(?:s|ing)?|"
    r"whisper(?:s|ed|ing)?|read(?:s|ing)?|what to say|"
    r"turned toward|glanced|looking off|off to (?:his|her|their) (?:left|right))\b|"
    r"알려|불러|속삭|읽어|답을\s*알려|뭐라고|화면\s*밖을\s*보|옆을\s*보"
)

INTERVIEW_CONTEXT = re.compile(
    r"(?i)\b(?:interview|call|camera|voice|off-?screen|off-?camera|video|"
    r"in the room|beside|behind|from the side)\b|"
    r"면접|통화|카메라|화면|목소리|화상|영상|옆|뒤|방\s*안|방에서"
)

FAMILY_RANK = {
    "payee_identity_mismatch": 0,
    "major_coin_salary": 1,
    "shared_account_use": 2,
    "interview_voice_mismatch": 3,
}

FAMILY_IDS = {
    "payee_identity_mismatch": frozenset(
        {"payee_identity_mismatch", "payee_change", "third_party_paycheck"}
    ),
    "major_coin_salary": frozenset(
        {
            "major_coin_salary",
            "crypto_salary",
            "privacy_coin_salary",
            "paypal_salary",
            "payment_rail_request",
        }
    ),
    "shared_account_use": frozenset(
        {"shared_account_use", "account_rental", "facilitator_stand_in"}
    ),
    "interview_voice_mismatch": frozenset(
        {"interview_voice_mismatch", "proxy_interview"}
    ),
}

INDICATOR_FAMILY = {
    indicator: family for family, ids in FAMILY_IDS.items() for indicator in ids
}

KIN_KO_ALT = "|".join(KIN_KO)
KIN_EN_ALT = "|".join(re.escape(item) for item in KIN_EN)
