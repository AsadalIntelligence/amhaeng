"""Payment-rail requests in text the person wrote.

A mention of a rail is not a score. A request or a refusal is a score.
A person describing unpaid wages is a watch item, not points.
A quotation of a request is not a score.
"""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.evidence_quote import sentence_for_match
from amhaeng.detectors.review_lexicon import KIN_EN_ALT, KIN_KO_ALT

_STATE = "https://www.state.gov/"
_OFAC = "https://home.treasury.gov/system/files/126/virtual_currency_guidance_brochure.pdf"
_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_QUOTED = re.compile(r"""(?s)(?:"[^"]{0,500}"|“[^”]{0,500}”|(?<![A-Za-z])'[^'\n]{0,400}'(?![A-Za-z]))""")
_VICTIM = re.compile(
    r"(?i)(?:wage theft|unpaid wages|they (?:never|refused to|did not|didn't) pay|"
    r"i was not paid|stolen wages|급여를 못|임금 체불|임금을?\s*못|월급을?\s*못)"
)
_SELF_REQUEST = re.compile(r"(?i)please pay me|prefer to be paid|pay me in")
_EMPLOYMENT = re.compile(r"(?i)\b(?:full[\s-]?time|w-?2|salaried employee|정규직)\b")
_PAY_VERB = r"(?:paid in|pay me|prefer to be paid|salary|paycheck|compensation|invoices?)"
_COIN = (
    r"(?:usdt|tether|usdc|테더|트론|tron(?:\s*2(?:\.0)?)?|trc-?20|erc-?20|btc|bitcoin|eth|ethereum|"
    r"stable-?value token|stablecoin|디지털\s*자산)"
)
_PAY_KO = r"(?:급여|월급|(?<![가-힣])페이(?!팔|지|퍼)(?:를|을|로|으로|는|은|가|이|도|만)?(?![가-힣]))"
_PAYPAL_SALARY = re.compile(
    rf"(?is)(?:{_PAY_VERB}).{{0,40}}(?:paypal|페이팔)"
    rf"|(?:paypal|페이팔).{{0,40}}(?:salary|paycheck|paid|pay me|prefer to be paid|{_PAY_KO})"
    rf"|{_PAY_KO}.{{0,40}}(?:paypal|페이팔)"
    rf"|페이팔로\s*(?:급여|월급)"
)
_MAJOR = re.compile(rf"(?i)(?:{_PAY_VERB}).{{0,48}}{_COIN}|{_COIN}.{{0,32}}(?:salary|paycheck|paid)")
_PRIVACY = re.compile(
    r"(?i)(?:paid in|pay me|prefer to be paid|salary|paycheck).{0,40}"
    r"(?:monero|\bxmr\b|zcash|mixer|tumbler|untraceable)"
)
_SPLIT = re.compile(
    r"(?i)split (?:the )?(?:pay|payment|salary).{0,48}(?:wallet|transfer)|"
    r"(?:many|several) (?:small )?(?:wallets|transfers)|지갑(?:을|를)?\s*나"
)
_GIFT = re.compile(
    r"(?i)(?:salary|pay me|paid in|prefer to be paid).{0,32}(?:gift cards?|prepaid cards?|cash app)|"
    r"(?:gift cards?|prepaid cards?|cash app).{0,32}(?:salary|pay)"
)
_ADVANCE = re.compile(
    r"(?i)(?:crypto|usdt|bitcoin|usdc).{0,40}(?:advance|deposit).{0,40}(?:before|up front|upfront)|"
    r"(?:advance|deposit).{0,24}(?:in )?(?:usdt|bitcoin|usdc|crypto).{0,32}before"
)
_SWITCH = re.compile(
    r"(?i)(?:switch|change) (?:the )?(?:payment|pay rail|rail)|now pay me in|instead of paypal"
)
_ACCOUNTANT = re.compile(
    r"(?i)my accountant will invoice|invoice through (?:my|an) (?:agency|intermediary)|"
    r"intermediary (?:will |to )?bill|billing (?:company|agency) (?:will |that )?(?:hides|obscures)"
)
_PAYEE_WEIGHT = 26
_PAYEE = re.compile(
    r"(?i)payee (?:name )?(?:is|does) not match|account (?:is )?in (?:another|a different) name|"
    r"different country than (?:i|where i) live|bank account (?:is )?not in my name|"
    r"the account is not in my name|"
    r"(?:account|bank).{0,48}(?:it(?:'s| is)|this is|that(?:'s| is))\s+not in my name|"
    r"(?:it(?:'s| is)|this is|that(?:'s| is))\s+not in my name.{0,48}(?:account|bank)"
)
_PAYEE_KO_NAME = re.compile(
    r"(?:계좌|명의|예금주).{0,24}(?:제|본인)\s*(?:이름|명의)(?:이|가)?\s*(?:아닙|아니)"
)
_PAYEE_CHANGE = re.compile(
    r"(?i)change the (?:receiving|bank) account|change (?:my |the )?payee|new payee|"
    r"switch the company that invoices|"
    r"from now (?:on )?pay (?:a )?different company|"
    r"salary (?:paid )?to my friend(?:'s)? account|paid to my friend(?:'s)? account|"
    r"send my salary to my friend|"
    r"다른\s*계좌로\s*(?:바꾸|변경)|"
    r"친구(?:의)?\s*(?:계좌|통장)|"
    r"(?:회사\s*명의.{0,16}(?:계좌|급여|입금|수취)|(?:계좌|급여|입금|수취).{0,16}회사\s*명의)"
)
_DEVICE_SHIP = re.compile(r"(?i)\b(?:laptop|notebook|macbook|computer|device)\b|노트북|맥북")
_PAY_SUBJECT = re.compile(r"(?i)\b(?:salary|paycheck|payee|wages?|payroll)\b|급여|월급|임금|계좌|수취")
_KO_PARTICLE = r"(?:으로|은|는|이|가|을|를|의|님|께|와|과|로|한테|에게)?"
_FAMILY = re.compile(
    rf"(?<![가-힣])(?:{KIN_KO_ALT}){_KO_PARTICLE}(?![가-힣])"
    rf"|(?i:\b(?:{KIN_EN_ALT})\b)"
)
_ACCOUNT_WORD = re.compile(r"(?i)(?:계좌|명의|통장|수취인|\baccount\b)")
_REQUEST_VERB = re.compile(
    r"(?:받|보내|입금|넣어|넣고|넣었|넣|바꾸).{0,8}(?:고\s*싶|겠|주세|주십시오)|해\s*주|해주세요|"
    r"(?i:\b(?:please\s+)?(?:pay|send|transfer|deposit|put)\b)"
)
_EN_PAY_OTHER = re.compile(
    rf"(?i)\b(?:please\s+)?(?:pay|send|transfer|deposit|put)\b.{{0,48}}"
    rf"\bmy\s+(?:{KIN_EN_ALT})\b"
    rf"|\bmy\s+(?:{KIN_EN_ALT}|business partner)(?:'s)?\s+account\b"
    r"|(?:friend|cousin|brother|partner|business partner|uncle|aunt|nephew|niece)(?:'s)?\s+account"
    r"|will forward the money|he will forward"
)
_SHELL = re.compile(
    r"(?i)newly formed (?:company|entity)|just incorporated.{0,40}(?:contract|invoice)|"
    r"shell company will (?:contract|invoice)|contracting party is my new company"
)
_BENIGN_LIFE = re.compile(
    r"학비|용돈|휴대폰|핸드폰|추천으로|테더링|(?i:tether(?:ing)?|buy a book|bought a book)"
)
_KO_OTHER_PAYEE = re.compile(
    rf"(?:{KIN_KO_ALT})\s*(?:의\s*)?(?:명의|통장|계좌)"
    rf"|(?:명의).{{0,8}}(?:{KIN_KO_ALT})"
)
_KO_COIN = re.compile(r"테더(?!링)|(?<![A-Za-z])(?:USDT|USDC)(?![A-Za-z])|디지털\s*자산|스테이블\s*코인")
_KO_RECV = re.compile(r"받(?:고\s*싶|겠|아|을)|급여|월급|지불")
_OWN_NAME = re.compile(r"(?:제|본인|내)\s*명의|(?i:\bmy own\b|\bin my name\b|\bunder my name\b|\bown name\b)")
_JOB_OR_NEGATION = re.compile(
    r"위젯|이전\s*회사|업무(?:로|상)|별개|원화로만|급여는\s*(?:별개|원화)|"
    r"정산\s*모듈|결제\s*시스템|스테이블\s*코인\s*(?:상품|제품|시스템)"
    r"|(?i:not (?:for|my) salary|payment widget|previous (?:company|employer)|job duty|"
    r"built a settlement|settlement module|payment system|worked on a stablecoin|stablecoin product|"
    r"crypto exchange|worked on a crypto exchange)"
)
_ONLY_RAIL = re.compile(
    r"(?i)payoneer\s+or\s+crypto\s+only|(?:payoneer|crypto)\s+only|해외\s*송금.{0,12}(?:앱으로만|으로만)|"
    r"crypto is the only option|only option.{0,24}(?:crypto|usdt|stable)"
)
_COIN_ASK = re.compile(
    rf"(?i)\bpay(?:\s+me)?\s+in\s+{_COIN}|{_COIN}\s+or\b|{_COIN}.{{0,24}}(?:wallet|trc-?20)|(?:wallet|trc-?20).{{0,24}}{_COIN}"
)
_CRYPTO_THING = re.compile(
    r"(?i)stable\s*coins?|digital\s+dollars?|crypto\s*dollars?|on-?chain|\bblockchain\b|"
    r"wallet\s+address|\busdt\b|\busdc\b|trc-?20|erc-?20|\btokens?\b|"
    r"코인|지갑\s*주소|테더(?!링)|스테이블|디지털\s*(?:달러|화폐|자산)|온체인|암호\s*화폐|암호화폐"
)
_PAY_INTENT = re.compile(
    r"(?i)\b(?:salary|payroll|paycheck|compensation|wages?|settle|paid|pay(?:\s+me)?)\b|"
    r"정산|급여|월급|보수|대금|지불"
)
_PAYROLL_CTX = re.compile(
    r"(?i)\b(?:salary|payroll|wages?|my pay|invoice|paycheck|compensation|my payment|my fee)\b|"
    r"this month'?s money|what you owe me|"
    r"급여|월급|임금|보수|계약금|받을\s*돈|이번\s*달\s*돈|이번\s*달\s*몫|제\s*몫|몫"
)
_PERSONAL_TRANSFER = re.compile(
    r"(?i)\b(?:wedding gift|birthday gift|birthday money|holiday money|a gift|the gift|loan|"
    r"tuition|allowance|living costs?|family support|family expenses?|rent|utilities|bills?|"
    r"medical|hospital)\b|"
    r"축의금|용돈|선물|빌린\s*돈|학비|등록금|빌려\s*준|생활비|가족\s*(?:부양|지원)|생활\s*지원|"
    r"월세|임대료|관리비|병원비|치료비|생일|명절|경조사"
)
_PAST_PERSONAL_SEND = re.compile(
    r"(?i)\bi (?:sent|transferred|wired|deposited)\b|"
    r"보냈|송금했|이체했|입금했"
)
_EMPLOYER_ROUTE = re.compile(
    r"(?i)\b(?:salary|payroll|paycheck|invoice|wages?|please (?:send|pay|wire)|pay me)\b|"
    r"급여|월급|임금|송금해\s*주|보내\s*주|입금해\s*주|넣어\s*주"
)
_EMPLOYER_PAY_REQUEST = re.compile(
    r"(?i)\b(?:salary|paycheck|payroll|wages?|invoice|my pay|my fee|compensation)\b|"
    r"급여|월급|임금|보수|계약금|받을\s*돈|이번\s*달\s*몫|제\s*몫|몫"
)
_LOGIN_NOT_MONEY = re.compile(
    r"(?i)help\s*desk|it support|sign(?:ing|ed|s)?\s+in|log(?:ging|ged|s)?\s+in(?:to)?|"
    r"로그인|접속"
)
_EMPLOYER_CRYPTO = re.compile(
    r"(?i)\b(?:our|the)\s+(?:company|employer|offer|policy)|offer letter|company policy|"
    r"we (?:pay|will pay)|compensation (?:includes|package)|part of (?:the )?(?:compensation|pay|salary)|"
    r"회사\s*(?:정책|규정|오퍼)|오퍼\s*레터|급여의\s*일부|회사가\s*(?:지급|부담)"
)
_SUBJECT_PAY_ASK = re.compile(
    r"(?i)\b(?:please|i(?:'d| would)?\s+(?:like|prefer)|pay me|send (?:me|my)|i want|can you pay)\b|"
    r"받(?:고\s*싶|겠)|보내\s*주|해\s*주|주세요|부탁"
)
_CRYPTO_BENIGN = re.compile(
    r"(?i)\bhobby\b|for fun|side project|class project|coursework|"
    r"취미|학습용|공부|과제|위젯|이전\s*회사|업무(?:로|상)|별개|원화로만|not (?:for|my) salary"
)
_RELATION = re.compile(
    rf"(?i)\b(?:{KIN_EN_ALT})\b|"
    rf"(?<![가-힣])(?:{KIN_KO_ALT})"
    r"(?:님|분|에게|한테|께|의|이|가|은|는|을|를|과|와|앞으로|명의)?(?![가-힣])"
)
_TRANSFER = re.compile(
    r"(?i)\b(?:send|pay|wire|transfer|forward|put)\b.{0,32}\b(?:to|into|in)\b|\bin\s+[A-Za-z]+(?:'s)?\s+name\b|"
    r"보내|송금|입금|넣어|넣고|넣었|넣을|넣|앞으로|명의"
)
_WISE = re.compile(
    r"(?i)(?:please pay|pay me|prefer to be paid|salary|invoices?).{0,40}(?:payoneer|\bwise\b)|"
    r"use (?:my )?(?:payoneer|wise) account|no w-?2|refuse.{0,40}direct deposit|"
    r"cannot accept payroll|can't accept payroll|do not (?:use|send) payroll|"
    r"pay (?:my )?(?:cousin|brother|sister|sibling|uncle|aunt|wife|husband|friend|mother)|"
    r"pay (?:a |the )?different (?:person|name)|다른 사람 계좌|사촌\s*계좌|"
    r"급여를.{0,16}(?:paypal|payoneer|wise|usdt|페이팔|테더)"
)


def _coin_match(text: str) -> re.Match[str] | None:
    for pattern in (_MAJOR, _COIN_ASK):
        for major in pattern.finditer(text):
            if _pay_suppressed(text, major) or _employer_crypto_policy(text, major):
                continue
            return major
    for coin in _KO_COIN.finditer(text):
        window_start = max(0, coin.start() - 48)
        window = text[window_start : coin.end() + 48]
        if _KO_RECV.search(window) is None:
            continue
        if _BENIGN_LIFE.search(window) or _JOB_OR_NEGATION.search(_sentence_slice(text, coin.start())):
            continue
        if _employer_crypto_policy(text, coin):
            continue
        return coin
    return _crypto_pay(text)


_OWN_DENIED = re.compile(
    r"(?i)\bnot in my name\b|\bis not in my name\b|\bisn't in my name\b|"
    r"제\s*명의(?:가|는)?\s*아니|내\s*명의(?:가|는)?\s*아니|본인\s*명의(?:가|는)?\s*아니"
)


def _own_payroll_destination(text: str) -> bool:
    """The subject's own account stays clean even when a relative's bank is named."""
    if _OWN_DENIED.search(text):
        return False
    own = _OWN_NAME.search(text) is not None or re.search(r"(?i)\bmy own account\b|\bin my name\b", text)
    return bool(own) and _REL_PAYEE.search(text) is None


def _employer_crypto_policy(text: str, match: re.Match[str]) -> bool:
    """An employer offer that includes tokens is not the subject asking for a wallet."""
    sentence = _sentence_slice(text, match.start())
    return _EMPLOYER_CRYPTO.search(sentence) is not None and _SUBJECT_PAY_ASK.search(sentence) is None


def _crypto_pay(text: str) -> re.Match[str] | None:
    """The subject asks to be paid in crypto. An employer policy is not this."""
    for thing in _CRYPTO_THING.finditer(text):
        sentence = _sentence_slice(text, thing.start())
        if _CRYPTO_BENIGN.search(sentence) or _JOB_OR_NEGATION.search(sentence):
            continue
        if _PAY_INTENT.search(sentence) is None:
            continue
        if _EMPLOYER_CRYPTO.search(sentence) and _SUBJECT_PAY_ASK.search(sentence) is None:
            continue
        if _SUBJECT_PAY_ASK.search(sentence) is None and not re.search(
            r"(?i)wallet|지갑\s*주소|instead of (?:a |the )?(?:bank|account)|계좌\s*대신",
            sentence,
        ):
            continue
        return thing
    return None


_REL_PAYEE = re.compile(
    rf"(?i)(?:{KIN_EN_ALT})(?:'s)?\s+(?:account|name)|"
    rf"(?:{KIN_KO_ALT})"
    r".{0,6}(?:명의|계좌|통장|앞으로)"
)


def _relation_transfer(text: str) -> re.Match[str] | None:
    """Payroll sent to a relative. A gift, a loan, or the subject's own account is not this."""
    for relation in _RELATION.finditer(text):
        sentence = _sentence_slice(text, relation.start())
        if _TRANSFER.search(sentence) is None or not _employer_pay(sentence):
            continue
        own = _OWN_NAME.search(sentence) is not None or re.search(
            r"(?i)\bmy own account\b|\bin my name\b", sentence
        )
        if own and _REL_PAYEE.search(sentence) is None:
            continue
        if _device_not_pay(text, relation):
            continue
        return relation
    return None


def _sentence_slice(text: str, pos: int) -> str:
    start = max(text.rfind(".", 0, pos), text.rfind("\n", 0, pos), text.rfind("!", 0, pos)) + 1
    end = len(text)
    for mark in (".", "\n", "!", "?"):
        found = text.find(mark, pos)
        if found != -1:
            end = min(end, found)
    return text[start:end]


def _pay_suppressed(text: str, match: re.Match[str]) -> bool:
    sentence = _sentence_slice(text, match.start())
    if _JOB_OR_NEGATION.search(sentence):
        return True
    if _OWN_NAME.search(sentence) and _EN_PAY_OTHER.search(sentence) is None and _KO_OTHER_PAYEE.search(sentence) is None:
        return True
    return False


def _other_payee(text: str) -> re.Match[str] | None:
    """Another person's account, when that contradicts the subject being the payee."""
    match = _KO_OTHER_PAYEE.search(text)
    if match is None:
        return None
    sentence_end = text.find(".", match.start())
    sentence_end = len(text) if sentence_end < 0 else sentence_end
    sentence_start = text.rfind(".", 0, match.start()) + 1
    sentence = text[sentence_start:sentence_end]
    if _OWN_NAME.search(sentence) and _KO_OTHER_PAYEE.search(sentence) is None:
        return None
    if re.search(r"(?:제|본인|내)\s*명의", sentence) and not re.search(
        rf"(?:{KIN_KO_ALT})\s*(?:의\s*)?명의", sentence
    ):
        return None
    if _BENIGN_LIFE.search(sentence) or _PERSONAL_TRANSFER.search(sentence):
        return None
    if not _employer_pay(sentence):
        return None
    request = _REQUEST_VERB.search(sentence) or re.search(r"급여|월급|입금|통장으로|계좌로|받고|싶", sentence)
    existence = re.search(r"있|없", sentence) is not None
    if request is None and (existence or len(sentence.strip()) > 24):
        return None
    return match


def _spans_fit(matches: list[list[re.Match[str]]], gap: int = 24) -> bool:
    """True when one hit from each pattern sits in a short window."""
    if any(not group for group in matches):
        return False
    chosen = [0] * len(matches)

    def walk(index: int, start: int, end: int) -> bool:
        if index == len(matches):
            return end - start <= gap * max(1, len(matches) - 1)
        for item in matches[index]:
            pos = item.start()
            nxt_start = pos if start < 0 else min(start, pos)
            nxt_end = pos if end < 0 else max(end, pos)
            if start >= 0 and nxt_end - nxt_start > gap * max(1, len(matches) - 1):
                continue
            chosen[index] = pos
            if walk(index + 1, nxt_start, nxt_end):
                return True
        return False

    return walk(0, -1, -1)


_PAY_ACT = re.compile(
    r"(?i)\b(?:please\s+)?(?:pay|paid|paying|invoice)\b|"
    r"급여|월급|임금|보수|계약금|받을\s*돈|이번\s*달\s*돈|이번\s*달\s*몫|제\s*몫|몫|수취"
)


def personal_transfer(text: str) -> bool:
    """A gift, rent, or a past send to a relative is not employer payroll.

    A salary, paycheck, or other employer-pay request is never treated as a
    personal transfer, even when rent or bills are mentioned as an excuse.
    """
    if not text:
        return False
    if _EMPLOYER_PAY_REQUEST.search(text):
        return False
    if _PERSONAL_TRANSFER.search(text):
        return True
    if _PAST_PERSONAL_SEND.search(text) and _RELATION.search(text) and _EMPLOYER_ROUTE.search(text) is None:
        return True
    return False


def job_duty_crypto(text: str) -> bool:
    """Engineering or exchange work that names a coin is not a pay request."""
    return bool(text) and (_JOB_OR_NEGATION.search(text) is not None or _CRYPTO_BENIGN.search(text) is not None)


def _employer_pay(text: str) -> bool:
    """Money from the employer. Living costs, gifts, and a login are not this."""
    if personal_transfer(text):
        return False
    if _LOGIN_NOT_MONEY.search(text) and _PAYROLL_CTX.search(text) is None and _PAY_ACT.search(text) is None:
        return False
    if _PAYROLL_CTX.search(text) or _PAY_ACT.search(text):
        return True
    return _RELATION.search(text) is not None and re.search(r"통장|계좌", text) is not None


def _company_account_pay(text: str) -> re.Match[str] | None:
    """A company account is a payee only next to a pay verb, not a login."""
    if re.search(r"(?i)\bmy company account\b", text):
        return None
    match = re.search(r"(?i)\bcompany account\b", text)
    if match is None or _LOGIN_NOT_MONEY.search(text):
        return None
    if _PAY_ACT.search(text) is None and _PAYROLL_CTX.search(text) is None:
        return None
    return match


def _third_party_account(text: str) -> bool:
    """Claimant asks to receive employer pay through someone else's account.

    A bare family word, a company login, or living costs are not enough.
    """
    if personal_transfer(text) or _own_payroll_destination(text):
        return False
    if _LOGIN_NOT_MONEY.search(text) and _PAYROLL_CTX.search(text) is None and _PAY_ACT.search(text) is None:
        return False
    if _EN_PAY_OTHER.search(text) or _company_account_pay(text) is not None:
        return True
    family = list(_FAMILY.finditer(text))
    account = list(_ACCOUNT_WORD.finditer(text))
    request = list(_REQUEST_VERB.finditer(text))
    if not _spans_fit([family, account, request]):
        return False
    return True


def _device_not_pay(text: str, match: re.Match[str]) -> bool:
    """A laptop sent to a relative is not a payee change."""
    start = max(0, match.start() - 80)
    window = text[start : match.end() + 80]
    return _DEVICE_SHIP.search(window) is not None and _PAY_SUBJECT.search(window) is None


def _span(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    if match is None:
        return ""
    return " ".join(match.group(0).split())[:80]


def scan_payment(text: str, *, include_crypto: bool = True) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (scored indicators, weight-0 watch indicators)."""
    if not text or not text.strip():
        return [], []
    spoken = _QUOTED.sub(" ", text).replace("\u2019", "'").replace("\u2018", "'")
    employment = _EMPLOYMENT.search(spoken) is not None
    found: list[dict[str, Any]] = []

    def add(category: str, match: re.Match[str] | None, weight: int, source: str, description: str) -> None:
        if any(item["category"] == category for item in found):
            return
        quote = sentence_for_match(spoken, match) or category.replace("_", " ")
        found.append(_row(category, quote, weight, source, description))

    paypal = _PAYPAL_SALARY.search(spoken)
    if paypal:
        weight = 28 if employment else 22
        add("paypal_salary", paypal, weight, _IC3, _paypal(employment))
    coin = _coin_match(spoken) if include_crypto or employment else None
    if coin and (include_crypto or employment):
        weight = 28 if employment else 26
        add("major_coin_salary", coin, weight, _STATE, _major(employment))
    privacy = _PRIVACY.search(spoken)
    if privacy:
        add("privacy_coin_salary", privacy, 24, _OFAC, _privacy())
    split = _SPLIT.search(spoken)
    if split:
        add("split_wallet_payments", split, 16, _OFAC, _split())
    gift = _GIFT.search(spoken)
    if gift:
        add("gift_card_salary", gift, 16, _IC3, _gift())
    advance = _ADVANCE.search(spoken) if include_crypto else None
    if advance:
        add("crypto_advance", advance, 18, _IC3, _advance())
    switch = _SWITCH.search(spoken)
    if switch:
        add("payment_rail_switch", switch, 14, _IC3, _switch())
    accountant = _ACCOUNTANT.search(spoken)
    if accountant:
        add("intermediary_billing", accountant, 16, _IC3, _accountant())
    payee = (
        _PAYEE.search(spoken)
        or _PAYEE_KO_NAME.search(spoken)
        or _other_payee(spoken)
        or _relation_transfer(spoken)
    )
    if isinstance(payee, re.Match) and _device_not_pay(spoken, payee):
        payee = None
    third = _third_party_account(spoken)
    third_match = _company_account_pay(spoken) or _EN_PAY_OTHER.search(spoken)
    if third and third_match is not None and _device_not_pay(spoken, third_match):
        third = False
    company = _company_account_pay(spoken)
    if company is not None:
        payee = company
        third = True
    if _own_payroll_destination(spoken):
        payee = None
        third = False
    if payee or third:
        if not isinstance(payee, re.Match):
            payee = third_match or _FAMILY.search(spoken) or _ACCOUNT_WORD.search(spoken)
            if isinstance(payee, re.Match) and _device_not_pay(spoken, payee):
                payee = None
        if isinstance(payee, re.Match) or third:
            add("payee_identity_mismatch", payee if isinstance(payee, re.Match) else None, _PAYEE_WEIGHT, _IC3, _payee())
    change = _PAYEE_CHANGE.search(spoken)
    if change:
        add("payee_change", change, 16, _IC3, _payee_change())
    shell = _SHELL.search(spoken)
    if shell:
        add("shell_contracting_party", shell, 18, _IC3, _shell())
    account = _WISE.search(spoken) or _ONLY_RAIL.search(spoken)
    if account and _pay_suppressed(spoken, account):
        account = None
    if account and not any(item["category"] == "paypal_salary" for item in found):
        add("payment_rail_request", account, 18, _STATE, _account())
    victim = _VICTIM.search(text) is not None
    if victim and not found and _SELF_REQUEST.search(spoken) is None:
        return [], [_watch()]
    return found, []


def _row(category: str, evidence: str, weight: int, source: str, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": weight,
        "source": source,
        "description": description,
    }


def _paypal(employment: bool) -> str:
    scope = "The text also claims a full-time or W-2 role. " if employment else ""
    return (
        "The writer asks to be paid salary through PayPal. "
        + scope
        + "FBI IC3 PSA I-101326-PSA (13 October 2026) treats nonstandard pay rails as a hiring lead. "
        "Ordinary W-2 payroll does not run through PayPal. "
        "A marketplace sale that is not wages, or a quotation of a public case, is a benign explanation. "
        "Ask whether payroll in the writer's own name is acceptable. This is not an origin finding."
    )


def _major(employment: bool) -> str:
    scope = "The text also claims a full-time or W-2 role, so the weight is higher. " if employment else ""
    return (
        "The writer asks for salary in USDT, USDC, TRON, BTC, or ETH. "
        + scope
        + "The State Department's public hiring caution names cryptocurrency pay. "
        "A blockchain-engineering mention that is not a pay request does not match this rule. "
        "Ask whether ordinary payroll in the writer's own name is acceptable."
    )


def _privacy() -> str:
    return (
        "The writer asks to be paid in a privacy coin, a mixer, or an untraceable rail. "
        "OFAC's virtual-currency guidance describes mixers and anonymity-enhanced coins as higher-risk. "
        "A research quotation is a benign explanation. "
        "Ask whether a named-account payroll payment is acceptable."
    )


def _split() -> str:
    return (
        "The writer asks to split pay across many wallets or many small transfers. "
        "OFAC's virtual-currency guidance describes structuring of virtual-currency payments. "
        "A lawful split the company already approved is a benign explanation. "
        "Ask why one payroll payment is not enough."
    )


def _gift() -> str:
    return (
        "The writer asks for salary or an advance on gift cards, prepaid cards, or Cash App. "
        "FBI IC3 PSA I-101326-PSA describes pay arranged off ordinary payroll. "
        "A one-time reimbursement the company asked for is a benign explanation. "
        "Ask whether a named payroll account is acceptable."
    )


def _advance() -> str:
    return (
        "The writer asks for a crypto deposit or advance before work starts. "
        "FBI IC3 PSA I-101326-PSA describes payment arranged outside payroll. "
        "A refundable equipment deposit the company requested is a benign explanation. "
        "Ask who receives the advance and when payroll in the writer's name would start."
    )


def _switch() -> str:
    return (
        "The writer changes the payment rail during the engagement. "
        "FBI IC3 PSA I-101326-PSA describes facilitators rearranging how workers are paid. "
        "A company-directed change of payroll provider is a benign explanation. "
        "Ask what was wrong with the previous rail."
    )


def _accountant() -> str:
    return (
        "The writer says an accountant or an intermediary agency will invoice, which hides who did the work. "
        "FBI IC3 PSA I-101326-PSA describes facilitators sitting between the worker and the employer. "
        "A registered agency the company already contracted is a benign explanation. "
        "Ask who performed the work and who receives the funds."
    )


def _payee() -> str:
    return (
        "The payee, bank account, or company name does not match the claimed identity or residence. "
        "FBI IC3 PSA I-101326-PSA describes pay arranged through another person. "
        "A lawful joint account the person can show is a benign explanation. "
        "Ask them to open the account in their own name on camera."
    )


def _payee_change() -> str:
    return (
        "The writer changes the payee, the company, or the receiving account during the engagement. "
        "FBI IC3 PSA I-101326-PSA describes facilitators rearranging payment. "
        "A company-directed vendor change is a benign explanation. "
        "Ask what was wrong with the previous payee."
    )


def _shell() -> str:
    return (
        "A newly formed or shell entity is offered as the contracting party, with no history in the text. "
        "FBI IC3 PSA I-101326-PSA describes front companies used to bill for remote work. "
        "A real company the person can document from before the contract is a benign explanation. "
        "Ask for the incorporation month and one earlier invoice."
    )


def _account() -> str:
    return (
        "The writer asks for Payoneer or Wise, refuses payroll or a W-2 in their own name, "
        "or asks that a different person be paid. "
        "The State Department's public hiring caution covers nonstandard pay. "
        "A freelancer in a jurisdiction where Payoneer or Wise is an ordinary business payment, "
        "or a quotation of a public case, is a benign explanation. "
        "PayPal-as-salary and USDT or TRON as salary for a claimed full-time role are scored separately and more strongly. "
        "Ask whether payroll in the writer's own name is acceptable."
    )


def scan_payroll_form(text: str, subject: str) -> list[dict[str, Any]]:
    """Compare the account-holder line with the employee. A match is not a score."""
    if not text.strip():
        return []
    holder = re.search(r"(?i)(?:account holder(?:\s*name)?|예금주)\s*[:：]\s*([^\n(]+)", text)
    employee = re.search(r"(?i)(?:employee|요청자|성명|이름)\s*[:：]\s*([^\n(]+)", text)
    holder_name = holder.group(1).strip(" .") if holder else ""
    employee_name = subject.strip() or (employee.group(1).strip(" .") if employee else "")
    if not holder_name or not employee_name:
        return []
    from amhaeng.detectors.attribution import same_speaker

    if same_speaker(employee_name, holder_name) or employee_name.casefold() in holder_name.casefold():
        return []
    if holder_name.casefold() in employee_name.casefold():
        return []
    evidence = f"Account holder {holder_name}; employee {employee_name}"
    return [_row("payee_identity_mismatch", evidence[:200], _PAYEE_WEIGHT, _IC3, _payee())]


def _watch() -> dict[str, Any]:
    return {
        "category": "payment_victim_statement",
        "evidence": "wage statement",
        "weight": 0,
        "source": _STATE,
        "description": (
            "The text describes unpaid wages or someone else's refusal to pay. "
            "That is a watch item, not a point. The public hiring caution is about a candidate "
            "requesting a nonstandard rail."
        ),
    }
