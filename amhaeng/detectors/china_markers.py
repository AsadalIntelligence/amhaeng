"""China (PRC) claim checks. Presence alone does not score.

A simplified character, a mainland word, an encoding name, a payment app,
a clock, a network remark, or a city scores only against an explicit claim
that it contradicts. Caps and the quote check still apply.
"""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.text_norm import bound_for_scan

_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_TW_HK = re.compile(
    r"(?i)(taiwanese|taiwan|taipei|hong\s*kong|대만|타이베이|타이페이|홍콩|"
    r"台灣|臺灣|香港|born in taipei|from hong kong)"
)
_PRC = re.compile(
    r"(?i)(mainland china|people's republic|\bprc\b|i live in china|based in china|"
    r"based in (?:beijing|shanghai|shenzhen|guangzhou|chengdu)|"
    r"i live in (?:beijing|shanghai|shenzhen|guangzhou|chengdu)|"
    r"born in (?:beijing|shanghai)|from (?:beijing|shanghai)|"
    r"location\s*:\s*(?:beijing|shanghai|shenzhen|china|중국)|"
    r"중국에\s*(?:살|거주)|베이징에\s*살|상하이(?:에|에서)\s*살)"
)
_OUTSIDE = re.compile(
    r"(?i)(?:i live in|based in|located in|location\s*:|born in|i am from|raised in)\s+"
    r"(austin|texas|the united states|united states|u\.s\.a?\.?|usa|new york|london|seoul|"
    r"berlin|paris|tokyo|taipei|taiwan|hong kong|sydney|toronto|los angeles|chicago|"
    r"서울|런던|도쿄|베를린)"
)
_PAY = re.compile(
    r"(?i)(?:please pay|pay me|prefer to be paid|salary|paycheck|paid in|wages?|"
    r"급여|월급|임금|工资)"
)
_YUAN = re.compile(
    r"(?i)(?:\d{1,12}(?:,\d{3})*(?:\.\d{1,2})?\s*(?:cny|rmb|yuan)|"
    r"(?:cny|rmb|yuan)\s*\d{1,12}(?:,\d{3})*(?:\.\d{1,2})?|"
    r"\d{1,12}(?:,\d{3})*(?:\.\d{1,2})?\s*元|元\s*\d{1,12})"
)
_YUAN_WORD = re.compile(r"(?i)\b(?:cny|rmb|yuan)\b|元")
_YEN_MARK = re.compile(r"[¥￥]\s*\d{1,12}|\d{1,12}(?:,\d{3})*\s*[¥￥]")
_UTC8 = re.compile(r"(?i)utc\s*\+\s*8|gmt\s*\+\s*8|china standard time|北京时间")
_EXISTING_TZ = re.compile(
    r"(?i)(seoul|서울|tokyo|도쿄|moscow|모스크바|tehran|테헤란|\biran\b|러시아|russia|pyongyang)"
)
_GFW = re.compile(
    r"(?i)(great firewall|防火长城|翻墙|\bgfw\b|"
    r"(?:can(?:not|'t)|need a vpn to) (?:open|reach|use) google)"
)
_TALENT = re.compile(
    r"(?i)(thousand talents|千人计划|万人计划|人才引进|talent (?:recruitment|program)|"
    r"yangtze river scholar|长江学者)"
)
_SENSITIVE = re.compile(
    r"(?i)(export[- ]controlled|\bitar\b|\bear99\b|"
    r"(?:send|share) (?:me )?(?:the )?(?:chip|wafer|firmware|schematic|radar) (?:design|source|files)|"
    r"source code for the (?:radar|guidance|seeker))"
)
_INFRA = re.compile(
    r"(?i)(?:my|our)\s+(?:server|bucket|host|repo|oss).{0,48}"
    r"(?:aliyun|myqcloud|huaweicloud|tencent\s*cloud|\.cn\b)|"
    r"(?:aliyun|myqcloud|huaweicloud).{0,32}(?:account|bucket|oss)|"
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,80}\.cn\b"
)
_ORG = re.compile(
    r"(?i)(company|contractor|invoice|employer|\bltd\b|\binc\b|법인|회사|계약|청구|사무실)"
)
_QUOTES = re.compile(r"「[^」]{0,500}」|『[^』]{0,500}』|“[^”]{0,500}”|\"[^\"\n]{0,500}\"")

SCORED_CATEGORIES = frozenset(
    {
        "prc_script_contradiction",
        "prc_encoding_contradiction",
        "prc_payment_rail",
        "prc_timezone_contradiction",
        "prc_network_tell",
        "prc_talent_elicitation",
        "prc_hosted_infra",
        "prc_front_company",
        "yuan_rate_contradiction",
    }
)


def scan_china(text: str) -> list[dict[str, Any]]:
    """Return watch rows and, when a claim contradicts them, scored rows."""
    if not text or not str(text).strip():
        return []
    text = bound_for_scan(text)
    rules = load_engine_rules("china_markers.json")
    tw = _TW_HK.search(text) is not None
    prc = _PRC.search(text) is not None
    outside = _OUTSIDE.search(text) is not None and not prc
    found: list[dict[str, Any]] = []

    simplified = _simplified(text, rules)
    vocab = _vocab(text, rules)
    if simplified or vocab:
        words = re.findall(r"[\u4e00-\u9fff]{2,}", text)
        marks = [char for char in ("，", "。") if char in text]
        evidence = " ".join(marks + [", ".join((words + simplified + vocab)[:6])]).strip()
        if tw and (len(simplified) >= 2 or vocab) and not _all_quoted(text, simplified + vocab):
            found.append(_score("prc_script_contradiction", evidence, 28, _script()))
        else:
            found.append(_watch("prc_claim_watch", f"script: {evidence}"))

    encoding = _encoding(text, rules)
    if encoding:
        if (tw or outside) and not prc:
            found.append(_score("prc_encoding_contradiction", encoding, 16, _encoding_text()))
        else:
            found.append(_watch("prc_claim_watch", f"encoding: {encoding}"))

    yuan = _yuan_span(text)
    if yuan and outside and not prc:
        found.append(_score("yuan_rate_contradiction", yuan, 8, _yuan_text()))

    rail = _rail(text, rules)
    if rail and _PAY.search(text):
        if outside:
            found.append(_score("prc_payment_rail", rail, 18, _payment()))
        else:
            found.append(_watch("prc_claim_watch", f"payment: {rail}"))

    if _UTC8.search(text):
        place_text = _UTC8.sub(" ", text)
        if outside and _EXISTING_TZ.search(text) is None and not _compatible_place(place_text, rules):
            found.append(_score("prc_timezone_contradiction", "UTC+8 against the claimed place", 12, _time()))
        else:
            found.append(_watch("prc_claim_watch", "time: UTC+8"))

    if _GFW.search(text):
        if outside:
            found.append(_score("prc_network_tell", "blocked-network remark against the claimed place", 12, _network()))
        else:
            found.append(_watch("prc_claim_watch", "network: blocked-network remark"))

    if _TALENT.search(text) or _SENSITIVE.search(text):
        if outside:
            found.append(_score("prc_talent_elicitation", "talent or sensitive-tech ask against the claimed place", 16, _talent()))
        else:
            found.append(_watch("prc_claim_watch", "elicitation: talent or sensitive-tech ask"))

    if _INFRA.search(text):
        if outside:
            found.append(_score("prc_hosted_infra", "PRC-hosted mailbox or server against the claimed place", 14, _infra()))
        else:
            found.append(_watch("prc_claim_watch", "infra: PRC-hosted service"))

    front = _front(text, rules)
    if front:
        if front == "live" and outside and not _lives_in_front_city(text, rules):
            found.append(_score("prc_front_company", "contracting party in a Liaoning border city", 22, _front_text()))
        else:
            found.append(_watch("prc_claim_watch", "front: Liaoning border city in a company line"))
    return found


def _simplified(text: str, rules: dict[str, Any]) -> list[str]:
    wanted = set(rules.get("simplified_characters", {}).get("characters") or [])
    seen: list[str] = []
    for char in text:
        if char in wanted and char not in seen:
            seen.append(char)
    return seen


def _vocab(text: str, rules: dict[str, Any]) -> list[str]:
    hits = []
    for row in rules.get("mainland_vocabulary") or []:
        term = str(row.get("term") or "")
        if term and term in text:
            hits.append(term)
    return hits


def _encoding(text: str, rules: dict[str, Any]) -> str:
    for name in rules.get("encodings") or []:
        if re.search(rf"(?i)(?<![A-Za-z0-9]){re.escape(str(name))}(?![A-Za-z0-9])", text):
            return str(name)
    if re.search(r"(?i)charset\s*=\s*gb|encoding\s*[:=]\s*gbk", text):
        return "gbk"
    return ""


def _yuan_span(text: str) -> str:
    match = _YUAN.search(text)
    if match is None and _YEN_MARK.search(text) and _YUAN_WORD.search(text):
        match = _YEN_MARK.search(text)
    if match is None:
        return ""
    start = max(0, match.start() - 24)
    end = min(len(text), match.end() + 24)
    return " ".join(text[start:end].split())[:80]


def _yuan_text() -> str:
    return (
        "A price or a rate is written in yuan, CNY, or RMB, and the text claims a residence outside China. "
        "A yen sign counts only when the same text also says yuan, CNY, RMB, or 元. "
        "The weight stays low. No residence claim means no score. "
        "A marketplace purchase that is not wages, or a residence in China, is a benign explanation. "
        "Ask which currency pays the rent where they live."
    )


def _rail(text: str, rules: dict[str, Any]) -> str:
    folded = text.casefold()
    for name in rules.get("payment_rails") or []:
        if str(name).casefold() in folded:
            return str(name)
    return ""


def _compatible_place(text: str, rules: dict[str, Any]) -> bool:
    places = [str(item).casefold() for item in (rules.get("time") or {}).get("compatible_claims") or []]
    folded = text.casefold()
    return any(place and place in folded for place in places)


def _front(text: str, rules: dict[str, Any]) -> str:
    """Return ``live`` when a city is outside quotes, ``quoted`` when it is only quoted."""
    if _ORG.search(text) is None:
        return ""
    cities = rules.get("front_companies", {}).get("cities") or []
    folded = text.casefold()
    saw_quoted = False
    for city in cities:
        token = str(city)
        if token.casefold() not in folded:
            continue
        if _span_is_quoted(text, token):
            saw_quoted = True
            continue
        return "live"
    return "quoted" if saw_quoted else ""


def _lives_in_front_city(text: str, rules: dict[str, Any]) -> bool:
    cities = rules.get("front_companies", {}).get("cities") or []
    for city in cities:
        if re.search(
            rf"(?i)(?:i live in|based in|located in|사는)\s*{re.escape(str(city))}",
            text,
        ):
            return True
    return False


def _all_quoted(text: str, terms: list[str]) -> bool:
    usable = [term for term in terms if term and term in text]
    if not usable:
        return False
    return all(_span_is_quoted(text, term) for term in usable)


def _span_is_quoted(text: str, term: str) -> bool:
    quotes = [(match.start(), match.end()) for match in _QUOTES.finditer(text)]
    if not quotes or not term:
        return False
    matches = list(re.finditer(re.escape(term), text, flags=re.IGNORECASE))
    if not matches:
        return False
    return all(any(begin <= match.start() < end for begin, end in quotes) for match in matches)


def _score(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": weight,
        "source": _IC3,
        "description": description,
    }


def _watch(category: str, evidence: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": 0,
        "source": _IC3,
        "description": (
            "A China-related trace was observed. It is not scored unless it contradicts an explicit claim "
            "about residence, origin, or native place. It is not an origin finding."
        ),
    }


def _script() -> str:
    return (
        "Simplified characters or a mainland word sit beside an explicit Taiwan or Hong Kong claim. "
        "This is a claim check, not an origin finding. A quotation, a Japanese text, or a file the person "
        "was asked to translate is a benign explanation."
    )


def _encoding_text() -> str:
    return (
        "A GB-family encoding name sits beside a claim that is not a mainland residence. "
        "This is a claim check. A file someone else encoded is a benign explanation."
    )


def _payment() -> str:
    return (
        "The text asks to be paid through WeChat Pay, Alipay, or UnionPay while claiming a residence "
        "outside the mainland. A freelance sale that is not wages, or a quotation, is a benign explanation."
    )


def _time() -> str:
    return (
        "The text names UTC+8 while the claimed place does not use that offset. "
        "UTC+8 is shared by several places. Travel and a clock left on another zone are benign explanations."
    )


def _network() -> str:
    return (
        "The text talks about a blocked network or a VPN needed for ordinary sites, "
        "while the claimed residence is somewhere that network is not the local one. "
        "A privacy VPN and a quotation are benign explanations."
    )


def _talent() -> str:
    return (
        "The text pitches a state talent program or asks for export-controlled technical material "
        "while claiming a residence outside the mainland. A quotation of a public article is a benign explanation."
    )


def _infra() -> str:
    return (
        "The text presents the person's own server, bucket, or mailbox on PRC hosting "
        "while claiming a residence outside the mainland. A vendor the employer already uses is a benign explanation."
    )


def _front_text() -> str:
    return (
        "A company or invoice is tied to a Liaoning border city that public reporting links to remote IT contracting, "
        "while the person claims to live somewhere else. A quotation or a real office the person can document is a benign explanation. "
        "This is not an origin finding, and no sanctions list was read."
    )
