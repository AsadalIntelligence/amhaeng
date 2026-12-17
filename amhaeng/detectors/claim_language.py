"""Language markers score only when they contradict an explicit claim.

Orthography and script counts always remain available as reference context.
They do not, by themselves, add to risk_score and they do not assert origin.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from amhaeng.detectors.korean_markers import examples_are_quoted

MIN_DISTINCT = 2
MIN_OCCURRENCES = 3
CONTRADICTION_WEIGHT = 28

_DPRK_CATEGORIES = frozenset(
    {
        "nk_munhwaeo_vocabulary",
        "nk_initial_sound_law",
        "nk_orthography",
        "nk_bracket_punctuation",
        "nk_institutional_lexicon",
    }
)
_CHINESE_CATEGORIES = frozenset(
    {
        "chinese_punctuation",
        "chinese_translationese",
        "chinese_simplified_characters",
    }
)
_PERSIAN_CATEGORIES = frozenset({"persian_codepoints", "zwnj_frequency"})
_CYRILLIC_CATEGORIES = frozenset({"russian_keyboard_layout"})

# Seventeen metropolitan cities and provinces, plus major cities. A residence is not in this list.
_SK_PLACE_KO = (
    "서울특별시",
    "부산광역시",
    "대구광역시",
    "인천광역시",
    "광주광역시",
    "대전광역시",
    "울산광역시",
    "세종특별자치시",
    "경기도",
    "강원특별자치도",
    "강원도",
    "충청북도",
    "충청남도",
    "전북특별자치도",
    "전라북도",
    "전라남도",
    "경상북도",
    "경상남도",
    "제주특별자치도",
    "대한민국",
    "한국",
    "서울",
    "부산",
    "대구",
    "인천",
    "광주",
    "대전",
    "울산",
    "세종",
    "경기",
    "강원",
    "충북",
    "충남",
    "전북",
    "전남",
    "경북",
    "경남",
    "제주",
    "수원",
    "성남",
    "고양",
    "용인",
    "부천",
    "안산",
    "안양",
    "청주",
    "천안",
    "전주",
    "창원",
    "포항",
    "진주",
    "원주",
    "춘천",
    "강릉",
    "목포",
    "군산",
    "익산",
    "여수",
    "순천",
    "구미",
    "경주",
    "안동",
    "김해",
    "거제",
    "서귀포",
    "판교",
    "분당",
    "일산",
    "송도",
    "해운대",
)
_SK_PLACE_EN = (
    "south korea",
    "republic of korea",
    "seoul",
    "busan",
    "pusan",
    "daegu",
    "taegu",
    "incheon",
    "inchon",
    "gwangju",
    "kwangju",
    "daejeon",
    "taejon",
    "ulsan",
    "sejong",
    "gyeonggi",
    "kyonggi",
    "gangwon",
    "kangwon",
    "chungcheongbuk",
    "chungcheongnam",
    "chungbuk",
    "chungnam",
    "jeollabuk",
    "jeollanam",
    "jeonbuk",
    "jeonnam",
    "gyeongsangbuk",
    "gyeongsangnam",
    "gyeongbuk",
    "gyeongnam",
    "jeju",
    "cheju",
    "suwon",
    "seongnam",
    "goyang",
    "yongin",
    "bucheon",
    "ansan",
    "anyang",
    "cheongju",
    "cheonan",
    "jeonju",
    "chonju",
    "changwon",
    "pohang",
    "jinju",
    "wonju",
    "chuncheon",
    "gangneung",
    "mokpo",
    "gunsan",
    "iksan",
    "yeosu",
    "suncheon",
    "gumi",
    "gyeongju",
    "andong",
    "gimhae",
    "geoje",
    "seogwipo",
    "pangyo",
    "bundang",
    "ilsan",
    "songdo",
)
_SK_NATIVE = re.compile(
    r"(모국어\s*는\s*한국어|대한민국\s*에서\s*나|native korean|south korean education)",
    re.IGNORECASE,
)
_EN_ORIGIN = re.compile(
    r"(?i)\b(?:born(?:\s+and\s+raised)?|raised|native(?:\s+of)?|originally\s+from)\s+(?:in\s+)?"
    r"([A-Za-z][A-Za-z' .-]{1,40}?)(?=\s*(?:,|\.|$|\band\b|\bwhere\b))"
)
_KO_ORIGIN = re.compile(
    r"([가-힣]{2,12}(?:특별시|광역시|특별자치시|특별자치도|도)?)\s*에서\s*(?:태어|나고\s*자|자랐|자라)"
    r"|([가-힣]{2,8})\s*(?:출생|출신|토박이)"
)
_US_NATIVE = re.compile(
    r"(native english|native speaker of english|born in the united states|born in the u\.?s\.?a?\.?|"
    r"영어\s*가\s*모국어|미국\s*태생|us native|english is my only language|i only speak english)",
    re.IGNORECASE,
)
_BIRTH = re.compile(
    r"(?i)태어|출생|born in|raised in|native (?:speaker|language)|모국어|educated in|에서\s*대학"
)
_DEFECTOR = re.compile(r"북한이탈|탈북|하나원|새터민|(?i:\bdefector\b|from pyongyang|평양\s*출신|북한\s*출신)")
_JOSEONJOK = re.compile(r"조선족|재중동포|연변\s*출신|중국\s*동포|(?i:joseonjok|chaoxianzu|korean-chinese)")
_NO_KOREAN = re.compile(r"(?i)do not speak korean|don't speak korean|cannot speak korean|can't speak korean|no korean")
_NO_CHINESE = re.compile(
    r"(?i)do not (?:read|speak) chinese|don't (?:read|speak) chinese|cannot read chinese|can't read chinese"
)
_EN_ONLY = re.compile(r"(?i)english is my only language|only language is english|i only speak english")

_BENIGN_KO = ["탈북민", "재중동포", "연변 자료 인용", "북한 연구자", "copied text"]
_BENIGN_EN = [
    "a resettled person",
    "a Korean-Chinese (Joseonjok) writer",
    "a quotation from Yanbian material",
    "a researcher quoting northern sources",
    "copied text",
]


def empty_reference() -> dict[str, Any]:
    return {
        "title_en": "Reference context",
        "title_ko": "참고 맥락",
        "non_determinative": True,
        "summary_en": "No repeated orthographic markers were observed.",
        "summary_ko": "반복된 철자·문자 표지가 관찰되지 않음.",
        "benign_explanations_ko": list(_BENIGN_KO),
        "benign_explanations_en": list(_BENIGN_EN),
        "places": [],
        "families": [],
        "markers": [],
        "scored": False,
    }


def evaluate(text: str, indicators: list[dict[str, Any]], places: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return a reference block and, if warranted, one moderate contradiction indicator."""
    families = _families(indicators)
    reference = _reference(families, places or [{"kind": "submitted_text", "count": 1}])
    claims = _claims(text)
    contradiction = _contradiction(text, claims, families)
    if contradiction is not None and ("《" in text or "》" in text):
        contradiction["weight"] = int(contradiction["weight"]) + _double_angle_amplifier()
        contradiction["evidence"] = "《 " + str(contradiction["evidence"])
    reference["scored"] = contradiction is not None
    return {"reference_context": reference, "indicator": contradiction, "claims": claims}


def explicit_south_korean_origin(text: str) -> bool:
    """Born, raised, or native of a South Korean place. A street address is not this."""
    if _SK_NATIVE.search(text or ""):
        return True
    for match in _EN_ORIGIN.finditer(text or ""):
        if _is_sk_place(match.group(1)):
            return True
    for match in _KO_ORIGIN.finditer(text or ""):
        place = next(group for group in match.groups() if group)
        if _is_sk_place(place):
            return True
    return False


def _norm_place(value: str) -> str:
    token = " ".join(str(value or "").casefold().split())
    token = re.sub(r"(특별자치시|특별자치도|특별시|광역시|도|시)$", "", token).strip()
    return re.sub(r"[\s-]*do$", "", token).strip()


def _is_sk_place(value: str) -> bool:
    token = _norm_place(value)
    if len(token) < 2:
        return False
    known = {_norm_place(place) for place in (*_SK_PLACE_EN, *_SK_PLACE_KO)}
    return token in known


def _claims(text: str) -> dict[str, bool]:
    """Birth, education, or native-language statements. A residence line is not a claim."""
    return {
        "sk_native": explicit_south_korean_origin(text),
        "us_native_english": _US_NATIVE.search(text) is not None or _EN_ONLY.search(text) is not None,
        "explicit_birth": _BIRTH.search(text) is not None,
        "defector_disclosure": _DEFECTOR.search(text) is not None,
        "joseonjok_disclosure": _JOSEONJOK.search(text) is not None,
        "no_korean": _NO_KOREAN.search(text) is not None,
        "no_chinese": _NO_CHINESE.search(text) is not None,
        "english_only": _EN_ONLY.search(text) is not None,
    }


def _families(indicators: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {
        "dprk_orthography": [],
        "simplified_chinese": [],
        "persian_script": [],
        "cyrillic_script": [],
    }
    for item in indicators:
        category = str(item.get("category") or "")
        if category in _DPRK_CATEGORIES:
            grouped["dprk_orthography"].append(item)
        elif category in _CHINESE_CATEGORIES:
            grouped["simplified_chinese"].append(item)
        elif category in _PERSIAN_CATEGORIES:
            grouped["persian_script"].append(item)
        elif category in _CYRILLIC_CATEGORIES:
            grouped["cyrillic_script"].append(item)
    out: dict[str, dict[str, Any]] = {}
    for name, items in grouped.items():
        if not items:
            continue
        distinct = []
        occurrences = 0
        for item in items:
            evidence = str(item.get("evidence") or "")
            distinct.append(evidence.split(" ×")[0][:80])
            match = re.search(r"×(\d+)", evidence)
            occurrences += int(match.group(1)) if match else 1
        out[name] = {
            "distinct": len({item for item in distinct if item}),
            "occurrences": occurrences,
            "examples": distinct[:6],
            "lexical": sum(1 for item in items if str(item.get("category") or "") != "nk_bracket_punctuation"),
        }
    return out


def _repeated(family: dict[str, Any], *, explicit_birth: bool = False) -> bool:
    if int(family.get("lexical") or 0) < 1:
        return False
    distinct = int(family["distinct"])
    occurrences = int(family["occurrences"])
    if distinct >= MIN_DISTINCT and occurrences >= MIN_OCCURRENCES:
        return True
    # An explicit birth claim makes two markers enough. The weight stays moderate.
    return bool(explicit_birth and distinct >= 2 and occurrences >= 2)


def _contradiction(text: str, claims: dict[str, bool], families: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if claims.get("defector_disclosure") or claims.get("joseonjok_disclosure"):
        return None
    fired: list[tuple[str, dict[str, Any]]] = []
    birth = bool(claims.get("explicit_birth"))
    dprk = families.get("dprk_orthography")
    if claims["sk_native"] and dprk and _repeated(dprk, explicit_birth=birth) and not _quoted_family(text, dprk):
        fired.append(("dprk_orthography", dprk))
    if claims["us_native_english"] or claims.get("english_only"):
        for name, family in families.items():
            if name == "dprk_orthography" and any(item[0] == name for item in fired):
                continue
            if _repeated(family, explicit_birth=birth) and not _quoted_family(text, family):
                fired.append((name, family))
    script_hit = _script_denial(text, claims, families)
    if script_hit is not None:
        fired.append(script_hit)
    if not fired:
        return None
    words = []
    for _name, family in fired:
        for example in family.get("examples") or []:
            token = str(example).split("×")[0].strip()
            if token and token not in words:
                words.append(token)
    claim_quote = _claim_snippet(text)
    shown = ", ".join(words[:6]) or "script"
    evidence = f"{shown}. Claim: {claim_quote}"[:220]
    return {
        "category": "claim_language_contradiction",
        "evidence": evidence,
        "weight": CONTRADICTION_WEIGHT,
        "description": (
            "Repeated script or orthography markers disagree with an explicit claim "
            "about birthplace, education, or native language. A street address is not that claim. "
            "This is a claim check, not an origin finding. Weight is moderate and is not stacked per marker."
        ),
    }


def _script_denial(
    text: str,
    claims: dict[str, bool],
    families: dict[str, dict[str, Any]],
) -> tuple[str, dict[str, Any]] | None:
    """One contradicting script is enough when the person denied that language."""
    if claims.get("no_korean") and re.search(r"[가-힣]", text):
        sample = "".join(re.findall(r"[가-힣]{2,}", text)[:2])
        return ("hangul_script", {"examples": [sample or "한글"], "distinct": 1, "occurrences": 1, "lexical": 1})
    if claims.get("no_chinese") or claims.get("english_only"):
        family = families.get("simplified_chinese")
        if family and int(family.get("occurrences") or 0) >= 1 and not _quoted_family(text, family):
            return ("simplified_chinese", family)
    if claims.get("english_only"):
        for name in ("persian_script", "cyrillic_script", "dprk_orthography"):
            family = families.get(name)
            if family and int(family.get("occurrences") or 0) >= 1 and not _quoted_family(text, family):
                return (name, family)
        if re.search(r"[\u0600-\u06ff]", text):
            sample = "".join(re.findall(r"[\u0600-\u06ff]{2,}", text)[:1])
            return ("persian_script", {"examples": [sample or "فارسی"], "distinct": 1, "occurrences": 1, "lexical": 1})
    return None


def _claim_snippet(text: str) -> str:
    for pattern in (_SK_NATIVE, _US_NATIVE, _NO_KOREAN, _NO_CHINESE, _EN_ONLY, _BIRTH):
        match = pattern.search(text)
        if match is None:
            continue
        start = text.rfind("\n", 0, match.start()) + 1
        end = text.find("\n", match.end())
        if end < 0:
            end = min(len(text), match.end() + 80)
        return " ".join(text[start:end].split())[:120]
    return " ".join(text.split())[:80]


def _reference(families: dict[str, dict[str, Any]], places: list[dict[str, Any]]) -> dict[str, Any]:
    block = empty_reference()
    block["families"] = [
        {"name": name, "distinct": info["distinct"], "occurrences": info["occurrences"], "examples": info["examples"]}
        for name, info in families.items()
    ]
    counts = Counter(str(place.get("kind") or "text") for place in places)
    block["places"] = [{"kind": kind, "count": count} for kind, count in sorted(counts.items())]
    block["markers"] = _marker_rows(families, places)
    if not families:
        return block
    place_ko = ", ".join(f"{_place_ko(item['kind'])} {item['count']}건" for item in block["places"])
    place_en = ", ".join(f"{item['count']} {item['kind'].replace('_', ' ')}" for item in block["places"])
    bits_ko = []
    bits_en = []
    if "dprk_orthography" in families:
        info = families["dprk_orthography"]
        if int(info["distinct"]) >= 2 and int(info["occurrences"]) >= 3:
            bits_ko.append(
                f"문화어 목록의 서로 다른 표지 {info['distinct']}개, 출현 {info['occurrences']}회가 관찰됨 ({place_ko}). "
                "출신 판정이 아님. 정상 해명: 탈북민, 재중동포, 연변 자료 인용, 북한 연구자, copied text. "
                "검증: 해당 구절을 다시 입력하고 인용인지 확인함."
            )
            bits_en.append(
                f"Observed {info['distinct']} distinct inventory markers, {info['occurrences']} times ({place_en}). "
                "Not an origin finding. Benign explanations include resettlement, a Joseonjok writer, a Yanbian quotation, research, and copied text. "
                "Verify by retyping the span and saying whether it is a quotation."
            )
        else:
            bits_ko.append(
                f"표지 후보 {info['distinct']}개, 출현 {info['occurrences']}회가 관찰됨 ({place_ko}). "
                "단독·부분 일치는 문화어 사용으로 단정하지 않음. 정상 해명: 탈북민, 재중동포, 연변 자료 인용, 북한 연구자, copied text."
            )
            bits_en.append(
                f"Observed {info['distinct']} candidate marker(s), {info['occurrences']} time(s) ({place_en}). "
                "A single or partial hit is not treated as confirmed orthography use. "
                "Benign explanations include resettlement, a Joseonjok writer, a Yanbian quotation, research, and copied text."
            )
    if "simplified_chinese" in families:
        bits_ko.append(f"간체·전각 문장부호가 확인됨 ({place_ko})")
        bits_en.append(f"Simplified-Chinese or full-width punctuation observed ({place_en}). Non-determinative.")
    if "persian_script" in families:
        bits_ko.append(f"페르시아 문자 계열 코드포인트가 확인됨 ({place_ko})")
        bits_en.append(f"Persian-script code points observed ({place_en}). Non-determinative.")
    if "cyrillic_script" in families:
        bits_ko.append(f"키릴 자판·문자 흔적이 확인됨 ({place_ko})")
        bits_en.append(f"Cyrillic script or keyboard-layout traces observed ({place_en}). Non-determinative.")
    block["summary_ko"] = " ".join(bits_ko)
    block["summary_en"] = " ".join(bits_en)
    return block


def _quoted_family(text: str, family: dict[str, Any]) -> bool:
    return examples_are_quoted(text, list(family.get("examples") or []))


def _double_angle_amplifier() -> int:
    try:
        from amhaeng.detectors.rules_loader import load_rules

        block = load_rules()["engines"]["linguistic_unicode"].get("double_angle_amplifier") or {}
        return int(block.get("weight") or 0)
    except (KeyError, TypeError, ValueError):
        return 0


def _marker_rows(families: dict[str, dict[str, Any]], places: list[dict[str, Any]]) -> list[dict[str, Any]]:
    locations = [str(place.get("kind") or "submitted_text") for place in places] or ["submitted_text"]
    rows: list[dict[str, Any]] = []
    for name, info in families.items():
        for example in info.get("examples") or []:
            marker, count = _split_marker(str(example))
            if not marker:
                continue
            rows.append(
                {
                    "marker": marker,
                    "family": name,
                    "count": count,
                    "locations": locations,
                    "source": "rules/threat_signatures.json",
                    "source_note_en": "Orthography inventory. A non-scoring observation, not an origin finding.",
                    "source_note_ko": "철자 목록의 관찰임. 출신 판정이 아님.",
                    "non_determinative": True,
                    "benign_explanations_en": list(_BENIGN_EN),
                    "benign_explanations_ko": list(_BENIGN_KO),
                }
            )
    return rows


def _split_marker(example: str) -> tuple[str, int]:
    match = re.search(r"×(\d+)\s*$", example)
    if match:
        return example[: match.start()].strip(), int(match.group(1))
    return example.strip(), 1


def _place_ko(kind: str) -> str:
    return {
        "code_comment": "코드 주석",
        "readme": "README",
        "docstring": "독스트링",
        "string_literal": "문자열",
        "commit_message": "커밋 메시지",
        "resume": "이력서",
        "submitted_text": "제출 텍스트",
        "issue_or_pr": "이슈·PR",
    }.get(kind, kind)
