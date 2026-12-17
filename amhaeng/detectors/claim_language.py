"""Language markers score only when they contradict an explicit claim.

Orthography and script counts always remain available as reference context.
They do not, by themselves, add to risk_score and they do not assert origin.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from amhaeng.detectors.korean_markers import examples_are_quoted
from amhaeng.detectors.places import explicit_regions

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

_SK_NATIVE = re.compile(
    r"(서울\s*에서\s*태어|서울\s*출신|서울\s*토박이|서울\s*에서\s*대학|서울\s*에서\s*초|"
    r"모국어\s*는\s*한국어|대한민국\s*에서\s*나|"
    r"born in seoul|educated in seoul|raised in seoul|native korean|south korean education)",
    re.IGNORECASE,
)
_US_NATIVE = re.compile(
    r"(native english|native speaker of english|born in the united states|born in the u\.?s\.?a?\.?|"
    r"영어\s*가\s*모국어|미국\s*태생|us native)",
    re.IGNORECASE,
)
_LOC_SK = re.compile(r"(location\s*:\s*seoul|거주지\s*[:：]\s*서울|based in seoul|i live in seoul)", re.IGNORECASE)
_LOC_US = re.compile(
    r"(location\s*:\s*(united states|u\.s\.a?\.?|usa|austin)|i live in (the united states|austin)|based in austin)",
    re.IGNORECASE,
)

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
        contradiction["evidence"] = (
            str(contradiction["evidence"])
            + " Double angle brackets co-occur and raise this claim check."
        )
    reference["scored"] = contradiction is not None
    return {"reference_context": reference, "indicator": contradiction, "claims": claims}


def _claims(text: str) -> dict[str, bool]:
    regions = explicit_regions(text)
    return {
        "sk_native": "south_korea" in regions or _SK_NATIVE.search(text) is not None or _LOC_SK.search(text) is not None,
        "us_native_english": (
            "united_states" in regions or _US_NATIVE.search(text) is not None or _LOC_US.search(text) is not None
        ),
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


def _repeated(family: dict[str, Any]) -> bool:
    if int(family.get("lexical") or 0) < 1:
        return False
    return int(family["distinct"]) >= MIN_DISTINCT and int(family["occurrences"]) >= MIN_OCCURRENCES


def _contradiction(text: str, claims: dict[str, bool], families: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    fired: list[str] = []
    dprk = families.get("dprk_orthography")
    if claims["sk_native"] and dprk and _repeated(dprk) and not _quoted_family(text, dprk):
        fired.append("dprk_orthography")
    foreign = [name for name, family in families.items() if _repeated(family) and not _quoted_family(text, family)]
    if claims["us_native_english"] and foreign:
        for name in foreign:
            if name not in fired:
                fired.append(name)
    if not fired:
        return None
    evidence = (
        "Explicit claim contradicts repeated orthographic markers: "
        + ", ".join(fired)
        + f". Claim snippet: {text.strip().splitlines()[0][:80]}"
    )
    return {
        "category": "claim_language_contradiction",
        "evidence": evidence,
        "weight": CONTRADICTION_WEIGHT,
        "description": (
            "Repeated script or orthography markers disagree with an explicit claim "
            "about birthplace, education, native language, or location. "
            "This is a claim check, not an origin finding. Weight is moderate and is not stacked per marker."
        ),
    }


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
