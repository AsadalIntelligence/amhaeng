"""Linguistic and Unicode engine.

Scores free text for four families of screening leads:

* North Korean Munhwaeo vocabulary and initial-sound-law spellings, with
  everyday South Korean words kept at low weight.
* Chinese full-width punctuation, simplified-character codepoints, and a
  short list of translationese phrases.
* Persian-specific Arabic-script letters versus standard Arabic letters,
  plus zero-width non-joiner frequency.
* Cyrillic homoglyphs inside Latin words, and QWERTY / ЙЦУКЕН layout traces.

Rules live in rules/threat_signatures.json. This module does not decide who
a person is. It returns leads and bilingual verification questions.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from typing import Any

from amhaeng.detectors.china_markers import scan_china
from amhaeng.detectors.claim_language import empty_reference
from amhaeng.detectors.claim_language import evaluate as evaluate_claims
from amhaeng.detectors.korean_markers import scan_korean
from amhaeng.detectors.script_variants import scan_script_variants
from amhaeng.detectors.published_tradecraft import scan_tradecraft
from amhaeng.detectors.report import CONTEXT_CATEGORIES, finalize_report, linguistic_context_enabled
from amhaeng.detectors.text_norm import bound_for_scan, cap_evidence
from amhaeng.detectors.rules_loader import load_rules
from amhaeng.detectors.schema import empty_result

_HANGUL_SYLLABLE = r"가-힣"
_CYRILLIC = r"\u0400-\u04FF\u0500-\u052F"
# Particles and the copula stick to the noun in Korean with no space.
# Longest first so 으로 wins over 로 and 입니다 wins over 이.
_HANGUL_SUFFIXES = (
    "이었습니다",
    "입니다",
    "이라면",
    "이지만",
    "이라는",
    "이었다",
    "에서는",
    "으로는",
    "에게는",
    "한테는",
    "부터는",
    "까지는",
    "에서",
    "으로",
    "에게",
    "한테",
    "부터",
    "까지",
    "처럼",
    "보다",
    "마다",
    "밖에",
    "대로",
    "라고",
    "에는",
    "에도",
    "이고",
    "이나",
    "이면",
    "이니",
    "이다",
    "은",
    "는",
    "이",
    "가",
    "을",
    "를",
    "와",
    "과",
    "도",
    "만",
    "에",
    "의",
    "로",
    "나",
    "께",
    "요",
)
_SUFFIX_ALT = "(?:" + "|".join(re.escape(suffix) for suffix in _HANGUL_SUFFIXES) + ")?"
_TOKEN_RE = re.compile(rf"[A-Za-z{_CYRILLIC}]+")
_LATIN_RE = re.compile(r"[A-Za-z]{4,}")
_CYRILLIC_TOKEN_RE = re.compile(rf"[{_CYRILLIC}]{{4,}}")
_OFFSET_RE = re.compile(
    r"(?i)(?<![A-Za-z])(UTC|GMT)\s*([+-])\s*(\d{1,2})(?:\s*:\s*(\d{2}))?(?!\d)"
)


def scan_linguistic(
    text: str,
    *,
    include_context: bool | None = None,
    places: list[dict[str, Any]] | None = None,
    claimed_location: str = "",
    allow_term_lookup: bool = False,
) -> dict[str, Any]:
    """Score ``text`` and return the standard amhaeng result object.

    ``allow_term_lookup`` defaults to false. When the user sets it, the host
    may look up one suspicious term. This function does not contact a network.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    text = bound_for_scan(text)
    if claimed_location.strip():
        text = text + "\nClaimed location: " + claimed_location.strip()

    rules = load_rules()
    linguistic = rules["engines"]["linguistic_unicode"]
    scoring = rules["scoring"]
    result = empty_result(
        "linguistic_unicode",
        rules_version=rules["meta"]["version"],
    )
    summary = result["timezone_and_metadata_summary"]
    summary["script_summary"] = _summarize_scripts(text)
    summary["metadata_notes"] = list(rules["meta"].get("standing_notes", []))
    result["_victim_source_text"] = text

    if text.strip() == "":
        summary["metadata_notes"].append("Empty input; nothing was scanned.")
        result["recommended_verification_actions"] = _select_actions(
            rules["verification_questions"],
            set(),
            int(scoring["pressure_question_min_category_weight"]),
        )
        result["reference_context"] = None if _hide_context(include_context) else empty_reference()
        return finalize_report(result, hide_context=_hide_context(include_context))

    indicators: list[dict[str, Any]] = []
    indicators.extend(_match_lexicon(text, linguistic))
    indicators.extend(_match_chinese_punctuation(text, linguistic["chinese_punctuation"]))
    indicators.extend(_match_nk_brackets(text, indicators, linguistic))
    indicators.extend(_match_translationese(text, linguistic["chinese_translationese"]))
    indicators.extend(_match_simplified(text, linguistic["chinese_simplified_characters"]))
    indicators.extend(_match_persian_arabic(text, linguistic["persian_arabic"]))
    indicators.extend(_retag_integrity(_match_homoglyphs_and_keyboard(text, linguistic), text))
    tz_indicators, tz_fields = _match_timezones(text, rules["timezones"])
    indicators.extend(tz_indicators)
    summary["timezones_mentioned"] = tz_fields["timezones_mentioned"]
    summary["profiles_matched"] = tz_fields["profiles_matched"]
    summary["contradictions"] = tz_fields["contradictions"]

    korean_obs, _types = scan_korean(text)
    indicators.extend(item for item in korean_obs if item.get("category") != "claim_language_contradiction")
    indicators.extend(scan_china(text))
    indicators.extend(scan_script_variants(text))
    finalized, score = _finalize_score(indicators, scoring)
    claim = evaluate_claims(text, indicators, places=places)
    if claim["indicator"] is not None:
        finalized.append(claim["indicator"])
    elif any(item.get("category") == "claim_language_contradiction" for item in korean_obs):
        finalized.append(next(item for item in korean_obs if item.get("category") == "claim_language_contradiction"))
    where = "submitted_text"
    if places:
        where = str(places[0].get("kind") or where)
    tradecraft = scan_tradecraft(text, where=where)
    finalized.extend(tradecraft)
    result["matched_indicators"] = finalized
    result["reference_context"] = claim["reference_context"]
    result["term_lookup"] = _term_lookup(allow_term_lookup)
    if any(item.get("category") == "domestic_network_stack" for item in tradecraft):
        _note_domestic_network(result["reference_context"])
    result["risk_score"] = score
    result["severity"] = _severity_for(score, scoring["severity_thresholds"])
    strong = _strong_categories(
        [item for item in finalized if item.get("category") not in CONTEXT_CATEGORIES],
        int(scoring["pressure_question_min_category_weight"]),
    )
    result["recommended_verification_actions"] = _select_actions(
        rules["verification_questions"],
        strong,
        int(scoring["pressure_question_min_category_weight"]),
    )
    _append_dynamic_notes(summary["metadata_notes"], finalized)
    return finalize_report(result, hide_context=_hide_context(include_context))


def _term_lookup(enabled: bool) -> dict[str, Any]:
    """Tell the host whether one external term lookup is allowed. No request is made."""
    if enabled:
        return {
            "enabled": True,
            "max_terms": 1,
            "sends_candidate_text": False,
            "instruction_en": (
                "The user allowed one external lookup. Look up a single suspicious term. "
                "Do not send the candidate's text, a name, an email, a handle, or any other personal data. "
                "Bring the result back as a host assessment. The same quote check and caps apply."
            ),
            "instruction_ko": (
                "사용자가 외부 확인 한 번을 허용했습니다. 의심스러운 단어 하나만 찾으세요. "
                "지원자 글, 이름, 이메일, 계정, 그 밖의 개인 정보는 보내지 마세요. "
                "결과는 호스트 판단으로 넣고, 같은 인용 확인과 상한을 적용하세요."
            ),
        }
    return {
        "enabled": False,
        "max_terms": 0,
        "sends_candidate_text": False,
        "instruction_en": (
            "External term lookup is off. Do not search this case. "
            "Turn it on only when the user sets allow_term_lookup, and then look up one term, not the candidate's text."
        ),
        "instruction_ko": (
            "외부 단어 확인은 꺼져 있습니다. 이 사례를 검색하지 마세요. "
            "사용자가 allow_term_lookup을 켠 뒤에만, 단어 하나만 찾으세요."
        ),
    }


def _note_domestic_network(reference: dict[str, Any]) -> None:
    """The OS name is an observation. The pages read do not make it a hiring score."""
    en = (
        "A domestic OS or intranet name was observed. It is not scored by itself. "
        "The pages read do not tie that name to a hiring artifact."
    )
    ko = (
        "붉은별 또는 광명망이라는 이름이 보임. 이것만으로는 점수를 주지 않음. "
        "읽은 페이지는 이 이름을 채용 자료의 흔적으로 뒷받침하지 않음."
    )
    reference["summary_en"] = (str(reference.get("summary_en") or "").rstrip() + " " + en).strip()
    reference["summary_ko"] = (str(reference.get("summary_ko") or "").rstrip() + " " + ko).strip()
    reference["domestic_network_weight"] = 0


def _hide_context(include_context: bool | None) -> bool:
    if include_context is None:
        return not linguistic_context_enabled()
    return not include_context


def _retag_integrity(indicators: list[dict[str, Any]], text: str) -> list[dict[str, Any]]:
    """Homoglyphs and stray zero-width characters are tamper signals.

    Zero-width characters inside Arabic-script prose stay a script observation.
    """
    arabic_script = any(
        0x0600 <= ord(char) <= 0x06FF or 0x0750 <= ord(char) <= 0x077F for char in text
    )
    retagged = []
    for item in indicators:
        if item["category"] == "cyrillic_homoglyph":
            item["category"] = "document_integrity"
            item["description"] = (
                "Script mixing observed inside a Latin word. "
                "This is a document-integrity lead, not an origin claim."
            )
        elif item["category"] == "zwnj_frequency" and not arabic_script:
            item["category"] = "document_integrity"
            item["description"] = (
                "Hidden or zero-width characters were found outside ordinary script use."
            )
        retagged.append(item)
    return retagged


def _summarize_scripts(text: str) -> dict[str, int]:
    hangul = latin = cyrillic = arabic = cjk = fullwidth = zwnj = zwj = 0
    for char in text:
        code = ord(char)
        if 0xAC00 <= code <= 0xD7A3:
            hangul += 1
        elif ("A" <= char <= "Z") or ("a" <= char <= "z"):
            latin += 1
        elif 0x0400 <= code <= 0x052F:
            cyrillic += 1
        elif code == 0x200C:
            zwnj += 1
        elif code == 0x200D:
            zwj += 1
        elif (
            0x0600 <= code <= 0x06FF
            or 0x0750 <= code <= 0x077F
            or 0x08A0 <= code <= 0x08FF
            or 0xFB50 <= code <= 0xFDFF
            or 0xFE70 <= code <= 0xFEFF
        ):
            arabic += 1
        elif 0x4E00 <= code <= 0x9FFF:
            cjk += 1
        elif 0xFF00 <= code <= 0xFFEF or code in {0x3001, 0x3002}:
            fullwidth += 1
    return {
        "hangul_chars": hangul,
        "latin_chars": latin,
        "cyrillic_chars": cyrillic,
        "arabic_script_chars": arabic,
        "cjk_ideograph_chars": cjk,
        "fullwidth_chars": fullwidth,
        "zwnj_count": zwnj,
        "zwj_count": zwj,
    }


def _match_lexicon(text: str, linguistic: dict[str, Any]) -> list[dict[str, Any]]:
    groups = (
        linguistic["nk_vocabulary"],
        linguistic["nk_shared_vocabulary"],
        linguistic["initial_sound_law"],
        linguistic["orthography"],
        linguistic["institutional_lexicon"],
    )
    prefixes = linguistic.get("compound_prefixes", [])
    hits: list[tuple[int, int, dict[str, Any], str]] = []
    for group in groups:
        for entry in group:
            for start, end, evidence in _entry_spans(text, entry, prefixes):
                hits.append((start, end, entry, evidence))

    hits.sort(key=lambda item: (-(item[1] - item[0]), -int(item[2]["weight"]), item[0]))
    occupied: list[tuple[int, int]] = []
    accepted: list[tuple[dict[str, Any], str]] = []
    for start, end, entry, evidence in hits:
        if any(start < used_end and end > used_start for used_start, used_end in occupied):
            continue
        occupied.append((start, end))
        accepted.append((entry, evidence))

    grouped: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for entry, evidence in accepted:
        grouped[entry["id"]].append((entry, evidence))

    indicators: list[dict[str, Any]] = []
    for group in grouped.values():
        entry = group[0][0]
        first = group[0][1]
        if len(group) == 1:
            evidence = first
        else:
            label = entry.get("term") or first
            evidence = f"{label} ×{len(group)}"
        indicators.append(_indicator(entry["category"], evidence, int(entry["weight"]), entry["description"]))
    return indicators


def _entry_spans(
    text: str,
    entry: dict[str, Any],
    prefixes: list[str],
) -> list[tuple[int, int, str]]:
    mode = entry.get("match", "boundary")
    if mode == "context":
        if re.search(entry["context_pattern"], text) is None:
            return []
        return _boundary_spans(text, entry["term"], prefixes=None)
    if mode == "regex":
        found = []
        for match in re.finditer(entry["pattern"], text):
            snippet = match.group(0)
            if len(snippet) > 80:
                snippet = snippet[:77] + " [truncated]"
            found.append((match.start(), match.end(), snippet))
        return found
    if mode == "substring":
        # Same boundary as a whole word. 봉사기관 and 봉사기회 must not hit 봉사기.
        return _boundary_spans(text, entry["term"], prefixes=None)
    if mode == "prefixed_boundary":
        return _boundary_spans(text, entry["term"], prefixes)
    return _boundary_spans(text, entry["term"], prefixes=None)


def _hangul_count(term: str) -> int:
    return len(re.findall(rf"[{_HANGUL_SYLLABLE}]", term))


def _boundary_spans(
    text: str,
    term: str,
    prefixes: list[str] | None,
) -> list[tuple[int, int, str]]:
    prefix_alt = ""
    if prefixes:
        ordered = sorted(prefixes, key=len, reverse=True)
        prefix_alt = "(?:" + "|".join(re.escape(prefix) for prefix in ordered) + ")?"
    strict = re.compile(
        rf"(?<![{_HANGUL_SYLLABLE}]){prefix_alt}{re.escape(term)}{_SUFFIX_ALT}(?![{_HANGUL_SYLLABLE}])"
    )
    found = [(match.start(), match.end(), match.group(0)) for match in strict.finditer(text)]
    if found or _hangul_count(term) < 3:
        return found
    # A PDF that drops spaces glues the term to the previous syllable.
    # A real suffix still has to follow, so 봉사기관 does not hit 봉사기,
    # and a spaced phrase does not hit the unspaced form.
    loose = re.compile(rf"{re.escape(term)}(?P<suf>{_SUFFIX_ALT})")
    accepted: list[tuple[int, int, str]] = []
    for match in loose.finditer(text):
        if text.rfind(" ", match.start(), match.end()) != -1:
            continue
        suffix = match.group("suf") or ""
        nxt = text[match.end() : match.end() + 1]
        if suffix or not nxt or not re.match(rf"[{_HANGUL_SYLLABLE}]", nxt):
            accepted.append((match.start(), match.end(), match.group(0)))
    if accepted or _hangul_count(term) < 4 or " " in term:
        return accepted
    # Distinctive tokens still count when a PDF glues the next word on with no particle.
    bare = re.compile(re.escape(term))
    return [(match.start(), match.end(), match.group(0)) for match in bare.finditer(text)]


def _match_chinese_punctuation(text: str, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    indicators = []
    for entry in entries:
        char = entry["char"]
        count = text.count(char)
        if count == 0:
            continue
        codepoint = f"U+{ord(char):04X}"
        name = unicodedata.name(char, "UNNAMED")
        evidence = f"{char} {codepoint} {name} ×{count}"
        indicators.append(
            _indicator(entry["category"], evidence, int(entry["weight"]), entry["description"])
        )
    fullwidth_latin = [char for char in text if "\uff21" <= char <= "\uff3a" or "\uff41" <= char <= "\uff5a"]
    if fullwidth_latin:
        sample = "".join(dict.fromkeys(fullwidth_latin))[:8]
        indicators.append(
            _indicator(
                "chinese_punctuation",
                f"fullwidth Latin {sample}",
                6,
                "전각 라틴 문자는 중국어 입력기에서 자주 나옵니다. 이것만으로는 점수를 주지 않습니다.",
            )
        )
    return indicators


def _match_nk_brackets(
    text: str,
    indicators_so_far: list[dict[str, Any]],
    linguistic: dict[str, Any],
) -> list[dict[str, Any]]:
    """Score DPRK-style angle and corner brackets.

    「」 and 『』 stay low and never receive the Munhwaeo combo. 《》 〈〉 and
    ≪≫ are stronger, and they gain weight only when Munhwaeo vocabulary is
    already present.
    """
    found: list[dict[str, Any]] = []
    strong = False
    for entry in linguistic["nk_bracket_punctuation"]:
        char = entry["char"]
        count = text.count(char)
        if count == 0:
            continue
        if entry.get("role") == "strong":
            strong = True
        codepoint = f"U+{ord(char):04X}"
        name = unicodedata.name(char, "UNNAMED")
        found.append(
            _indicator(
                entry["category"],
                f"{char} {codepoint} {name} ×{count}",
                int(entry["weight"]),
                entry["description"],
            )
        )
    combo = linguistic["nk_bracket_combo"]
    has_munhwaeo = any(
        item["category"] == combo["requires_category"] for item in indicators_so_far
    )
    if strong and has_munhwaeo:
        found.append(
            _indicator(
                combo["category"],
                combo["evidence"],
                int(combo["weight"]),
                combo["description"],
            )
        )
    return found


def _match_translationese(text: str, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    indicators = []
    for entry in entries:
        spans = _boundary_spans(text, entry["term"], prefixes=None)
        if not spans:
            continue
        evidence = entry["term"] if len(spans) == 1 else f"{entry['term']} ×{len(spans)}"
        indicators.append(
            _indicator(entry["category"], evidence, int(entry["weight"]), entry["description"])
        )
    return indicators


def _match_simplified(text: str, block: dict[str, Any]) -> list[dict[str, Any]]:
    wanted = set(block["characters"])
    found = []
    seen = set()
    for char in text:
        if char in wanted and char not in seen:
            seen.add(char)
            found.append(f"{char} U+{ord(char):04X}")
    if not found:
        return []
    shown = ", ".join(found[:8])
    if len(found) > 8:
        shown += f", +{len(found) - 8}"
    return [
        _indicator(
            block["category"],
            shown,
            int(block["weight"]),
            block["description"],
        )
    ]


def _match_persian_arabic(text: str, block: dict[str, Any]) -> list[dict[str, Any]]:
    persian_by_role: dict[str, list[str]] = defaultdict(list)
    persian_count = 0
    for spec in block["persian_specific"]:
        count = text.count(spec["char"])
        if count:
            persian_count += count
            persian_by_role[spec["weight_role"]].append(
                f"{spec['char']} {spec['codepoint']} {spec['name']} ×{count}"
            )
    persian_digits = sum(text.count(char) for char in block["persian_digits"])
    arabic_yeh = block["arabic_yeh"]
    arabic_kaf = block["arabic_kaf"]
    yeh_count = text.count(arabic_yeh)
    kaf_count = text.count(arabic_kaf)
    arabic_digits = sum(text.count(char) for char in block["arabic_indic_digits"])
    zwnj = text.count("\u200c")
    arabic_letters = _summarize_scripts(text)["arabic_script_chars"]

    indicators = []
    if persian_count or persian_digits:
        weight = 0
        if persian_by_role.get("yeh"):
            weight += int(block["weights"]["farsi_yeh"])
        if persian_by_role.get("keh"):
            weight += int(block["weights"]["keheh"])
        if persian_by_role.get("other"):
            weight += int(block["weights"]["other_persian_letter"])
        if persian_digits:
            weight += int(block["weights"]["persian_digits"])
        parts = [item for role in ("yeh", "keh", "other") for item in persian_by_role.get(role, [])]
        if persian_digits:
            parts.append(f"Persian digits ×{persian_digits}")
        evidence = "; ".join(parts)
        indicators.append(
            _indicator(
                "persian_codepoints",
                evidence,
                weight,
                block["persian_description"],
            )
        )

    arabic_signal = yeh_count or kaf_count or arabic_digits or (arabic_letters >= 12 and persian_count == 0)
    if arabic_signal:
        parts = []
        if yeh_count:
            parts.append(f"ي U+064A ARABIC LETTER YEH ×{yeh_count}")
        if kaf_count:
            parts.append(f"ك U+0643 ARABIC LETTER KAF ×{kaf_count}")
        if arabic_digits:
            parts.append(f"Arabic-Indic digits ×{arabic_digits}")
        if not parts:
            parts.append(f"Arabic-script letters ×{arabic_letters}")
        if persian_count:
            weight = int(block["weights"]["arabic_when_persian_also_present"])
        elif yeh_count or kaf_count:
            weight = int(block["weights"]["arabic_yeh_or_kaf"])
        else:
            weight = int(block["weights"]["arabic_script_only"])
        indicators.append(
            _indicator(
                "arabic_codepoints",
                "; ".join(parts),
                weight,
                block["arabic_description"],
            )
        )

    if zwnj:
        if persian_count:
            weight = int(block["weights"]["zwnj_with_persian"])
            if zwnj >= 3:
                weight += int(block["weights"]["zwnj_extra_when_three_or_more"])
            detail = "Persian-specific letters are present, so ZWNJ is expected Persian orthography and a real signal."
        elif arabic_letters and zwnj >= 2:
            weight = int(block["weights"]["zwnj_with_arabic_only"])
            detail = "ZWNJ is uncommon in standard Arabic. Two or more, without Persian-specific letters, is a weaker lead."
        elif not arabic_letters:
            weight = int(block["weights"]["zwnj_outside_arabic_script"])
            detail = "ZWNJ outside Arabic script is a weak signal. It also appears in formatting accidents."
        else:
            weight = 0
            detail = ""
        if weight:
            ratio = zwnj / max(arabic_letters, 1)
            evidence = f"U+200C ZERO WIDTH NON-JOINER ×{zwnj} (ratio {ratio:.3f} of Arabic-script letters)"
            indicators.append(
                _indicator(
                    "zwnj_frequency",
                    evidence,
                    weight,
                    f"{block['zwnj_description']} {detail}",
                )
            )
    return indicators


def _match_homoglyphs_and_keyboard(text: str, linguistic: dict[str, Any]) -> list[dict[str, Any]]:
    homoglyph_map = {item["cyrillic"]: item["latin"] for item in linguistic["cyrillic_homoglyphs"]["map"]}
    layout = linguistic["russian_keyboard"]
    en_to_ru = layout["qwerty_to_jcuken"]
    ru_to_en = {cyr: lat for lat, cyr in en_to_ru.items()}
    english_words = {word.casefold() for word in layout["english_words"]}
    russian_words = {word.casefold() for word in layout["russian_words"]}

    indicators = []
    homoglyph_tokens: list[str] = []
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) < 4:
            continue
        has_latin = any(("A" <= char <= "Z") or ("a" <= char <= "z") for char in token)
        cyrillic_chars = [char for char in token if _is_cyrillic(char)]
        if not has_latin or not cyrillic_chars:
            continue
        lookalikes = [char for char in cyrillic_chars if char in homoglyph_map or char.casefold() in homoglyph_map]
        if not lookalikes:
            continue
        homoglyph_tokens.append(token)

    for index, token in enumerate(homoglyph_tokens):
        weight = 30 if index == 0 else 8
        details = []
        for position, char in enumerate(token):
            key = char if char in homoglyph_map else char.casefold()
            if key in homoglyph_map and _is_cyrillic(char):
                details.append(
                    f"{char} U+{ord(char):04X} {unicodedata.name(char, 'UNNAMED')} "
                    f"at {position} looks like {homoglyph_map[key]}"
                )
        evidence = cap_evidence(f"{token[:24]} ({'; '.join(details)})")
        indicators.append(
            _indicator(
                "cyrillic_homoglyph",
                evidence,
                weight,
                linguistic["cyrillic_homoglyphs"]["description"],
            )
        )

    for match in _CYRILLIC_TOKEN_RE.finditer(text):
        token = match.group(0)
        if any(("A" <= char <= "Z") or ("a" <= char <= "z") for char in token):
            continue
        folded = token.casefold()
        if all(char in homoglyph_map for char in folded):
            decoded = "".join(homoglyph_map[char] for char in folded)
            if decoded in english_words:
                evidence = f"{token} is a pure Cyrillic lookalike of {decoded}"
                indicators.append(
                    _indicator(
                        "cyrillic_homoglyph",
                        evidence,
                        30,
                        linguistic["cyrillic_homoglyphs"]["description"],
                    )
                )
                continue
        if any(char not in ru_to_en for char in folded):
            continue
        decoded = "".join(ru_to_en[char] for char in folded)
        if decoded in english_words and folded not in russian_words:
            evidence = f"{token} decodes to {decoded} on a ЙЦУКЕН keyboard read as QWERTY"
            indicators.append(
                _indicator(
                    "russian_keyboard_layout",
                    evidence,
                    int(layout["weight"]),
                    layout["cyrillic_to_latin_description"],
                )
            )

    for match in _LATIN_RE.finditer(text):
        token = match.group(0)
        folded = token.casefold()
        if folded in english_words:
            continue
        if any(char not in en_to_ru for char in folded):
            continue
        decoded = "".join(en_to_ru[char] for char in folded)
        if decoded in russian_words:
            evidence = f"{token} decodes to {decoded} on a QWERTY keyboard read as ЙЦУКЕН"
            indicators.append(
                _indicator(
                    "russian_keyboard_layout",
                    evidence,
                    int(layout["weight"]),
                    layout["latin_to_cyrillic_description"],
                )
            )
    return indicators


def _is_cyrillic(char: str) -> bool:
    code = ord(char)
    return 0x0400 <= code <= 0x052F


def _match_timezones(
    text: str,
    timezones: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    mentioned: list[dict[str, Any]] = []
    consumed: list[tuple[int, int]] = []
    for match in _OFFSET_RE.finditer(text):
        sign = 1 if match.group(2) == "+" else -1
        hours = int(match.group(3))
        minutes = int(match.group(4) or 0)
        offset = sign * (hours + minutes / 60)
        profile_ids = [
            profile["id"]
            for profile in timezones["profiles"]
            if offset in profile["offsets_hours"]
        ]
        mentioned.append(
            {
                "raw": match.group(0),
                "normalized_offset_hours": offset,
                "profile_ids": profile_ids,
                "ambiguous": False,
                "note": "",
            }
        )
        consumed.append((match.start(), match.end()))

    abbrev_pattern = "|".join(
        re.escape(item["token"]) for item in timezones["abbreviations"]
    )
    if abbrev_pattern:
        abbrev_re = re.compile(rf"(?i)(?<![A-Za-z])({abbrev_pattern})(?![A-Za-z])")
        by_token = {item["token"].casefold(): item for item in timezones["abbreviations"]}
        for match in abbrev_re.finditer(text):
            if any(match.start() < end and match.end() > start for start, end in consumed):
                continue
            spec = by_token[match.group(1).casefold()]
            offset = spec.get("offset_hours")
            profile_ids = [spec["profile_id"]] if spec.get("profile_id") else []
            mentioned.append(
                {
                    "raw": match.group(0),
                    "normalized_offset_hours": offset,
                    "profile_ids": profile_ids,
                    "ambiguous": bool(spec.get("ambiguous")),
                    "note": spec.get("note", ""),
                }
            )

    collected_ids: list[str] = []
    for item in mentioned:
        for profile_id in item["profile_ids"]:
            if profile_id not in collected_ids:
                collected_ids.append(profile_id)

    claims = []
    for claim in timezones["claimed_locations"]:
        if any(_location_present(text, pattern) for pattern in claim["patterns"]):
            claims.append(claim)

    contradictions = []
    for claim in claims:
        compatible = set(claim["compatible_offsets"])
        for item in mentioned:
            offset = item["normalized_offset_hours"]
            if item["ambiguous"] or offset is None:
                continue
            if offset not in compatible:
                contradictions.append(
                    {
                        "claimed_region": claim["id"],
                        "offset_hours": offset,
                        "raw": item["raw"],
                        "detail": (
                            f"Text claims {claim['id']} but also mentions {item['raw']} "
                            f"({offset})."
                        ),
                    }
                )

    indicators = []
    if contradictions:
        evidence = "; ".join(item["detail"] for item in contradictions[:3])
        indicators.append(
            _indicator(
                "timezone_profile",
                evidence,
                int(timezones["contradiction_weight"]),
                timezones["contradiction_description"],
            )
        )

    return indicators, {
        "timezones_mentioned": mentioned,
        "profiles_matched": collected_ids,
        "contradictions": contradictions,
    }


def _location_present(text: str, pattern: str) -> bool:
    if re.search(r"[A-Za-z]", pattern):
        return (
            re.search(
                rf"(?i)(?<![A-Za-z]){re.escape(pattern)}(?![A-Za-z])",
                text,
            )
            is not None
        )
    return pattern in text


def _finalize_score(
    indicators: list[dict[str, Any]],
    scoring: dict[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    caps = scoring["category_caps"]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    zeros = [item for item in indicators if int(item.get("weight") or 0) <= 0]
    for indicator in indicators:
        if indicator["weight"] > 0:
            grouped[indicator["category"]].append(indicator)
    kept: list[dict[str, Any]] = []
    for category, items in grouped.items():
        cap = int(caps.get(category, 40))
        _scale_weights(items, cap)
        kept.extend(item for item in items if item["weight"] > 0)
    maximum = int(scoring.get("maximum", 100))
    _scale_weights(kept, maximum)
    kept = [item for item in kept if item["weight"] > 0]
    kept.sort(key=lambda item: (-item["weight"], item["category"], item["evidence"]))
    score = sum(item["weight"] for item in kept)
    return kept + zeros, min(maximum, score)


def _scale_weights(items: list[dict[str, Any]], cap: int) -> None:
    raw = sum(item["weight"] for item in items)
    if raw <= cap or raw == 0:
        return
    exacts = [(item, item["weight"] * cap / raw) for item in items]
    for item, exact in exacts:
        item["weight"] = int(exact)
    used = sum(item["weight"] for item in items)
    leftover = cap - used
    remainder_order = sorted(exacts, key=lambda pair: pair[1] - int(pair[1]), reverse=True)
    for item, _exact in remainder_order:
        if leftover <= 0:
            break
        item["weight"] += 1
        leftover -= 1


def _severity_for(score: int, thresholds: dict[str, int]) -> str:
    if score >= int(thresholds["critical"]):
        return "CRITICAL"
    if score >= int(thresholds["high"]):
        return "HIGH"
    if score >= int(thresholds["medium"]):
        return "MEDIUM"
    return "LOW"


def _strong_categories(indicators: list[dict[str, Any]], minimum: int) -> set[str]:
    totals: dict[str, int] = defaultdict(int)
    for indicator in indicators:
        totals[indicator["category"]] += indicator["weight"]
    return {category for category, total in totals.items() if total >= minimum}


def _select_actions(
    questions: list[dict[str, Any]],
    strong: set[str],
    _minimum: int,
) -> list[dict[str, Any]]:
    chosen: list[dict[str, Any]] = []
    if not strong:
        pool = [question for question in questions if question.get("when") == "clean"]
    else:
        pool = []
        for question in questions:
            categories = set(question.get("categories") or [])
            when = question.get("when")
            if when == "fired" and categories & strong:
                pool.append(question)
            elif when == "always_if_fired":
                pool.append(question)
    for question in pool:
        if len(chosen) >= 6:
            break
        overlap = sorted(set(question.get("categories") or []) & strong)
        if overlap:
            triggered = overlap
        elif question.get("when") == "always_if_fired":
            triggered = ["elevated_score"]
        else:
            triggered = ["routine"]
        chosen.append(
            {
                "id": question["id"],
                "ko": question["ko"],
                "en": question["en"],
                "triggered_by": triggered,
            }
        )
    return chosen


def _append_dynamic_notes(notes: list[str], indicators: list[dict[str, Any]]) -> None:
    shared = [item["evidence"] for item in indicators if item["category"] == "nk_shared_vocabulary"]
    if shared:
        shown = ", ".join(shared)
        notes.append(
            "Shared everyday wording stayed at low weight and does not by itself "
            f"support a lead: {shown}."
        )


def _indicator(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence,
        "weight": int(weight),
        "description": description,
    }
