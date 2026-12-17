"""The signature database and the unfinished engines."""

import re

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.resume_ttp_matcher import analyze_resume
from amhaeng.detectors.rules_loader import load_engine_rules, load_rules
from amhaeng.detectors.schema import INDICATOR_KEYS, REQUIRED_RESULT_KEYS


def test_signature_database_covers_all_four_engines():
    rules = load_rules()
    engines = rules["engines"]
    assert set(engines) == {"linguistic_unicode"}
    assert load_engine_rules("resume_ttp.json")["engine"] == "resume_ttp_matcher"
    assert load_engine_rules("supply_chain_ioc.json")["engine"] == "supply_chain_ioc"
    assert load_engine_rules("github_forensics.json")["engine"] == "github_forensics"
    linguistic = engines["linguistic_unicode"]
    terms = {entry["term"] for entry in linguistic["nk_vocabulary"]}
    for term in ("리력서", "봉사기", "자료기지", "콤퓨터", "프로그람", "인터네트", "조작체계"):
        assert term in terms
    assert "봉사" not in terms
    shared = {entry["term"] for entry in linguistic["nk_shared_vocabulary"]}
    assert {"망", "화상회의"} <= shared

    punct = {entry["codepoint"] for entry in linguistic["chinese_punctuation"]}
    assert "U+FF0C" in punct
    assert "U+3002" in punct
    assert "U+3010" in punct
    brackets = {entry["codepoint"] for entry in linguistic["nk_bracket_punctuation"]}
    assert {"U+300A", "U+300B", "U+3008", "U+3009", "U+300C", "U+300D", "U+300E", "U+300F", "U+226A", "U+226B"} <= brackets

    persian_points = {entry["codepoint"] for entry in linguistic["persian_arabic"]["persian_specific"]}
    assert {"U+06CC", "U+06A9", "U+067E", "U+0686", "U+0698", "U+06AF"} <= persian_points

    assert linguistic["cyrillic_homoglyphs"]["map"]
    assert linguistic["russian_keyboard"]["qwerty_to_jcuken"]["q"] == "й"
    offsets = {profile["id"]: profile["offsets_hours"] for profile in rules["timezones"]["profiles"]}
    assert 8 in offsets["utc_plus_8"]
    assert 9 in offsets["utc_plus_9"]
    assert 3.5 in offsets["utc_plus_3_30"]
    assert 3 in offsets["utc_plus_3"]

    for group in (
        linguistic["nk_vocabulary"],
        linguistic["nk_shared_vocabulary"],
        linguistic["initial_sound_law"],
        linguistic["orthography"],
        linguistic["institutional_lexicon"],
    ):
        for entry in group:
            assert entry["id"]
            assert entry["source"]
            assert entry["description"]
            assert isinstance(entry["weight"], int)
            assert entry["weight"] > 0


def test_documented_packages_are_separated_from_illustrative_ones():
    supply = load_engine_rules("supply_chain_ioc.json")
    assert len(supply["popular_npm"]) >= 40
    assert len(supply["popular_pypi"]) >= 40
    for item in supply["known_malicious"]:
        assert item["kind"].startswith("documented")
        assert item["source"]
        assert not item["note"].startswith("ILLUSTRATIVE")
    for item in supply["illustrative_typosquats"]:
        assert item["kind"] == "illustrative_example"
        assert item["note"].startswith("ILLUSTRATIVE")
    for pattern in supply["obfuscation_regexes"] + supply["dead_drop_regexes"]:
        re.compile(pattern["regex"])
        assert pattern["label"].startswith("heuristic")


def test_keyboard_maps_do_not_collide_with_the_word_lists():
    layout = load_rules()["engines"]["linguistic_unicode"]["russian_keyboard"]
    en_to_ru = layout["qwerty_to_jcuken"]
    ru_to_en = {cyr: lat for lat, cyr in en_to_ru.items()}
    english = {word.casefold() for word in layout["english_words"]}
    russian = {word.casefold() for word in layout["russian_words"]}

    for word in english:
        if any(char not in en_to_ru for char in word):
            continue
        assert "".join(en_to_ru[char] for char in word) not in russian

    for word in russian:
        if any(char not in ru_to_en for char in word):
            continue
        assert "".join(ru_to_en[char] for char in word) not in english


def test_initial_sound_cap_bounds_a_long_list():
    text = "로동 로력 력사 리론 리용 리해 련락 련습 녀성 녀자 래일 료해"
    result = scan_linguistic(text)
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []


def test_stub_engines_return_the_standard_schema_and_say_they_are_stubs():
    # github_forensics and supply_chain_ioc are implemented in their own modules.
    calls = (
        (lambda: analyze_resume("candidate.pdf"), "resume_ttp_matcher", "candidate.pdf"),
    )
    for scanner, engine, marker in calls:
        result = scanner()
        for key in REQUIRED_RESULT_KEYS:
            assert key in result
        assert result["engine"] == engine
        assert result["status"] == "not_scanned"
        assert result["risk_score"] is None
        assert result["severity"] == "UNKNOWN"
        assert result["verification_priority"] is None
        assert result["matched_indicators"] == []
        for indicator in result["matched_indicators"]:
            assert set(indicator) == set(INDICATOR_KEYS)
        notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"]).lower()
        assert "not a clearance" in notes
        assert marker.lower() in notes or marker in notes
