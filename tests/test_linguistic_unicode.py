"""Behavioral tests for the linguistic and Unicode engine."""

import asyncio

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.server import amhaeng_scan_linguistic, mcp
from tests.samples import (
    ARABIC_TEXT,
    CLEAN_ENGLISH,
    ENGLISH_WITH_CYRILLIC_HOMOGLYPHS,
    FARSI_YEH,
    KEHEH,
    NK_WITH_CHINESE_PUNCTUATION,
    PERSIAN_TEXT,
    SK_SELF_INTRO,
    ZWNJ,
)


def test_south_korean_self_intro_stays_low():
    result = scan_linguistic(SK_SELF_INTRO)

    assert result["engine"] == "linguistic_unicode"
    assert result["status"] == "ok"
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    guard = result["protected_attribute_guard"]
    assert guard["nationality_inferred"] is False
    assert guard["linguistic_context_weighted"] is False
    assert guard["linguistic_context_shown"] is True
    assert result["matched_indicators"] == []
    shared = [item for item in result["linguistic_context"] if "화상회의" in item["evidence"]]
    assert shared and shared[0]["weight"] == 0
    evidences = " ".join(item["evidence"] for item in result["matched_indicators"])
    assert "리력서" not in evidences
    assert "봉사기" not in evidences
    assert "자료기지" not in evidences
    joined_questions = " ".join(item["ko"] + item["en"] for item in result["recommended_verification_actions"])
    assert "리력서" not in joined_questions
    for action in result["recommended_verification_actions"]:
        assert _has_hangul(action["ko"])
        assert _has_ascii_word(action["en"])


def test_shared_words_alone_stay_low_and_need_real_context():
    meeting = scan_linguistic("내일 화상회의가 있습니다.")
    bare_network = scan_linguistic("망")
    compound_network = scan_linguistic("안전망과 연락망을 설계했습니다.")

    assert meeting["severity"] == "LOW"
    assert meeting["risk_score"] <= 3
    assert bare_network["severity"] == "LOW"
    assert bare_network["risk_score"] <= 4
    assert compound_network["risk_score"] == 0
    assert compound_network["matched_indicators"] == []


def test_particles_keep_real_hits_and_ignore_glued_southern_words():
    meeting = scan_linguistic("팀과 화상회의로 협업했습니다.")
    assert meeting["severity"] == "LOW"
    assert meeting["risk_score"] == 0

    northern = scan_linguistic("국제련합에 참가했습니다.")
    assert northern["severity"] == "LOW"
    assert northern["risk_score"] == 0
    assert northern["matched_indicators"] == []


def test_initial_sound_law_ignores_southern_and_loanwords():
    samples = [
        "관리용 도구를 만들었습니다.",
        "폭력사건을 처리하는 시스템을 운영했습니다.",
        "리액트와 리눅스, 라이브러리, 리모컨을 다룹니다.",
        "2024년도 노동과 역사와 이용, 이해, 연락이 핵심입니다.",
    ]
    for text in samples:
        result = scan_linguistic(text)
        categories = {item["category"] for item in result["matched_indicators"]}
        assert "nk_initial_sound_law" not in categories, text
        assert result["severity"] == "LOW"


def test_nk_vocabulary_plus_chinese_punctuation_is_high_or_critical():
    internal = scan_linguistic(NK_WITH_CHINESE_PUNCTUATION)
    result = amhaeng_scan_linguistic(NK_WITH_CHINESE_PUNCTUATION)

    assert internal["severity"] == "LOW"
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    assert result["verification_priority"] == "P3"
    assert result["protected_attribute_guard"]["linguistic_context_shown"] is True
    blob = " ".join(item["evidence"] for item in result["linguistic_context"])
    assert "리력서" in blob
    assert "봉사기" in blob
    assert "자료기지" in blob
    assert all("weight" not in item for item in result["linguistic_context"])
    assert all(item["weight"] == 0 for item in internal["linguistic_context"])
    assert result["untrusted_note"]
    assert result["recommended_verification_actions"]
    assert all("text" in action for action in result["recommended_verification_actions"])


def test_persian_yeh_keh_and_zwnj_are_high_and_distinct_from_arabic():
    assert FARSI_YEH in PERSIAN_TEXT
    assert KEHEH in PERSIAN_TEXT
    assert ZWNJ in PERSIAN_TEXT
    assert "\u064a" not in PERSIAN_TEXT
    assert "\u0643" not in PERSIAN_TEXT

    result = scan_linguistic(PERSIAN_TEXT)
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    blob = " ".join(item["evidence"] for item in result["linguistic_context"])
    assert "U+06CC" in blob
    assert "U+06A9" in blob
    assert "U+200C" in blob
    assert all(item["weight"] == 0 for item in result["linguistic_context"])

    arabic = scan_linguistic(ARABIC_TEXT)
    assert arabic["severity"] == "LOW"
    assert arabic["risk_score"] == 0
    assert arabic["matched_indicators"] == []
    assert any(item["category"] == "arabic_codepoints" for item in arabic["linguistic_context"])


def test_cyrillic_homoglyphs_inside_english_words_are_flagged():
    poisoned = scan_linguistic(ENGLISH_WITH_CYRILLIC_HOMOGLYPHS)
    clean = scan_linguistic(CLEAN_ENGLISH)

    homoglyphs = [item for item in poisoned["matched_indicators"] if item["category"] == "document_integrity"]
    assert homoglyphs
    assert poisoned["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
    assert any("U+0435" in item["evidence"] for item in homoglyphs)
    assert clean["severity"] == "LOW"
    assert not any(
        item["category"] in {"cyrillic_homoglyph", "russian_keyboard_layout"}
        for item in clean["matched_indicators"]
    )


def test_dprk_brackets_are_moderate_alone_and_stronger_with_munhwaeo():
    corner_quote = scan_linguistic("회의록에 「확인」이라고만 적혀 있었습니다.")
    double_angle = scan_linguistic("오늘 읽은 글은 《경력》입니다.")
    guillemet = scan_linguistic("제목은 ≪경력≫입니다.")
    with_vocab = scan_linguistic("리력서를 첨부합니다. 《경력》 란을 보십시오.")
    corner_with_vocab = scan_linguistic("리력서에 「확인」이라고 적었습니다.")

    for sample in (corner_quote, double_angle, guillemet, with_vocab, corner_with_vocab):
        assert sample["severity"] == "LOW"
        assert sample["risk_score"] == 0
        assert sample["matched_indicators"] == []
        assert sample["verification_priority"] == "P3"


def test_linguistic_context_defaults_on_and_can_be_hidden(monkeypatch):
    shown = scan_linguistic(NK_WITH_CHINESE_PUNCTUATION)
    assert shown["protected_attribute_guard"]["linguistic_context_shown"] is True
    assert shown["linguistic_context"]
    assert shown["risk_score"] == 0
    monkeypatch.setenv("AMHAENG_LINGUISTIC_CONTEXT", "0")
    hidden = scan_linguistic(NK_WITH_CHINESE_PUNCTUATION)
    assert hidden["linguistic_context"] == []
    assert hidden["context_observations"] == []
    assert hidden["protected_attribute_guard"]["linguistic_context_shown"] is False
    assert hidden["risk_score"] == 0
    assert hidden["severity"] == "LOW"


def test_fastmcp_registers_the_linguistic_tool():
    tools = asyncio.run(mcp.list_tools())
    assert "amhaeng_scan_linguistic" in {tool.name for tool in tools}


def _has_hangul(text: str) -> bool:
    return any("\uac00" <= char <= "\ud7a3" for char in text)


def _has_ascii_word(text: str) -> bool:
    return any(char.isascii() and char.isalpha() for char in text)
