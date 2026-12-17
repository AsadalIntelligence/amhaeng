"""A southern claim plus northern Korean markers raises a notice, not a score."""

from amhaeng.detectors.defector_possibility import NOTICE_EN, NOTICE_KO
from amhaeng.detectors.html_briefing import generate_briefing
from amhaeng.detectors.indicator_guide import guide_view
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.server import amhaeng_semantic_review

_MARKERS = "로동과 리용과 콤퓨터를 적습니다."
_CLAIM = "저는 한국인입니다."


def test_flag_fires_when_a_korean_claim_meets_markers():
    result = scan_linguistic(f"{_CLAIM} {_MARKERS}")
    flag = result["defector_possibility"]
    assert flag["present"] is True
    assert flag["scored"] is False
    assert flag["weight"] == 0
    assert "한국인" in flag["claim_quote"]
    assert flag["marker_evidence"]
    assert flag["notice_ko"] == NOTICE_KO
    assert flag["notice_en"] == NOTICE_EN
    assert not any(item.get("category") == "defector_possibility" for item in result["matched_indicators"])


def test_markers_without_a_korean_claim_do_not_fire():
    result = scan_linguistic(_MARKERS)
    assert result["defector_possibility"]["present"] is False
    assert result["defector_possibility"]["claim_quote"] == ""
    assert result["defector_possibility"]["marker_evidence"] == []


def test_a_korean_claim_without_markers_does_not_fire():
    result = scan_linguistic(f"{_CLAIM} 서울에서 소프트웨어를 만듭니다.")
    assert result["defector_possibility"]["present"] is False
    assert result["risk_score"] == 0


def test_the_flag_does_not_change_the_score():
    plain = scan_linguistic(_MARKERS)
    flagged = scan_linguistic(f"{_CLAIM} {_MARKERS}")
    assert flagged["defector_possibility"]["present"] is True
    assert plain["defector_possibility"]["present"] is False
    assert flagged["risk_score"] == plain["risk_score"]
    assert flagged["severity"] == plain["severity"]


def test_english_residence_claim_also_fires():
    result = scan_linguistic(f"I live in Seoul. {_MARKERS}")
    assert result["defector_possibility"]["present"] is True
    assert "Seoul" in result["defector_possibility"]["claim_quote"]


def test_briefing_shows_the_notice_in_one_language(tmp_path):
    result = scan_linguistic(f"{_CLAIM} {_MARKERS}")
    korean = tmp_path / "ko.html"
    english = tmp_path / "en.html"
    generate_briefing(str(korean), result=result, language="ko", case_id="DEF-KO")
    generate_briefing(str(english), result=result, language="en", case_id="DEF-EN")
    ko_page = korean.read_text(encoding="utf-8")
    en_page = english.read_text(encoding="utf-8")
    assert NOTICE_KO in ko_page
    assert NOTICE_EN not in ko_page
    assert NOTICE_EN in en_page
    assert NOTICE_KO not in en_page
    assert "defector_possibility" not in ko_page
    assert "https://" not in ko_page


def test_guide_and_prompt_tell_the_host_to_state_it_without_raising_suspicion():
    document = guide_view()
    note = document["defector_possibility"]
    assert note["scored"] is False
    assert note["raises_suspicion"] is False
    assert "must not be used" in note["instruction_en"]
    assert "의심을 높이는 데 쓰지" in note["instruction_ko"]
    prompt = amhaeng_semantic_review()
    assert "must not be used" in prompt
    assert "탈북민 가능성" in prompt
