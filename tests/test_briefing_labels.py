"""Every scored category has a plain label, and the page hides internal ids."""

import re

from amhaeng.detectors.briefing_labels import known_categories, label_pair
from amhaeng.detectors.html_briefing import generate_briefing
from amhaeng.detectors.report import _SOURCE_BY_CATEGORY
from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.briefing_labels import has_snake_case


def test_every_scoring_category_has_both_labels():
    required = set(_SOURCE_BY_CATEGORY) | set(load_engine_rules("score_inflation.json")["families"])
    missing = sorted(category for category in required if label_pair(category) is None)
    assert missing == []
    for category in required:
        ko, en = label_pair(category) or ("", "")
        assert ko and en
        assert "_" not in ko and "_" not in en
        assert category in known_categories()


def test_rendered_briefing_has_no_snake_case_or_source_urls(tmp_path):
    path = tmp_path / "plain.html"
    result = {
        "risk_score": 28,
        "severity": "MEDIUM",
        "verification_priority": "P2",
        "raw_sum": 28,
        "adjusted_score": 28,
        "caps_applied": [],
        "matched_indicators": [
            {
                "category": "major_coin_salary",
                "evidence": "I prefer to be paid in USDT on TRON",
                "weight": 28,
                "source": "https://www.state.gov/",
                "why_this_matters": "kept in json only",
            }
        ],
        "watch_items": {
            "title_en": "Items of note",
            "title_ko": "눈여겨볼 사항",
            "summary_en": "None observed.",
            "summary_ko": "관찰된 사항 없음.",
            "items": [{"marker": "《》", "summary_en": "A book title.", "summary_ko": "책 제목."}],
        },
        "evidence_coverage": {"sources_supplied": ["resume"], "source_count": 1, "confidence": "low"},
    }
    written = generate_briefing(str(path), result=result, language="en", case_id="LBL")
    page = path.read_text(encoding="utf-8")
    visible = re.sub(r"<[^>]+>", " ", page)
    assert written["language"] == "en"
    assert not has_snake_case(visible)
    assert "https://" not in page
    assert "Asked to be paid salary in crypto" in page
    assert "《》" in page
    ko = tmp_path / "plain-ko.html"
    generate_briefing(str(ko), result=result, language="ko", case_id="LBL")
    ko_page = ko.read_text(encoding="utf-8")
    assert "급여를 코인" in ko_page
    assert "Asked to be paid" not in ko_page
