"""The onboarding guide is readable by a host and forbids crawl evasion."""

import asyncio
from pathlib import Path

from amhaeng.server import mcp

ROOT = Path(__file__).resolve().parents[1]


def test_guides_name_coverage_search_and_the_manual_path():
    en = (ROOT / "docs" / "GETTING_STARTED.md").read_text(encoding="utf-8")
    ko = (ROOT / "docs" / "GETTING_STARTED.ko.md").read_text(encoding="utf-8")
    for text in (en, ko):
        assert "asadalintelligence@gmail.com" in text
        assert "evidence_coverage" in text
        assert "BRAVE_SEARCH_KEY" in text
        assert "TAVILY_API_KEY" in text
        assert "EXA_API_KEY" in text
        assert "OpenCorporates" in text
        assert "Wayback" in text
    assert "forbid scraping" in en
    assert "does not rotate" in en
    assert "스크레이프를 금" in ko
    assert "헤드리스 브라우저를 쓰지 않음" in ko
    assert "higher" in en


def test_prompt_and_resource_expose_the_guide():
    prompts = asyncio.run(mcp.list_prompts())
    resources = asyncio.run(mcp.list_resources())
    assert any(item.name == "amhaeng_getting_started" for item in prompts)
    assert any(str(item.uri) == "amhaeng://getting-started" for item in resources)
