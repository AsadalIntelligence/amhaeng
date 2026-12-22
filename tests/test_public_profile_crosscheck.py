"""Offline fixtures for the public job-channel cross-check."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.public_profile_crosscheck import (
    cross_check_profiles_json,
    cross_check_public_profiles,
)
from amhaeng.detectors.search_providers import SearchHit, clear_search_cache
from amhaeng.server import amhaeng_cross_check_public_profiles

_FIXTURES = Path(__file__).parent / "fixtures" / "public_profiles"


def _load(name: str) -> list[dict]:
    return json.loads((_FIXTURES / name).read_text(encoding="utf-8"))


def test_two_freelance_profiles_with_the_same_name_stay_at_zero():
    result = cross_check_public_profiles(_load("consistent.json"))
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    assert result["matched_indicators"] == []
    assert result["protected_attribute_guard"]["nationality_inferred"] is False
    assert result["timezone_and_metadata_summary"]["profile_crosscheck"]["github_api_calls"] == 0
    assert "upwork.com" in result["timezone_and_metadata_summary"]["profile_crosscheck"]["not_fetched"]


def test_same_email_on_four_channels_is_exposure_not_origin():
    result = cross_check_public_profiles(_load("exposure.json"))
    hits = [item for item in result["matched_indicators"] if item["category"] == "channel_exposure"]
    assert hits
    assert hits[0]["weight"] == 26
    assert "ic3.gov" in hits[0]["source"]
    assert "several ordinary freelance profiles" in hits[0]["benign_explanations"]
    assert result["protected_attribute_guard"]["nationality_inferred"] is False


def test_different_names_on_one_email_mismatch_and_transliteration_does_not():
    mismatch = cross_check_public_profiles(_load("name_mismatch.json"))
    hits = [item for item in mismatch["matched_indicators"] if item["category"] == "cross_profile_name_mismatch"]
    assert hits
    assert "Alex Kim" in hits[0]["evidence"]
    assert "Jordan Park" in hits[0]["evidence"]
    assert "s***@" in hits[0]["evidence"]
    assert "38north.org" in hits[0]["source"]
    assert "a legal name change" in hits[0]["benign_explanations"]

    same = cross_check_public_profiles(_load("transliteration.json"))
    assert same["risk_score"] == 0
    hangul = cross_check_public_profiles(
        [
            {"channel": "github", "handle": "minji-kim", "display_name": "김민지", "email": "mk@example.com"},
            {"channel": "linkedin", "handle": "minji-kim", "display_name": "Minji Kim", "email": "mk@example.com"},
        ]
    )
    assert hangul["risk_score"] == 0


def test_language_mismatch_uses_the_claim_gate():
    claimed = cross_check_public_profiles(
        _load("language_claim.json"),
        claimed_location="United States",
        claimed_native_language="English",
    )
    assert any(item["category"] == "claim_language_contradiction" for item in claimed["matched_indicators"])
    assert claimed["protected_attribute_guard"]["linguistic_context_weighted"] is False
    assert claimed["protected_attribute_guard"]["nationality_inferred"] is False

    plain = cross_check_public_profiles(_load("language_no_claim.json"))
    assert plain["risk_score"] == 0
    assert "문화어" in plain["reference_context"]["summary_ko"]
    marker = plain["reference_context"]["markers"][0]
    assert marker["marker"]
    assert marker["count"] >= 1
    assert marker["locations"]
    assert marker["source"] == "rules/threat_signatures.json"
    assert "탈북민" in marker["benign_explanations_ko"]
    assert marker["non_determinative"] is True


def test_overlapping_full_time_employers_across_profiles():
    result = cross_check_public_profiles(_load("employment_overlap.json"))
    hits = [item for item in result["matched_indicators"] if item["category"] == "cross_profile_employment"]
    assert hits
    assert hits[0]["weight"] == 28
    assert "cloud.google.com" in hits[0]["source"]
    assert "a date the person can correct" in hits[0]["benign_explanations"]


def test_three_profiles_created_inside_fourteen_days_are_a_burst():
    result = cross_check_public_profiles(_load("burst.json"))
    hits = [item for item in result["matched_indicators"] if item["category"] == "channel_exposure"]
    assert hits
    assert hits[0]["weight"] == 18
    assert "14 days" in hits[0]["evidence"]


def test_fetch_github_is_one_official_user_lookup_and_offline_sends_nothing():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        assert request.url.host == "api.github.com"
        assert request.url.path == "/users/casey-example"
        return httpx.Response(
            200,
            json={
                "login": "casey-example",
                "name": "Other Person",
                "created_at": "2024-02-02T00:00:00Z",
                "bio": "hello",
                "html_url": "https://github.com/casey-example",
            },
        )

    saved = [{"channel": "upwork", "handle": "casey-example", "display_name": "Casey Example", "email": "c@example.com"}]
    with httpx.MockTransport(handler) as transport:
        online = cross_check_public_profiles(saved, fetch_github=True, transport=transport)
    assert calls == ["https://api.github.com/users/casey-example"]
    assert online["timezone_and_metadata_summary"]["profile_crosscheck"]["github_api_calls"] == 1
    assert any(item["category"] == "cross_profile_name_mismatch" for item in online["matched_indicators"])

    def explode(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline mode must not send a request")

    with httpx.MockTransport(explode) as transport:
        offline = cross_check_public_profiles(saved, fetch_github=False, transport=transport)
    assert offline["timezone_and_metadata_summary"]["profile_crosscheck"]["github_api_calls"] == 0


def test_mcp_tool_reads_the_fixture_and_rejects_bad_json():
    raw = (_FIXTURES / "consistent.json").read_text(encoding="utf-8")
    result = amhaeng_cross_check_public_profiles(raw)
    assert result["risk_score"] == 0
    invalid = cross_check_profiles_json("{")
    assert invalid["status"] == "invalid"
    assert invalid["risk_score"] == 0


class _StaticSearch:
    name = "static"

    def __init__(self, urls: list[str]) -> None:
        self.urls = urls
        self.queries: list[str] = []

    def search(self, query: str) -> list[SearchHit]:
        self.queries.append(query)
        return [SearchHit(url, "hit", "snippet", self.name, query) for url in self.urls]


def test_mocked_search_counts_distinct_portals_and_keeps_urls():
    provider = _StaticSearch(
        [
            "https://www.upwork.com/freelancers/~01",
            "https://www.freelancer.com/u/casey",
            "https://www.fiverr.com/casey",
            "https://www.peopleperhour.com/freelancer/casey",
        ]
    )
    saved = [{"channel": "github", "handle": "casey-remote", "display_name": "Casey Example", "email": "casey@example.com"}]
    result = cross_check_public_profiles(
        saved,
        search_provider=provider,
        allow_search=True,
        search_queries=["casey-remote"],
    )
    hits = [item for item in result["matched_indicators"] if item["category"] == "channel_exposure"]
    assert hits
    assert hits[0]["weight"] == 26
    assert "upwork.com/freelancers" in hits[0]["evidence"]
    assert "several ordinary freelance profiles" in hits[0]["benign_explanations"]
    assert provider.queries
    assert all("casey@example.com" not in query for query in provider.queries)
    assert any("casey-remote" in query for query in provider.queries)
    assert result["timezone_and_metadata_summary"]["profile_crosscheck"]["search"]["provider"] == "static"
    assert result["protected_attribute_guard"]["nationality_inferred"] is False

    clear_search_cache()
    few = _StaticSearch(["https://www.upwork.com/freelancers/~01"])
    quiet = cross_check_public_profiles(saved, search_provider=few)
    assert quiet["risk_score"] == 0


def test_red_star_name_is_reference_context_at_weight_zero():
    result = scan_linguistic("I administered Red Star OS and the Kwangmyong intranet.")
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    observed = [item for item in result["context_observations"] if item["category"] == "domestic_network_stack"]
    assert observed
    assert observed[0]["weight"] == 0
    assert "libertyinnorthkorea.org" in observed[0]["source"]
    assert result["reference_context"]["domestic_network_weight"] == 0
    assert "점수를 주지 않음" in result["reference_context"]["summary_ko"]
    assert "가중치" not in result["reference_context"]["summary_ko"]
