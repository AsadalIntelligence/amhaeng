"""Official search providers. Transports are mocked. Result pages are refused."""

from __future__ import annotations

import httpx

from amhaeng.detectors.search_providers import (
    SearchBudget,
    build_queries,
    clear_search_cache,
    load_portals,
    run_search,
    select_provider,
)


def setup_function() -> None:
    clear_search_cache()


def test_no_key_stays_offline_and_explicit_off_wins(monkeypatch):
    monkeypatch.delenv("GOOGLE_CSE_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CSE_CX", raising=False)
    monkeypatch.delenv("BRAVE_SEARCH_KEY", raising=False)
    monkeypatch.delenv("BING_SEARCH_KEY", raising=False)
    monkeypatch.delenv("SERPAPI_KEY", raising=False)
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    monkeypatch.delenv("EXA_API_KEY", raising=False)
    monkeypatch.delenv("AMHAENG_SEARCH_PROVIDER", raising=False)
    provider, note = select_provider()
    assert provider is None
    assert "offline" in note.lower()

    monkeypatch.setenv("BRAVE_SEARCH_KEY", "brave-test")
    monkeypatch.setenv("AMHAENG_SEARCH_PROVIDER", "off")
    provider, note = select_provider()
    assert provider is None
    assert "off" in note.lower()


def test_auto_selects_google_then_brave_then_serpapi(monkeypatch):
    monkeypatch.delenv("AMHAENG_SEARCH_PROVIDER", raising=False)
    monkeypatch.setenv("GOOGLE_CSE_KEY", "gk")
    monkeypatch.setenv("GOOGLE_CSE_CX", "cx")
    monkeypatch.setenv("BRAVE_SEARCH_KEY", "bk")
    provider, _note = select_provider()
    assert provider is not None
    assert provider.name == "google_cse"

    monkeypatch.delenv("GOOGLE_CSE_KEY", raising=False)
    provider, _note = select_provider()
    assert provider is not None
    assert provider.name == "brave"

    monkeypatch.delenv("BRAVE_SEARCH_KEY", raising=False)
    monkeypatch.setenv("SERPAPI_KEY", "sk")
    provider, _note = select_provider()
    assert provider is not None
    assert provider.name == "serpapi"


def test_queries_quote_identifiers_and_batch_site_filters():
    portals = load_portals()
    assert len(portals) >= 20
    assert all(item.get("region") and item.get("type") for item in portals)
    assert any(item["id"] == "kmong" and item["public_profile_pages"] is True for item in portals)
    assert not any("freemoa" in item["id"] for item in portals)
    queries = build_queries(
        {"names": ["Casey Example"], "emails": ["casey@example.com"], "handles": ["casey-remote"], "phones": ["14155550100"]},
        portals[:10],
        batch_size=4,
    )
    assert not any("Casey Example" in query for query in queries)
    assert not any("casey@example.com" in query for query in queries)
    assert any('"casey-remote"' in query for query in queries)
    assert not any("14155550100" in query for query in queries)
    assert all(query.count("site:") <= 4 for query in queries)


def _json_provider(name: str, url: str, body: dict):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host + request.url.path)
        assert request.url.host not in {"www.google.com", "google.com", "www.bing.com", "bing.com"}
        return httpx.Response(200, json=body)

    return calls, handler


def test_google_brave_serpapi_and_bing_parse_json_only(monkeypatch):
    google_calls, google_handler = _json_provider(
        "google",
        "googleapis",
        {"items": [{"link": "https://www.upwork.com/freelancers/~01", "title": "Casey", "snippet": "profile"}]},
    )
    monkeypatch.setenv("GOOGLE_CSE_KEY", "gk")
    monkeypatch.setenv("GOOGLE_CSE_CX", "cx")
    monkeypatch.delenv("AMHAENG_SEARCH_PROVIDER", raising=False)
    with httpx.MockTransport(google_handler) as transport:
        provider, _note = select_provider(transport=transport)
        hits = provider.search('"casey@example.com" (site:upwork.com)')
    assert google_calls == ["www.googleapis.com/customsearch/v1"]
    assert hits[0].url.startswith("https://www.upwork.com/")

    brave_calls: list[str] = []

    def brave_handler(request: httpx.Request) -> httpx.Response:
        brave_calls.append(request.url.host + request.url.path)
        assert request.headers["X-Subscription-Token"] == "bk"
        return httpx.Response(200, json={"web": {"results": [{"url": "https://kmong.com/s/1", "title": "t", "description": "d"}]}})

    monkeypatch.delenv("GOOGLE_CSE_KEY", raising=False)
    monkeypatch.setenv("BRAVE_SEARCH_KEY", "bk")
    with httpx.MockTransport(brave_handler) as transport:
        provider, _note = select_provider(transport=transport)
        hits = provider.search("q")
    assert brave_calls == ["api.search.brave.com/res/v1/web/search"]
    assert hits[0].url == "https://kmong.com/s/1"

    def serp_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "serpapi.com"
        assert request.url.params["engine"] == "google"
        return httpx.Response(200, json={"organic_results": [{"link": "https://www.fiverr.com/casey", "title": "t", "snippet": "s"}]})

    monkeypatch.delenv("BRAVE_SEARCH_KEY", raising=False)
    monkeypatch.setenv("SERPAPI_KEY", "sk")
    with httpx.MockTransport(serp_handler) as transport:
        provider, _note = select_provider(transport=transport)
        hits = provider.search("q")
    assert hits[0].url == "https://www.fiverr.com/casey"

    def bing_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.bing.microsoft.com"
        assert request.url.path == "/v7.0/search"
        assert request.headers["Ocp-Apim-Subscription-Key"] == "bing-key"
        return httpx.Response(200, json={"webPages": {"value": [{"url": "https://www.guru.com/freelancers/casey", "name": "n", "snippet": "s"}]}})

    monkeypatch.setenv("AMHAENG_SEARCH_PROVIDER", "bing")
    monkeypatch.setenv("BING_SEARCH_KEY", "bing-key")
    with httpx.MockTransport(bing_handler) as transport:
        provider, note = select_provider(transport=transport)
        hits = provider.search("q")
    assert "11 August 2025" in note
    assert hits[0].url.startswith("https://www.guru.com/")


def test_exact_values_include_handle_at_phone_forms_and_operators():
    plans = __import__("amhaeng.detectors.search_providers", fromlist=["build_query_plans"]).build_query_plans(
        {
            "emails": ["casey@example.com"],
            "handles": ["casey-remote"],
            "phones": ["+1 415-555-0100"],
            "urls": ["https://www.upwork.com/freelancers/~01"],
            "names": ["Casey Example"],
        },
        [{"domains": ["upwork.com"]}],
        batch_size=4,
    )
    values = {item["exact_value"] for item in plans}
    assert "casey@example.com" not in values
    assert "Casey Example" not in values
    assert "+14155550100" not in values
    assert "4155550100" not in values
    assert "casey-remote" in values
    assert "https://www.upwork.com/freelancers/~01" in values
    handle_plans = [item for item in plans if item["exact_value"] == "casey-remote"]
    assert {item["operator"] for item in handle_plans} == {"quote", "intext", "inurl"}
    assert all("site:upwork.com" in item["query"] for item in handle_plans)


def test_firecrawl_posts_search_json_without_robots_bypass(monkeypatch):
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["method"] = request.method
        body = request.read().decode()
        seen["body"] = body
        assert "ignoreRobotsTxt" not in body
        assert "scrapeOptions" not in body
        return httpx.Response(
            200,
            json={"success": True, "data": [{"url": "https://www.upwork.com/freelancers/~01", "title": "Casey", "description": "profile"}]},
        )

    monkeypatch.setenv("AMHAENG_SEARCH_PROVIDER", "firecrawl")
    monkeypatch.setenv("FIRECRAWL_API_KEY", "fc-test")
    with httpx.MockTransport(handler) as transport:
        provider, note = select_provider(transport=transport)
        hits = provider.search('"casey@example.com" (site:upwork.com)')
    assert provider.name == "firecrawl"
    assert seen["url"] == "https://api.firecrawl.dev/v1/search"
    assert seen["method"] == "POST"
    assert hits[0].url.startswith("https://www.upwork.com/")
    assert "HTML" in note or "firecrawl" in note


def test_manual_guide_is_links_only_and_offline_cross_check_does_not_fetch_them():
    from amhaeng.detectors.public_profile_crosscheck import cross_check_public_profiles
    from amhaeng.detectors.search_providers import manual_search_guide

    guide = manual_search_guide(
        {
            "emails": ["casey@example.com"],
            "handles": ["casey-remote"],
            "phones": ["+14155550100"],
            "names": ["Casey Example"],
            "urls": [],
        },
        [{"domains": ["upwork.com"]}],
    )
    assert guide["fetched_by_server"] is False
    assert guide["instructions_ko"]
    assert guide["links"]
    assert guide["links"][0]["url"].startswith("https://www.google.com/search?q=")
    blob = " ".join(item["query"] for item in guide["links"])
    assert "casey@example.com" not in blob
    assert "Casey Example" not in blob
    assert "4155550100" not in blob
    assert "casey-remote" in blob

    def explode(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host in {"www.google.com", "google.com"}:
            raise AssertionError("server must not fetch a search result page")
        raise AssertionError(host)

    saved = [{"channel": "github", "handle": "casey-remote", "display_name": "Casey Example", "email": "casey@example.com", "url": "https://www.upwork.com/freelancers/~01"}]
    with httpx.MockTransport(explode) as transport:
        result = cross_check_public_profiles(saved, transport=transport)
    guide = result["manual_search_guide"]
    assert guide["fetched_by_server"] is False
    assert all(link["exact_value"] != "casey@example.com" for link in guide["links"])
    assert any(link["exact_value"] == "casey-remote" for link in guide["links"])
    assert any(link["url"].startswith("https://www.google.com/search?q=") for link in guide["links"])
    markers = result["reference_context"].get("markers")
    assert isinstance(markers, list)
    blocked = result["blocked_path"]
    assert blocked["source_blocked"] == "search"
    assert "BRAVE_SEARCH_KEY" in blocked["if_no_builtin_search"]
    assert "TAVILY_API_KEY" in blocked["if_no_builtin_search"]
    assert any("site:linkedin.com/in" in query for query in blocked["host_ai"]["queries"])
    assert blocked["manual_verification_packet"]["fetched_by_server"] is False
    assert "does not rotate" in blocked["evasion"]


def test_tavily_and_exa_keep_keys_in_headers(monkeypatch):
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization", "")
        seen["exa"] = request.headers.get("x-api-key", "")
        seen["body"] = request.content.decode()
        return httpx.Response(200, json={"results": [{"url": "https://example.com/a", "title": "A", "content": "c", "text": "t"}]})

    monkeypatch.setenv("AMHAENG_SEARCH_PROVIDER", "tavily")
    monkeypatch.setenv("TAVILY_API_KEY", "tavily-secret")
    with httpx.MockTransport(handler) as transport:
        provider, _note = select_provider(transport=transport)
        hits = provider.search("Example Payments")
    assert provider.name == "tavily"
    assert hits[0].url == "https://example.com/a"
    assert seen["auth"] == "Bearer tavily-secret"
    assert "tavily-secret" not in seen["url"]
    assert "tavily-secret" not in seen["body"]

    monkeypatch.setenv("AMHAENG_SEARCH_PROVIDER", "exa")
    monkeypatch.setenv("EXA_API_KEY", "exa-secret")
    with httpx.MockTransport(handler) as transport:
        provider, _note = select_provider(transport=transport)
        provider.search("Example Payments")
    assert provider.name == "exa"
    assert seen["exa"] == "exa-secret"
    assert "exa-secret" not in seen["url"]
    assert "exa-secret" not in seen["body"]


def test_cache_and_query_cap_skip_repeat_calls():
    calls = {"n": 0}

    class Counter:
        name = "counter"

        def search(self, query: str):
            calls["n"] += 1
            from amhaeng.detectors.search_providers import SearchHit

            return [SearchHit("https://www.upwork.com/a", "t", "s", self.name, query)]

    provider = Counter()
    budget = SearchBudget(max_queries=1)
    first = run_search(provider, ["q1", "q1", "q2"], budget=budget)
    assert calls["n"] == 1
    assert budget.cached == 1
    assert budget.stopped is True
    assert len(first) == 2
    again = run_search(provider, ["q1"], budget=SearchBudget(max_queries=1))
    assert calls["n"] == 1
    assert again[0].url == "https://www.upwork.com/a"
