"""Official search APIs for job-channel exposure checks.

This module never requests Google or Bing result-page HTML. It calls JSON
APIs only. With no key configured, callers stay offline.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_plus, urlparse

import httpx

from amhaeng.detectors.rules_loader import load_engine_rules

_CACHE: dict[tuple[str, str], list[dict[str, str]]] = {}
_GOOGLE = "https://www.googleapis.com/customsearch/v1"
_BRAVE = "https://api.search.brave.com/res/v1/web/search"
_BING = "https://api.bing.microsoft.com/v7.0/search"
_SERPAPI = "https://serpapi.com/search.json"
_FIRECRAWL = "https://api.firecrawl.dev/v1/search"
_TAVILY = "https://api.tavily.com/search"
_EXA = "https://api.exa.ai/search"
_BING_RETIRED = (
    "Microsoft retired the public Bing Web Search API on 11 August 2025 "
    "(https://learn.microsoft.com/en-us/lifecycle/announcements/bing-search-api-retirement). "
    "A legacy key, if one is still set, is sent only to the JSON endpoint. "
    "Result-page HTML is not requested."
)


@dataclass
class SearchHit:
    url: str
    title: str
    snippet: str
    provider: str
    query: str
    matched_value: str = ""
    operator: str = "quote"

    def as_dict(self) -> dict[str, str]:
        return {
            "url": self.url,
            "title": self.title,
            "snippet": self.snippet,
            "provider": self.provider,
            "query": self.query,
            "matched_value": self.matched_value,
            "operator": self.operator,
        }


class SearchBudget:
    def __init__(self, max_queries: int = 8) -> None:
        self.max_queries = max_queries
        self.used = 0
        self.cached = 0
        self.stopped = False


def clear_search_cache() -> None:
    _CACHE.clear()


def load_portals() -> list[dict[str, Any]]:
    data = load_engine_rules("job_portals.json")
    portals = data.get("portals")
    if not isinstance(portals, list):
        return []
    return [item for item in portals if isinstance(item, dict) and item.get("domains")]


def select_provider(
    environ: dict[str, str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[Any | None, str]:
    """Pick one official provider. No key means offline."""
    env = environ if environ is not None else dict(os.environ)
    choice = str(env.get("AMHAENG_SEARCH_PROVIDER") or "").strip().casefold()
    if choice in {"0", "off", "none", "offline"}:
        return None, "AMHAENG_SEARCH_PROVIDER is off. No search API was called."
    builders = {
        "google": _google_from_env,
        "brave": _brave_from_env,
        "serpapi": _serpapi_from_env,
        "tavily": _tavily_from_env,
        "exa": _exa_from_env,
        "firecrawl": _firecrawl_from_env,
        "bing": _bing_from_env,
    }
    order = [choice] if choice in builders else ["google", "brave", "tavily", "exa", "serpapi", "firecrawl", "bing"]
    for name in order:
        provider = builders[name](env, transport)
        if provider is not None:
            note = f"Search provider {provider.name} is selected. Result-page HTML is not requested."
            if provider.name == "bing":
                note = f"{note} {_BING_RETIRED}"
            return provider, note
    if choice in builders:
        return None, f"AMHAENG_SEARCH_PROVIDER={choice} but its key is unset. Staying offline."
    return None, "No search API key is set. Staying offline. Result-page HTML is not scraped."


def build_query_plans(
    identifiers: dict[str, list[str]],
    portals: list[dict[str, Any]],
    *,
    batch_size: int = 8,
) -> list[dict[str, str]]:
    """Exact quoted values, with intext: and inurl: variants, batched by site:."""
    values = _exact_values(identifiers)
    domains: list[str] = []
    for portal in portals:
        raw = portal.get("domains") or []
        if isinstance(raw, list) and raw:
            domains.append(str(raw[0]).casefold())
    plans: list[dict[str, str]] = []
    for exact, kind in values:
        for operator, term in _operator_terms(exact):
            if not domains:
                plans.append({"query": term, "exact_value": exact, "operator": operator, "kind": kind})
                continue
            for start in range(0, len(domains), batch_size):
                batch = domains[start : start + batch_size]
                sites = " OR ".join(f"site:{domain}" for domain in batch)
                plans.append(
                    {
                        "query": f"{term} ({sites})",
                        "exact_value": exact,
                        "operator": operator,
                        "kind": kind,
                    }
                )
    return plans


def build_queries(identifiers: dict[str, list[str]], portals: list[dict[str, Any]], *, batch_size: int = 8) -> list[str]:
    """Quote each identifier and OR site: filters in batches."""
    return [item["query"] for item in build_query_plans(identifiers, portals, batch_size=batch_size)]


def manual_search_guide(
    identifiers: dict[str, list[str]],
    portals: list[dict[str, Any]],
    *,
    batch_size: int = 8,
) -> dict[str, Any]:
    """Clickable Google URLs. This function does not fetch them."""
    links = []
    for plan in build_query_plans(identifiers, portals, batch_size=batch_size):
        links.append(
            {
                "exact_value": plan["exact_value"],
                "operator": plan["operator"],
                "kind": plan["kind"],
                "query": plan["query"],
                "url": "https://www.google.com/search?q=" + quote_plus(plan["query"]),
            }
        )
    return {
        "title_en": "Manual search guide",
        "title_ko": "수동 검색 안내",
        "fetched_by_server": False,
        "instructions_en": (
            "Open a link in a browser. The server does not request these URLs and does not read the result page. "
            "Record the hit URL, the exact value that matched, and whether the page is the same person. "
            "A shared name, or several ordinary freelance profiles, is not enough."
        ),
        "instructions_ko": (
            "링크는 브라우저에서 연다. 서버는 이 URL을 요청하지 않고 결과 HTML을 읽지 않음. "
            "적중 URL, 정확히 일치한 값, 동일인 여부를 기록함. "
            "흔한 이름만으로, 또는 여러 프리랜스 프로필만으로 충분하지 않음."
        ),
        "links": links,
    }


def explicit_public_queries(queries: list[str]) -> list[tuple[str, str]]:
    """Handles and URLs the caller typed.

    Email addresses, phone numbers, personal names, and free text are dropped.
    Nothing here is taken from a résumé body.
    """
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in queries:
        if not isinstance(raw, str):
            continue
        value = " ".join(raw.split())
        if not value or value in seen or _rejected_public_query(value):
            continue
        seen.add(value)
        if value.startswith("http://") or value.startswith("https://"):
            found.append((value, "url"))
            continue
        bare = value[1:] if value.startswith("@") else value
        if len(bare) >= 3:
            found.append((bare, "handle"))
    return found


def _rejected_public_query(value: str) -> bool:
    if len(value) > 200:
        return True
    if " " in value:
        return True
    if "@" in value and not value.startswith("http://") and not value.startswith("https://"):
        return True
    digits = re.sub(r"\D", "", value)
    compact = re.sub(r"[\s().+-]", "", value)
    if digits and len(digits) >= 8 and len(digits) >= max(1, len(compact)) * 0.6:
        return True
    if value.startswith("http://") or value.startswith("https://"):
        return False
    return re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._-]{1,63}", value) is None


def _exact_values(identifiers: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Kept for callers that already chose public handles or URLs.

    Email, phone, and name buckets are ignored. They never leave the machine.
    """
    return explicit_public_queries(
        list(identifiers.get("handles") or []) + list(identifiers.get("urls") or [])
    )


def _phone_forms(raw: str) -> list[str]:
    text = raw.strip()
    forms: list[str] = []
    if text:
        forms.append(text)
    digits = re.sub(r"\D", "", text)
    if text.startswith("+") and digits:
        e164 = "+" + digits
        if e164 not in forms:
            forms.append(e164)
        if digits.startswith("1") and len(digits) == 11:
            forms.append(digits[1:])
        elif digits.startswith("82") and digits[2:].startswith("10"):
            forms.append("0" + digits[2:])
        elif digits.startswith("44") and len(digits) > 4:
            forms.append("0" + digits[2:])
    elif len(digits) >= 8 and digits not in forms:
        forms.append(digits)
    unique: list[str] = []
    for form in forms:
        if form not in unique:
            unique.append(form)
    return unique


def _operator_terms(exact: str) -> list[tuple[str, str]]:
    quoted = f'"{exact}"'
    return [("quote", quoted), ("intext", f"intext:{quoted}"), ("inurl", f"inurl:{quoted}")]


def run_search(
    provider: Any,
    queries: list[Any],
    *,
    budget: SearchBudget | None = None,
) -> list[SearchHit]:
    limit = budget or SearchBudget(_max_queries())
    found: list[SearchHit] = []
    for item in queries:
        plan = item if isinstance(item, dict) else {"query": item, "exact_value": "", "operator": "quote"}
        query = str(plan.get("query") or "")
        key = (str(provider.name), query)
        cached = _CACHE.get(key)
        if cached is not None:
            limit.cached += 1
            found.extend(_hits_from_cache(cached))
            continue
        if limit.used >= limit.max_queries:
            limit.stopped = True
            break
        limit.used += 1
        raw = list(provider.search(query))
        for hit in raw:
            hit.matched_value = str(plan.get("exact_value") or "")
            hit.operator = str(plan.get("operator") or "quote")
        stored = [hit.as_dict() for hit in raw]
        _CACHE[key] = stored
        found.extend(raw)
    return found


def portal_for_url(url: str, portals: list[dict[str, Any]]) -> dict[str, Any] | None:
    host = urlparse(url).netloc.casefold()
    if host.startswith("www."):
        host = host[4:]
    for portal in portals:
        for domain in portal.get("domains") or []:
            dom = str(domain).casefold()
            if host == dom or host.endswith("." + dom):
                return portal
    return None


def _max_queries() -> int:
    raw = os.environ.get("AMHAENG_SEARCH_MAX_QUERIES", "8")
    try:
        value = int(raw)
    except ValueError:
        value = 8
    return max(1, min(32, value))


def _hits_from_cache(rows: list[dict[str, str]]) -> list[SearchHit]:
    return [
        SearchHit(
            url=row.get("url", ""),
            title=row.get("title", ""),
            snippet=row.get("snippet", ""),
            provider=row.get("provider", ""),
            query=row.get("query", ""),
            matched_value=row.get("matched_value", ""),
            operator=row.get("operator", "quote"),
        )
        for row in rows
        if row.get("url")
    ]


def _google_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("GOOGLE_CSE_KEY") or "").strip()
    cx = str(env.get("GOOGLE_CSE_CX") or "").strip()
    if not key or not cx:
        return None
    return _JsonProvider("google_cse", _google_request(key, cx), _google_items, transport)


def _brave_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("BRAVE_SEARCH_KEY") or "").strip()
    if not key:
        return None
    return _JsonProvider("brave", _brave_request(key), _brave_items, transport)


def _firecrawl_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("FIRECRAWL_API_KEY") or "").strip()
    if not key:
        return None
    return _FirecrawlProvider(key, transport)


def _tavily_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("TAVILY_API_KEY") or "").strip()
    if not key:
        return None
    return _PostProvider(
        "tavily",
        _TAVILY,
        {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        lambda query: {"query": query, "max_results": 5},
        _tavily_items,
        transport,
    )


def _exa_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("EXA_API_KEY") or "").strip()
    if not key:
        return None
    return _PostProvider(
        "exa",
        _EXA,
        {"x-api-key": key, "Content-Type": "application/json"},
        lambda query: {"query": query, "numResults": 5},
        _exa_items,
        transport,
    )


def _serpapi_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("SERPAPI_KEY") or "").strip()
    if not key:
        return None
    return _JsonProvider("serpapi", _serpapi_request(key), _serpapi_items, transport)


def _bing_from_env(env: dict[str, str], transport: httpx.BaseTransport | None) -> Any | None:
    key = str(env.get("BING_SEARCH_KEY") or "").strip()
    if not key:
        return None
    return _JsonProvider("bing", _bing_request(key), _bing_items, transport)


class _FirecrawlProvider:
    """Official Firecrawl search JSON. Does not set ignoreRobotsTxt or scrapeOptions."""

    name = "firecrawl"

    def __init__(self, key: str, transport: httpx.BaseTransport | None) -> None:
        self._key = key
        self._transport = transport
        self.last_status: int | None = None

    def search(self, query: str) -> list[SearchHit]:
        body = {"query": query, "limit": 5}
        headers = {
            "Authorization": f"Bearer {self._key}",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(timeout=20.0, transport=self._transport, headers=headers) as client:
                response = client.post(_FIRECRAWL, json=body)
        except httpx.HTTPError:
            self.last_status = None
            return []
        self.last_status = response.status_code
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        rows = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            return []
        hits: list[SearchHit] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            link = str(row.get("url") or "")
            if link.startswith("http://") or link.startswith("https://"):
                hits.append(
                    SearchHit(
                        url=link,
                        title=str(row.get("title") or "")[:180],
                        snippet=str(row.get("description") or "")[:240],
                        provider=self.name,
                        query=query,
                    )
                )
        return hits


class _JsonProvider:
    def __init__(self, name: str, prepare, extract, transport: httpx.BaseTransport | None) -> None:
        self.name = name
        self._prepare = prepare
        self._extract = extract
        self._transport = transport
        self.last_status: int | None = None

    def search(self, query: str) -> list[SearchHit]:
        url, headers, params = self._prepare(query)
        host = urlparse(url).netloc.casefold()
        if host in {"www.google.com", "google.com", "www.bing.com", "bing.com"}:
            raise RuntimeError("refusing to request a search result page")
        try:
            with httpx.Client(timeout=10.0, transport=self._transport, headers=headers) as client:
                response = client.get(url, params=params)
        except httpx.HTTPError:
            self.last_status = None
            return []
        self.last_status = response.status_code
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        if not isinstance(payload, dict):
            return []
        hits: list[SearchHit] = []
        for row in self._extract(payload):
            link = str(row.get("url") or "")
            if link.startswith("http://") or link.startswith("https://"):
                hits.append(
                    SearchHit(
                        url=link,
                        title=str(row.get("title") or "")[:180],
                        snippet=str(row.get("snippet") or "")[:240],
                        provider=self.name,
                        query=query,
                    )
                )
        return hits


def _google_request(key: str, cx: str):
    def prepare(query: str) -> tuple[str, dict[str, str], dict[str, str]]:
        return _GOOGLE, {"X-Goog-Api-Key": key}, {"cx": cx, "q": query}

    return prepare


def _google_items(payload: dict[str, Any]) -> list[dict[str, str]]:
    items = payload.get("items") if isinstance(payload.get("items"), list) else []
    return [
        {"url": item.get("link", ""), "title": item.get("title", ""), "snippet": item.get("snippet", "")}
        for item in items
        if isinstance(item, dict)
    ]


def _brave_request(key: str):
    def prepare(query: str) -> tuple[str, dict[str, str], dict[str, str]]:
        return (
            _BRAVE,
            {"X-Subscription-Token": key, "Accept": "application/json"},
            {"q": query},
        )

    return prepare


def _brave_items(payload: dict[str, Any]) -> list[dict[str, str]]:
    web = payload.get("web") if isinstance(payload.get("web"), dict) else {}
    results = web.get("results") if isinstance(web.get("results"), list) else []
    return [
        {"url": item.get("url", ""), "title": item.get("title", ""), "snippet": item.get("description", "")}
        for item in results
        if isinstance(item, dict)
    ]


def _serpapi_request(key: str):
    def prepare(query: str) -> tuple[str, dict[str, str], dict[str, str]]:
        return _SERPAPI, {"X-API-Key": key}, {"engine": "google", "q": query}

    return prepare


def _serpapi_items(payload: dict[str, Any]) -> list[dict[str, str]]:
    results = payload.get("organic_results") if isinstance(payload.get("organic_results"), list) else []
    return [
        {"url": item.get("link", ""), "title": item.get("title", ""), "snippet": item.get("snippet", "")}
        for item in results
        if isinstance(item, dict)
    ]


def _bing_request(key: str):
    def prepare(query: str) -> tuple[str, dict[str, str], dict[str, str]]:
        return (
            _BING,
            {"Ocp-Apim-Subscription-Key": key},
            {"q": query},
        )

    return prepare


class _PostProvider:
    """POST JSON search. The key stays in a header, never in the body or the URL."""

    def __init__(self, name: str, url: str, headers: dict[str, str], body_for, extract, transport) -> None:
        self.name = name
        self._url = url
        self._headers = headers
        self._body_for = body_for
        self._extract = extract
        self._transport = transport
        self.last_status: int | None = None

    def search(self, query: str) -> list[SearchHit]:
        body = self._body_for(query)
        try:
            with httpx.Client(timeout=20.0, transport=self._transport, headers=self._headers) as client:
                response = client.post(self._url, json=body)
        except httpx.HTTPError:
            self.last_status = None
            return []
        self.last_status = response.status_code
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        if not isinstance(payload, dict):
            return []
        hits: list[SearchHit] = []
        for row in self._extract(payload):
            link = str(row.get("url") or "")
            if link.startswith("http://") or link.startswith("https://"):
                hits.append(
                    SearchHit(
                        url=link,
                        title=str(row.get("title") or "")[:180],
                        snippet=str(row.get("snippet") or "")[:240],
                        provider=self.name,
                        query=query,
                    )
                )
        return hits


def _tavily_items(payload: dict[str, Any]) -> list[dict[str, str]]:
    rows = payload.get("results") if isinstance(payload.get("results"), list) else []
    return [
        {"url": item.get("url", ""), "title": item.get("title", ""), "snippet": item.get("content", "")}
        for item in rows
        if isinstance(item, dict)
    ]


def _exa_items(payload: dict[str, Any]) -> list[dict[str, str]]:
    rows = payload.get("results") if isinstance(payload.get("results"), list) else []
    return [
        {"url": item.get("url", ""), "title": item.get("title", ""), "snippet": item.get("text", "")}
        for item in rows
        if isinstance(item, dict)
    ]


def _bing_items(payload: dict[str, Any]) -> list[dict[str, str]]:
    pages = payload.get("webPages") if isinstance(payload.get("webPages"), dict) else {}
    values = pages.get("value") if isinstance(pages.get("value"), list) else []
    return [
        {"url": item.get("url", ""), "title": item.get("name", ""), "snippet": item.get("snippet", "")}
        for item in values
        if isinstance(item, dict)
    ]
