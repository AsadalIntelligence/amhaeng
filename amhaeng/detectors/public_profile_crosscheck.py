"""Compare public job-channel records the caller already holds.

Offline by default. The only network call this module makes is one
unauthenticated GitHub user lookup, and only when the caller sets
``fetch_github``. LinkedIn, Upwork, Freelancer, Toptal, Wellfound, Indeed,
and Remote OK pages are not requested.

A hit compares claims across records that share an email, a phone number,
a photo hash, or a long handle. It is not an origin finding.
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.schema import empty_result
from amhaeng.detectors.blocked_paths import blocked_guidance
from amhaeng.detectors.search_providers import (
    SearchBudget,
    build_query_plans,
    explicit_public_queries,
    load_portals,
    manual_search_guide,
    portal_for_url,
    run_search,
    select_provider,
)

_HOSTS = {
    "github.com": "github",
    "linkedin.com": "linkedin",
    "upwork.com": "upwork",
    "freelancer.com": "freelancer",
    "toptal.com": "toptal",
    "wellfound.com": "wellfound",
    "angel.co": "wellfound",
    "indeed.com": "indeed",
    "remoteok.com": "remoteok",
}
# Romanization pairs that should not be briefed as two people.
_CANON = {
    "kim": "kim",
    "gim": "kim",
    "lee": "lee",
    "yi": "lee",
    "rhee": "lee",
    "li": "lee",
    "park": "park",
    "pak": "park",
    "bak": "park",
    "choi": "choi",
    "choe": "choi",
    "jung": "jung",
    "jeong": "jung",
    "chung": "jung",
    "kang": "kang",
    "gang": "kang",
    "shin": "shin",
    "sin": "shin",
    "yoon": "yoon",
    "yun": "yoon",
    "lim": "lim",
    "im": "lim",
    "yim": "lim",
    "oh": "oh",
    "seo": "seo",
    "suh": "seo",
    "kwon": "kwon",
    "gwon": "kwon",
    "baek": "baek",
    "paek": "baek",
    "jang": "jang",
    "chang": "jang",
    "yu": "yu",
    "yoo": "yu",
    "you": "yu",
    "ko": "ko",
    "go": "ko",
    "ahn": "ahn",
    "an": "ahn",
    "noh": "noh",
    "roh": "noh",
    "no": "noh",
}
_EXPOSURE_SOURCE = "https://www.ic3.gov/PSA/2026/PSA261013"
_NAME_SOURCE = "https://www.38north.org/2025/10/the-global-threat-of-dprk-it-workers/"
_JOB_SOURCE = "https://cloud.google.com/blog/topics/threat-intelligence/mitigating-dprk-it-worker-threat"


def cross_check_public_profiles(
    profiles: list[dict[str, Any]],
    *,
    claimed_location: str = "",
    claimed_native_language: str = "",
    fetch_github: bool = False,
    transport: httpx.BaseTransport | None = None,
    search_provider: Any | None = None,
    allow_search: bool = False,
    search_queries: list[str] | None = None,
) -> dict[str, Any]:
    """Compare saved public profile records.

    Network stays off unless this call opts in. ``fetch_github`` sends one
    GitHub login to api.github.com. ``allow_search`` plus a configured search
    key sends only ``search_queries`` (a public handle or URL the caller
    typed). Email, phone, legal name, display name, and résumé or chat text
    are never sent.

    ``profiles`` is a list of dicts. Recognized fields are ``channel``,
    ``url``, ``handle``, ``display_name``, ``legal_name``, ``email``,
    ``phone``, ``photo_sha256``, ``created_at``, ``location``,
    ``native_language``, ``text``, and ``employers``.
    """
    if not isinstance(profiles, list) or not all(isinstance(item, dict) for item in profiles):
        raise TypeError("profiles must be a list of dicts")
    if not isinstance(claimed_location, str) or not isinstance(claimed_native_language, str):
        raise TypeError("claimed_location and claimed_native_language must be str")

    result = empty_result("public_profile_crosscheck", rules_version="2026-11-24")
    notes: list[str] = [
        "Offline comparison of caller-supplied public records. "
        "Job-board pages were not fetched. A score of 0 is not a clearance."
    ]
    rows = [_normalize(item) for item in profiles]
    fetched = 0
    if fetch_github:
        login = _github_login(rows)
        profile, note, calls = _fetch_github_user(login, transport)
        fetched = calls
        notes.append(note)
        if profile is not None:
            rows.append(profile)
    else:
        notes.append("GitHub was not requested. Set fetch_github only for one official user lookup.")

    indicators: list[dict[str, Any]] = []
    components = _components(rows)
    exposure: list[dict[str, Any]] = []
    for group in components:
        exposure.extend(_exposure(group))
        indicators.extend(_names(group))
        indicators.extend(_employment(group))
    search_note, search_meta, search_hits = _run_portal_search(
        rows,
        search_provider,
        allow_search=allow_search,
        search_queries=list(search_queries or []),
    )
    notes.append(search_note)
    person = next((row["display_name"] for row in rows if row.get("display_name")), "")
    if search_provider is None and search_meta.get("provider") is None:
        result["manual_search_guide"] = manual_search_guide(_identifiers(rows), load_portals())
        result["blocked_path"] = blocked_guidance("search", search_note, person=person)
    else:
        result["manual_search_guide"] = None
        status = getattr(search_provider, "last_status", None) if search_provider is not None else None
        if status not in {None, 200}:
            source = str(getattr(search_provider, "name", "search"))
            result["blocked_path"] = blocked_guidance(source, f"HTTP {status}", person=person)
        else:
            result["blocked_path"] = None
    exposure.extend(_search_exposure(search_hits))
    if exposure:
        indicators.append(max(exposure, key=lambda item: int(item["weight"])))

    preface = _claim_preface(claimed_location, claimed_native_language)
    body = "\n".join(row["text"] for row in rows if row["text"])
    linguistic = scan_linguistic(f"{preface}\n{body}".strip(), include_context=True)
    for item in linguistic.get("matched_indicators") or []:
        if item.get("category") in {
            "claim_language_contradiction",
            "prc_script_contradiction",
            "prc_encoding_contradiction",
            "prc_payment_rail",
            "prc_timezone_contradiction",
            "prc_network_tell",
            "prc_talent_elicitation",
            "prc_hosted_infra",
            "prc_front_company",
            "iran_script_contradiction",
            "ru_script_contradiction",
        }:
            indicators.append(dict(item))
    result["reference_context"] = linguistic.get("reference_context")
    result["matched_indicators"] = indicators
    result["risk_score"] = min(100, sum(int(item.get("weight") or 0) for item in indicators))
    summary = result["timezone_and_metadata_summary"]
    summary["metadata_notes"] = notes
    summary["profile_crosscheck"] = {
        "profiles": len(rows),
        "channels": sorted({row["channel"] for row in rows if row["channel"]}),
        "github_api_calls": fetched,
        "fetched_hosts": ["api.github.com"] if fetched else [],
        "search": search_meta,
        "not_fetched": [
            "linkedin.com",
            "upwork.com",
            "freelancer.com",
            "toptal.com",
            "wellfound.com",
            "indeed.com",
            "remoteok.com",
        ],
    }
    result["recommended_verification_actions"] = [_question(indicators)]
    return finalize_report(result)


def cross_check_profiles_json(
    profiles_json: str,
    *,
    claimed_location: str = "",
    claimed_native_language: str = "",
    fetch_github: bool = False,
    transport: httpx.BaseTransport | None = None,
    allow_search: bool = False,
    search_queries: list[str] | None = None,
) -> dict[str, Any]:
    """Parse a JSON array and compare it. Invalid JSON is not a clearance."""
    if not isinstance(profiles_json, str):
        raise TypeError("profiles_json must be a str")
    try:
        parsed = json.loads(profiles_json)
    except json.JSONDecodeError:
        result = empty_result("public_profile_crosscheck", rules_version="2026-11-24")
        result["status"] = "invalid"
        result["timezone_and_metadata_summary"]["metadata_notes"] = [
            "profiles_json was not a JSON array. Nothing was compared. A score of 0 is not a clearance."
        ]
        return finalize_report(result)
    return cross_check_public_profiles(
        parsed,
        claimed_location=claimed_location,
        claimed_native_language=claimed_native_language,
        fetch_github=fetch_github,
        transport=transport,
        search_provider=None,
        allow_search=allow_search,
        search_queries=search_queries,
    )


def _run_portal_search(
    rows: list[dict[str, Any]],
    search_provider: Any | None,
    *,
    allow_search: bool = False,
    search_queries: list[str] | None = None,
) -> tuple[str, dict[str, Any], list[dict[str, str]]]:
    if not allow_search:
        return (
            "Search was not requested. No search API was called. "
            "Email, phone, name, and candidate text stay on this machine.",
            {"provider": None, "queries": 0, "cached": 0, "hits": [], "allow_search": False},
            [],
        )
    chosen = explicit_public_queries(list(search_queries or []))
    if not chosen:
        return (
            "allow_search was set, but no public handle or URL was supplied. No search API was called.",
            {"provider": None, "queries": 0, "cached": 0, "hits": [], "allow_search": True},
            [],
        )
    if search_provider is not None:
        provider = search_provider
        note = f"Search provider {getattr(search_provider, 'name', 'injected')} was supplied by the caller."
    else:
        provider, note = select_provider()
    if provider is None:
        return note, {"provider": None, "queries": 0, "cached": 0, "hits": [], "allow_search": True}, []
    portals = load_portals()
    queries = build_query_plans({"handles": [value for value, kind in chosen if kind == "handle"], "urls": [value for value, kind in chosen if kind == "url"]}, portals)
    budget = SearchBudget()
    hits = run_search(provider, queries, budget=budget)
    kept: list[dict[str, str]] = []
    for hit in hits:
        portal = portal_for_url(hit.url, portals)
        if portal is None:
            continue
        kept.append(
            {
                "url": hit.url,
                "title": hit.title,
                "portal_id": str(portal.get("id") or ""),
                "provider": hit.provider,
                "query": hit.query,
                "exact_value": hit.matched_value,
                "operator": hit.operator,
            }
        )
    meta = {
        "provider": str(getattr(provider, "name", "injected")),
        "queries_sent": budget.used,
        "queries_cached": budget.cached,
        "queries_planned": len(queries),
        "stopped_at_cap": budget.stopped,
        "hits": kept,
    }
    return (
        f"{note} Portal-page HTML was not fetched. {budget.used} search API call(s), {budget.cached} cache hit(s).",
        meta,
        kept,
    )


def _identifiers(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    names: list[str] = []
    emails: list[str] = []
    handles: list[str] = []
    phones: list[str] = []
    urls: list[str] = []
    for row in rows:
        for value, bucket in (
            (row["display_name"], names),
            (row["legal_name"], names),
            (row["email"], emails),
            (row["handle"], handles),
            (row.get("phone_raw") or row["phone"], phones),
            (row.get("url") or "", urls),
        ):
            if value and value not in bucket:
                bucket.append(value)
    return {"names": names, "emails": emails, "handles": handles, "phones": phones, "urls": urls}


def _search_exposure(hits: list[dict[str, str]]) -> list[dict[str, Any]]:
    portals = sorted({hit["portal_id"] for hit in hits if hit.get("portal_id")})
    if len(portals) < 4:
        return []
    return [
        {
            "category": "channel_exposure",
            "evidence": (
                "; ".join(hit["url"] for hit in hits[:2])
                + f" | {len(portals)} portals"
            ),
            "weight": 26,
            "source": _EXPOSURE_SOURCE,
            "description": (
                "Official search APIs returned the identifier on several job portals. "
                "FBI IC3 PSA261013 (13 October 2026) describes use of other people's "
                "professional networking accounts, and 38 North (7 October 2025) describes "
                "multiple freelance accounts. A hit can be a different person or a job ad. "
                "Several ordinary freelance profiles are a benign explanation. "
                "Result-page HTML was not scraped."
            ),
        }
    ]


def _normalize(item: dict[str, Any]) -> dict[str, Any]:
    url = str(item.get("url") or "")
    channel = str(item.get("channel") or _channel_from_url(url) or "supplied").casefold()
    channel = channel.replace(" ", "").replace("-", "")
    if channel in {"remoteokcom", "remote_ok"}:
        channel = "remoteok"
    created = _parse_date(item.get("created_at"))
    employers = item.get("employers") if isinstance(item.get("employers"), list) else []
    return {
        "channel": channel,
        "url": url,
        "handle": str(item.get("handle") or "").strip(),
        "display_name": str(item.get("display_name") or item.get("name") or "").strip(),
        "legal_name": str(item.get("legal_name") or "").strip(),
        "email": str(item.get("email") or "").strip().casefold(),
        "phone": re.sub(r"\D", "", str(item.get("phone") or "")),
        "phone_raw": str(item.get("phone") or "").strip(),
        "photo": re.sub(r"[^0-9a-f]", "", str(item.get("photo_sha256") or "").casefold()),
        "created": created,
        "location": str(item.get("location") or ""),
        "native_language": str(item.get("native_language") or ""),
        "text": str(item.get("text") or ""),
        "employers": [row for row in employers if isinstance(row, dict)],
    }


def _channel_from_url(url: str) -> str:
    host = urlparse(url).netloc.casefold()
    if host.startswith("www."):
        host = host[4:]
    for suffix, channel in _HOSTS.items():
        if host == suffix or host.endswith("." + suffix):
            return channel
    return ""


def _github_login(rows: list[dict[str, Any]]) -> str:
    handles = [row["handle"] for row in rows if row["channel"] == "github" and row["handle"]]
    handles.extend(row["handle"] for row in rows if row["handle"])
    for handle in handles:
        if re.fullmatch(r"[A-Za-z0-9-]{1,39}", handle):
            return handle
    return ""


def _fetch_github_user(
    login: str,
    transport: httpx.BaseTransport | None,
) -> tuple[dict[str, Any] | None, str, int]:
    if not login or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login):
        return None, "No usable GitHub login was supplied. No request was sent.", 0
    try:
        with httpx.Client(
            timeout=10.0,
            transport=transport,
            headers={
                "User-Agent": "amhaeng/0.2.0",
                "Accept": "application/vnd.github+json",
            },
        ) as client:
            response = client.get(f"https://api.github.com/users/{quote(login)}")
    except httpx.HTTPError:
        return None, "The GitHub user lookup failed. The saved records were still compared.", 1
    if response.status_code != 200:
        return None, f"GitHub returned HTTP {response.status_code}. The saved records were still compared.", 1
    try:
        data = response.json()
    except ValueError:
        return None, "GitHub returned a body that was not JSON. The saved records were still compared.", 1
    if not isinstance(data, dict):
        return None, "GitHub returned an unexpected body. The saved records were still compared.", 1
    created = str(data.get("created_at") or "")[:10]
    return (
        {
            "channel": "github",
            "url": str(data.get("html_url") or ""),
            "handle": str(data.get("login") or login),
            "display_name": str(data.get("name") or ""),
            "legal_name": "",
            "email": str(data.get("email") or "").casefold(),
            "phone": "",
            "photo": "",
            "created": _parse_date(created),
            "location": str(data.get("location") or ""),
            "native_language": "",
            "text": str(data.get("bio") or ""),
            "employers": [],
        },
        "One public GitHub user lookup was made. No other host was requested.",
        1,
    )


def _keys(row: dict[str, Any]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if "@" in row["email"] and len(row["email"]) >= 6:
        found.append(("email", row["email"]))
    if len(row["phone"]) >= 8:
        found.append(("phone", row["phone"]))
    if len(row["photo"]) >= 16:
        found.append(("photo", row["photo"]))
    handle = row["handle"].casefold()
    if len(handle) >= 6:
        found.append(("handle", handle))
    return found


def _components(rows: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    parent = list(range(len(rows)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    buckets: dict[tuple[str, str], int] = {}
    for index, row in enumerate(rows):
        for key in _keys(row):
            prior = buckets.get(key)
            if prior is None:
                buckets[key] = index
            else:
                parent[find(index)] = find(prior)
    groups: dict[int, list[dict[str, Any]]] = {}
    for index, row in enumerate(rows):
        groups.setdefault(find(index), []).append(row)
    return [group for group in groups.values() if len(group) >= 2]


def _exposure(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
    channels = sorted({row["channel"] for row in group if row["channel"]})
    dates = sorted(row["created"] for row in group if row["created"] is not None)
    burst = _burst(dates)
    if len(channels) < 4 and not burst:
        return []
    weight = 26 if len(channels) >= 4 else 18
    kind = "email, phone, photo hash, or handle"
    evidence = ""
    if burst:
        evidence = "14 days: "
    evidence += (
        f"{len(channels)} job channels share one {kind}: {', '.join(channels)}. "
        f"Profiles in the cluster: {len(group)}."
    )
    return [
        {
            "category": "channel_exposure",
            "evidence": evidence,
            "weight": weight,
            "source": _EXPOSURE_SOURCE,
            "description": (
                "The same identifier appears on many job channels, or several profiles "
                "that share it were created in a short window. FBI IC3 PSA261013 "
                "(13 October 2026) describes payment to use another person's professional "
                "networking account, and 38 North (7 October 2025) describes multiple "
                "Upwork and Freelancer accounts. The 14-day gate is an uncalibrated "
                "threshold in this tool, not a figure from those pages. "
                "Several ordinary freelance profiles are a benign explanation."
            ),
        }
    ]


def _burst(dates: list[date]) -> bool:
    if len(dates) < 3:
        return False
    for index in range(len(dates) - 2):
        if dates[index + 2] - dates[index] <= timedelta(days=14):
            return True
    return False


def _names(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
    named = [(row, _label(row)) for row in group if _label(row)]
    for index, (left_row, left) in enumerate(named):
        for right_row, right in named[index + 1 :]:
            if _same_person_name(left, right):
                continue
            shared = _shared_kind(left_row, right_row)
            return [
                {
                    "category": "cross_profile_name_mismatch",
                    "evidence": f"{left} vs {right} on the same {shared}.",
                    "weight": 26,
                    "source": _NAME_SOURCE,
                    "description": (
                        "Two display names that are not a transliteration pair sit on the same "
                        "email, phone, photo hash, or long handle. 38 North (7 October 2025) "
                        "describes applicants joining interviews under different names. "
                        "A legal name change, a married name, or a preferred name is a benign explanation. "
                        "This is not an origin finding."
                    ),
                }
            ]
    return []


def _label(row: dict[str, Any]) -> str:
    return row["legal_name"] or row["display_name"]


def _shared_kind(left: dict[str, Any], right: dict[str, Any]) -> str:
    if left["email"] and left["email"] == right["email"]:
        return "email " + _mask_email(left["email"])
    if left["phone"] and left["phone"] == right["phone"]:
        return "phone " + _mask_phone(left["phone"])
    if left["photo"] and left["photo"] == right["photo"]:
        return "photo hash " + left["photo"][:8]
    return "handle"


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}" if local else "***"


def _mask_phone(digits: str) -> str:
    return "***" + digits[-4:]


def _same_person_name(left: str, right: str) -> bool:
    if _hangul(left) != _hangul(right):
        return True
    left_tokens = _tokens(left)
    right_tokens = _tokens(right)
    if not left_tokens or not right_tokens:
        return True
    if left_tokens == right_tokens:
        return True
    return set(left_tokens) <= set(right_tokens) or set(right_tokens) <= set(left_tokens)


def _hangul(name: str) -> bool:
    letters = [char for char in name if char.isalpha()]
    if not letters:
        return False
    return all("\uac00" <= char <= "\ud7a3" for char in letters)


def _tokens(name: str) -> list[str]:
    parts = re.findall(r"[A-Za-z\uac00-\ud7a3]+", name.casefold())
    kept = []
    for part in parts:
        if len(part) == 1:
            continue
        kept.append(_CANON.get(part, part))
    return sorted(kept)


def _employment(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
    jobs: list[tuple[str, date, date]] = []
    for row in group:
        for employer in row["employers"]:
            if employer.get("full_time") is not True:
                continue
            name = re.sub(r"\s+", " ", str(employer.get("name") or "").casefold()).strip()
            start = _parse_date(employer.get("start"))
            end = _parse_date(employer.get("end")) or date.today()
            if not name or start is None:
                continue
            if end < start:
                continue
            jobs.append((name, start, end))
    for index, (left_name, left_start, left_end) in enumerate(jobs):
        for right_name, right_start, right_end in jobs[index + 1 :]:
            if left_name == right_name:
                continue
            if left_start <= right_end and right_start <= left_end:
                return [
                    {
                        "category": "cross_profile_employment",
                        "evidence": (
                            f"Full-time '{left_name}' {left_start.isoformat()}–{left_end.isoformat()} "
                            f"overlaps full-time '{right_name}' {right_start.isoformat()}–{right_end.isoformat()}."
                        ),
                        "weight": 28,
                        "source": _JOB_SOURCE,
                        "description": (
                            "Two profiles that share an identifier claim overlapping full-time "
                            "employers. Mandiant (Google Cloud, IT-worker mitigation note) reports "
                            "operators working more than one job at once. A contract, an advisory "
                            "role, or a date the person can correct is a benign explanation."
                        ),
                    }
                ]
    return []


def _claim_preface(location: str, language: str) -> str:
    lines: list[str] = []
    if location.strip():
        lines.append(f"Location: {location.strip()}")
    if re.search(r"english", language, flags=re.IGNORECASE):
        lines.append("native English")
    elif "한국" in language or re.search(r"korean", language, flags=re.IGNORECASE):
        lines.append("모국어는 한국어")
    elif language.strip():
        lines.append(f"native language: {language.strip()}")
    return "\n".join(lines)


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()[:10]
    for fmt in ("%Y-%m-%d", "%Y-%m"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def _question(indicators: list[dict[str, Any]]) -> dict[str, Any]:
    if not indicators:
        return {
            "id": "profiles_consistent",
            "ko": "저장된 공개 프로필에서 같은 식별자의 이름·채널·재직이 어긋나지 않았습니다. 점수 0은 통과가 아닙니다.",
            "en": "The saved public profiles did not disagree on a shared identifier. A score of 0 is not a clearance.",
            "triggered_by": ["profile_crosscheck"],
        }
    return {
        "id": "reconcile_profiles",
        "ko": "같은 이메일·전화·사진 해시·핸들에 다른 이름이나 겹치는 상근 재직이 있습니다. 본인 기록으로 맞춰 주세요. 점수는 판정이 아닙니다.",
        "en": "The same email, phone, photo hash, or handle carries another name or an overlapping full-time job. Reconcile it with a record you control. This is a lead, not a verdict.",
        "triggered_by": ["profile_crosscheck"],
    }
