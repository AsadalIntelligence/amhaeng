"""GitHub REST forensics engine.

`audit_github` reads the public GitHub REST API (unauthenticated, or with
`GITHUB_TOKEN`) and scores four families of hiring and SOC leads:

* commits on non-fork repositories dated months or years before the account
  `created_at`, plus author.date versus committer.date gaps
* a closed set of accounts that repeatedly fork, star, approve pull requests,
  or form small orgs only with each other (closure / reciprocity index)
* non-fork repositories whose commits, config files, or comments carry
  third-party author emails or domains
* commit timestamp offsets and hour-of-day versus the claimed location

UTC+8 (Liaoning/Shenyang, also China Standard Time), UTC+3:30 (Tehran), and
UTC+3 (Moscow) are watch peaks when they contradict the claim. UTC+9 is
shared by Seoul and Pyongyang, so it is never a North Korean indicator by
itself. A score is a lead, not an attribution.

`analyze_github_snapshot` is the pure function. It scores an already-fetched
dict with `user`, `repos`, `commits`, and `events` and does not touch the
network, so tests can run offline.
"""

from __future__ import annotations

import base64
import os
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from itertools import combinations
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

import httpx

from amhaeng.detectors.actions_view import unchecked_action
from amhaeng.detectors.path_guard import mask_secrets
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.published_tradecraft import SCORED_TEXT_CATEGORIES
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.schema import empty_result

_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_EMAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
)
_PATCH_DATE_RE = re.compile(r"^Date:\s*(.+)$", re.MULTILINE)
_NUMERIC_OFFSET_RE = re.compile(r"([+-])(\d{2}):?(\d{2})$")
_RULES_FILE = "github_forensics.json"


@dataclass
class _Stamp:
    utc: datetime
    offset_hours: float | None
    raw: str


@dataclass
class _Owner:
    login: str
    user_id: int | None
    emails: set[str] = field(default_factory=set)
    custom_domains: set[str] = field(default_factory=set)


@dataclass
class _Fetched:
    status_code: int | None = None
    data: Any = None
    text: str = ""
    headers: httpx.Headers = field(default_factory=httpx.Headers)
    rate_limited: bool = False
    remaining: int | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code == 200


def audit_github(
    username: str,
    claimed_location: str,
    *,
    client: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch public GitHub data for `username` and score it.

    `claimed_location` is the city or region the person gave HR. The optional
    `client` and `transport` arguments exist so tests can stub HTTP. A normal
    call passes only the two strings. `GITHUB_TOKEN` is read from the
    environment when this function builds the client.
    """
    if not isinstance(username, str):
        raise TypeError("username must be a str")
    if not isinstance(claimed_location, str):
        raise TypeError("claimed_location must be a str")

    rules = load_engine_rules(_RULES_FILE)
    owns_client = client is None
    if client is None:
        client = _github_client(rules, transport=transport)
    try:
        return _audit_with_client(username, claimed_location, rules, client)
    finally:
        if owns_client:
            client.close()


def analyze_github_snapshot(snapshot: dict[str, Any], claimed_location: str) -> dict[str, Any]:
    """Score already-fetched GitHub data. This function does not use the network.

    `snapshot` is a dict:

    * `user`: GitHub user object (`login`, `id`, `created_at`, `email`, `location`)
    * `repos`: list of repository objects. `fork` distinguishes copies from forks.
      Optional `stargazers`, `forks`, `files`, and `commit_comments` carry lists
      the REST audit attaches after extra lookups.
    * `commits`: a list of commit objects (each may set `repo` to `owner/name`)
      or a dict mapping `owner/name` to a list. Dates may include a numeric
      offset (`+08:00`) or a trailing `Z`.
    * `events`: GitHub event objects (`WatchEvent`, `ForkEvent`,
      `PullRequestReviewEvent`, `MembershipEvent`) plus an `OrgPublicMembers`
      roster event (`payload.members`) when a public org roster was fetched.
    """
    if not isinstance(snapshot, dict):
        raise TypeError("snapshot must be a dict")
    if not isinstance(claimed_location, str):
        raise TypeError("claimed_location must be a str")

    rules = load_engine_rules(_RULES_FILE)
    result = _base_result(rules)
    summary = result["timezone_and_metadata_summary"]
    summary["claimed_location"] = claimed_location

    user = snapshot.get("user")
    if not isinstance(user, dict) or not _login(user):
        result["status"] = "invalid"
        summary["metadata_notes"].append(
            "The snapshot has no GitHub user login. Public commits were not checked. "
            "A missing check is not a clearance."
        )
        result["recommended_verification_actions"] = [unchecked_action("github")]
        return finalize_report(result)

    login = _login(user) or ""
    summary["account"] = {
        "login": login,
        "id": user.get("id") if isinstance(user.get("id"), int) else None,
        "created_at": user.get("created_at") if isinstance(user.get("created_at"), str) else None,
        "profile_location": user.get("location") if isinstance(user.get("location"), str) else None,
        "public_email_present": bool(user.get("email")),
    }

    repos = _repo_rows(snapshot)
    commits = _commit_rows(snapshot)
    events = _event_rows(snapshot)
    fork_names = {_repo_full_name(repo) for repo in repos if repo.get("fork") is True}
    fork_names.discard("")

    parsed_commits = [_annotate_commit(commit, fork_names) for commit in commits]
    considered = [row for row in parsed_commits if row["author_stamp"] is not None or row["committer_stamp"] is not None]
    non_fork = [row for row in parsed_commits if not row["on_fork"]]
    summary["forensics"] = {
        "commits_in_snapshot": len(parsed_commits),
        "commits_with_dates": len(considered),
        "non_fork_commits": len(non_fork),
        "fork_commits_excluded_from_age_and_copy": sum(1 for row in parsed_commits if row["on_fork"]),
    }
    if any(row["on_fork"] for row in parsed_commits):
        summary["metadata_notes"].append(
            "Commits on forks were excluded from the artificial-age and copied-repo checks. "
            "Upstream history is older than the fork by construction."
        )
    if not parsed_commits:
        summary["metadata_notes"].append("No public commits were available to score.")

    owner = _owner_identity(user, non_fork, rules)
    indicators: list[dict[str, Any]] = []
    indicators.extend(_artificial_age(non_fork, user, rules, summary))
    indicators.extend(_author_committer_mismatch(non_fork, rules, summary))
    indicators.extend(_multiple_author_identities(non_fork, login, user, summary))
    indicators.extend(_copied_repositories(repos, non_fork, owner, rules, summary))
    indicators.extend(_sockpuppet_ring(login, repos, events, rules, summary))
    indicators.extend(_commit_timezones(parsed_commits, login, owner, claimed_location, rules, summary))
    _score_public_text(snapshot, parsed_commits, claimed_location, indicators, result)

    finalized, score = _finalize_score(indicators, rules["scoring"])
    result["matched_indicators"] = finalized
    result["risk_score"] = score
    result["severity"] = _severity_for(score, rules["scoring"]["severity_thresholds"])
    strong = _strong_categories(
        finalized,
        int(rules["scoring"]["pressure_question_min_category_weight"]),
    )
    result["recommended_verification_actions"] = _select_actions(
        rules["verification_questions"],
        strong,
        int(rules["scoring"]["pressure_question_min_category_weight"]),
    )
    return finalize_report(result)


def _audit_with_client(
    username: str,
    claimed_location: str,
    rules: dict[str, Any],
    client: httpx.Client,
) -> dict[str, Any]:
    api_meta = {
        "authenticated": _client_is_authenticated(client),
        "calls": 0,
        "rate_limit_remaining": None,
    }
    cleaned = username.strip()
    if not cleaned or not _LOGIN_RE.fullmatch(cleaned):
        result = _base_result(rules)
        result["status"] = "not_provided" if not cleaned else "invalid"
        result["note"] = (
            "No GitHub username was provided. Public commits were not checked."
            if not cleaned
            else f"Username {cleaned!r} is not a GitHub login. No request was sent."
        )
        result["timezone_and_metadata_summary"]["github_api"] = api_meta
        result["timezone_and_metadata_summary"]["metadata_notes"].append(
            result["note"] + " A missing check is not a clearance."
        )
        result["recommended_verification_actions"] = [unchecked_action("github")]
        return finalize_report(result)

    api = rules["api"]
    state = {"calls": 0, "remaining": None, "rate_limited": False, "partial": False, "notes": []}

    unauthenticated_budget = 30

    def get(path: str, *, params: dict[str, Any] | None = None, accept: str | None = None) -> _Fetched:
        if not api_meta["authenticated"] and state["calls"] >= unauthenticated_budget:
            state["partial"] = True
            state["notes"].append("Stopped at the unauthenticated request budget of 30.")
            return _Fetched(error="budget")
        fetched = _request(client, path, params=params, accept=accept)
        state["calls"] += 1
        if fetched.remaining is not None:
            state["remaining"] = fetched.remaining
        if fetched.rate_limited:
            state["rate_limited"] = True
        return fetched

    user_fetched = get(f"/users/{quote(cleaned, safe='')}")
    api_meta["calls"] = state["calls"]
    api_meta["rate_limit_remaining"] = state["remaining"]
    if user_fetched.rate_limited:
        return _stopped_result(
            rules,
            status="rate_limited",
            note=(
                f"GitHub rate-limited the user lookup for {cleaned!r}. The audit did not run. "
                "Set GITHUB_TOKEN to raise the hourly limit. A risk_score of 0 is not a clearance."
            ),
            api_meta=api_meta,
            claimed_location=claimed_location,
        )
    if user_fetched.status_code == 404:
        return _stopped_result(
            rules,
            status="not_found",
            note=(
                f"GitHub returned 404 for {cleaned!r}. No forensic score was computed. "
                "A risk_score of 0 is not a clearance."
            ),
            api_meta=api_meta,
            claimed_location=claimed_location,
        )
    if user_fetched.status_code == 401:
        return _stopped_result(
            rules,
            status="unauthorized",
            note=(
                "GitHub rejected GITHUB_TOKEN (HTTP 401). The audit did not run. "
                "A risk_score of 0 is not a clearance."
            ),
            api_meta=api_meta,
            claimed_location=claimed_location,
        )
    if not user_fetched.ok or not isinstance(user_fetched.data, dict):
        detail = user_fetched.error or f"HTTP {user_fetched.status_code}"
        return _stopped_result(
            rules,
            status="unavailable",
            note=(
                f"GitHub user lookup for {cleaned!r} failed ({detail}). The audit did not run. "
                "A risk_score of 0 is not a clearance."
            ),
            api_meta=api_meta,
            claimed_location=claimed_location,
        )

    user = user_fetched.data
    repos = _optional_list(
        get(
            f"/users/{quote(cleaned, safe='')}/repos",
            params={
                "per_page": int(api["repos_per_page"]),
                "type": "owner",
                "sort": "updated",
            },
        ),
        state,
        "repository list",
    )
    events = _optional_list(
        get(
            f"/users/{quote(cleaned, safe='')}/events/public",
            params={"per_page": int(api["events_per_page"])},
        ),
        state,
        "public events",
    )

    commit_repos = _select_commit_repos(repos, int(api["max_commit_repos"]))
    commits: list[dict[str, Any]] = []
    for repo in commit_repos:
        if state["rate_limited"]:
            state["partial"] = True
            break
        full_name = _repo_full_name(repo)
        owner_name, repo_name = full_name.split("/", 1)
        newest = get(
            f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}/commits",
            params={"per_page": int(api["commits_per_page"])},
        )
        page = _commit_page(newest, state, full_name)
        commits.extend(_tag_repo(page, full_name))
        last_url = _last_page_url(newest.headers.get("link") or newest.headers.get("Link"))
        if last_url and not state["rate_limited"] and not _is_first_page(last_url):
            oldest = _request(client, last_url)
            state["calls"] += 1
            if oldest.remaining is not None:
                state["remaining"] = oldest.remaining
            if oldest.rate_limited:
                state["rate_limited"] = True
                state["partial"] = True
            else:
                commits.extend(_tag_repo(_commit_page(oldest, state, full_name), full_name))

    commits = _dedupe_commits(commits)
    _recover_patch_offsets(client, commits, rules, state)

    if _budget_left(state, rules):
        _attach_stars_and_forks(client, repos, rules, state)
        _attach_repo_reviews(client, repos, events, rules, state)
        _attach_org_rosters(client, cleaned, events, rules, state)
        _attach_config_files(client, repos, rules, state)
        _attach_readme_and_issues(get, repos, state)
    else:
        state["partial"] = True
        state["notes"].append(
            "Stopped before stargazer, fork, org, config, or patch lookups because the "
            "GitHub rate-limit budget was low."
        )

    if int(api["repos_per_page"]) <= len(repos):
        state["notes"].append("The repository list was truncated at one page.")
        state["partial"] = True
    if int(api["events_per_page"]) <= len(events):
        state["notes"].append("The public event list was truncated at one page.")
        state["partial"] = True

    snapshot = {"user": user, "repos": repos, "commits": commits, "events": events}
    result = analyze_github_snapshot(snapshot, claimed_location)
    api_meta["calls"] = state["calls"]
    api_meta["rate_limit_remaining"] = state["remaining"]
    result["timezone_and_metadata_summary"]["github_api"] = api_meta
    notes = result["timezone_and_metadata_summary"]["metadata_notes"]
    for note in state["notes"]:
        if note not in notes:
            notes.append(note)
    if state["partial"] or state["rate_limited"]:
        result["status"] = "partial"
        notes.append(
            "The GitHub fetch stopped early, so this score can be incomplete. "
            "A risk_score of 0 is not a clearance."
        )
        if result["risk_score"] == 0:
            result["recommended_verification_actions"] = [_incomplete_action("partial")]
    return finalize_report(result)


def _github_client(rules: dict[str, Any], *, transport: httpx.BaseTransport | None) -> httpx.Client:
    api = rules["api"]
    headers = {
        "Accept": api["accept"],
        "User-Agent": api["user_agent"],
        "X-GitHub-Api-Version": api["api_version"],
    }
    token = os.environ.get(str(api["token_env"]), "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    timeout = float(api["timeout_seconds"])
    return httpx.Client(
        base_url=api["base_url"],
        headers=headers,
        timeout=httpx.Timeout(timeout, connect=min(5.0, timeout)),
        follow_redirects=True,
        transport=transport,
    )


def _client_is_authenticated(client: httpx.Client) -> bool:
    authorization = client.headers.get("Authorization", "")
    return authorization.lower().startswith("bearer ") and len(authorization) > 7


_ETAG_CACHE: dict[str, tuple[str, Any, str]] = {}


def _request(
    client: httpx.Client,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    accept: str | None = None,
) -> _Fetched:
    headers = {"Accept": accept} if accept else {}
    cache_key = path + "\n" + repr(sorted((params or {}).items()))
    cached = _ETAG_CACHE.get(cache_key)
    if cached is not None:
        headers["If-None-Match"] = cached[0]
    try:
        response = client.get(path, params=params, headers=headers or None)
    except httpx.HTTPError as exc:
        return _Fetched(error=mask_secrets(type(exc).__name__))
    if response.status_code == 304 and cached is not None:
        return _Fetched(
            status_code=200,
            data=cached[1],
            text=cached[2],
            headers=response.headers,
            remaining=_remaining(response.headers),
        )
    remaining = _remaining(response.headers)
    limited = _is_rate_limit(response)
    if limited:
        return _Fetched(
            status_code=response.status_code,
            headers=response.headers,
            rate_limited=True,
            remaining=remaining,
            text=_clip(response.text),
        )
    if accept == "application/vnd.github.patch":
        return _Fetched(
            status_code=response.status_code,
            text=response.text,
            headers=response.headers,
            remaining=remaining,
        )
    data = None
    error = None
    if response.status_code == 200:
        try:
            data = response.json()
        except ValueError:
            error = "invalid JSON"
    fetched = _Fetched(
        status_code=response.status_code,
        data=data,
        text=_clip(mask_secrets(response.text)),
        headers=response.headers,
        remaining=remaining,
        error=error,
    )
    etag = response.headers.get("etag")
    if etag and response.status_code == 200:
        _ETAG_CACHE[cache_key] = (etag, data, fetched.text)
    return fetched


def _is_rate_limit(response: httpx.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False
    if response.headers.get("X-RateLimit-Remaining") == "0":
        return True
    try:
        message = str(response.json().get("message", ""))
    except ValueError:
        message = response.text
    lowered = message.lower()
    return "rate limit" in lowered or "secondary rate" in lowered


def _remaining(headers: httpx.Headers) -> int | None:
    raw = headers.get("X-RateLimit-Remaining")
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _clip(text: str, limit: int = 180) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 14] + " [truncated]"


def _optional_list(fetched: _Fetched, state: dict[str, Any], label: str) -> list[dict[str, Any]]:
    if fetched.rate_limited:
        state["partial"] = True
        state["notes"].append(f"GitHub rate-limited the {label}.")
        return []
    if fetched.status_code in {404, 409}:
        return []
    if not fetched.ok or not isinstance(fetched.data, list):
        state["partial"] = True
        detail = fetched.error or f"HTTP {fetched.status_code}"
        state["notes"].append(f"The {label} could not be read ({detail}).")
        return []
    return [item for item in fetched.data if isinstance(item, dict)]


def _commit_page(fetched: _Fetched, state: dict[str, Any], full_name: str) -> list[dict[str, Any]]:
    if fetched.rate_limited:
        state["partial"] = True
        state["notes"].append(f"GitHub rate-limited commit history for {full_name}.")
        return []
    if fetched.status_code in {404, 409}:
        return []
    if not fetched.ok or not isinstance(fetched.data, list):
        state["partial"] = True
        detail = fetched.error or f"HTTP {fetched.status_code}"
        state["notes"].append(f"Commit history for {full_name} could not be read ({detail}).")
        return []
    return [item for item in fetched.data if isinstance(item, dict)]


def _select_commit_repos(repos: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    named = [repo for repo in repos if _repo_full_name(repo)]
    named.sort(key=lambda repo: (bool(repo.get("fork")), str(repo.get("pushed_at") or ""), _repo_full_name(repo)))
    non_forks = [repo for repo in named if not repo.get("fork")]
    forks = [repo for repo in named if repo.get("fork")]
    return (non_forks + forks)[:limit]


def _tag_repo(commits: list[dict[str, Any]], full_name: str) -> list[dict[str, Any]]:
    tagged = []
    for commit in commits:
        row = dict(commit)
        row.setdefault("repo", full_name)
        tagged.append(row)
    return tagged


def _dedupe_commits(commits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    kept = []
    for commit in commits:
        sha = str(commit.get("sha") or "")
        repo = str(commit.get("repo") or "")
        key = (repo, sha)
        if sha and key in seen:
            continue
        if sha:
            seen.add(key)
        kept.append(commit)
    return kept


def _last_page_url(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="last"' not in part:
            continue
        match = re.search(r"<([^>]+)>", part)
        if match:
            return match.group(1)
    return None


def _is_first_page(url: str) -> bool:
    pages = parse_qs(urlparse(url).query).get("page") or []
    return not pages or pages[0] == "1"


def _budget_left(state: dict[str, Any], rules: dict[str, Any]) -> bool:
    if state["rate_limited"]:
        return False
    remaining = state["remaining"]
    if remaining is None:
        return True
    return remaining >= int(rules["api"]["min_remaining_before_optional"])


def _recover_patch_offsets(
    client: httpx.Client,
    commits: list[dict[str, Any]],
    rules: dict[str, Any],
    state: dict[str, Any],
) -> None:
    needs_offset = []
    for commit in commits:
        raw = _author_date_raw(commit)
        if raw is None or raw.endswith("Z"):
            sha = commit.get("sha")
            repo = commit.get("repo")
            if isinstance(sha, str) and isinstance(repo, str) and "/" in repo:
                needs_offset.append(commit)
    if len(needs_offset) < 4:
        return
    if not _budget_left(state, rules):
        state["partial"] = True
        state["notes"].append(
            "Commit dates were UTC-normalized and the rate-limit budget was too low to request patches."
        )
        return
    recovered = 0
    for commit in needs_offset[: int(rules["api"]["max_patch_samples"])]:
        if not _budget_left(state, rules):
            state["partial"] = True
            break
        owner_name, repo_name = str(commit["repo"]).split("/", 1)
        sha = str(commit["sha"])
        fetched = _request(
            client,
            f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}/commits/{quote(sha, safe='')}",
            accept="application/vnd.github.patch",
        )
        state["calls"] += 1
        if fetched.remaining is not None:
            state["remaining"] = fetched.remaining
        if fetched.rate_limited:
            state["rate_limited"] = True
            state["partial"] = True
            state["notes"].append("GitHub rate-limited commit patch lookups.")
            break
        if fetched.status_code != 200:
            continue
        recovered_raw = _author_date_from_patch(fetched.text)
        if recovered_raw is None:
            continue
        _replace_author_date(commit, recovered_raw)
        recovered += 1
    if recovered:
        state["notes"].append(
            f"Recovered {recovered} author-date offsets from commit patches. "
            "The commits list had normalized those timestamps to UTC."
        )


def _author_date_from_patch(text: str) -> str | None:
    header = text.split("\n\n", 1)[0]
    match = _PATCH_DATE_RE.search(header)
    if match is None:
        return None
    try:
        parsed = parsedate_to_datetime(match.group(1).strip())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.isoformat()


def _author_date_raw(commit: dict[str, Any]) -> str | None:
    commit_block = commit.get("commit")
    if not isinstance(commit_block, dict):
        return None
    author = commit_block.get("author")
    if not isinstance(author, dict):
        return None
    raw = author.get("date")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _replace_author_date(commit: dict[str, Any], raw: str) -> None:
    commit_block = commit.get("commit")
    if not isinstance(commit_block, dict):
        return
    author = commit_block.get("author")
    if isinstance(author, dict):
        author["date"] = raw


def _attach_stars_and_forks(
    client: httpx.Client,
    repos: list[dict[str, Any]],
    rules: dict[str, Any],
    state: dict[str, Any],
) -> None:
    api = rules["api"]
    targets = [repo for repo in repos if not repo.get("fork") and _repo_full_name(repo)]
    targets = targets[: int(api["max_star_fork_repos"])]
    for repo in targets:
        if not _budget_left(state, rules):
            state["partial"] = True
            return
        owner_name, repo_name = _repo_full_name(repo).split("/", 1)
        prefix = f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}"
        stargazers = _request(client, f"{prefix}/stargazers", params={"per_page": int(api["stargazers_per_page"])})
        state["calls"] += 1
        if stargazers.remaining is not None:
            state["remaining"] = stargazers.remaining
        if stargazers.rate_limited:
            state["rate_limited"] = True
            state["partial"] = True
            state["notes"].append("GitHub rate-limited stargazer lookups.")
            return
        if stargazers.ok and isinstance(stargazers.data, list):
            repo["stargazers"] = [item for item in stargazers.data if isinstance(item, dict)]
        forks = _request(client, f"{prefix}/forks", params={"per_page": int(api["forks_per_page"])})
        state["calls"] += 1
        if forks.remaining is not None:
            state["remaining"] = forks.remaining
        if forks.rate_limited:
            state["rate_limited"] = True
            state["partial"] = True
            state["notes"].append("GitHub rate-limited fork lookups.")
            return
        if forks.ok and isinstance(forks.data, list):
            repo["forks"] = [item for item in forks.data if isinstance(item, dict)]


def _attach_repo_reviews(
    client: httpx.Client,
    repos: list[dict[str, Any]],
    events: list[dict[str, Any]],
    rules: dict[str, Any],
    state: dict[str, Any],
) -> None:
    api = rules["api"]
    targets = [repo for repo in repos if not repo.get("fork") and _repo_full_name(repo)]
    for repo in targets[: int(api["max_repo_event_repos"])]:
        if not _budget_left(state, rules):
            state["partial"] = True
            return
        owner_name, repo_name = _repo_full_name(repo).split("/", 1)
        fetched = _request(
            client,
            f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}/events",
            params={"per_page": int(api["repo_events_per_page"])},
        )
        state["calls"] += 1
        if fetched.remaining is not None:
            state["remaining"] = fetched.remaining
        if fetched.rate_limited:
            state["rate_limited"] = True
            state["partial"] = True
            state["notes"].append("GitHub rate-limited repository event lookups.")
            return
        if not fetched.ok or not isinstance(fetched.data, list):
            continue
        for item in fetched.data:
            if isinstance(item, dict) and item.get("type") == "PullRequestReviewEvent":
                events.append(item)


def _attach_org_rosters(
    client: httpx.Client,
    username: str,
    events: list[dict[str, Any]],
    rules: dict[str, Any],
    state: dict[str, Any],
) -> None:
    api = rules["api"]
    if not _budget_left(state, rules):
        state["partial"] = True
        return
    fetched = _request(
        client,
        f"/users/{quote(username, safe='')}/orgs",
        params={"per_page": int(api["orgs_per_page"])},
    )
    state["calls"] += 1
    if fetched.remaining is not None:
        state["remaining"] = fetched.remaining
    if fetched.rate_limited:
        state["rate_limited"] = True
        state["partial"] = True
        state["notes"].append("GitHub rate-limited organization lookups.")
        return
    if not fetched.ok or not isinstance(fetched.data, list):
        return
    orgs = [item for item in fetched.data if isinstance(item, dict) and _login(item)]
    for org in orgs[: int(api["max_org_rosters"])]:
        if not _budget_left(state, rules):
            state["partial"] = True
            return
        org_login = _login(org) or ""
        members = _request(
            client,
            f"/orgs/{quote(org_login, safe='')}/public_members",
            params={"per_page": int(api["org_members_per_page"])},
        )
        state["calls"] += 1
        if members.remaining is not None:
            state["remaining"] = members.remaining
        if members.rate_limited:
            state["rate_limited"] = True
            state["partial"] = True
            state["notes"].append("GitHub rate-limited public org member lookups.")
            return
        if not members.ok or not isinstance(members.data, list):
            continue
        roster = [item for item in members.data if isinstance(item, dict)]
        if len(roster) >= int(api["org_members_per_page"]):
            state["notes"].append(
                f"Org {org_login} public member list filled a page and was not treated as a closed roster."
            )
            continue
        logins = {_login(item) for item in roster}
        logins.discard(None)
        if username not in logins and username.casefold() not in {str(item).casefold() for item in logins}:
            roster.append({"login": username})
        events.append(
            {
                "type": "OrgPublicMembers",
                "org": {"login": org_login},
                "payload": {"members": roster},
            }
        )


def _attach_config_files(
    client: httpx.Client,
    repos: list[dict[str, Any]],
    rules: dict[str, Any],
    state: dict[str, Any],
) -> None:
    api = rules["api"]
    targets = [repo for repo in repos if not repo.get("fork") and _repo_full_name(repo)]
    for repo in targets[: int(api["max_config_repos"])]:
        files: dict[str, str] = {}
        owner_name, repo_name = _repo_full_name(repo).split("/", 1)
        for path in api["config_paths"]:
            if not _budget_left(state, rules):
                state["partial"] = True
                if files:
                    repo["files"] = files
                return
            fetched = _request(
                client,
                f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}/contents/{quote(path, safe='')}",
            )
            state["calls"] += 1
            if fetched.remaining is not None:
                state["remaining"] = fetched.remaining
            if fetched.rate_limited:
                state["rate_limited"] = True
                state["partial"] = True
                state["notes"].append("GitHub rate-limited config-file lookups.")
                if files:
                    repo["files"] = files
                return
            text = _decode_contents(fetched)
            if text:
                files[path] = text
        if files:
            repo["files"] = files


def _decode_contents(fetched: _Fetched) -> str | None:
    if fetched.status_code in {404, 403} or not fetched.ok or not isinstance(fetched.data, dict):
        return None
    if fetched.data.get("encoding") != "base64" or not isinstance(fetched.data.get("content"), str):
        return None
    size = fetched.data.get("size")
    if isinstance(size, int) and size > 200_000:
        return None
    try:
        raw = base64.b64decode(fetched.data["content"], validate=False)
    except (ValueError, TypeError):
        return None
    return raw.decode("utf-8", errors="replace")


def _stopped_result(
    rules: dict[str, Any],
    *,
    status: str,
    note: str,
    api_meta: dict[str, Any],
    claimed_location: str,
) -> dict[str, Any]:
    result = _base_result(rules)
    result["status"] = status
    summary = result["timezone_and_metadata_summary"]
    summary["claimed_location"] = claimed_location
    summary["github_api"] = api_meta
    summary["metadata_notes"].append(note)
    result["recommended_verification_actions"] = [_incomplete_action(status)]
    return finalize_report(result)


def _incomplete_action(status: str) -> dict[str, Any]:
    return {
        "id": "audit_did_not_finish",
        "ko": "GitHub 조회가 끝나지 않았습니다. 점수 0은 통과가 아닙니다. 사용자 이름과 GITHUB_TOKEN을 확인한 뒤 다시 실행하세요.",
        "en": (
            "The GitHub audit did not finish. A score of 0 is not a clearance. "
            "Check the username and GITHUB_TOKEN, then run the audit again. "
            "SOC: do not file this as a clean account."
        ),
        "triggered_by": [status],
    }


def _base_result(rules: dict[str, Any]) -> dict[str, Any]:
    result = empty_result("github_forensics", rules_version=rules.get("version"))
    notes = result["timezone_and_metadata_summary"]["metadata_notes"]
    for note in rules.get("standing_notes", []):
        notes.append(note)
    return result


def _repo_rows(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    repos = snapshot.get("repos") or []
    if not isinstance(repos, list):
        return []
    return [repo for repo in repos if isinstance(repo, dict)]


def _event_rows(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    events = snapshot.get("events") or []
    if not isinstance(events, list):
        return []
    return [event for event in events if isinstance(event, dict)]


def _commit_rows(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    raw = snapshot.get("commits") or []
    rows: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        for repo_name, commits in raw.items():
            if not isinstance(commits, list):
                continue
            for commit in commits:
                if isinstance(commit, dict):
                    item = dict(commit)
                    item.setdefault("repo", str(repo_name))
                    rows.append(item)
        return rows
    if isinstance(raw, list):
        return [commit for commit in raw if isinstance(commit, dict)]
    return []


def _score_public_text(
    snapshot: dict[str, Any],
    parsed_commits: list[dict[str, Any]],
    claimed_location: str,
    indicators: list[dict[str, Any]],
    result: dict[str, Any],
) -> None:
    """Scan commit messages, READMEs, issues, and PR text already in the snapshot.

    Live audit also fetches one README and one issue page when the request
    budget still allows it. The claimed location is an explicit claim for the
    contradiction check. It is not itself a marker.
    """
    chunks: list[str] = []
    places: list[dict[str, Any]] = []
    for row in parsed_commits:
        message = row.get("message") if isinstance(row.get("message"), str) else ""
        if message.strip():
            chunks.append(message)
            places.append({"kind": "commit_message"})
    for repo in _repo_rows(snapshot):
        readme = repo.get("readme")
        if isinstance(readme, str) and readme.strip():
            chunks.append(readme)
            places.append({"kind": "readme"})
        files = repo.get("files")
        if isinstance(files, dict):
            for body in files.values():
                if isinstance(body, str) and body.strip():
                    chunks.append(body)
                    places.append({"kind": "code_comment"})
        for row in repo.get("issues") or []:
            if not isinstance(row, dict):
                continue
            title = row.get("title") if isinstance(row.get("title"), str) else ""
            body = row.get("body") if isinstance(row.get("body"), str) else ""
            text = f"{title}\n{body}".strip()
            if text:
                chunks.append(text)
                places.append({"kind": "issue_or_pr"})
    for key, kind in (("issues", "issue_or_pr"), ("pulls", "issue_or_pr"), ("pull_requests", "issue_or_pr")):
        rows = snapshot.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            title = row.get("title") if isinstance(row.get("title"), str) else ""
            body = row.get("body") if isinstance(row.get("body"), str) else ""
            text = f"{title}\n{body}".strip()
            if text:
                chunks.append(text)
                places.append({"kind": kind})
    if not chunks and not claimed_location.strip():
        return
    scanned = f"Location: {claimed_location}\n" + "\n".join(chunks)
    linguistic = scan_linguistic(scanned, include_context=True, places=places or None)
    result["reference_context"] = linguistic.get("reference_context")
    for item in linguistic.get("matched_indicators") or []:
        if item.get("category") in SCORED_TEXT_CATEGORIES:
            indicators.append(dict(item))


def _attach_readme_and_issues(get: Any, repos: list[dict[str, Any]], state: dict[str, Any]) -> None:
    """One README and one issue page, and only while the budget remains."""
    for repo in repos:
        if repo.get("fork"):
            continue
        full_name = _repo_full_name(repo)
        if "/" not in full_name:
            continue
        owner_name, repo_name = full_name.split("/", 1)
        readme = get(
            f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}/readme",
        )
        if getattr(readme, "rate_limited", False):
            state["rate_limited"] = True
            state["partial"] = True
            return
        text = _decode_contents(readme)
        if text:
            repo["readme"] = text[:20000]
        issues = get(
            f"/repos/{quote(owner_name, safe='')}/{quote(repo_name, safe='')}/issues",
            params={"per_page": 5, "state": "all"},
        )
        if getattr(issues, "rate_limited", False):
            state["rate_limited"] = True
            state["partial"] = True
            return
        data = getattr(issues, "data", None)
        if isinstance(data, list):
            kept = []
            for row in data[:5]:
                if isinstance(row, dict):
                    kept.append(
                        {
                            "title": row.get("title") if isinstance(row.get("title"), str) else "",
                            "body": row.get("body") if isinstance(row.get("body"), str) else "",
                        }
                    )
            if kept:
                repo["issues"] = kept
        return


def _annotate_commit(commit: dict[str, Any], fork_names: set[str]) -> dict[str, Any]:
    repo = commit.get("repo") or commit.get("repository")
    if isinstance(repo, dict):
        repo_name = str(repo.get("full_name") or repo.get("name") or "")
    else:
        repo_name = str(repo or "")
    author_login = _login(commit.get("author"))
    committer_login = _login(commit.get("committer"))
    commit_block = commit.get("commit") if isinstance(commit.get("commit"), dict) else {}
    git_author = commit_block.get("author") if isinstance(commit_block.get("author"), dict) else {}
    git_committer = commit_block.get("committer") if isinstance(commit_block.get("committer"), dict) else {}
    message = commit_block.get("message") if isinstance(commit_block.get("message"), str) else ""
    return {
        "sha": str(commit.get("sha") or ""),
        "repo": repo_name,
        "on_fork": repo_name in fork_names,
        "author_login": author_login,
        "committer_login": committer_login,
        "author_name": str(git_author.get("name") or "").strip(),
        "author_email": _clean_email(git_author.get("email")),
        "committer_email": _clean_email(git_committer.get("email")),
        "author_stamp": _parse_stamp(git_author.get("date")),
        "committer_stamp": _parse_stamp(git_committer.get("date")),
        "message": message,
    }


def _parse_stamp(value: Any) -> _Stamp | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        return _Stamp(parsed.astimezone(timezone.utc), None, raw)
    normalized = raw.replace(" ", "T")
    match = re.search(r"([+-]\d{2})(\d{2})$", normalized)
    if match and ":" not in normalized[-6:]:
        normalized = normalized[:-5] + match.group(1) + ":" + match.group(2)
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        try:
            parsed = parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
    if parsed.tzinfo is None:
        return _Stamp(parsed.replace(tzinfo=timezone.utc), None, raw)
    offset = parsed.utcoffset()
    hours = None if offset is None else offset.total_seconds() / 3600
    return _Stamp(parsed.astimezone(timezone.utc), hours, raw)


def _clean_email(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip().casefold()
    if "@" not in text or text.startswith("@"):
        return None
    return text


def _login(node: Any) -> str | None:
    if isinstance(node, str) and node.strip():
        return node.strip()
    if isinstance(node, dict):
        value = node.get("login")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _repo_full_name(repo: dict[str, Any]) -> str:
    full = repo.get("full_name")
    if isinstance(full, str) and "/" in full:
        return full
    owner = _login(repo.get("owner"))
    name = repo.get("name")
    if owner and isinstance(name, str) and name and "/" not in name:
        return f"{owner}/{name}"
    return ""


def _repo_owner_login(repo: dict[str, Any]) -> str | None:
    owner = _login(repo.get("owner"))
    if owner:
        return owner
    full = _repo_full_name(repo)
    if "/" in full:
        return full.split("/", 1)[0]
    return None


def _owner_identity(
    user: dict[str, Any],
    non_fork_commits: list[dict[str, Any]],
    rules: dict[str, Any],
) -> _Owner:
    login = _login(user) or ""
    user_id = user.get("id") if isinstance(user.get("id"), int) else None
    owner = _Owner(login=login, user_id=user_id)
    public = _clean_email(user.get("email"))
    if public:
        _remember_owner_email(owner, public, rules)
    _remember_owner_email(owner, f"{login.casefold()}@users.noreply.github.com", rules)
    if user_id is not None:
        _remember_owner_email(owner, f"{user_id}+{login.casefold()}@users.noreply.github.com", rules)
    login_key = login.casefold()
    for commit in non_fork_commits:
        author_login = (commit["author_login"] or "").casefold()
        if author_login == login_key and commit["author_email"]:
            _remember_owner_email(owner, commit["author_email"], rules)
    return owner


def _remember_owner_email(owner: _Owner, email: str, rules: dict[str, Any]) -> None:
    cleaned = email.casefold()
    owner.emails.add(cleaned)
    domain = cleaned.split("@", 1)[-1]
    public = {item.casefold() for item in rules["copied_repo"]["public_mailbox_domains"]}
    if domain and domain not in public and not domain.endswith("noreply.github.com") and domain != "github.com":
        owner.custom_domains.add(domain)


def _email_class(email: str | None, owner: _Owner, rules: dict[str, Any]) -> str:
    if not email:
        return "invalid"
    if _is_bot_email(email, rules):
        return "bot"
    if email in owner.emails:
        return "own"
    if _is_own_noreply(email, owner):
        return "own"
    domain = email.split("@", 1)[-1]
    if domain in owner.custom_domains:
        return "own"
    return "foreign"


def _is_own_noreply(email: str, owner: _Owner) -> bool:
    login = owner.login.casefold()
    if email == f"{login}@users.noreply.github.com":
        return True
    if owner.user_id is not None and email == f"{owner.user_id}+{login}@users.noreply.github.com":
        return True
    return False


def _is_bot_email(email: str, rules: dict[str, Any]) -> bool:
    bots = {item.casefold() for item in rules["copied_repo"]["bot_emails"]}
    if email.casefold() in bots:
        return True
    local = email.split("@", 1)[0]
    return local.endswith("[bot]")


def _is_bot_login(login: str, rules: dict[str, Any]) -> bool:
    lowered = login.casefold()
    if lowered.endswith("[bot]"):
        return True
    bots = {item.casefold() for item in rules["copied_repo"]["bot_logins"]}
    return lowered in bots


def _artificial_age(
    non_fork: list[dict[str, Any]],
    user: dict[str, Any],
    rules: dict[str, Any],
    summary: dict[str, Any],
) -> list[dict[str, Any]]:
    created = _parse_stamp(user.get("created_at"))
    block = rules["artificial_age"]
    stats: dict[str, Any] = {
        "account_created_at": created.raw if created else None,
        "backdated_commits": 0,
        "median_days_before_account": None,
        "max_days_before_account": None,
        "earliest_author_date": None,
    }
    summary["artificial_age"] = stats
    if created is None:
        summary["metadata_notes"].append("The account has no created_at, so artificial age was not scored.")
        return []
    gaps: list[tuple[float, dict[str, Any]]] = []
    for commit in non_fork:
        stamp = commit["author_stamp"]
        if stamp is None:
            continue
        days = (created.utc - stamp.utc).total_seconds() / 86400
        if days >= float(block["min_days"]):
            gaps.append((days, commit))
    stats["backdated_commits"] = len(gaps)
    if not gaps:
        return []
    day_values = [item[0] for item in gaps]
    median_days = float(statistics.median(day_values))
    stats["median_days_before_account"] = round(median_days, 1)
    stats["max_days_before_account"] = round(max(day_values), 1)
    earliest = min(gaps, key=lambda item: item[1]["author_stamp"].utc)
    stats["earliest_author_date"] = earliest[1]["author_stamp"].utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    if len(gaps) < int(block["min_commits"]):
        summary["metadata_notes"].append(
            f"{len(gaps)} non-fork commit(s) predate the account by at least {int(block['min_days'])} days, "
            f"below the {int(block['min_commits'])}-commit floor, so artificial age was not scored."
        )
        return []
    weight, label = _age_band(median_days, block)
    if weight <= 0:
        return []
    sample = []
    for _days, commit in sorted(gaps, key=lambda item: item[1]["author_stamp"].utc)[:3]:
        sha = commit["sha"][:7] or "n/a"
        sample.append(f"{commit['repo'] or 'unknown'}@{sha} {commit['author_stamp'].raw}")
    evidence = (
        f"{sample[0]}; {len(gaps)} non-fork commits before created_at {created.raw} "
        f"(median {median_days:.0f} days, band {label})"
    )
    if len(sample) > 1:
        evidence += "; also " + ", ".join(sample[1:])
    return [_indicator("artificial_account_age", evidence, weight, block["description"])]


def _age_band(median_days: float, block: dict[str, Any]) -> tuple[int, str]:
    chosen: dict[str, Any] | None = None
    for band in block["bands"]:
        if median_days >= float(band["min_days"]) and (chosen is None or float(band["min_days"]) > float(chosen["min_days"])):
            chosen = band
    if chosen is None:
        return 0, ""
    return int(chosen["weight"]), str(chosen["label"])


def _author_committer_mismatch(
    non_fork: list[dict[str, Any]],
    rules: dict[str, Any],
    summary: dict[str, Any],
) -> list[dict[str, Any]]:
    block = rules["author_committer_mismatch"]
    compared = 0
    gaps: list[float] = []
    samples: list[str] = []
    for commit in non_fork:
        author = commit["author_stamp"]
        committer = commit["committer_stamp"]
        if author is None or committer is None:
            continue
        compared += 1
        days = abs((author.utc - committer.utc).total_seconds()) / 86400
        if days >= float(block["min_gap_days"]):
            gaps.append(days)
            if len(samples) < 3:
                sha = commit["sha"][:7] or "n/a"
                samples.append(f"{commit['repo'] or 'unknown'}@{sha} {days:.0f}d")
    fraction = (len(gaps) / compared) if compared else 0.0
    median_gap = float(statistics.median(gaps)) if gaps else 0.0
    summary["author_committer_mismatch"] = {
        "commits_compared": compared,
        "mismatched": len(gaps),
        "fraction": round(fraction, 3),
        "median_abs_days": round(median_gap, 1) if gaps else None,
        "max_abs_days": round(max(gaps), 1) if gaps else None,
    }
    if len(gaps) < int(block["min_commits"]) or fraction < float(block["min_fraction"]):
        return []
    weight = int(block["strong_weight"] if median_gap >= float(block["strong_gap_days"]) else block["weight"])
    evidence = (
        f"{len(gaps)}/{compared} non-fork commits have |author.date - committer.date| "
        f">= {int(block['min_gap_days'])} days (median {median_gap:.0f} days, fraction {fraction:.2f})"
    )
    if samples:
        evidence += "; e.g. " + ", ".join(samples)
    description = (
        block["description"]
        + " Benign explanations include rebase, cherry-pick, and migration. "
        + "Only commits whose author date is before the account was created are structurally impossible."
    )
    return [_indicator("author_committer_date_mismatch", evidence, weight, description)]


def _multiple_author_identities(
    non_fork: list[dict[str, Any]],
    login: str,
    user: dict[str, Any],
    summary: dict[str, Any],
) -> list[dict[str, Any]]:
    """Two or more git author identities on the owner's non-fork commits.

    Co-authored-by trailers are pair-programming notes and are not counted.
    A noreply address that belongs to the owner is not a second identity.
    """
    del user
    seen: dict[str, str] = {}
    owner_login = login.casefold()
    for commit in non_fork:
        author_login = str(commit.get("author_login") or "").casefold()
        committer_login = str(commit.get("committer_login") or "").casefold()
        linked = author_login or committer_login
        # A commit with no GitHub login still has an author name and email.
        if linked and owner_login not in {author_login, committer_login}:
            continue
        message = str(commit.get("message") or "")
        if re.search(r"(?im)^co-authored-by:", message):
            continue
        name = str(commit.get("author_name") or "").strip()
        email = str(commit.get("author_email") or "").strip().casefold()
        if not name and not email:
            continue
        if not name:
            name = email
        if email.endswith("users.noreply.github.com") and login.casefold() in email:
            continue
        if _bot_identity(name, email, author_login, committer_login):
            continue
        key = _author_identity_key(name)
        seen.setdefault(key, name)
    summary["author_identities"] = list(seen.values())[:8]
    if len(seen) < 2:
        return []
    outsiders = [label for key, label in seen.items() if login.casefold() not in key]
    shown = ", ".join((outsiders or list(seen.values()))[:4])
    return [
        _indicator(
            "multiple_git_authors",
            f"commits under {shown}",
            18,
            "The owner's non-fork commits use more than one author identity. "
            "Co-authored-by trailers are excluded. "
            "A shared maintainer account the employer already knows is a benign explanation. "
            "Ask which person typed each commit. This is not an origin finding.",
        )
    ]


_BOT_MARK = re.compile(r"(?i)\[bot\]|dependabot|github-actions|renovate")


def _bot_identity(name: str, email: str, author_login: str, committer_login: str) -> bool:
    blob = " ".join((name, email, author_login, committer_login))
    return _BOT_MARK.search(blob) is not None


def _author_identity_key(name: str) -> str:
    """Drop a middle initial so Mina J. Cho and Mina Cho count as one person."""
    parts = [part.strip(".") for part in re.split(r"[\s,]+", name.casefold()) if part.strip(".")]
    kept = [part for part in parts if len(part) > 1]
    if len(kept) >= 2:
        return f"{kept[0]} {kept[-1]}"
    return " ".join(kept or parts)


def _copied_repositories(
    repos: list[dict[str, Any]],
    non_fork: list[dict[str, Any]],
    owner: _Owner,
    rules: dict[str, Any],
    summary: dict[str, Any],
) -> list[dict[str, Any]]:
    block = rules["copied_repo"]
    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for commit in non_fork:
        by_repo[commit["repo"] or ""].append(commit)
    files_by_repo = {_repo_full_name(repo): _repo_files(repo) for repo in repos if not repo.get("fork")}
    comments_by_repo = {_repo_full_name(repo): _repo_comments(repo) for repo in repos if not repo.get("fork")}
    flagged: list[dict[str, Any]] = []
    for repo_name, commits in sorted(by_repo.items()):
        if not repo_name:
            continue
        foreign = 0
        own = 0
        domains: Counter[str] = Counter()
        for commit in commits:
            author_login = str(commit.get("author_login") or "").casefold()
            if not author_login:
                continue
            if author_login == owner.login.casefold():
                own += 1
                continue
            kind = _email_class(commit["author_email"], owner, rules)
            if kind == "foreign" and commit["author_email"]:
                foreign += 1
                domains[commit["author_email"].split("@", 1)[-1]] += 1
            elif kind == "own":
                own += 1
        scored = foreign + own
        fraction = (foreign / scored) if scored else 0.0
        commit_hit = foreign >= int(block["min_foreign_commits"]) and fraction >= float(block["min_fraction"])
        config_domains = _foreign_domains_in_text(
            "\n".join(files_by_repo.get(repo_name, {}).values()),
            owner,
            rules,
        )
        comment_domains = _repeated_comment_domains(
            comments_by_repo.get(repo_name, []),
            owner,
            rules,
            int(block["min_comment_hits"]),
        )
        config_hit = bool(config_domains)
        comment_hit = bool(comment_domains)
        if not commit_hit and not config_hit and not comment_hit:
            continue
        if commit_hit:
            weight = int(block["commit_weight"])
            if config_hit or comment_hit:
                weight += int(block["corroboration_bump"])
        else:
            weight = int(block["config_or_comment_weight"])
        dominant = domains.most_common(1)
        dominant_label = dominant[0][0] if dominant else (sorted(config_domains or comment_domains)[:1] or ["unknown"])[0]
        flagged.append(
            {
                "repo": repo_name,
                "foreign_commits": foreign,
                "own_commits": own,
                "fraction": round(fraction, 3),
                "dominant_domain": dominant_label,
                "config_files": sorted(files_by_repo.get(repo_name, {})),
                "config_domains": sorted(config_domains),
                "comment_domains": sorted(comment_domains),
                "weight": weight,
            }
        )
    summary["copied_repositories"] = [
        {key: value for key, value in item.items() if key != "weight"} for item in flagged
    ]
    if not flagged:
        return []
    flagged.sort(key=lambda item: (-item["weight"], -item["foreign_commits"], item["repo"]))
    weight = min(int(rules["scoring"]["category_caps"]["copied_repository"]), max(item["weight"] for item in flagged))
    parts = []
    for item in flagged[:3]:
        piece = ""
        if item["config_files"]:
            piece = f"config {','.join(item['config_files'])} "
        piece += (
            f"{item['repo']} non-fork {item['foreign_commits']}/{item['foreign_commits'] + item['own_commits']} "
            f"commits domain {item['dominant_domain']}"
        )
        if item["comment_domains"]:
            piece += f"; comments {','.join(item['comment_domains'])}"
        parts.append(piece)
    evidence = "; ".join(parts)
    return [_indicator("copied_repository", evidence, weight, block["description"])]


def _repo_files(repo: dict[str, Any]) -> dict[str, str]:
    files = repo.get("files") or {}
    if not isinstance(files, dict):
        return {}
    return {str(name): text for name, text in files.items() if isinstance(text, str)}


def _repo_comments(repo: dict[str, Any]) -> list[str]:
    raw = repo.get("commit_comments") or repo.get("comments") or []
    if not isinstance(raw, list):
        return []
    bodies = []
    for item in raw:
        if isinstance(item, str):
            bodies.append(item)
        elif isinstance(item, dict) and isinstance(item.get("body"), str):
            bodies.append(item["body"])
    return bodies


def _foreign_domains_in_text(text: str, owner: _Owner, rules: dict[str, Any]) -> set[str]:
    domains: set[str] = set()
    saw_own = False
    for match in _EMAIL_RE.finditer(text or ""):
        email = match.group(1).casefold()
        kind = _email_class(email, owner, rules)
        if kind == "own":
            saw_own = True
        elif kind == "foreign":
            domains.add(email.split("@", 1)[-1])
    if saw_own:
        return set()
    return domains


def _repeated_comment_domains(
    bodies: list[str],
    owner: _Owner,
    rules: dict[str, Any],
    minimum: int,
) -> set[str]:
    counts: Counter[str] = Counter()
    for body in bodies:
        for match in _EMAIL_RE.finditer(body):
            email = match.group(1).casefold()
            if _email_class(email, owner, rules) == "foreign":
                counts[email] += 1
    return {email.split("@", 1)[-1] for email, count in counts.items() if count >= minimum}


def _sockpuppet_ring(
    login: str,
    repos: list[dict[str, Any]],
    events: list[dict[str, Any]],
    rules: dict[str, Any],
    summary: dict[str, Any],
) -> list[dict[str, Any]]:
    block = rules["sockpuppet"]
    edges, org_names = _ring_edges(login, repos, events, rules)
    scored = _best_ring(login, edges, block)
    summary["sockpuppet"] = {
        "index": round(scored["index"], 4),
        "closure": round(scored["closure"], 4),
        "reciprocity": round(scored["reciprocity"], 4),
        "member_count": len(scored["members"]),
        "hop_limit": 1,
        "edge_counts": scored["edge_counts"],
        "orgs_observed_count": len(org_names),
    }
    if scored["orgs_used"]:
        summary["metadata_notes"].append(
            "Org edges use the supplied roster only. A public member list can omit private members, "
            "so closure can be overstated."
        )
    if scored["index"] < float(block["min_index"]) or len(scored["members"]) < int(block["min_members_including_subject"]):
        return []
    weight = int(round(scored["index"] * int(block["max_weight"])))
    if weight <= 0:
        return []
    counts = scored["edge_counts"]
    evidence = (
        f"closure={scored['closure']:.2f} reciprocity={scored['reciprocity']:.2f} "
        f"index={scored['index']:.2f} member_count={len(scored['members'])} hop_limit=1 "
        f"edges fork={counts.get('fork', 0)} star={counts.get('star', 0)} "
        f"approve={counts.get('approve', 0)} org={counts.get('org', 0)}"
    )
    return [_indicator("sockpuppet_ring", evidence, weight, block["description"])]


def _ring_edges(
    subject: str,
    repos: list[dict[str, Any]],
    events: list[dict[str, Any]],
    rules: dict[str, Any],
) -> tuple[list[tuple[str, str, str]], set[str]]:
    edges: list[tuple[str, str, str]] = []
    org_names: set[str] = set()
    max_roster = int(rules["sockpuppet"]["max_org_roster"])

    def add(source: str | None, target: str | None, kind: str) -> None:
        if not source or not target:
            return
        if source.casefold() == target.casefold():
            return
        if _is_bot_login(source, rules) or _is_bot_login(target, rules):
            return
        edges.append((source, target, kind))

    def add_roster(logins: list[str], org_name: str | None) -> None:
        cleaned: list[str] = []
        seen: set[str] = set()
        for login in logins:
            if _is_bot_login(login, rules):
                continue
            key = login.casefold()
            if key in seen:
                continue
            seen.add(key)
            cleaned.append(login)
        if org_name:
            org_names.add(org_name)
        if len(cleaned) < 2 or len(cleaned) > max_roster:
            return
        for index, left in enumerate(cleaned):
            for right in cleaned[index + 1 :]:
                add(left, right, "org")
                add(right, left, "org")

    for repo in repos:
        owner = _repo_owner_login(repo)
        for stargazer in _as_list(repo.get("stargazers")):
            add(_login(stargazer), owner, "star")
        for fork in _as_list(repo.get("forks")):
            if isinstance(fork, str):
                add(fork, owner, "fork")
            elif isinstance(fork, dict):
                add(_login(fork.get("owner")) or _login(fork), owner, "fork")

    for event in events:
        event_type = str(event.get("type") or "")
        actor = _login(event.get("actor"))
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        if event_type == "WatchEvent":
            add(actor, _event_repo_owner(event), "star")
        elif event_type == "ForkEvent":
            add(actor, _event_repo_owner(event), "fork")
        elif event_type == "PullRequestReviewEvent":
            state = ""
            review = payload.get("review")
            if isinstance(review, dict) and review.get("state"):
                state = str(review.get("state"))
            elif payload.get("state"):
                state = str(payload.get("state"))
            if state.casefold() != "approved":
                continue
            pull = payload.get("pull_request") if isinstance(payload.get("pull_request"), dict) else {}
            add(actor, _login(pull.get("user")), "approve")
        elif event_type in {"OrgPublicMembers", "OrganizationRoster"}:
            members = payload.get("members") or event.get("members") or []
            logins = [login for item in _as_list(members) if (login := _login(item))]
            org = _login(event.get("org")) or _login(payload.get("org"))
            add_roster(logins, org)
        elif event_type == "MembershipEvent":
            member = _login(payload.get("member"))
            org = _login(event.get("org"))
            if member and org and str(payload.get("action") or "").casefold() == "added":
                add(member, subject, "org")
                add(subject, member, "org")
                if org:
                    org_names.add(org)
    return edges, org_names


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def _event_repo_owner(event: dict[str, Any]) -> str | None:
    repo = event.get("repo")
    if isinstance(repo, dict):
        name = repo.get("name") or repo.get("full_name") or ""
        if isinstance(name, str) and "/" in name:
            return name.split("/", 1)[0]
        return _login(repo.get("owner"))
    return None


def _best_ring(subject: str, edges: list[tuple[str, str, str]], block: dict[str, Any]) -> dict[str, Any]:
    empty = {
        "index": 0.0,
        "closure": 0.0,
        "reciprocity": 0.0,
        "members": [],
        "edge_counts": {},
        "orgs_used": False,
    }
    if not subject or not edges:
        return empty
    display: dict[str, str] = {subject.casefold(): subject}
    pair: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for source, target, kind in edges:
        src = source.casefold()
        dst = target.casefold()
        if src == dst:
            continue
        display.setdefault(src, source)
        display.setdefault(dst, target)
        pair[(src, dst)][kind] += 1

    subject_key = subject.casefold()
    weight_to_subject: Counter[str] = Counter()
    for (src, dst), kinds in pair.items():
        weight = sum(kinds.values())
        if src == subject_key and dst != subject_key:
            weight_to_subject[dst] += weight
        elif dst == subject_key and src != subject_key:
            weight_to_subject[src] += weight
    ranked = [login for login, _weight in weight_to_subject.most_common(int(block["max_candidates"]))]
    best: dict[str, Any] | None = None
    if len(ranked) >= 2:
        for size in range(2, len(ranked) + 1):
            for combo in combinations(ranked, size):
                group = set(combo) | {subject_key}
                scored = _score_ring(group, pair, block)
                if scored is None:
                    continue
                if best is None or scored["index"] > best["index"]:
                    best = scored
    if best is None:
        return empty
    members = [display.get(subject_key, subject)]
    members.extend(display.get(login, login) for login in sorted(best["group"] - {subject_key}))
    return {
        "index": best["index"],
        "closure": best["closure"],
        "reciprocity": best["reciprocity"],
        "members": members,
        "edge_counts": best["edge_counts"],
        "orgs_used": best["orgs_used"],
    }


def _score_ring(
    group: set[str],
    pair: dict[tuple[str, str], Counter[str]],
    block: dict[str, Any],
) -> dict[str, Any] | None:
    min_interactions = int(block["min_interactions_per_member"])
    min_closure = float(block["min_member_closure"])
    for member in group:
        internal = 0
        total = 0
        reciprocal = False
        for (src, dst), kinds in pair.items():
            weight = sum(kinds.values())
            touches_member = src == member or dst == member
            if not touches_member:
                continue
            other = dst if src == member else src
            if other == member:
                continue
            total += weight
            if other in group:
                internal += weight
                forward = pair.get((member, other))
                back = pair.get((other, member))
                if forward and back:
                    reciprocal = True
        if total <= 0 or internal < min_interactions:
            return None
        if internal / total < min_closure:
            return None
        if not reciprocal:
            return None

    internal_edges = 0
    touching_edges = 0
    edge_counts: Counter[str] = Counter()
    multiplicities: list[int] = []
    connected: set[tuple[str, str]] = set()
    reciprocal_pairs = 0
    non_org = 0
    orgs_used = False
    for (src, dst), kinds in pair.items():
        weight = sum(kinds.values())
        src_in = src in group
        dst_in = dst in group
        if src_in and dst_in:
            internal_edges += weight
            touching_edges += weight
            for kind, count in kinds.items():
                edge_counts[kind] += count
                if kind == "org":
                    orgs_used = True
                else:
                    non_org += count
            multiplicities.append(weight)
            connected.add(tuple(sorted((src, dst))))
        elif src_in or dst_in:
            touching_edges += weight
    if touching_edges <= 0:
        return None
    for left, right in connected:
        if pair.get((left, right)) and pair.get((right, left)):
            reciprocal_pairs += 1
    closure = internal_edges / touching_edges
    reciprocity = (reciprocal_pairs / len(connected)) if connected else 0.0
    median_multiplicity = float(statistics.median(multiplicities)) if multiplicities else 0.0
    repeat = min(1.0, median_multiplicity / 2.0)
    index = closure * reciprocity * (0.6 + 0.4 * repeat)
    if non_org < int(block["min_non_org_edges"]):
        index *= float(block["org_only_factor"])
    return {
        "index": index,
        "closure": closure,
        "reciprocity": reciprocity,
        "edge_counts": dict(edge_counts),
        "orgs_used": orgs_used,
        "group": set(group),
    }


def _commit_timezones(
    commits: list[dict[str, Any]],
    login: str,
    owner: _Owner,
    claimed_location: str,
    rules: dict[str, Any],
    summary: dict[str, Any],
) -> list[dict[str, Any]]:
    tz_rules = rules["timezones"]
    own_rows = [commit for commit in commits if _commit_is_owners(commit, login, owner, rules)]
    explicit: list[_Stamp] = []
    normalized: list[_Stamp] = []
    utc_hist = [0] * 24
    local_hist = [0] * 24
    for commit in own_rows:
        stamp = commit["author_stamp"]
        if stamp is None:
            continue
        utc_hist[stamp.utc.hour] += 1
        if stamp.offset_hours is None:
            normalized.append(stamp)
            continue
        explicit.append(stamp)
        local_dt = stamp.utc.astimezone(timezone(timedelta(hours=stamp.offset_hours)))
        local_hist[local_dt.hour] += 1

    offset_counts: Counter[str] = Counter(_offset_token(stamp.offset_hours or 0) for stamp in explicit)
    claims = _matched_claims(claimed_location, tz_rules["claimed_locations"])
    compatible = {_offset_token(float(item)) for claim in claims for item in claim["compatible_offsets"]}
    total_explicit = sum(offset_counts.values())
    compatible_count = sum(count for token, count in offset_counts.items() if token in compatible)
    mentioned = []
    for token, count in offset_counts.most_common():
        mentioned.append(
            {
                "raw": token,
                "normalized_offset_hours": float(token),
                "count": count,
                "fraction": round(count / total_explicit, 3) if total_explicit else 0,
                "profile_ids": _profile_ids_for_token(token, tz_rules["profiles"]),
                "basis": "explicit_offset",
            }
        )
    profiles_matched: list[str] = []
    for item in mentioned:
        for profile_id in item["profile_ids"]:
            if profile_id not in profiles_matched:
                profiles_matched.append(profile_id)

    basis = "insufficient"
    indicator: dict[str, Any] | None = None
    contradictions: list[dict[str, Any]] = []
    use_explicit = total_explicit >= int(tz_rules["min_commits_for_peak"]) and (
        total_explicit / max(total_explicit + len(normalized), 1) >= float(tz_rules["min_explicit_fraction"])
    )
    if use_explicit:
        basis = "explicit_offset"
        mode_token, mode_count = offset_counts.most_common(1)[0]
        mode_fraction = mode_count / total_explicit
        compatible_fraction = compatible_count / total_explicit
        if claims and compatible_fraction >= float(tz_rules["compatible_majority"]):
            _note_minority_watch(offset_counts, total_explicit, compatible, tz_rules, summary)
        elif claims and mode_fraction >= float(tz_rules["min_mode_fraction"]) and mode_token not in compatible:
            indicator = _explicit_timezone_indicator(
                mode_token,
                mode_count,
                total_explicit,
                claims,
                claimed_location,
                tz_rules,
            )
        elif not claims:
            summary["metadata_notes"].append(
                "The claimed location did not match a known region. Explicit commit offsets were recorded and not scored."
            )
            _note_minority_watch(offset_counts, total_explicit, compatible, tz_rules, summary)
    elif len(normalized) >= int(tz_rules["min_commits_for_peak"]):
        basis = "hour_of_day"
        indicator, inferred_profiles = _infer_timezone_indicator(
            normalized,
            claims,
            claimed_location,
            tz_rules,
        )
        for profile_id in inferred_profiles:
            if profile_id not in profiles_matched:
                profiles_matched.append(profile_id)
        if not claims:
            summary["metadata_notes"].append(
                "The claimed location did not match a known region. Hour-of-day was recorded and not scored."
            )
            indicator = None
        summary["metadata_notes"].append(
            "Commit timestamps had no numeric offset (they end in Z or were naive). "
            "Hour-of-day inference was used. GitHub's commits API often normalizes author dates to UTC, "
            "and adjacent zones such as UTC+8 and UTC+9 are not separated when both fit."
        )
    else:
        summary["metadata_notes"].append("Not enough dated commits to score a timezone peak.")

    if indicator is not None:
        profile_ids = indicator.pop("_profile_ids")
        contradiction = indicator.pop("_contradiction")
        for profile_id in profile_ids:
            if profile_id not in profiles_matched:
                profiles_matched.append(profile_id)
        contradictions.append(contradiction)

    summary["timezones_mentioned"] = mentioned
    summary["profiles_matched"] = profiles_matched
    summary["contradictions"] = contradictions
    summary["commit_time"] = {
        "basis": basis,
        "offset_counts": dict(offset_counts),
        "explicit_commits": total_explicit,
        "normalized_utc_commits": len(normalized),
        "hour_of_day_utc": utc_hist,
        "hour_of_day_local": local_hist,
        "claimed_regions": [claim["id"] for claim in claims],
        "compatible_offsets": sorted(compatible, key=lambda item: float(item)),
    }
    if indicator is None:
        return []
    return [indicator]


def _commit_is_owners(commit: dict[str, Any], login: str, owner: _Owner, rules: dict[str, Any]) -> bool:
    author_login = (commit["author_login"] or "").casefold()
    if login and author_login == login.casefold():
        return True
    return _email_class(commit["author_email"], owner, rules) == "own"


def _matched_claims(claimed_location: str, claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    matched = []
    for claim in claims:
        if any(_location_present(claimed_location, pattern) for pattern in claim["patterns"]):
            matched.append(claim)
    return matched


def _location_present(text: str, pattern: str) -> bool:
    if re.search(r"[A-Za-z]", pattern):
        return (
            re.search(
                rf"(?i)(?<![A-Za-z0-9]){re.escape(pattern)}(?![A-Za-z0-9])",
                text,
            )
            is not None
        )
    return pattern in text


def _offset_token(value: float) -> str:
    quarter = round(float(value) * 4) / 4
    if abs(quarter - round(quarter)) < 1e-9:
        return str(int(round(quarter)))
    return f"{quarter:.2f}".rstrip("0").rstrip(".")


def _signed_offset(token: str) -> str:
    value = float(token)
    if value > 0 and value == int(value):
        return f"+{int(value)}"
    if value < 0 and value == int(value):
        return str(int(value))
    if value > 0:
        return f"+{token}"
    return token


def _padded_offset(token: str) -> str:
    value = float(token)
    sign = "+" if value >= 0 else "-"
    whole = int(abs(value))
    minutes = int(round((abs(value) - whole) * 60))
    return f"{sign}{whole:02d}:{minutes:02d}"


def _profile_ids_for_token(token: str, profiles: list[dict[str, Any]]) -> list[str]:
    found = []
    for profile in profiles:
        for offset in profile.get("offsets_hours") or []:
            if _offset_token(float(offset)) == token and profile["id"] not in found:
                found.append(profile["id"])
    return found


def _profile_for_token(token: str, profiles: list[dict[str, Any]]) -> dict[str, Any] | None:
    watch = None
    for profile in profiles:
        if token not in {_offset_token(float(item)) for item in profile.get("offsets_hours") or []}:
            continue
        if profile.get("kind") == "watch" or profile.get("kind") == "shared_utc_plus_9":
            return profile
        watch = watch or profile
    return watch


def _note_minority_watch(
    offset_counts: Counter[str],
    total: int,
    compatible: set[str],
    tz_rules: dict[str, Any],
    summary: dict[str, Any],
) -> None:
    floor = float(tz_rules["minority_watch_note"])
    for profile in tz_rules["profiles"]:
        if profile.get("kind") not in {"watch", "shared_utc_plus_9"}:
            continue
        count = 0
        for offset in profile.get("offsets_hours") or []:
            token = _offset_token(float(offset))
            if token in compatible:
                continue
            count += offset_counts.get(token, 0)
        if total and count / total >= floor:
            summary["metadata_notes"].append(
                f"A minority of commits ({count}/{total}) use {profile['id']}. "
                "That share was not scored because the majority match the claimed location or the mode is elsewhere."
            )


def _explicit_timezone_indicator(
    mode_token: str,
    mode_count: int,
    total: int,
    claims: list[dict[str, Any]],
    claimed_location: str,
    tz_rules: dict[str, Any],
) -> dict[str, Any]:
    profile = _profile_for_token(mode_token, tz_rules["profiles"])
    fraction = mode_count / total
    evidence = (
        f"{_padded_offset(mode_token)} peak UTC{_signed_offset(mode_token)} "
        f"on {mode_count}/{total} owner commits ({fraction:.0%}); claimed {claimed_location}"
    )
    kind = profile.get("kind") if profile else None
    if profile is None or kind == "benign":
        description = tz_rules["generic_description"]
        weight = int(tz_rules["generic_contradiction_weight"])
        profile_ids = [profile["id"]] if profile is not None else []
    elif kind == "shared_utc_plus_9":
        description = profile["description"]
        weight = int(tz_rules["utc_plus_9_contradiction_weight"])
        profile_ids = [profile["id"]]
    else:
        description = profile["description"]
        weight = int(profile.get("weight", tz_rules["generic_contradiction_weight"]))
        profile_ids = [profile["id"]]
    indicator = _indicator(
        "commit_timezone",
        evidence,
        weight,
        description + " Claimed-residence consistency only. The author timestamp is forgeable.",
    )
    indicator["_profile_ids"] = profile_ids
    indicator["_contradiction"] = {
        "claimed_regions": [claim["id"] for claim in claims],
        "offset_hours": float(mode_token),
        "profile_ids": profile_ids,
        "basis": "explicit_offset",
        "peak_fraction": round(fraction, 3),
        "detail": evidence,
    }
    return indicator


def _infer_timezone_indicator(
    stamps: list[_Stamp],
    claims: list[dict[str, Any]],
    claimed_location: str,
    tz_rules: dict[str, Any],
) -> tuple[dict[str, Any] | None, list[str]]:
    if not claims:
        return None, []
    scores = {
        float(offset): _work_fraction(stamps, float(offset), tz_rules)
        for offset in tz_rules["inference_offsets"]
    }
    compatible = {float(item) for claim in claims for item in claim["compatible_offsets"]}
    best_compatible = max((scores.get(offset, _work_fraction(stamps, offset, tz_rules)) for offset in compatible), default=0.0)
    regions = ", ".join(claim["id"] for claim in claims)
    s8 = scores.get(8.0, 0.0)
    s9 = scores.get(9.0, 0.0)
    s3 = scores.get(3.0, 0.0)
    s35 = scores.get(3.5, 0.0)
    s45 = scores.get(4.5, 0.0)
    margin = float(tz_rules["inference_margin"])
    minimum = float(tz_rules["inference_min_score"])
    gap = float(tz_rules["inference_compatible_gap"])
    ambiguous_min = float(tz_rules["ambiguous_min_score"])
    ambiguous_max = float(tz_rules["ambiguous_compatible_max"])

    def watch(offset: float, profile_id: str) -> dict[str, Any]:
        profile = next(item for item in tz_rules["profiles"] if item["id"] == profile_id)
        weight = min(int(profile.get("weight", 28)), int(tz_rules["inferred_watch_weight_cap"]))
        if profile.get("kind") == "shared_utc_plus_9":
            weight = int(tz_rules["utc_plus_9_contradiction_weight"])
        evidence = (
            f"hour-of-day inferred UTC{offset:+} (work-window score {scores[offset]:.2f}, "
            f"claimed-zone score {best_compatible:.2f}) on {len(stamps)} owner commits; "
            f"claimed {claimed_location} ({regions}); basis hour_of_day"
        )
        indicator = _indicator(
            "commit_timezone",
            evidence,
            weight,
            profile["description"] + " Claimed-residence consistency only. The author timestamp is forgeable.",
        )
        indicator["_profile_ids"] = [profile_id]
        indicator["_contradiction"] = {
            "claimed_regions": [claim["id"] for claim in claims],
            "offset_hours": offset,
            "profile_ids": [profile_id],
            "basis": "hour_of_day",
            "peak_fraction": round(scores[offset], 3),
            "detail": evidence,
        }
        return indicator

    if s8 >= minimum and s8 - s9 >= margin and s8 - best_compatible >= gap and 8.0 not in compatible:
        return watch(8.0, "utc_plus_8"), ["utc_plus_8"]
    if s9 >= minimum and s9 - s8 >= margin and s9 - best_compatible >= gap and 9.0 not in compatible:
        return watch(9.0, "utc_plus_9"), ["utc_plus_9"]
    if (
        min(s8, s9) >= ambiguous_min
        and best_compatible <= ambiguous_max
        and 8.0 not in compatible
        and 9.0 not in compatible
    ):
        evidence = (
            f"hour-of-day fits both UTC+8 (score {s8:.2f}) and UTC+9 (score {s9:.2f}) "
            f"on {len(stamps)} owner commits; claimed-zone score {best_compatible:.2f}; "
            f"claimed {claimed_location} ({regions}); basis hour_of_day"
        )
        indicator = _indicator(
            "commit_timezone",
            evidence,
            int(tz_rules["ambiguous_east_asia_weight"]),
            tz_rules["ambiguous_east_asia_description"],
        )
        indicator["_profile_ids"] = ["utc_plus_8", "utc_plus_9"]
        indicator["_contradiction"] = {
            "claimed_regions": [claim["id"] for claim in claims],
            "offset_hours": None,
            "profile_ids": ["utc_plus_8", "utc_plus_9"],
            "basis": "hour_of_day",
            "peak_fraction": round(max(s8, s9), 3),
            "detail": evidence,
        }
        return indicator, ["utc_plus_8", "utc_plus_9"]
    if s35 >= minimum and s35 - s3 >= margin and s35 - best_compatible >= gap and 3.5 not in compatible:
        return watch(3.5, "utc_plus_3_30"), ["utc_plus_3_30"]
    if s3 >= minimum and s3 - max(s35, scores.get(2.0, 0.0), scores.get(4.0, 0.0)) >= margin and s3 - best_compatible >= gap and 3.0 not in compatible:
        return watch(3.0, "utc_plus_3"), ["utc_plus_3"]
    utc3_band = max(s3, s35, s45)
    if (
        utc3_band >= ambiguous_min
        and best_compatible <= ambiguous_max
        and not (compatible & {3.0, 3.5, 4.5})
    ):
        evidence = (
            f"hour-of-day fits UTC+3 to UTC+4:30 (Moscow score {s3:.2f}, Tehran score {s35:.2f}) "
            f"on {len(stamps)} owner commits; claimed-zone score {best_compatible:.2f}; "
            f"claimed {claimed_location} ({regions}); basis hour_of_day"
        )
        indicator = _indicator(
            "commit_timezone",
            evidence,
            int(tz_rules["ambiguous_utc3_weight"]),
            tz_rules["ambiguous_utc3_description"],
        )
        indicator["_profile_ids"] = ["utc_plus_3", "utc_plus_3_30"]
        indicator["_contradiction"] = {
            "claimed_regions": [claim["id"] for claim in claims],
            "offset_hours": None,
            "profile_ids": ["utc_plus_3", "utc_plus_3_30"],
            "basis": "hour_of_day",
            "peak_fraction": round(utc3_band, 3),
            "detail": evidence,
        }
        return indicator, ["utc_plus_3", "utc_plus_3_30"]
    return None, []


def _work_fraction(stamps: list[_Stamp], offset: float, tz_rules: dict[str, Any]) -> float:
    if not stamps:
        return 0.0
    start = int(tz_rules["work_window_start_hour"])
    end = int(tz_rules["work_window_end_hour"])
    hits = 0
    zone = timezone(timedelta(hours=offset))
    for stamp in stamps:
        local_hour = stamp.utc.astimezone(zone).hour
        if start <= local_hour < end:
            hits += 1
    return hits / len(stamps)


def _finalize_score(
    indicators: list[dict[str, Any]],
    scoring: dict[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    caps = scoring["category_caps"]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for indicator in indicators:
        indicator.pop("_profile_ids", None)
        indicator.pop("_contradiction", None)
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
    return kept, min(maximum, score)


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
    chosen = []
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


def _indicator(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence,
        "weight": int(weight),
        "description": description,
    }
