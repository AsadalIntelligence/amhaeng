"""Offline fixtures and HTTP stubs for the GitHub forensics engine."""

import json

import httpx
import pytest

from amhaeng.detectors.github_forensics import analyze_github_snapshot, audit_github
from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.schema import INDICATOR_KEYS, REQUIRED_RESULT_KEYS

_PACIFIC_HOURS = (10, 11, 12, 13, 14, 15, 16, 11, 13, 15)
_SHENYANG_HOURS = (9, 10, 11, 12, 13, 14, 15, 16, 10, 11, 13, 15)


def test_rules_file_names_the_five_checks():
    rules = load_engine_rules("github_forensics.json")
    assert rules["engine"] == "github_forensics"
    assert rules["status"] == "active"
    assert rules["version"] == "1.0.0"
    ids = {item["id"] for item in rules["checks"]}
    assert ids == {
        "account_age",
        "author_committer_date_mismatch",
        "sockpuppet_rings",
        "copied_repos_third_party_email",
        "commit_timezone_vs_claimed_location",
    }
    note = " ".join(rules["standing_notes"])
    assert "Pyongyang" in note
    assert "not an attribution" in rules["disclaimer"]


def test_us_west_developer_stays_low():
    result = analyze_github_snapshot(_us_west_snapshot(), "Seattle, US West")

    _assert_scored_schema(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    summary = result["timezone_and_metadata_summary"]
    assert summary["sockpuppet"]["index"] == 0
    assert summary["contradictions"] == []
    assert summary["commit_time"]["offset_counts"]["-7"] == 5
    assert summary["commit_time"]["offset_counts"]["-8"] == 5
    local = summary["commit_time"]["hour_of_day_local"]
    assert sum(local[9:18]) == sum(local)
    actions = result["recommended_verification_actions"]
    assert actions
    assert _has_hangul(actions[0]["ko"])
    assert _has_ascii_word(actions[0]["en"])
    assert "not an attribution" in " ".join(summary["metadata_notes"])


def test_backdated_utc8_san_francisco_profile_is_high_or_critical():
    result = analyze_github_snapshot(_dprk_like_snapshot(), "San Francisco")

    _assert_scored_schema(result)
    assert result["severity"] in {"HIGH", "CRITICAL"}
    assert result["risk_score"] >= 50
    categories = {item["category"] for item in result["matched_indicators"]}
    assert "artificial_account_age" in categories
    assert "commit_timezone" in categories
    age = next(item for item in result["matched_indicators"] if item["category"] == "artificial_account_age")
    zone = next(item for item in result["matched_indicators"] if item["category"] == "commit_timezone")
    assert "2018" in age["evidence"]
    assert "UTC+8" in zone["evidence"]
    assert "forgeable" in zone["description"].lower() or "claimed-residence" in zone["description"].lower()
    summary = result["timezone_and_metadata_summary"]
    assert summary["artificial_age"]["backdated_commits"] >= 4
    assert summary["artificial_age"]["median_days_before_account"] >= 730
    assert summary["commit_time"]["offset_counts"]["8"] == 12
    assert summary["contradictions"][0]["offset_hours"] == 8
    assert "utc_plus_8" in summary["contradictions"][0]["profile_ids"]
    local = summary["commit_time"]["hour_of_day_local"]
    assert sum(local[9:18]) >= 10
    blob = json.dumps(result)
    assert "not an attribution" in blob or "단정" in blob
    for action in result["recommended_verification_actions"]:
        assert _has_hangul(action["ko"])
        assert _has_ascii_word(action["en"])
    triggered = {item for action in result["recommended_verification_actions"] for item in action["triggered_by"]}
    assert "artificial_account_age" in triggered or "claim_review" in triggered
    assert "commit_timezone" in triggered or "claim_review" in triggered


def test_sockpuppet_ring_closure_index():
    result = analyze_github_snapshot(_sockpuppet_snapshot(), "Seattle")

    _assert_scored_schema(result)
    assert {item["category"] for item in result["matched_indicators"]} == {"sockpuppet_ring"}
    assert result["severity"] in {"HIGH", "CRITICAL"}
    assert result["risk_score"] >= 50
    ring = result["timezone_and_metadata_summary"]["sockpuppet"]
    assert ring["index"] >= 0.75
    assert ring["closure"] >= 0.75
    assert ring["reciprocity"] >= 0.75
    assert ring["member_count"] == 3
    assert ring["hop_limit"] == 1
    evidence = result["matched_indicators"][0]["evidence"]
    assert "index=" in evidence
    assert "closure=" in evidence
    assert "reciprocity=" in evidence
    assert "harbor-ops" not in json.dumps(result)


def test_three_person_org_without_repeated_interaction_stays_low():
    snapshot = _base_snapshot("harbor-dev", "2018-01-01T00:00:00Z", "harbor-dev@example.com", "Seattle")
    snapshot["events"] = [
        {
            "type": "OrgPublicMembers",
            "org": {"login": "harbor-lab"},
            "payload": {"members": [{"login": name} for name in ("harbor-dev", "harbor-ops", "harbor-qa")]},
        }
    ]
    result = analyze_github_snapshot(snapshot, "Seattle")
    assert result["matched_indicators"] == []
    assert result["severity"] == "LOW"
    assert result["timezone_and_metadata_summary"]["sockpuppet"]["index"] < 0.55


def test_large_org_roster_is_not_a_ring():
    members = [{"login": f"employee-{index}"} for index in range(9)]
    snapshot = _base_snapshot("employee-0", "2018-01-01T00:00:00Z", "employee-0@example.com", "Seattle")
    snapshot["events"] = [
        {"type": "OrgPublicMembers", "org": {"login": "big-co"}, "payload": {"members": members}}
    ]
    result = analyze_github_snapshot(snapshot, "Seattle")
    assert result["matched_indicators"] == []
    assert result["timezone_and_metadata_summary"]["sockpuppet"]["index"] == 0


def test_copied_non_fork_repo_third_party_email():
    result = analyze_github_snapshot(_copied_snapshot(), "Seattle")

    _assert_scored_schema(result)
    assert {item["category"] for item in result["matched_indicators"]} == {"copied_repository"}
    assert result["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
    evidence = result["matched_indicators"][0]["evidence"]
    assert "contoso.example" in evidence
    assert "package.json" in evidence
    assert result["timezone_and_metadata_summary"]["copied_repositories"]


def test_fork_history_is_not_artificial_age_or_copied():
    user = _user("casey", "2024-01-15T00:00:00Z", "casey@northwind.example", "Seattle", 42)
    fork = _repo("casey/linux-fork", fork=True)
    own = _repo("casey/widget", fork=False)
    old = [
        _commit(
            "casey/linux-fork",
            "torvalds",
            "torvalds@linux-foundation.org",
            f"2015-03-{day:02d}T11:00:00+01:00",
            sha=f"old{day}",
            login="torvalds",
        )
        for day in range(1, 9)
    ]
    recent = _commit(
        "casey/widget",
        "casey",
        "casey@northwind.example",
        "2024-05-02T11:00:00-07:00",
        sha="new1",
    )
    result = analyze_github_snapshot(
        {"user": user, "repos": [fork, own], "commits": old + [recent], "events": []},
        "Seattle",
    )
    categories = {item["category"] for item in result["matched_indicators"]}
    assert "artificial_account_age" not in categories
    assert "copied_repository" not in categories
    assert result["severity"] == "LOW"
    assert "linux-foundation.org" not in json.dumps(result["matched_indicators"])


def test_utc_plus_9_matching_seoul_is_not_scored():
    result = analyze_github_snapshot(_offset_snapshot(9, "mina", "mina@example.kr"), "Seoul")

    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    assert "utc_plus_9" in result["timezone_and_metadata_summary"]["profiles_matched"]
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "protected attribute" in notes or "UTC+9" in json.dumps(result)


def test_utc_plus_9_against_san_francisco_is_a_low_residency_lead():
    result = analyze_github_snapshot(_offset_snapshot(9, "mina", "mina@example.kr"), "San Francisco")

    _assert_scored_schema(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] < 25
    zone = next(item for item in result["matched_indicators"] if item["category"] == "commit_timezone")
    assert "forgeable" in (zone["description"] + zone.get("counter_evidence", "")).lower()
    assert "Shenyang" not in zone["description"]
    assert "utc_plus_9" in result["timezone_and_metadata_summary"]["contradictions"][0]["profile_ids"]
    assert "utc_plus_8" not in result["timezone_and_metadata_summary"]["contradictions"][0]["profile_ids"]


def test_tehran_and_moscow_peaks_contradict_berlin():
    tehran = analyze_github_snapshot(_offset_snapshot(3.5, "nika", "nika@example.com"), "Berlin")
    moscow = analyze_github_snapshot(_offset_snapshot(3, "nika", "nika@example.com"), "Berlin")
    home = analyze_github_snapshot(_offset_snapshot(3, "nika", "nika@example.com"), "Moscow")

    for result, token in ((tehran, "utc_plus_3_30"), (moscow, "utc_plus_3")):
        assert result["severity"] == "LOW"
        assert result["risk_score"] < 25
        zone = next(item for item in result["matched_indicators"] if item["category"] == "commit_timezone")
        assert token in result["timezone_and_metadata_summary"]["contradictions"][0]["profile_ids"]
        blob = zone["evidence"] + zone["description"] + zone.get("counter_evidence", "")
        assert "forgeable" in blob.lower() or "claimed-residence" in blob.lower()
    assert home["matched_indicators"] == []
    assert home["severity"] == "LOW"


def test_non_watch_offset_is_only_a_residency_lead():
    result = analyze_github_snapshot(_offset_snapshot(1, "casey", "casey@example.com"), "Seattle")
    assert result["severity"] == "LOW"
    assert result["risk_score"] < 25
    contradiction = result["timezone_and_metadata_summary"]["contradictions"][0]
    assert "utc_plus_8" not in contradiction["profile_ids"]
    assert "utc_plus_3" not in contradiction["profile_ids"]
    assert contradiction["offset_hours"] == 1


def test_author_committer_gap_mentions_rebase_or_mirror():
    user = _user("casey", "2019-01-01T00:00:00Z", "casey@example.com", "Seattle", 7)
    repo = _repo("casey/widget")
    commits = []
    for index in range(6):
        commits.append(
            _commit(
                "casey/widget",
                "casey",
                "casey@example.com",
                f"2020-01-{index + 10:02d}T11:00:00-08:00",
                committer_date=f"2024-06-{index + 1:02d}T11:00:00-07:00",
                sha=f"gap{index}",
            )
        )
    result = analyze_github_snapshot(
        {"user": user, "repos": [repo], "commits": commits, "events": []},
        "Seattle",
    )
    assert {item["category"] for item in result["matched_indicators"]} == {"author_committer_date_mismatch"}
    assert result["severity"] == "LOW"
    item = result["matched_indicators"][0]
    description = item["description"].lower() + " ".join(item["benign_explanations"]).lower()
    assert "rebase" in description
    assert "migration" in description
    stats = result["timezone_and_metadata_summary"]["author_committer_mismatch"]
    assert stats["mismatched"] == 6
    assert stats["median_abs_days"] >= 180


def test_normalized_utc_hours_that_fit_both_plus_8_and_plus_9_stay_ambiguous():
    result = analyze_github_snapshot(
        _z_hour_snapshot((2, 3, 4, 5, 6, 4), "casey", "casey@example.com"),
        "San Francisco",
    )
    assert result["risk_score"] < 25
    assert result["severity"] == "LOW"
    zone = next(item for item in result["matched_indicators"] if item["category"] == "commit_timezone")
    blob = zone["evidence"] + zone["description"]
    assert "forgeable" in blob.lower() or "UTC+8" in blob
    assert "UTC+8" in blob and "UTC+9" in blob
    assert result["timezone_and_metadata_summary"]["commit_time"]["basis"] == "hour_of_day"
    profiles = result["timezone_and_metadata_summary"]["contradictions"][0]["profile_ids"]
    assert "utc_plus_8" in profiles
    assert "utc_plus_9" in profiles


def test_normalized_utc_hours_for_us_west_workday_are_not_a_watch_peak():
    result = analyze_github_snapshot(
        _z_hour_snapshot((17, 18, 19, 20, 17, 18), "casey", "casey@example.com"),
        "Seattle",
    )
    assert result["matched_indicators"] == []
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0


def test_dict_shaped_commits_are_analyzed():
    snapshot = _us_west_snapshot()
    by_repo: dict[str, list] = {}
    for commit in snapshot["commits"]:
        by_repo.setdefault(commit.pop("repo"), []).append(commit)
    snapshot["commits"] = by_repo
    result = analyze_github_snapshot(snapshot, "Seattle")
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["timezone_and_metadata_summary"]["forensics"]["commits_with_dates"] == 10


def test_snapshot_analyzer_does_not_touch_the_network(monkeypatch):
    def explode(*_args, **_kwargs):
        raise AssertionError("analyze_github_snapshot called the network")

    monkeypatch.setattr(httpx.Client, "get", explode)
    result = analyze_github_snapshot(_us_west_snapshot(), "Seattle")
    assert result["severity"] == "LOW"


def test_missing_user_is_not_a_clearance():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    with httpx.MockTransport(handler) as transport:
        result = audit_github("missing-user", "Seattle", transport=transport)
    _assert_schema(result)
    assert result["status"] == "not_found"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "404" in notes
    assert "missing-user" in notes
    assert "not a clearance" in notes
    assert "todo" not in result


def test_rate_limit_does_not_look_like_a_clean_scan(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1893456000"},
            json={"message": "API rate limit exceeded for 127.0.0.1."},
        )

    with httpx.MockTransport(handler) as transport:
        result = audit_github("octocat", "Seoul", transport=transport)
    assert result["status"] == "rate_limited"
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"]).lower()
    assert "rate" in notes
    assert "not a clearance" in notes
    assert "stub" not in notes
    assert result["recommended_verification_actions"][0]["id"] == "audit_did_not_finish"


def test_rate_limit_after_the_user_lookup_is_partial(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users/casey":
            return httpx.Response(200, json=_user("casey", "2016-04-01T00:00:00Z", "casey@example.com", "Seattle", 9))
        return httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0"},
            json={"message": "API rate limit exceeded"},
        )

    with httpx.MockTransport(handler) as transport:
        result = audit_github("casey", "Seattle", transport=transport)
    assert result["status"] == "partial"
    assert result["risk_score"] == 0
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"]).lower()
    assert "rate" in notes
    assert "not a clearance" in notes


def test_token_header_is_sent_and_not_copied_into_the_result(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test_token_value")
    seen: dict[str, str | None] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("Authorization")
        seen["user_agent"] = request.headers.get("User-Agent")
        if request.url.path == "/users/casey":
            return httpx.Response(200, json=_user("casey", "2016-04-01T00:00:00Z", None, "Seattle", 9))
        return httpx.Response(200, json=[])

    with httpx.MockTransport(handler) as transport:
        result = audit_github("casey", "Seattle", transport=transport)
    assert seen["authorization"] == "Bearer ghp_test_token_value"
    assert seen["user_agent"] and "amhaeng" in seen["user_agent"]
    assert "ghp_test_token_value" not in json.dumps(result)
    assert result["timezone_and_metadata_summary"]["github_api"]["authenticated"] is True


def test_live_fetch_recovers_patch_offsets_for_a_normal_account(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    patch_calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        accept = request.headers.get("Accept", "")
        if path == "/users/casey":
            return httpx.Response(200, json=_user("casey", "2016-04-01T00:00:00Z", "casey@example.com", "Seattle", 9))
        if path == "/users/casey/repos":
            return httpx.Response(200, json=[_repo("casey/widget")])
        if path in {"/users/casey/events/public", "/users/casey/orgs"}:
            return httpx.Response(200, json=[])
        if path == "/repos/casey/widget/commits":
            commits = []
            for index in range(6):
                commits.append(
                    {
                        "sha": f"abc{index}",
                        "commit": {
                            "message": "work",
                            "author": {"name": "Casey", "email": "casey@example.com", "date": "2020-06-02T18:00:00Z"},
                            "committer": {"name": "Casey", "email": "casey@example.com", "date": "2020-06-02T18:00:00Z"},
                        },
                        "author": {"login": "casey"},
                        "committer": {"login": "casey"},
                    }
                )
            return httpx.Response(200, json=commits)
        if path.startswith("/repos/casey/widget/commits/"):
            patch_calls.append(accept)
            return httpx.Response(200, text="From x Mon Sep 17 00:00:00 2001\nDate: Tue, 2 Jun 2020 11:00:00 -0700\nSubject: work\n\n")
        if path.startswith("/repos/casey/widget/contents/"):
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(200, json=[])

    with httpx.MockTransport(handler) as transport:
        result = audit_github("casey", "Seattle", transport=transport)
    assert result["status"] == "ok"
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert patch_calls
    assert any("patch" in value for value in patch_calls)
    counts = result["timezone_and_metadata_summary"]["commit_time"]["offset_counts"]
    assert counts.get("-7", 0) >= 4
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "patch" in notes.lower()


def test_invalid_username_does_not_call_github():
    def handler(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("invalid username was requested")

    with httpx.MockTransport(handler) as transport:
        result = audit_github("../admin", "Seattle", transport=transport)
    assert result["status"] == "invalid"
    assert result["risk_score"] == 0
    assert "not a clearance" in " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])


def test_type_errors():
    with pytest.raises(TypeError):
        audit_github(None, "Seattle")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        analyze_github_snapshot({}, None)  # type: ignore[arg-type]
    invalid = analyze_github_snapshot({}, "Seattle")
    assert invalid["status"] == "invalid"
    assert invalid["risk_score"] == 0


def _assert_scored_schema(result: dict) -> None:
    _assert_schema(result)
    assert result["status"] == "ok"
    assert result["rules_version"] == "1.0.0"
    assert isinstance(result["risk_score"], int)
    assert 0 <= result["risk_score"] <= 100
    assert result["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _assert_schema(result: dict) -> None:
    for key in REQUIRED_RESULT_KEYS:
        assert key in result
    assert result["engine"] == "github_forensics"
    for indicator in result["matched_indicators"]:
        assert set(indicator) == set(INDICATOR_KEYS)
        assert isinstance(indicator["weight"], int)


def _us_west_snapshot() -> dict:
    user = _user("casey", "2016-04-01T00:00:00Z", "casey@example.com", "Seattle", 11)
    repo = _repo(
        "casey/widget",
        files={"package.json": '{"name": "widget", "author": "Casey <casey@example.com>"}'},
    )
    commits = []
    for index, hour in enumerate(_PACIFIC_HOURS):
        offset = "-07:00" if index % 2 == 0 else "-08:00"
        commits.append(
            _commit(
                "casey/widget",
                "casey",
                "casey@example.com",
                f"2020-06-{index + 1:02d}T{hour:02d}:15:00{offset}",
                sha=f"us{index}",
            )
        )
    events = [
        _watch("casey", "torvalds/linux"),
        _watch("casey", "kubernetes/kubernetes"),
        _watch("dependabot[bot]", "casey/widget"),
    ]
    return {"user": user, "repos": [repo], "commits": commits, "events": events}


def _dprk_like_snapshot() -> dict:
    user = _user("sf-senior-dev", "2024-02-11T08:00:00Z", "sf.senior.dev@gmail.com", "San Francisco", 900001)
    repo = _repo(
        "sf-senior-dev/distributed-cache",
        files={"package.json": '{"name": "distributed-cache", "author": "Alex Kim <sf.senior.dev@gmail.com>"}'},
    )
    commits = []
    for index, hour in enumerate(_SHENYANG_HOURS):
        stamp = f"2018-06-{index + 1:02d}T{hour:02d}:20:00+08:00"
        commits.append(
            _commit(
                "sf-senior-dev/distributed-cache",
                "sf-senior-dev",
                "sf.senior.dev@gmail.com",
                stamp,
                sha=f"nk{index}",
                message="optimize cache",
            )
        )
    return {"user": user, "repos": [repo], "commits": commits, "events": []}


def _sockpuppet_snapshot() -> dict:
    user = _user("harbor-dev", "2018-03-01T00:00:00Z", "harbor-dev@example.com", "Seattle", 77)
    app = _repo("harbor-dev/app", stargazers=[{"login": "harbor-ops"}, {"login": "harbor-qa"}])
    lib = _repo("harbor-dev/lib", stargazers=[{"login": "harbor-ops"}, {"login": "harbor-qa"}])
    commits = [
        _commit(
            "harbor-dev/app",
            "harbor-dev",
            "harbor-dev@example.com",
            f"2022-04-0{index + 1}T11:00:00-07:00",
            sha=f"sp{index}",
        )
        for index in range(4)
    ]
    events = [
        _watch("harbor-dev", "harbor-ops/app"),
        _watch("harbor-dev", "harbor-ops/notes"),
        _watch("harbor-dev", "harbor-qa/app"),
        _watch("harbor-dev", "harbor-qa/notes"),
        _fork("harbor-ops", "harbor-dev/app"),
        _fork("harbor-dev", "harbor-ops/app"),
        _fork("harbor-qa", "harbor-dev/app"),
        _fork("harbor-dev", "harbor-qa/app"),
        _approval("harbor-ops", "harbor-dev"),
        _approval("harbor-dev", "harbor-ops"),
        _approval("harbor-qa", "harbor-dev"),
        _approval("harbor-dev", "harbor-qa"),
        _approval("harbor-ops", "harbor-qa"),
        _approval("harbor-qa", "harbor-ops"),
        {
            "type": "OrgPublicMembers",
            "org": {"login": "harbor-lab"},
            "payload": {
                "members": [
                    {"login": "harbor-dev"},
                    {"login": "harbor-ops"},
                    {"login": "harbor-qa"},
                ]
            },
        },
    ]
    return {"user": user, "repos": [app, lib], "commits": commits, "events": events}


def _copied_snapshot() -> dict:
    user = _user("casey", "2018-01-01T00:00:00Z", "casey@northwind.example", "Seattle", 15)
    repo = _repo(
        "casey/legacy-api",
        files={"package.json": '{"name": "legacy-api", "author": "Old Author <oldauthor@contoso.example>"}'},
        commit_comments=[{"body": "ported from oldauthor@contoso.example"}],
    )
    commits = []
    for index in range(8):
        commits.append(
            _commit(
                "casey/legacy-api",
                "Old Author",
                "oldauthor@contoso.example",
                f"2023-02-{index + 1:02d}T11:00:00-07:00",
                sha=f"cp{index}",
                login="oldauthor",
                message="upstream history",
            )
        )
    commits.append(
        _commit(
            "casey/legacy-api",
            "dependabot[bot]",
            "49699333+dependabot[bot]@users.noreply.github.com",
            "2023-03-01T11:00:00-07:00",
            sha="bot0",
            login="dependabot[bot]",
            message="bump lodash",
        )
    )
    return {"user": user, "repos": [repo], "commits": commits, "events": []}


def _offset_snapshot(offset_hours: float, login: str, email: str) -> dict:
    user = _user(login, "2015-01-01T00:00:00Z", email, login, 21)
    repo = _repo(f"{login}/app")
    sign = "+" if offset_hours >= 0 else "-"
    absolute = abs(offset_hours)
    hours = int(absolute)
    minutes = int(round((absolute - hours) * 60))
    offset = f"{sign}{hours:02d}:{minutes:02d}"
    commits = [
        _commit(
            f"{login}/app",
            login,
            email,
            f"2021-05-{index + 1:02d}T{10 + (index % 6):02d}:05:00{offset}",
            sha=f"tz{index}",
        )
        for index in range(8)
    ]
    return {"user": user, "repos": [repo], "commits": commits, "events": []}


def _z_hour_snapshot(hours: tuple[int, ...], login: str, email: str) -> dict:
    user = _user(login, "2015-01-01T00:00:00Z", email, "Seattle", 22)
    repo = _repo(f"{login}/app")
    commits = [
        _commit(
            f"{login}/app",
            login,
            email,
            f"2021-07-{index + 1:02d}T{hour:02d}:10:00Z",
            sha=f"z{index}",
        )
        for index, hour in enumerate(hours)
    ]
    return {"user": user, "repos": [repo], "commits": commits, "events": []}


def _base_snapshot(login: str, created_at: str, email: str, location: str) -> dict:
    return {
        "user": _user(login, created_at, email, location, 30),
        "repos": [_repo(f"{login}/app")],
        "commits": [
            _commit(
                f"{login}/app",
                login,
                email,
                "2021-04-04T11:00:00-07:00",
                sha="base0",
            )
        ],
        "events": [],
    }


def _user(login: str, created_at: str, email: str | None, location: str, user_id: int) -> dict:
    return {
        "login": login,
        "id": user_id,
        "created_at": created_at,
        "email": email,
        "location": location,
        "name": login,
    }


def _repo(full_name: str, *, fork: bool = False, **extra) -> dict:
    owner, name = full_name.split("/", 1)
    return {
        "name": name,
        "full_name": full_name,
        "fork": fork,
        "owner": {"login": owner},
        **extra,
    }


def _commit(
    repo: str,
    name: str,
    email: str,
    author_date: str,
    *,
    committer_date: str | None = None,
    sha: str,
    login: str | None = None,
    message: str = "work",
) -> dict:
    author_login = login if login is not None else name
    committer_date = committer_date or author_date
    return {
        "sha": sha,
        "repo": repo,
        "commit": {
            "message": message,
            "author": {"name": name, "email": email, "date": author_date},
            "committer": {"name": name, "email": email, "date": committer_date},
        },
        "author": {"login": author_login},
        "committer": {"login": author_login},
    }


def _watch(actor: str, repo: str) -> dict:
    return {"type": "WatchEvent", "actor": {"login": actor}, "repo": {"name": repo}, "payload": {"action": "started"}}


def _fork(actor: str, repo: str) -> dict:
    return {"type": "ForkEvent", "actor": {"login": actor}, "repo": {"name": repo}, "payload": {}}


def _approval(reviewer: str, author: str) -> dict:
    return {
        "type": "PullRequestReviewEvent",
        "actor": {"login": reviewer},
        "payload": {
            "review": {"state": "approved"},
            "pull_request": {"user": {"login": author}},
        },
    }


def _has_hangul(text: str) -> bool:
    return any("\uac00" <= char <= "\ud7a3" for char in text)


def _has_ascii_word(text: str) -> bool:
    return any(char.isascii() and char.isalpha() for char in text)
