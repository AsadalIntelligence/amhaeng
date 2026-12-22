"""Bots, middle initials, and one-word subject names."""

from __future__ import annotations

from amhaeng.detectors.attribution import attribute_messages, speaker_matches
from amhaeng.detectors.github_forensics import analyze_github_snapshot


def _commit(sha: str, name: str, email: str) -> dict:
    return {
        "sha": sha,
        "repo": "mina-cho/app",
        "commit": {
            "message": sha,
            "author": {"name": name, "email": email, "date": "2024-02-01T00:00:00Z"},
            "committer": {"name": name, "email": email, "date": "2024-02-01T00:00:00Z"},
        },
    }


def test_bots_and_middle_initials_are_not_extra_authors() -> None:
    snapshot = {
        "user": {"login": "mina-cho", "id": 9, "created_at": "2020-01-01T00:00:00Z"},
        "repos": [{"full_name": "mina-cho/app", "fork": False}],
        "commits": [
            _commit("a1", "Mina Cho", "mina@example.com"),
            _commit("b2", "Mina J. Cho", "mina@example.com"),
            _commit("c3", "dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com"),
            _commit("d4", "github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com"),
            _commit("e5", "renovate[bot]", "29139614+renovate[bot]@users.noreply.github.com"),
        ],
        "events": [],
    }
    result = analyze_github_snapshot(snapshot, "Vancouver")
    cats = {item.get("category") for item in result.get("matched_indicators") or []}
    assert "multiple_git_authors" not in cats


def test_one_word_subject_does_not_take_two_speakers() -> None:
    text = "[Mina Cho] [오전 10:00] Monday is fine.\n[Mina Park] [오전 10:01] Thanks.\n"
    kept = attribute_messages([], subject="Mina", raw_text=text)
    assert kept.block_scoring is True
    assert kept.status == "ambiguous"


def test_one_word_subject_matches_when_unique() -> None:
    text = "From: Mina Cho\nI can start Monday.\n> Recruiter: ship the laptop"
    kept = attribute_messages([], subject="Mina", raw_text=text)
    assert "Monday" in kept.subject_text
    assert speaker_matches("Mina", "Mina Cho", ["Mina Cho"])
    blocked = attribute_messages(
        [],
        subject="Mina",
        raw_text="[Mina Cho] [오전 10:00] Monday is fine.\n[Mina Park] [오전 10:01] Thanks.\n",
    )
    assert blocked.block_scoring is True
