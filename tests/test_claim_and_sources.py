"""Claim-contradiction scoring and source-backed phrase rules."""

from __future__ import annotations

from pathlib import Path

from amhaeng.detectors.github_forensics import analyze_github_snapshot
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.supply_chain_ioc import scan_dependencies

_MARKERS = "리력서와 봉사기와 자료기지와 《경력》을 적었습니다."
_CLAIM = "저는 서울에서 태어나 서울에서 대학을 다녔습니다. 모국어는 한국어입니다."


def test_repeated_markers_plus_seoul_education_claim_scores_once():
    result = scan_linguistic(f"{_CLAIM} {_MARKERS}")
    hits = [item for item in result["matched_indicators"] if item["category"] == "claim_language_contradiction"]
    assert len(hits) == 1
    assert hits[0]["weight"] == 50
    assert result["risk_score"] >= 50
    assert result["severity"] == "HIGH"
    assert result["protected_attribute_guard"]["nationality_inferred"] is False
    assert result["protected_attribute_guard"]["linguistic_context_weighted"] is False
    assert result["reference_context"]["non_determinative"] is True
    assert "문화어" in result["reference_context"]["summary_ko"]


def test_same_markers_without_a_claim_stay_at_zero():
    result = scan_linguistic(_MARKERS)
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    assert result["matched_indicators"] == []
    assert result["reference_context"]["scored"] is False
    assert "문화어" in result["reference_context"]["summary_ko"]
    assert "탈북민" in result["reference_context"]["benign_explanations_ko"]


def test_code_comment_and_commit_message_carry_the_contradiction(tmp_path: Path):
    project = tmp_path / "takehome"
    project.mkdir()
    (project / "note.py").write_text(
        "# 서울에서 태어났고 모국어는 한국어입니다\n"
        "# 리력서 봉사기 자료기지\n"
        '"""자료기지 설명"""\n'
        'LABEL = "봉사기"\n',
        encoding="utf-8",
    )
    (project / "README.md").write_text(
        "서울 출신. 리력서 봉사기 자료기지\n",
        encoding="utf-8",
    )
    code = scan_dependencies(str(project))
    assert any(item["category"] == "claim_language_contradiction" for item in code["matched_indicators"])
    assert code["protected_attribute_guard"]["nationality_inferred"] is False
    summary = code["reference_context"]["summary_ko"]
    assert "코드 주석" in summary or "README" in summary

    snapshot = {
        "user": {"login": "casey", "id": 1, "created_at": "2020-01-01T00:00:00Z"},
        "repos": [],
        "commits": [
            {
                "sha": "abc123",
                "repo": "casey/demo",
                "commit": {
                    "message": "서울에서 태어남. 리력서 봉사기 자료기지",
                    "author": {"name": "Casey", "email": "casey@example.com", "date": "2024-01-02T00:00:00Z"},
                    "committer": {"name": "Casey", "email": "casey@example.com", "date": "2024-01-02T00:00:00Z"},
                },
                "author": {"login": "casey"},
                "committer": {"login": "casey"},
            }
        ],
        "events": [],
    }
    github = analyze_github_snapshot(snapshot, "Seoul")
    assert any(item["category"] == "claim_language_contradiction" for item in github["matched_indicators"])
    assert "커밋 메시지" in github["reference_context"]["summary_ko"]
    assert github["protected_attribute_guard"]["nationality_inferred"] is False


def test_published_phrases_keep_their_sources():
    samples = {
        "passport_control_claim": ("They took my passport at the office.", "tjwg.org"),
        "designated_front_name": ("Previous employer: Chonsurim Trading Corporation.", "treasury.gov"),
        "face_swap_instruction": ("Turn on the face-swap before the interview.", "cnn.com"),
        "laptop_farm_shipping": ("I can pay you to host the laptop.", "38north.org"),
        "account_rental": ("I can rent my Upwork account for the contract.", "mofa.go.kr"),
        "interview_evasion": ("If they ask why you are using two devices, blame the microphone.", "cnn.com"),
        "known_family_artifact": ("The loader writes ~/.npl and launches InvisibleFerret.", "unit42.paloaltonetworks.com"),
    }
    for category, (text, host) in samples.items():
        result = scan_linguistic(text)
        hits = [item for item in result["matched_indicators"] if item["category"] == category]
        assert hits, category
        assert host in hits[0]["source"]
        assert result["protected_attribute_guard"]["nationality_inferred"] is False


def test_osong_and_silverstar_are_name_matches_only():
    osong = scan_linguistic("The invoice names Korea Osong Shipping as the vendor.")
    silver = scan_linguistic("Payment went through Volasys Silver Star.")
    short = scan_linguistic("I live in Osong and ship nothing.")
    assert any(item["category"] == "designated_front_name" for item in osong["matched_indicators"])
    assert any("38north.org" in item["source"] for item in silver["matched_indicators"])
    assert short["matched_indicators"] == []
    assert short["risk_score"] == 0
    stolen = scan_linguistic("I filed a police report that the laptop was stolen.")
    assert any(item["category"] == "laptop_farm_shipping" for item in stolen["matched_indicators"])
    assert any("crowdstrike.com" in item["source"] for item in stolen["matched_indicators"])
