"""Fail if a public result uses a protected-attribute label as a conclusion."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from amhaeng.detectors.briefing import verification_playbook
from amhaeng.server import mcp
from tests.demo_simulation import run_personas

_BANNED = re.compile(
    r"nationality|ethnicity|joseonjok|munhwaeo|north korean|\bdprk\b|"
    r"iranian|\bpersian\b|defector|pyongyang|"
    r"국적|민족|조선족|문화어|북한|탈북|페르시아|이란인",
    re.IGNORECASE,
)


def _public_strings(value: object) -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {
                "nationality_inferred",
                "linguistic_context_weighted",
                "linguistic_context_shown",
                "reference_context",
            }:
                continue
            found.extend(_public_strings(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_public_strings(item))
    elif isinstance(value, str):
        if value.startswith("http://") or value.startswith("https://"):
            return found
        if " " not in value and re.fullmatch(r"[A-Za-z0-9_.:/-]+", value):
            return found
        found.append(value)
    return found


def test_demo_personas_and_playbook_do_not_conclude_origin(tmp_path: Path):
    payload = run_personas(tmp_path)
    normal = payload["normal_developer"]
    disguised = payload["disguised_contradictions"]
    trap = payload["take_home_trap"]
    control = payload["false_positive_control"]

    assert normal["severity"] == "LOW"
    assert normal["verification_priority"] == "P3"
    assert disguised["severity"] in {"HIGH", "CRITICAL"}
    assert disguised["verification_priority"] == "P1"
    assert trap["severity"] == "CRITICAL"
    assert trap["verification_priority"] == "P1"
    assert "install_hook" in trap["categories"] or "dead_drop_execution" in trap["categories"]
    assert control["severity"] == "LOW"
    assert control["risk_score"] == 0
    reference = control["reference_context"]
    assert reference["non_determinative"] is True
    assert "문화어" in reference["summary_ko"]
    assert control["verification_priority"] == "P3"
    assert control["context_categories"]
    guard = control["protected_attribute_guard"]
    assert guard["nationality_inferred"] is False
    assert guard["linguistic_context_weighted"] is False
    assert guard["linguistic_context_shown"] is True

    playbook = verification_playbook("backend engineer")
    blob = json.dumps({"personas": payload, "playbook": playbook}, ensure_ascii=False)
    hits = [text for text in _public_strings(json.loads(blob)) if _BANNED.search(text)]
    assert hits == []


def test_fastmcp_exposes_the_five_vetting_tools_as_read_only():
    import asyncio

    tools = asyncio.run(mcp.list_tools())
    names = {tool.name for tool in tools}
    assert names == {
        "amhaeng_analyze_resume",
        "amhaeng_audit_github",
        "amhaeng_scan_linguistic",
        "amhaeng_scan_dependencies",
        "amhaeng_full_vetting_report",
        "amhaeng_cross_check_public_profiles",
        "amhaeng_verification_playbook",
        "amhaeng_analyze_conversation",
        "amhaeng_analyze_linkedin_pdf",
        "amhaeng_generate_briefing",
        "amhaeng_analyze_supplied_infra",
        "amhaeng_verify_employers",
        "amhaeng_indicator_guide",
        "amhaeng_analyze_slack_export",
        "amhaeng_semantic_review",
        "amhaeng_calibrate",
        "amhaeng_calibrate_submit",
    }
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.destructiveHint is False
        if tool.name == "amhaeng_generate_briefing":
            assert tool.annotations.readOnlyHint is False
            assert tool.annotations.openWorldHint is False
        else:
            assert tool.annotations.readOnlyHint is True


@pytest.mark.parametrize("role", ["backend", " "])
def test_playbook_requires_a_role(role: str):
    if not role.strip():
        with pytest.raises(TypeError):
            verification_playbook(role)
    else:
        result = verification_playbook(role)
        assert result["tagline"] == "Verify the claim, not the accent."
        assert any(item["source"] == "FBI IC3" for item in result["items"])
        assert any("gh-fake-analyzer" in item["source"] for item in result["items"])
