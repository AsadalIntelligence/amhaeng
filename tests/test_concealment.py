"""Concealment checks: chat, pay rails, hours, places, LinkedIn, coverage."""

from __future__ import annotations

from pathlib import Path

from amhaeng.detectors.briefing import full_vetting_report
from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.linkedin_export import analyze_linkedin_text
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.detectors.regional_knowledge import scan_regional
from tests.demo_simulation import _normal_snapshot


def _lines(hour: int, offset: str, count: int, body: str = "on my way") -> str:
    return "\n".join(
        f"[2024-03-{day:02d}T{hour:02d}:10:00{offset}] Riley: {body}" for day in range(1, count + 1)
    )


def test_payment_request_scores_and_a_mention_does_not():
    request, _ = scan_payment("Please pay me via PayPal only. I cannot accept payroll.")
    assert any(item["category"] == "paypal_salary" and item["weight"] >= 22 for item in request)
    mention, watch = scan_payment("I used PayPal to buy a book. I also built a USDT smart contract.")
    assert mention == []
    assert watch == []
    _, victim = scan_payment("They never paid me. This was wage theft.")
    assert victim[0]["category"] == "payment_victim_statement"
    assert victim[0]["weight"] == 0
    cousin, _ = scan_payment("Please pay my cousin instead of me.")
    assert any(item["category"] == "payee_identity_mismatch" for item in cousin)
    quoted, quoted_watch = scan_payment('The advisory says "Please pay me via PayPal only."')
    assert quoted == []
    assert quoted_watch == []


def test_chat_night_hours_and_utc_plus_nine():
    night = analyze_conversation(_lines(3, "-06:00", 12), claimed_location="Austin, United States")
    assert night["risk_score"] >= 16
    assert any(item["category"] == "message_timezone" for item in night["matched_indicators"])
    assert night["protected_attribute_guard"]["nationality_inferred"] is False
    seoul = analyze_conversation(_lines(15, "+09:00", 12), claimed_location="Seoul")
    assert not any(item["category"] == "message_timezone" for item in seoul["matched_indicators"])
    short = analyze_conversation(_lines(3, "-06:00", 9), claimed_location="Austin, United States")
    assert not any(item["category"] == "message_timezone" for item in short["matched_indicators"])
    shifted = analyze_conversation(_lines(15, "+09:00", 12), claimed_location="Austin, United States")
    assert any(item["category"] == "message_timezone" for item in shifted["matched_indicators"])


def test_regional_offline_checks():
    thames = scan_regional("I walk along the Thames every morning.", "Seoul")
    assert any(item["category"] == "regional_inconsistency" for item in thames)
    local = scan_regional("I live near Gangnam and the Han River.", "Seoul")
    assert local == []
    campus = scan_regional("I studied at KAIST in Seoul.", "Seoul")
    assert any("kaist" in item["evidence"].casefold() for item in campus)
    address = scan_regional("My address is 1200 River Street, Seoul 03142 apt 9.", "Seoul")
    assert any(item["category"] == "rehearsed_address" for item in address)
    assert not any("postal code shape" in item["evidence"] for item in address)
    district = scan_regional("I live in Westminster.", "Seoul")
    assert any("westminster" in item["evidence"] for item in district)
    holiday = scan_regional("We celebrate Thanksgiving here.", "Seoul")
    assert any("thanksgiving" in item["evidence"] for item in holiday)
    postcode = scan_regional("The code on the form is SW1A 1AA.", "Seoul")
    assert any("GB" in item["evidence"] for item in postcode)
    impossible = scan_regional("Send it to 100000 Main Street.", "Seoul")
    assert any("street number" in item["evidence"] for item in impossible)
    assert all(not str(item["source"]).startswith("http://example.invalid") for item in address)


def test_linkedin_gaps_and_a_consistent_history():
    overlap = analyze_linkedin_text(
        "\n".join(
            [
                "Contact",
                "Riley Example",
                "riley@example.com",
                "Experience",
                "Senior Engineer",
                "Example Payments",
                "January 2020 - Present",
                "Built the billing service from scratch for card payments and the ledger.",
                "Engineer",
                "Other Staffing LLC",
                "March 2021 - June 2022",
                "Built the billing service from scratch for card payments and the ledger.",
                "Education",
                "State University",
                "2010 - 2014",
                "Top Skills",
                "Rust",
            ]
        ),
        repo_text="python flask",
        other_email="other@example.com",
        other_name="Sam Other",
    )
    categories = {item["category"] for item in overlap["matched_indicators"]}
    assert "linkedin_career_overlap" in categories
    assert "identical_job_blurb" in categories
    assert "skills_repo_mismatch" in categories
    assert "identity_inconsistency" in categories
    assert "linkedin_photo_note" not in categories
    short = analyze_linkedin_text(
        "\n".join(
            [
                "Experience",
                "Senior Engineer",
                "Tiny Co",
                "January 2024 - June 2024",
                "Shipped the first billing slice for the internal tool.",
                "Education",
                "State University",
                "2018 - 2022",
            ]
        )
    )
    short_categories = {item["category"] for item in short["matched_indicators"]}
    assert "title_inflation" in short_categories
    early = analyze_linkedin_text(
        "\n".join(
            [
                "Experience",
                "Engineer",
                "Tiny Co",
                "January 2010 - June 2012",
                "Shipped the first billing slice for the internal tool.",
                "Education",
                "State University",
                "2014 - 2018",
            ]
        )
    )
    assert any(item["category"] == "education_work_impossible" for item in early["matched_indicators"])
    assert any(item["marker"] == "linkedin_photo_note" for item in overlap["watch_items"]["items"])
    clean = analyze_linkedin_text(
        "\n".join(
            [
                "Contact",
                "Casey Example",
                "casey@example.com",
                "Experience",
                "Engineer",
                "Example Payments",
                "January 2018 - Present",
                "I maintain the billing service and on-call rotation for the team.",
                "Education",
                "State University",
                "2014 - 2018",
                "Top Skills",
                "Python",
            ]
        ),
        repo_text="python flask",
        other_email="casey@example.com",
        other_name="Casey Example",
    )
    assert clean["risk_score"] == 0
    assert clean["watch_items"]["items"]
    gap = analyze_linkedin_text(
        "\n".join(
            [
                "Experience",
                "Engineer",
                "First Co",
                "January 2014 - June 2015",
                "I maintained the billing service and the on-call rotation.",
                "Engineer",
                "Second Co (defunct)",
                "January 2018 - June 2019",
                "I maintained a separate ledger and the payout batch.",
                "0 recommendations",
            ]
        )
    )
    gap_categories = {item["category"] for item in gap["matched_indicators"]}
    assert "career_gap" in gap_categories
    assert "unverifiable_employer" in gap_categories
    assert "linkedin_recommendation_note" not in gap_categories
    assert any(item["marker"] == "linkedin_recommendation_note" for item in gap["watch_items"]["items"])


def test_bundle_coverage_and_score_delta(tmp_path: Path):
    resume = tmp_path / "resume.txt"
    resume.write_text(
        "Name: Riley Example\nLocation: Seoul\nExperience: 6 years as a backend engineer.\n",
        encoding="utf-8",
    )
    linkedin = tmp_path / "linkedin.txt"
    linkedin.write_text(
        "\n".join(
            [
                "Contact",
                "Riley Example",
                "riley@example.com",
                "Experience",
                "Engineer",
                "Example Payments",
                "January 2019 - Present",
                "I maintain the billing service and on-call rotation for the team.",
                "Engineer",
                "Other Staffing LLC",
                "March 2020 - June 2021",
                "I owned a different ledger and the payout batch for that team.",
                "Education",
                "State University",
                "2012 - 2016",
            ]
        ),
        encoding="utf-8",
    )
    chat = _lines(3, "-06:00", 12, "Please pay me via PayPal only.")
    before = full_vetting_report(
        str(resume),
        "riley-example",
        "Seoul",
        github_snapshot=_normal_snapshot(),
    )
    after = full_vetting_report(
        str(resume),
        "riley-example",
        "Seoul",
        github_snapshot=_normal_snapshot(),
        linkedin_pdf=str(linkedin),
        conversation_text=chat,
    )
    assert before["evidence_coverage"]["confidence"] == "low"
    assert before["host_review"]["status"] == "rule_only_low_confidence"
    assert after["evidence_coverage"]["source_count"] >= 4
    assert after["evidence_coverage"]["confidence"] == "low"
    assert after["risk_score"] > before["risk_score"]
    assert after["protected_attribute_guard"]["nationality_inferred"] is False
    consistent_chat = _lines(15, "+09:00", 12, "I will join the standup.")
    consistent = full_vetting_report(
        str(resume),
        "riley-example",
        "Seoul",
        github_snapshot=_normal_snapshot(),
        conversation_text=consistent_chat,
    )
    assert consistent["risk_score"] == before["risk_score"]
    single = full_vetting_report(
        str(resume),
        "riley-example",
        "Seoul",
        github_snapshot={"user": {}, "repos": [], "commits": [], "events": []},
    )
    # An empty GitHub snapshot may be not_scanned or a low score. Coverage must
    # say low when only the résumé opened.
    if single["evidence_coverage"]["source_count"] <= 1:
        assert single["evidence_coverage"]["confidence"] == "low"
        assert "low-confidence" in single["evidence_coverage"]["note_en"]
        assert single["risk_score"] == before["risk_score"] or single["risk_score"] == 0


def test_chat_file_runs_tradecraft_and_bundle_cross_check(tmp_path: Path):
    chat = tmp_path / "chat.txt"
    chat.write_text("[2024-04-02T11:00:00-05:00] Riley: pay me to host the laptop\n", encoding="utf-8")
    filed = analyze_conversation("", claimed_location="Austin, United States", file_path=str(chat))
    assert any(item["category"] == "laptop_farm_shipping" for item in filed["matched_indicators"])
    resume = tmp_path / "resume.txt"
    resume.write_text(
        "Name: Riley Example\nEmail: riley@example.com\nI work at Initech Global.\n"
        "Address: 1200 River Street 03142 apt 9\n",
        encoding="utf-8",
    )
    linkedin = tmp_path / "linkedin.txt"
    linkedin.write_text(
        "\n".join(
            [
                "Contact",
                "Alex Other",
                "alex@example.com",
                "Experience",
                "Engineer",
                "Example Payments",
                "January 2018 - Present",
                "I maintain the billing service and on-call rotation for the team.",
                "Education",
                "State University",
                "2014 - 2018",
                "Address: 1200 River Street 03142 apt 9",
            ]
        ),
        encoding="utf-8",
    )
    report = full_vetting_report(
        str(resume),
        "riley-example",
        "Austin, United States",
        github_snapshot=_normal_snapshot(),
        linkedin_pdf=str(linkedin),
        conversation_text="I will join the standup.",
    )
    categories = {item["category"] for item in report["matched_indicators"]}
    assert "identity_inconsistency" in categories
    assert "employment_contradiction" in categories
    assert "rehearsed_address" in categories
