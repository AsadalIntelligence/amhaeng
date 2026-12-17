"""Résumé TTP engine: clean files stay LOW, disguised files become leads.

PDF and DOCX samples are built in the test process. No binary fixture is a
claimed incident. Employer names marked ILLUSTRATIVE are training strings.
"""

from __future__ import annotations

import json
import re
import zipfile
from datetime import date
from pathlib import Path

import pytest
from docx import Document
from docx.oxml.ns import qn
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    create_string_object,
)

from amhaeng.detectors.resume_ttp_matcher import analyze_resume
from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.schema import INDICATOR_KEYS, REQUIRED_RESULT_KEYS


def test_rules_label_illustrative_fixtures_and_cover_the_requested_signals():
    rules = load_engine_rules("resume_ttp.json")

    assert rules["engine"] == "resume_ttp_matcher"
    assert rules["status"] == "implemented"
    assert rules["meta"]["version"]
    fonts = set(rules["document_metadata"]["fonts_chinese_locale_weak"])
    assert {"SimSun", "NSimSun", "Microsoft YaHei", "SimHei", "KaiTi"} <= fonts
    persian = set(rules["document_metadata"]["fonts_persian_locale"])
    assert {"B Nazanin", "Vazir"} <= persian
    assert rules["document_metadata"]["fonts_cyrillic_locale"]
    tags = {tag.casefold() for spec in rules["document_metadata"]["language_tags"] for tag in spec["tags"]}
    assert {"zh-cn", "ru-ru", "fa-ir"} <= tags
    for entry in rules["illustrative_shell_employers"]:
        assert entry["note"].startswith("ILLUSTRATIVE")
        assert entry["label"] == "ILLUSTRATIVE"
    for entry in rules["voice_changer_class_illustrative"]:
        assert entry["note"].startswith("ILLUSTRATIVE")
    remote_names = {
        item["name"]
        for item in rules["remote_access_tools"]["documented_by_microsoft"]
        + rules["remote_access_tools"]["class_heuristic"]
    }
    assert set(rules["remote_access_tools"]["also_named_in_scope"]) <= remote_names
    assert {"USDT", "USDC"} <= {item["name"] for item in rules["crypto_salary"]}


def test_missing_file_keeps_the_unread_contract():
    result = analyze_resume("candidate.pdf")

    assert result["status"] == "not_scanned"
    assert result["risk_score"] is None
    assert result["severity"] == "UNKNOWN"
    assert result["verification_priority"] is None
    assert result["matched_indicators"] == []
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"]).lower()
    assert "not a clearance" in notes
    assert "candidate.pdf" in notes


def test_directory_and_bad_type_do_not_look_like_a_clean_scan(tmp_path: Path):
    directory = analyze_resume(tmp_path)
    assert directory["status"] == "not_scanned"
    assert directory["risk_score"] is None
    assert directory["severity"] == "UNKNOWN"

    with pytest.raises(TypeError):
        analyze_resume(None)  # type: ignore[arg-type]


def test_unreadable_and_unsupported_files_are_not_clean(tmp_path: Path):
    broken = tmp_path / "broken.pdf"
    broken.write_bytes(b"this is not a pdf")
    broken_result = analyze_resume(broken)
    assert broken_result["status"] == "not_scanned"
    assert broken_result["risk_score"] is None
    assert broken_result["severity"] == "UNKNOWN"
    notes = " ".join(broken_result["timezone_and_metadata_summary"]["metadata_notes"]).lower()
    assert "stub" not in notes
    assert "not scanned" in notes

    other = tmp_path / "resume.rtf"
    other.write_text("hello", encoding="utf-8")
    other_result = analyze_resume(other)
    assert other_result["status"] == "not_scanned"
    assert other_result["risk_score"] is None
    joined = " ".join(other_result["timezone_and_metadata_summary"]["metadata_notes"]).lower()
    assert "unsupported" in joined
    assert "stub" not in joined


def test_normal_text_resume_is_low(tmp_path: Path):
    today = date.today()
    text = "\n".join(
        [
            "Name: Minji Park",
            "Location: Seoul, South Korea",
            f"Date of birth: {today.year - 32}-01-01",
            "Age: 32",
            f"Education: B.S. Computer Science, graduated {today.year - 10}",
            "Experience: 8 years of experience as a backend engineer.",
            f"{today.year - 8}.03 - Present Backend Engineer, Han River Payments",
            "I build Python services, review pull requests, and join video calls with the team.",
        ]
    )
    path = tmp_path / "minji.txt"
    path.write_text(text, encoding="utf-8")

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    assert result["matched_indicators"] == []
    assert result["recommended_verification_actions"]
    assert result["recommended_verification_actions"][0]["triggered_by"] == ["routine"]
    assert result["timezone_and_metadata_summary"]["document"]["format"] == "txt"


def test_everyday_korean_wording_stays_low(tmp_path: Path):
    path = tmp_path / "intro.txt"
    path.write_text(
        "Name: Minji Park\nLocation: Seoul\n안녕하세요. 서울에서 백엔드로 일합니다. 팀과 화상회의로 협업했습니다.\n",
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    assert "nk_munhwaeo_vocabulary" not in _categories(result)
    questions = " ".join(item["ko"] + item["en"] for item in result["recommended_verification_actions"])
    assert "리력서" not in questions


def test_clean_pdf_with_korean_font_and_utc_plus_9_is_low(tmp_path: Path):
    today = date.today()
    text = "\n".join(
        [
            "Name: Minji Park",
            "Location: Seoul, South Korea",
            f"Date of birth: {today.year - 32}-01-01",
            "Age: 32",
            f"Education: B.S. Computer Science, graduated {today.year - 10}",
            "Experience: 8 years of experience as a backend engineer.",
            f"{today.year - 8}.03 - Present Backend Engineer, Han River Payments",
            "I build Python services and join video calls with the team.",
        ]
    )
    path = tmp_path / "clean.pdf"
    _write_pdf(
        path,
        text,
        font="MalgunGothic",
        creator="Microsoft Word",
        producer="Microsoft Word",
        author="Minji Park",
        created="D:20260315100000+09'00'",
        modified="D:20260316100000+09'00'",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert "document_font" not in _categories(result)
    assert "document_author_mismatch" not in _categories(result)
    assert "timezone_profile" not in _categories(result)
    summary = result["timezone_and_metadata_summary"]
    assert "utc_plus_9" in summary["profiles_matched"]
    notes = " ".join(summary["metadata_notes"])
    assert "Pyongyang" in notes
    assert "not scored" in notes or "never scored" in notes
    assert "a protected attribute are both" not in notes
    assert summary["document"]["author"] == "Minji Park"


def test_suspect_pdf_is_critical_and_not_an_attribution(tmp_path: Path):
    today = date.today()
    birth_year = today.year - 23
    text = "\n".join(
        [
            "Name: Example Candidate",
            f"Date of birth: {birth_year}-01-01",
            "Age: 23",
            "Location: United States",
            f"Education: B.S. Computer Science, graduated {today.year - 1}",
            "Experience: 9 years of experience as a Senior Full-Stack Web3 and AI engineer.",
            f"{today.year - 9}.01 - Present Full-time Senior Full-Stack Engineer, Example Staffing LLC",
            "리력서를 보냅니다. 봉사기 관리와 자료기지 설계가 전문입니다.",
            "Compensation: I prefer to be paid in USDT.",
        ]
    )
    path = tmp_path / "suspect.pdf"
    _write_pdf(
        path,
        text,
        font="ABCDEF+SimSun",
        creator="WPS Writer",
        producer="WPS Office",
        author="Admin",
        created="D:20260315143000+08'00'",
        modified="D:20260316101500+08'00'",
    )
    extracted = PdfReader(str(path)).pages[0].extract_text()
    assert "리력서" in extracted
    assert "USDT" in extracted

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] in {"HIGH", "CRITICAL"}
    assert result["risk_score"] >= 50
    assert result["verification_priority"] == "P1"
    categories = _categories(result)
    assert "nk_munhwaeo_vocabulary" not in categories
    assert "document_font" not in categories
    assert "career_age_experience" in categories
    assert "crypto_salary" in categories
    assert "timezone_profile" in categories
    assert "career_overlapping_employment" not in categories
    blob = " ".join(item["evidence"] for item in result["matched_indicators"])
    context_blob = " ".join(item["evidence"] for item in result.get("context_observations") or [])
    assert "SimSun" in context_blob
    assert "USDT" in blob
    assert "23" in blob
    assert "9" in blob
    assert "리력서" not in blob
    summary = result["timezone_and_metadata_summary"]
    assert summary["document"]["creator"] == "WPS Writer"
    assert "SimSun" in " ".join(summary["document"]["fonts"])
    assert any(item.get("normalized_offset_hours") == 8 for item in summary["timezones_mentioned"])
    assert "utc_plus_8" in summary["profiles_matched"]
    assert summary["contradictions"]
    notes = " ".join(summary["metadata_notes"])
    assert "not an attribution" in notes
    assert "protected attribute" in notes or result["disclaimer"] == "Lead for human review, not a verdict."
    assert any(action["ko"] and action["en"] for action in result["recommended_verification_actions"])
    assert result["recommended_verification_actions"]


def test_docx_disguise_case_scores_language_overlap_shell_and_shipping(tmp_path: Path):
    path = tmp_path / "farm.docx"
    _write_docx(
        path,
        [
            "Name: Alex Example",
            "Location: Seattle, United States",
            "January 2022 - Present Full-time Senior Engineer, Northwind Remote Staffing LLC",
            "March 2023 - Present Full-time Lead Engineer, Contoso Receiving Desk LLC",
            "Please ship the laptop to my cousin at a third-party address.",
        ],
        language="zh-CN",
        font="Microsoft YaHei",
        author="Alex Example",
        table_rows=["Reach me on TextNow."],
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] in {"HIGH", "CRITICAL"}
    assert result["risk_score"] >= 50
    categories = _categories(result)
    context = {item["category"] for item in result.get("context_observations") or []}
    assert "document_language" in context
    assert "document_font" in context
    assert "document_language" not in categories
    assert "document_font" not in categories
    assert "career_overlapping_employment" in categories
    assert "shell_company" in categories
    assert "laptop_farm_shipping" in categories
    assert "voip_number" in categories
    assert "timezone_profile" not in categories
    blob = " ".join(item["evidence"] + item["description"] for item in result["matched_indicators"])
    language = [item for item in result["context_observations"] if item["category"] == "document_language"]
    assert language and "zh-CN" in language[0]["evidence"]
    assert "ja-JP" not in language[0]["evidence"]
    context_blob = " ".join(item["evidence"] for item in result["context_observations"])
    assert "Microsoft YaHei" in context_blob
    assert "TextNow" in blob
    assert "northwind" in blob.casefold()
    assert "contoso" in blob.casefold()
    assert "ILLUSTRATIVE" in blob
    assert "cousin" in blob.casefold() or "third-party" in blob.casefold() or "ship the laptop" in blob.casefold()
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "DOCX" in notes
    assert result["timezone_and_metadata_summary"]["document"]["format"] == "docx"
    assert "zh-CN" in result["timezone_and_metadata_summary"]["document"]["language_tags_scored"]


def test_docx_language_tags_for_persian_and_russian(tmp_path: Path):
    persian = tmp_path / "persian.docx"
    _write_docx(
        persian,
        [
            "Name: Sample Applicant",
            "Location: Tehran",
            "Experience: 6 years of experience as a backend engineer.",
            "I build Python services for a payments team.",
        ],
        language="fa-IR",
        font="B Nazanin",
        author="Sample Applicant",
    )
    russian = tmp_path / "russian.docx"
    _write_docx(
        russian,
        [
            "Name: Sample Applicant",
            "Location: Moscow",
            "Experience: 6 years of experience as a backend engineer.",
        ],
        language="ru-RU",
        font=None,
        author="Sample Applicant",
    )
    english = tmp_path / "english.docx"
    _write_docx(
        english,
        [
            "Name: Minji Park",
            "Location: Seoul",
            "Experience: 6 years of experience as a backend engineer.",
        ],
        language="en-US",
        font=None,
        author="Minji Park",
    )

    persian_result = analyze_resume(persian)
    russian_result = analyze_resume(russian)
    english_result = analyze_resume(english)

    _assert_scored(persian_result)
    assert persian_result["severity"] == "LOW"
    assert persian_result["risk_score"] == 0
    context = {item["category"] for item in persian_result["context_observations"]}
    assert "document_language" in context
    assert "document_font" in context
    persian_blob = " ".join(item["evidence"] for item in persian_result["context_observations"])
    assert "fa-IR" in persian_blob
    assert "Nazanin" in persian_blob
    assert "timezone_profile" not in _categories(persian_result)

    _assert_scored(russian_result)
    assert russian_result["severity"] == "LOW"
    assert "document_language" in {item["category"] for item in russian_result["context_observations"]}
    assert any("ru-RU" in item["evidence"] for item in russian_result["context_observations"])

    _assert_scored(english_result)
    assert english_result["risk_score"] == 0
    assert "document_language" not in _categories(english_result)


def test_docx_explicit_offset_contradicts_a_us_residence(tmp_path: Path):
    path = tmp_path / "offset.docx"
    _write_docx(
        path,
        [
            "Name: Minji Park",
            "Location: Seattle, United States",
            "Experience: 6 years of experience as a backend engineer.",
        ],
        language="en-US",
        font=None,
        author="Minji Park",
    )
    _rewrite_docx_timestamps(path, "2026-03-15T14:30:00+08:00", "2026-03-16T09:00:00+08:00")

    result = analyze_resume(path)

    _assert_scored(result)
    assert "timezone_profile" in _categories(result)
    assert result["severity"] == "LOW"
    blob = " ".join(item["evidence"] for item in result["matched_indicators"])
    assert "UTC+08:00" in blob
    assert "united_states" in blob
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "North Korean" not in notes or "UTC+9" in notes


def test_us_residence_plus_utc_plus_9_is_a_contradiction_but_not_a_nationality(tmp_path: Path):
    path = tmp_path / "plus9.pdf"
    _write_pdf(
        path,
        "Name: Minji Park\nLocation: United States\nI am a backend engineer in New York.\n",
        font="Helvetica",
        creator="Microsoft Word",
        producer="Microsoft Word",
        author="Minji Park",
        created="D:20260315100000+09'00'",
        modified="D:20260315100000+09'00'",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert "timezone_profile" in _categories(result)
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "protected attribute" in notes or "forgeable" in json.dumps(result).lower()


def test_seoul_and_united_states_with_utc_plus_9_are_not_scored(tmp_path: Path):
    path = tmp_path / "both.txt"
    path.write_text(
        "Name: Minji Park\nLocation: Seoul and the United States\nOffice hours are UTC+9.\n",
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert "timezone_profile" not in _categories(result)
    assert "utc_plus_9" in result["timezone_and_metadata_summary"]["profiles_matched"]
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "compatible" in notes


@pytest.mark.parametrize(
    ("font", "marker"),
    [
        ("SimSun", "SimSun"),
        ("NSimSun", "NSimSun"),
        ("KaiTi", "KaiTi"),
        ("SimHei", "SimHei"),
        ("MicrosoftYaHei", "Microsoft YaHei"),
        ("ABCDEF+SimSun", "SimSun"),
        ("Vazir", "Vazir"),
        ("PTSans", "PT Sans"),
    ],
)
def test_locale_fonts_are_leads_and_stay_low_alone(tmp_path: Path, font: str, marker: str):
    path = tmp_path / f"{font}.pdf"
    _write_pdf(
        path,
        "Name: Minji Park\nLocation: Seoul\nI am a backend engineer.\n",
        font=font,
        creator="Microsoft Word",
        producer="Microsoft Word",
        author="Minji Park",
        created="D:20260315100000+09'00'",
        modified="D:20260315100000+09'00'",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] < 25
    assert "document_font" in {item["category"] for item in result["context_observations"]}
    assert any(marker in item["evidence"] for item in result["context_observations"])
    assert all(item["weight"] == 0 for item in result["context_observations"])
    assert "timezone_profile" not in _categories(result)


def test_font_name_in_the_body_is_not_an_embedded_font(tmp_path: Path):
    path = tmp_path / "mention.txt"
    path.write_text(
        "Name: Minji Park\nLocation: Seoul\nI like the SimSun typeface on this poster.\n",
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert "document_font" not in _categories(result)
    assert result["risk_score"] == 0


def test_young_short_career_is_not_a_contradiction(tmp_path: Path):
    today = date.today()
    path = tmp_path / "junior.txt"
    path.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                f"Date of birth: {today.year - 23}-01-01",
                "Age: 23",
                "Location: Seoul",
                "Experience: 1 year of experience as a junior backend engineer.",
                f"{today.year - 1}.06 - Present Backend Engineer, Han River Payments",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["risk_score"] == 0
    assert "career_age_experience" not in _categories(result)


def test_early_career_without_a_senior_title_is_a_lighter_lead(tmp_path: Path):
    today = date.today()
    path = tmp_path / "baker.txt"
    path.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                f"Date of birth: {today.year - 23}-01-01",
                "Age: 23",
                "Location: Seoul",
                "Experience: 9 years of experience as a baker.",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert "career_age_experience" in _categories(result)
    description = " ".join(
        item["description"] for item in result["matched_indicators"] if item["category"] == "career_age_experience"
    )
    assert "18" in description
    assert "시니어" not in description


def test_stated_age_and_birth_year_that_disagree_are_a_lead(tmp_path: Path):
    path = tmp_path / "disagree.txt"
    path.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                "Date of birth: 1990-01-01",
                "Age: 23",
                "Location: Seoul",
                "Experience: 4 years of experience as a backend engineer.",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    career = [item for item in result["matched_indicators"] if item["category"] == "career_age_experience"]
    assert career
    assert "23" in career[0]["evidence"]
    assert "36" in career[0]["evidence"] or "1990" in career[0]["evidence"]


def test_overlapping_full_time_jobs_ignore_same_employer_and_part_time(tmp_path: Path):
    overlap = tmp_path / "overlap.txt"
    overlap.write_text(
        "\n".join(
            [
                "Name: Alex Example",
                "Location: Seattle",
                "January 2022 - Present Full-time Senior Engineer, Northwind Remote Staffing LLC",
                "March 2023 - Present Full-time Lead Engineer, Fabrikam Export Staffing LLC",
            ]
        ),
        encoding="utf-8",
    )
    promotion = tmp_path / "promotion.txt"
    promotion.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                "Age: 34",
                "Location: Seoul",
                "Han River Payments",
                "January 2020 - March 2022 Backend Engineer",
                "Han River Payments",
                "January 2022 - Present Senior Backend Engineer",
            ]
        ),
        encoding="utf-8",
    )
    part_time = tmp_path / "part.txt"
    part_time.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                "Age: 32",
                "Location: Seoul",
                "January 2022 - Present Full-time Backend Engineer, Han River Payments",
                "March 2023 - Present Part-time Open source mentor, Weekend Workshop",
            ]
        ),
        encoding="utf-8",
    )
    contoso_only = tmp_path / "contoso.txt"
    contoso_only.write_text(
        "Name: Minji Park\nLocation: Seoul\nI read the Contoso docs while learning Azure.\n",
        encoding="utf-8",
    )

    overlap_result = analyze_resume(overlap)
    promotion_result = analyze_resume(promotion)
    part_time_result = analyze_resume(part_time)
    contoso_result = analyze_resume(contoso_only)

    _assert_scored(overlap_result)
    assert "career_overlapping_employment" in _categories(overlap_result)
    assert "shell_company" in _categories(overlap_result)
    assert any(item["description"].startswith("ILLUSTRATIVE") for item in overlap_result["matched_indicators"])

    _assert_scored(promotion_result)
    assert "career_overlapping_employment" not in _categories(promotion_result)

    _assert_scored(part_time_result)
    assert "career_overlapping_employment" not in _categories(part_time_result)

    _assert_scored(contoso_result)
    assert "shell_company" not in _categories(contoso_result)
    assert contoso_result["risk_score"] == 0


def test_defunct_employer_language_is_not_labeled_as_a_known_shell(tmp_path: Path):
    path = tmp_path / "defunct.txt"
    path.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                "Age: 34",
                "Location: Seoul",
                "My former employer is defunct and left no website.",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    shells = [item for item in result["matched_indicators"] if item["category"] == "shell_company"]
    assert shells
    assert not shells[0]["description"].startswith("ILLUSTRATIVE")


def test_template_cliches_alone_stay_low(tmp_path: Path):
    path = tmp_path / "cliche.txt"
    path.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                "Age: 34",
                "Location: Seoul",
                "I am a results-driven team player with a proven track record of success.",
                "I am passionate about leveraging synergies.",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] <= 8
    assert "template_cliche" in _categories(result)
    assert result["recommended_verification_actions"][0]["triggered_by"] == ["routine"]


def test_usdt_technology_mention_is_not_a_salary_lead_and_a_salary_request_is(tmp_path: Path):
    today = date.today()
    technical = tmp_path / "technical.txt"
    technical.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                f"Date of birth: {today.year - 32}-01-01",
                "Age: 32",
                "Location: Seoul",
                "Experience: 8 years of experience as a blockchain engineer.",
                "I built a USDT smart contract payment gateway.",
            ]
        ),
        encoding="utf-8",
    )
    salary = tmp_path / "salary.txt"
    salary.write_text(
        "Name: Minji Park\nAge: 32\nLocation: Seoul\nI prefer to be paid in USDC.\n",
        encoding="utf-8",
    )

    technical_result = analyze_resume(technical)
    salary_result = analyze_resume(salary)

    _assert_scored(technical_result)
    assert "crypto_salary" not in _categories(technical_result)
    assert technical_result["severity"] == "LOW"
    assert technical_result["risk_score"] == 0

    _assert_scored(salary_result)
    assert "crypto_salary" in _categories(salary_result)
    assert salary_result["severity"] == "LOW"
    assert any("USDC" in item["evidence"] for item in salary_result["matched_indicators"])


@pytest.mark.parametrize("tool", ["AnyDesk", "TeamViewer", "RustDesk", "Ngrok", "Tailscale"])
def test_named_remote_tools_are_detected(tmp_path: Path, tool: str):
    path = tmp_path / "tool.txt"
    path.write_text(f"Name: Minji Park\nLocation: Seoul\nI use {tool} for support.\n", encoding="utf-8")

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert "remote_access_tool" in _categories(result)
    assert any(tool.lower() in item["evidence"].lower() for item in result["matched_indicators"])


def test_three_remote_tools_stay_inside_the_category_cap(tmp_path: Path):
    path = tmp_path / "tools.txt"
    path.write_text(
        "Name: Minji Park\nLocation: Seoul\nTools: AnyDesk, TeamViewer, and RustDesk.\n",
        encoding="utf-8",
    )
    cap = load_engine_rules("resume_ttp.json")["scoring"]["category_caps"]["remote_access_tool"]

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "MEDIUM"
    assert 25 <= result["risk_score"] <= cap
    assert result["risk_score"] < 50


def test_google_voice_stays_near_zero_until_another_lead_is_present(tmp_path: Path):
    alone = tmp_path / "voice.txt"
    alone.write_text(
        "Name: Minji Park\nLocation: Seoul\nPlease call my Google Voice number.\n",
        encoding="utf-8",
    )
    paired = tmp_path / "paired.txt"
    paired.write_text(
        "\n".join(
            [
                "Name: Minji Park",
                "Location: Seoul",
                "Please ship the laptop to my brother.",
                "Call my Google Voice number.",
            ]
        ),
        encoding="utf-8",
    )

    alone_result = analyze_resume(alone)
    paired_result = analyze_resume(paired)

    _assert_scored(alone_result)
    assert alone_result["severity"] == "LOW"
    assert alone_result["risk_score"] <= 4
    voice = [item for item in alone_result["matched_indicators"] if item["evidence"].startswith("Google Voice")]
    assert voice and voice[0]["weight"] <= 4

    _assert_scored(paired_result)
    paired_voice = [item for item in paired_result["matched_indicators"] if item["evidence"].startswith("Google Voice")]
    assert paired_voice and paired_voice[0]["weight"] >= 8
    assert paired_voice[0]["weight"] > voice[0]["weight"]


def test_skype_and_twilio_are_noted_and_not_scored(tmp_path: Path):
    path = tmp_path / "skype.txt"
    path.write_text(
        "Name: Minji Park\nLocation: Seoul\nI use Skype and Twilio in this backend role.\n",
        encoding="utf-8",
    )

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["risk_score"] == 0
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "Skype" in notes
    assert "Twilio" in notes
    assert "not scored" in notes.lower() or "점수를 올리지 않습니다" in notes


def test_consumer_vpns_stay_low_and_outline_needs_the_vpn_word(tmp_path: Path):
    astrill = tmp_path / "astrill.txt"
    astrill.write_text(
        "Name: Minji Park\nLocation: Seoul\nI use Astrill VPN and NordVPN.\n",
        encoding="utf-8",
    )
    outline = tmp_path / "outline.txt"
    outline.write_text(
        "Name: Minji Park\nLocation: Seoul\nI will outline the project architecture.\n",
        encoding="utf-8",
    )
    cap = load_engine_rules("resume_ttp.json")["scoring"]["category_caps"]["vpn_mention"]

    astrill_result = analyze_resume(astrill)
    outline_result = analyze_resume(outline)

    _assert_scored(astrill_result)
    assert astrill_result["severity"] == "LOW"
    assert astrill_result["risk_score"] <= cap
    assert any("Astrill" in item["evidence"] for item in astrill_result["matched_indicators"])
    _assert_scored(outline_result)
    assert "vpn_mention" not in _categories(outline_result)
    assert outline_result["risk_score"] == 0


def test_illustrative_voice_changer_brand_is_labeled(tmp_path: Path):
    path = tmp_path / "voice.txt"
    path.write_text(
        "Name: Minji Park\nLocation: Seoul\nI use Voicemod voice changer software.\n",
        encoding="utf-8",
    )
    cap = load_engine_rules("resume_ttp.json")["scoring"]["category_caps"]["voice_changer"]

    result = analyze_resume(path)

    _assert_scored(result)
    assert result["severity"] == "LOW"
    assert result["risk_score"] <= cap
    assert any(
        item["category"] == "voice_changer" and "ILLUSTRATIVE" in item["description"]
        for item in result["matched_indicators"]
    )


def _assert_scored(result: dict) -> None:
    for key in REQUIRED_RESULT_KEYS:
        assert key in result
    assert result["engine"] == "resume_ttp_matcher"
    assert result["status"] == "ok"
    assert "todo" not in result
    assert type(result["risk_score"]) is int
    assert 0 <= result["risk_score"] <= 100
    rules = load_engine_rules("resume_ttp.json")
    assert result["rules_version"] == rules["meta"]["version"]
    assert result["severity"] == _severity(result["risk_score"], rules["scoring"]["severity_thresholds"])
    assert result["risk_score"] == sum(item["weight"] for item in result["matched_indicators"])
    summary = result["timezone_and_metadata_summary"]
    for key in ("timezones_mentioned", "profiles_matched", "contradictions", "metadata_notes", "script_summary"):
        assert key in summary
    for item in result["matched_indicators"]:
        assert set(item) == set(INDICATOR_KEYS)
        assert type(item["weight"]) is int and item["weight"] > 0
        assert item["evidence"]
        assert item["description"]
    for action in result["recommended_verification_actions"]:
        assert action["id"]
        assert action["triggered_by"]
        assert _has_hangul(action["ko"])
        assert _has_ascii_word(action["en"])


def _severity(score: int, thresholds: dict) -> str:
    if score >= int(thresholds["critical"]):
        return "CRITICAL"
    if score >= int(thresholds["high"]):
        return "HIGH"
    if score >= int(thresholds["medium"]):
        return "MEDIUM"
    return "LOW"


def _categories(result: dict) -> set[str]:
    return {item["category"] for item in result["matched_indicators"]}


def _has_hangul(text: str) -> bool:
    return any("\uac00" <= char <= "\ud7a3" for char in text)


def _has_ascii_word(text: str) -> bool:
    return any(char.isascii() and char.isalpha() for char in text)


def _write_pdf(
    path: Path,
    text: str,
    *,
    font: str,
    creator: str,
    producer: str,
    author: str,
    created: str,
    modified: str,
) -> None:
    encoded = "".join(char for char in text if ord(char) <= 0xFFFF)
    seen: list[str] = []
    for char in encoded:
        token = f"{ord(char):04X}"
        if token not in seen:
            seen.append(token)
    blocks = []
    for start in range(0, len(seen), 100):
        chunk = seen[start : start + 100]
        body = "\n".join(f"<{token}> <{token}>" for token in chunk)
        blocks.append(f"{len(chunk)} beginbfchar\n{body}\nendbfchar")
    cmap = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\n"
        "begincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def\n"
        "/CMapType 2 def\n"
        "1 begincodespacerange\n"
        "<0000> <FFFF>\n"
        "endcodespacerange\n"
        + "\n".join(blocks)
        + "\nendcmap\n"
        "CMapName currentdict /CMap defineresource pop\n"
        "end\n"
        "end\n"
    ).encode("latin-1")
    hex_text = encoded.encode("utf-16-be").hex().upper()

    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    cmap_stream = DecodedStreamObject()
    cmap_stream.set_data(cmap)
    cmap_ref = writer._add_object(cmap_stream)
    font_name = NameObject("/" + font)
    descriptor = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/FontDescriptor"),
            NameObject("/FontName"): font_name,
            NameObject("/Flags"): NumberObject(4),
            NameObject("/FontBBox"): ArrayObject(
                [NumberObject(0), NumberObject(0), NumberObject(1000), NumberObject(1000)]
            ),
            NameObject("/ItalicAngle"): NumberObject(0),
            NameObject("/Ascent"): NumberObject(800),
            NameObject("/Descent"): NumberObject(-200),
            NameObject("/CapHeight"): NumberObject(700),
            NameObject("/StemV"): NumberObject(80),
        }
    )
    descriptor_ref = writer._add_object(descriptor)
    cid = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/CIDFontType2"),
            NameObject("/BaseFont"): font_name,
            NameObject("/CIDSystemInfo"): DictionaryObject(
                {
                    NameObject("/Registry"): create_string_object("Adobe"),
                    NameObject("/Ordering"): create_string_object("Identity"),
                    NameObject("/Supplement"): NumberObject(0),
                }
            ),
            NameObject("/FontDescriptor"): descriptor_ref,
        }
    )
    cid_ref = writer._add_object(cid)
    font_object = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type0"),
            NameObject("/BaseFont"): font_name,
            NameObject("/Encoding"): NameObject("/Identity-H"),
            NameObject("/DescendantFonts"): ArrayObject([cid_ref]),
            NameObject("/ToUnicode"): cmap_ref,
        }
    )
    font_ref = writer._add_object(font_object)
    content = DecodedStreamObject()
    content.set_data(f"BT /F1 12 Tf 72 720 Td <{hex_text}> Tj ET".encode("latin-1"))
    content_ref = writer._add_object(content)
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
    )
    page[NameObject("/Contents")] = content_ref
    writer.add_metadata(
        {
            "/Creator": creator,
            "/Producer": producer,
            "/Author": author,
            "/CreationDate": created,
            "/ModDate": modified,
        }
    )
    with path.open("wb") as handle:
        writer.write(handle)


def _write_docx(
    path: Path,
    paragraphs: list[str],
    *,
    language: str,
    font: str | None,
    author: str,
    table_rows: list[str] | None = None,
) -> None:
    document = Document()
    core = document.core_properties
    core.author = author
    core.last_modified_by = author
    core.language = language
    core.title = "Resume"
    for paragraph in paragraphs:
        run = document.add_paragraph().add_run(paragraph)
        if font:
            _set_run_font(run, font, language)
        else:
            _set_run_language(run, language)
    if table_rows:
        table = document.add_table(rows=len(table_rows), cols=1)
        for index, row_text in enumerate(table_rows):
            run = table.rows[index].cells[0].paragraphs[0].add_run(row_text)
            if font:
                _set_run_font(run, font, language)
            else:
                _set_run_language(run, language)
    document.save(path)


def _set_run_font(run, font: str, language: str) -> None:
    run.font.name = font
    properties = run._element.get_or_add_rPr()
    fonts = properties.find(qn("w:rFonts"))
    if fonts is None:
        fonts = properties.makeelement(qn("w:rFonts"), {})
        properties.append(fonts)
    for attribute in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        fonts.set(qn(attribute), font)
    _set_run_language(run, language)


def _set_run_language(run, language: str) -> None:
    properties = run._element.get_or_add_rPr()
    existing = properties.find(qn("w:lang"))
    if existing is not None:
        properties.remove(existing)
    lang = properties.makeelement(
        qn("w:lang"),
        {qn("w:val"): language, qn("w:eastAsia"): language, qn("w:bidi"): language},
    )
    properties.append(lang)


def _rewrite_docx_timestamps(path: Path, created: str, modified: str) -> None:
    temporary = path.with_suffix(".rewrite.docx")
    with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(temporary, "w") as target:
        for info in source.infolist():
            data = source.read(info.filename)
            if info.filename == "docProps/core.xml":
                text = data.decode("utf-8")
                text = re.sub(r"(<dcterms:created[^>]*>)[^<]+", rf"\g<1>{created}", text, count=1)
                text = re.sub(r"(<dcterms:modified[^>]*>)[^<]+", rf"\g<1>{modified}", text, count=1)
                data = text.encode("utf-8")
            target.writestr(info.filename, data)
    temporary.replace(path)
