"""LinkedIn 'Save to PDF' text and career-history gaps.

The parser looks for the headings Contact, Top Skills, Experience, and
Education. It does not call LinkedIn. A profile photo is a manual note only.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from amhaeng.detectors.path_guard import PARSE_TIMEOUT_SECONDS, resolve_allowed
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.schema import empty_result, not_scanned_result

_SOURCE = "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/"
_MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_RANGE = re.compile(
    r"(?i)(?:(january|february|march|april|may|june|july|august|september|october|november|december|"
    r"jan|feb|mar|apr|jun|jul|aug|sep|oct|nov|dec)\s+)?(\d{4})\s*[-–—]\s*"
    r"(?:(january|february|march|april|may|june|july|august|september|october|november|december|"
    r"jan|feb|mar|apr|jun|jul|aug|sep|oct|nov|dec)\s+)?(\d{4}|present|current)"
)
_SENIOR = re.compile(r"(?i)\b(senior|staff|principal|director)\b")
_CONTRACT = re.compile(r"(?i)\b(contract|part[- ]time|intern)\b")
_DEFUNCT = re.compile(r"(?i)\b(defunct|dissolved|shut down|went bankrupt|폐업)\b")
_ZERO_RECS = re.compile(r"(?i)\b0\s+recommendations\b|recommendations\s*:\s*(?:0|none)\b")
_PHONE = re.compile(r"\+\d[\d\s().-]{7,}\d|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b")


def analyze_linkedin_pdf(
    file_path: str,
    *,
    claimed_location: str = "",
    repo_text: str = "",
    other_email: str = "",
    other_name: str = "",
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
) -> dict[str, Any]:
    """Read a LinkedIn PDF export from an allowlisted path."""
    if not isinstance(file_path, str):
        raise TypeError("file_path must be a str")
    try:
        path = resolve_allowed(file_path)
    except PermissionError as exc:
        return finalize_report(not_scanned_result("linkedin_export", str(exc), path=file_path))
    if not path.is_file():
        return finalize_report(not_scanned_result("linkedin_export", "file was not opened", path=file_path))
    try:
        from amhaeng.detectors.resume_ttp_matcher import _extract_document

        extracted = _extract_document(path)
    except Exception as exc:
        return finalize_report(not_scanned_result("linkedin_export", type(exc).__name__, path=file_path))
    if not (extracted.get("text") or "").strip():
        return finalize_report(not_scanned_result("linkedin_export", "no text extracted", path=file_path))
    return analyze_linkedin_text(
        extracted["text"],
        claimed_location=claimed_location,
        repo_text=repo_text,
        other_email=other_email,
        other_name=other_name,
        host_assessments=host_assessments,
        calibration_token=calibration_token,
    )


def analyze_linkedin_text(
    text: str,
    *,
    claimed_location: str = "",
    repo_text: str = "",
    other_email: str = "",
    other_name: str = "",
    other_phone: str = "",
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
) -> dict[str, Any]:
    """Score already-extracted LinkedIn export text."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    result = empty_result("linkedin_export", rules_version="2026-12-03")
    profile = _parse(text)
    indicators = _career(profile)
    indicators.extend(_identity(profile, other_email, other_name, other_phone))
    indicators.extend(_skills(profile, repo_text))
    indicators.extend(_recommendation_note(text))
    indicators.append(
        {
            "category": "linkedin_photo_note",
            "evidence": "photo not checked",
            "weight": 0,
            "source": "https://www.ic3.gov/",
            "description": (
                "A LinkedIn export does not prove the profile photo. Compare the photo to the person on camera. "
                "This note is not a score and not an origin finding."
            ),
        }
    )
    result["matched_indicators"] = indicators
    result["risk_score"] = min(100, sum(int(item.get("weight") or 0) for item in indicators))
    result["timezone_and_metadata_summary"]["metadata_notes"] = [
        "LinkedIn 'Save to PDF' headings were parsed offline. LinkedIn was not contacted.",
        f"Roles parsed: {len(profile['roles'])}. Education blocks: {len(profile['education'])}.",
        "A score of 0 is not a clearance.",
    ]
    result["timezone_and_metadata_summary"]["linkedin"] = {
        "name": profile["name"],
        "email": profile["email"],
        "roles": len(profile["roles"]),
        "claimed_location": claimed_location,
        "parse_timeout_seconds": PARSE_TIMEOUT_SECONDS,
    }
    result["recommended_verification_actions"] = [_question(indicators)]
    result["_victim_source_text"] = text
    from amhaeng.detectors.host_assessments import finalize_with_host

    return finalize_with_host(
        result, host_assessments, {"linkedin": text}, calibration_token=calibration_token
    )


def _parse(text: str) -> dict[str, Any]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    sections = {"contact": [], "skills": [], "experience": [], "education": []}
    current = ""
    for line in lines:
        key = line.casefold()
        if key in {"contact", "top skills", "experience", "education"}:
            current = {"contact": "contact", "top skills": "skills", "experience": "experience", "education": "education"}[key]
            continue
        if current:
            sections[current].append(line)
    email = ""
    phone = ""
    name = sections["contact"][0] if sections["contact"] else ""
    for line in sections["contact"]:
        if "@" in line and not email:
            email = line
        if _PHONE.search(line) and not phone:
            phone = line
    roles = _roles(sections["experience"])
    education = _education(sections["education"])
    return {
        "name": name,
        "email": email,
        "phone": phone,
        "skills": sections["skills"],
        "roles": roles,
        "education": education,
    }


def _roles(lines: list[str]) -> list[dict[str, Any]]:
    roles: list[dict[str, Any]] = []
    index = 0
    while index < len(lines):
        match = None
        match_at = -1
        for cursor in range(index, min(index + 4, len(lines))):
            found = _RANGE.search(lines[cursor])
            if found:
                match = found
                match_at = cursor
                break
        if match is None or match_at < 1:
            index += 1
            continue
        title = lines[match_at - 2] if match_at >= 2 else lines[match_at - 1]
        company = lines[match_at - 1] if match_at >= 2 else ""
        start = _year_month(match.group(1), match.group(2))
        end_token = match.group(4)
        end = date.today().replace(day=1) if end_token.casefold() in {"present", "current"} else _year_month(match.group(3), end_token)
        body = []
        index = match_at + 1
        while index < len(lines) and len(body) < 6:
            if _RANGE.search(lines[index]):
                break
            following = lines[index + 1 : index + 3]
            if any(_RANGE.search(item) for item in following):
                break
            body.append(lines[index])
            index += 1
        roles.append(
            {
                "title": title,
                "company": company,
                "start": start,
                "end": end or start,
                "text": " ".join(body),
                "contract": _CONTRACT.search(title) is not None,
            }
        )
    return roles


def _education(lines: list[str]) -> list[dict[str, Any]]:
    found = []
    for index, line in enumerate(lines):
        match = _RANGE.search(line)
        if match is None:
            continue
        start = _year_month(match.group(1), match.group(2))
        end_token = match.group(4)
        end = _year_month(match.group(3), end_token) if end_token.casefold() not in {"present", "current"} else date.today()
        school = lines[index - 1] if index else ""
        found.append({"school": school, "start": start, "end": end})
    return found


def _year_month(month: str | None, year: str) -> date | None:
    if not year or not year.isdigit():
        return None
    month_number = _MONTHS.get(month.casefold(), 1) if month else 1
    return date(int(year), month_number, 1)


def _career(profile: dict[str, Any]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    roles = [role for role in profile["roles"] if role["start"] and role["end"]]
    for left in range(len(roles)):
        for right in range(left + 1, len(roles)):
            a, b = roles[left], roles[right]
            if a["contract"] or b["contract"]:
                continue
            if a["start"] <= b["end"] and b["start"] <= a["end"]:
                indicators.append(
                    _item(
                        "linkedin_career_overlap",
                        f"{a['company']} overlaps {b['company']}",
                        20,
                        "Two full-time LinkedIn roles overlap. A contract kept beside a job is a benign explanation. "
                        "Ask which role paid a salary in each overlapping month.",
                    )
                )
                break
        title = roles[left]["title"]
        months = _months_between(roles[left]["start"], roles[left]["end"])
        if _SENIOR.search(title) and months < 24:
            indicators.append(
                _item(
                    "title_inflation",
                    f"{title} lasts {months} months",
                    14,
                    "A senior, staff, principal, or director title lasts under two years on this export. "
                    "A small team that uses senior titles early is a benign explanation. "
                    "Ask what the person owned in the first six months.",
                )
            )
    schools = [item for item in profile["education"] if item.get("start") and item.get("end")]
    for role in roles:
        if role["contract"]:
            continue
        for school in schools:
            if role["start"] < school["start"]:
                indicators.append(
                    _item(
                        "education_work_impossible",
                        f"work {role['start'].isoformat()} starts before school {school['start'].isoformat()}",
                        22,
                        "A full-time role starts before the education block starts. "
                        "Part-time study or an omitted earlier school is a benign explanation. "
                        "Ask for the month classes started and the month the job started.",
                    )
                )
                break
    blurbs: dict[str, int] = {}
    for role in roles:
        blurb = " ".join(role["text"].split())
        if len(blurb) < 40:
            continue
        blurbs[blurb] = blurbs.get(blurb, 0) + 1
    if any(count >= 2 for count in blurbs.values()):
        indicators.append(
            _item(
                "identical_job_blurb",
                "the same description appears on two roles",
                12,
                "The same job description of at least 40 characters is copied across roles. "
                "A repeated boilerplate line is a benign explanation. Ask what differed between the two roles.",
            )
        )
    ordered = sorted(roles, key=lambda role: role["start"])
    for earlier, later in zip(ordered, ordered[1:]):
        if later["start"] <= earlier["end"]:
            continue
        gap = _months_between(earlier["end"], later["start"])
        if gap >= 18:
            indicators.append(
                _item(
                    "career_gap",
                    f"{gap} months between {earlier['company']} and {later['company']}",
                    10,
                    "Full-time roles leave a gap of 18 months or more. "
                    "Study, caregiving, or health is a benign explanation. "
                    "Ask what the person did in one month of that gap.",
                )
            )
            break
    for role in roles:
        blob = f"{role['company']} {role['text']}"
        if _DEFUNCT.search(blob):
            indicators.append(
                _item(
                    "unverifiable_employer",
                    f"{role['company']} is described as closed",
                    12,
                    "The export describes an employer as closed, dissolved, or bankrupt. "
                    "A company the person can document is a benign explanation. "
                    "Ask for one record that shows the employer existed in those months.",
                )
            )
            break
        if role["start"] and role["start"] > date.today().replace(day=1):
            indicators.append(
                _item(
                    "unverifiable_employer",
                    f"{role['company']} starts after the current month",
                    12,
                    "A role start date is in the future. A typo is a benign explanation. "
                    "Ask the person to read the start month from the original page.",
                )
            )
            break
    return indicators


def _identity(profile: dict[str, Any], other_email: str, other_name: str, other_phone: str = "") -> list[dict[str, Any]]:
    found = []
    if other_email and profile["email"] and other_email.casefold() not in profile["email"].casefold():
        found.append(
            _item(
                "identity_inconsistency",
                "email differs across supplied records",
                16,
                "The email on the LinkedIn export and the email on another supplied record do not match. "
                "A second mailbox the person can open on camera is a benign explanation. "
                "Ask them to open both mailboxes.",
            )
        )
    if other_name and profile["name"]:
        left = {part.casefold() for part in other_name.split() if len(part) > 1}
        right = {part.casefold() for part in profile["name"].split() if len(part) > 1}
        if left and right and not (left <= right or right <= left):
            found.append(
                _item(
                    "identity_inconsistency",
                    f"name {profile['name']} vs {other_name}",
                    16,
                    "The display name on the LinkedIn export and another supplied name do not share a token. "
                    "A legal name change or a preferred name is a benign explanation. "
                    "Ask the person to show the name on the identity document.",
                )
            )
    if other_phone and profile.get("phone") and not _same_phone(other_phone, profile["phone"]):
        found.append(
            _item(
                "identity_inconsistency",
                "phone differs across supplied records",
                14,
                "The phone on the LinkedIn export and the phone on another supplied record do not match. "
                "A second number is a benign explanation. Ask which phone is in the room.",
            )
        )
    return found


def _same_phone(left: str, right: str) -> bool:
    digits_left = re.sub(r"\D", "", left)[-8:]
    digits_right = re.sub(r"\D", "", right)[-8:]
    return bool(digits_left) and digits_left == digits_right


def _recommendation_note(text: str) -> list[dict[str, Any]]:
    if _ZERO_RECS.search(text) is None:
        return []
    return [
        {
            "category": "linkedin_recommendation_note",
            "evidence": "recommendations field is zero",
            "weight": 0,
            "source": "https://www.ic3.gov/",
            "description": (
                "The export includes a recommendations field and the count is zero. "
                "A private profile is a benign explanation. This note is not a score. "
                "Ask whether one colleague can confirm a role on camera."
            ),
        }
    ]


def _skills(profile: dict[str, Any], repo_text: str) -> list[dict[str, Any]]:
    if not repo_text.strip() or not profile["skills"]:
        return []
    tokens = [skill for skill in profile["skills"] if len(skill) >= 4]
    if not tokens:
        return []
    blob = repo_text.casefold()
    if any(skill.casefold() in blob for skill in tokens):
        return []
    return [
        _item(
            "skills_repo_mismatch",
            "listed skills do not appear in the supplied repository text",
            10,
            "None of the Top Skills lines appear in the repository text the caller supplied. "
            "Private work that is not on the public account is a benign explanation. "
            "Ask the person to open one repository that uses the first skill.",
        )
    ]


def _months_between(start: date, end: date) -> int:
    return max(0, (end.year - start.year) * 12 + (end.month - start.month))


def _item(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {"category": category, "evidence": evidence[:80], "weight": weight, "source": _SOURCE if category != "identity_inconsistency" else "https://www.ic3.gov/", "description": description}


def _question(indicators: list[dict[str, Any]]) -> dict[str, Any]:
    if indicators:
        return {
            "id": "reconcile_linkedin",
            "ko": "링크드인 PDF의 재직 기간과 다른 자료의 이름·메일을 기기 화면으로 맞춰 주세요. 점수는 판정이 아닙니다.",
            "en": "Reconcile the LinkedIn dates and the name or email on the other record. This is a lead, not a verdict.",
            "triggered_by": ["linkedin_export"],
        }
    return {
        "id": "linkedin_consistent",
        "ko": "링크드인 PDF에서 겹치는 상근 재직이 점수에 오르지 않았습니다. 점수 0은 통과가 아닙니다.",
        "en": "The LinkedIn export did not add a career-history lead. A score of 0 is not a clearance.",
        "triggered_by": ["linkedin_export"],
    }
