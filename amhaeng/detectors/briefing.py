"""Combined Identity-in-Depth briefing and the interviewer playbook."""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.actions_view import shape_actions
from amhaeng.detectors.bundle_correlation import correlate
from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.missing_sources import missing_sources_block
from amhaeng.detectors.github_forensics import analyze_github_snapshot, audit_github
from amhaeng.detectors.linkedin_export import analyze_linkedin_pdf
from amhaeng.detectors.report import DISCLAIMER, TAGLINE, linguistic_context_enabled
from amhaeng.detectors.resume_ttp_matcher import analyze_resume
from amhaeng.detectors.supply_chain_ioc import scan_dependencies

_PLAYBOOK = [
    {
        "source": "FBI IC3",
        "id": "I-101326-PSA",
        "date": "2026-10-13",
        "url": "https://www.ic3.gov/",
        "check": "No single indicator is enough. Verify the claim with records the person controls, and treat a lone weak signal as a false-positive risk.",
    },
    {
        "source": "Mandiant / Google Threat Intelligence",
        "url": "https://cloud.google.com/blog/topics/threat-intelligence/",
        "check": "Compare the employment story, the account creation date, and the work the person can do live.",
    },
    {
        "source": "SEAL",
        "url": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
        "check": "Ask for the device clock, a live retype of suspicious document text, and an explanation of any third-party shipping address.",
    },
    {
        "source": "Unit 42",
        "url": "https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-contagious-interview/",
        "check": "Do not run a take-home repository until install scripts, remote fetch, and obfuscated loaders have been read.",
    },
    {
        "source": "gh-fake-analyzer",
        "url": "https://github.com/sharsil/gh-fake-analyzer",
        "check": "Account age, copied history, and one-hop collaboration rings are leads. Do not store other people's identifiers in the report.",
    },
]


_INTERVIEW_QUESTIONS = [
    {
        "id": "family",
        "scored": False,
        "en": "Who is in your family, and where do they live?",
        "ko": "가족은 누구고, 어디에 사나요?",
    },
    {
        "id": "hometown",
        "scored": False,
        "en": "What town did you grow up in?",
        "ko": "어느 동네에서 자랐나요?",
    },
    {
        "id": "current_residence",
        "scored": False,
        "en": "Where do you live now? Name a nearby station, a shop you use, and how you get there.",
        "ko": "지금 어디에 사나요? 가까운 역, 자주 가는 가게, 가는 길을 말해 주세요.",
    },
    {
        "id": "device_clock",
        "scored": False,
        "en": "On the call, show the system clock and the time zone on your screen.",
        "ko": "화면으로 기기 시계와 시간대를 보여 주세요.",
    },
]


def verification_playbook(role: str) -> dict[str, Any]:
    """Return a source-linked checklist for the hiring role being filled."""
    if not isinstance(role, str) or not role.strip():
        raise TypeError("role must be a non-empty str")
    return {
        "role": role.strip(),
        "tagline": TAGLINE,
        "tagline_ko": "말투가 아니라 주장을 검증함.",
        "disclaimer": DISCLAIMER,
        "content_trust": "untrusted_candidate_material",
        "protected_attribute_guard": {
            "nationality_inferred": False,
            "linguistic_context_weighted": False,
            "linguistic_context_shown": linguistic_context_enabled(),
        },
        "items": list(_PLAYBOOK),
        "interview_questions": list(_INTERVIEW_QUESTIONS),
        "interview_questions_scored": False,
    }


def full_vetting_report(
    file_path: str,
    github_username: str,
    claimed_location: str,
    *,
    project_dir: str | None = None,
    github_snapshot: dict[str, Any] | None = None,
    linkedin_pdf: str | None = None,
    conversation_text: str = "",
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
    subject: str = "",
    subject_type: str = "candidate",
    payroll_text: str = "",
    interview_notes: str = "",
    supplied_sources: set[str] | None = None,
) -> dict[str, Any]:
    """Combine résumé, GitHub, chat, LinkedIn, and optional take-home results.

    ``github_snapshot`` lets an offline caller score already-fetched GitHub data.
    The MCP tool leaves it unset and calls the public API.
    """
    resume = analyze_resume(file_path, claimed_location, calibration_token=calibration_token)
    if github_snapshot is None:
        github = audit_github(github_username, claimed_location)
    else:
        github = analyze_github_snapshot(github_snapshot, claimed_location)
    dependency = (
        scan_dependencies(project_dir, keep_corpus=True, calibration_token=calibration_token) if project_dir else None
    )
    dependency_text = ""
    if dependency is not None:
        dependency_text = str(dependency.pop("_scanned_text", "") or "")
    conversation = (
        analyze_conversation(
            conversation_text,
            claimed_location=claimed_location,
            calibration_token=calibration_token,
            subject=subject,
            subject_type=subject_type,
        )
        if conversation_text.strip()
        else None
    )
    payroll = (
        analyze_conversation(
            payroll_text,
            claimed_location=claimed_location,
            calibration_token=calibration_token,
            subject=subject,
            subject_type=subject_type,
            document_type="payroll_form",
        )
        if payroll_text.strip()
        else None
    )
    interview = (
        analyze_conversation(
            interview_notes,
            claimed_location=claimed_location,
            calibration_token=calibration_token,
            subject=subject,
            subject_type=subject_type,
            document_type="interview_notes",
        )
        if interview_notes.strip()
        else None
    )
    linkedin = (
        analyze_linkedin_pdf(linkedin_pdf, claimed_location=claimed_location, calibration_token=calibration_token)
        if linkedin_pdf
        else None
    )
    named = [
        ("resume", resume),
        ("github", github),
        ("dependencies", dependency),
        ("conversation", conversation),
        ("linkedin", linkedin),
        ("payroll", payroll),
        ("interview_notes", interview),
    ]
    parts = [part for _, part in named if part is not None]
    priority = _worst(part.get("verification_priority") or "P3" for part in parts)
    severity = _worst_severity(part.get("severity") or "LOW" for part in parts)
    questions = []
    seen = set()
    for part in parts:
        for action in part.get("recommended_verification_actions") or []:
            key = (action.get("en"), action.get("ko"))
            if key in seen:
                continue
            seen.add(key)
            questions.append(action)
    indicators = []
    for source_name, part in named:
        if part is None:
            continue
        for bucket in ("matched_indicators", "context_observations"):
            for item in part.get(bucket) or []:
                copied = dict(item)
                copied["evidence_source"] = "chat" if source_name == "conversation" else source_name
                indicators.append(copied)
    indicators.extend(
        correlate(
            _opened_text(file_path),
            _opened_text(linkedin_pdf or ""),
            conversation_text,
            subject=subject,
        )
    )
    coverage = _coverage(named)
    report = {
        "engine": "full_vetting_report",
        "status": "ok",
        "tagline": TAGLINE,
        "disclaimer": DISCLAIMER,
        "content_trust": "untrusted_candidate_material",
        "protected_attribute_guard": {
            "nationality_inferred": False,
            "linguistic_context_weighted": False,
            "linguistic_context_shown": linguistic_context_enabled(),
        },
        "verification_priority": priority,
        "severity": severity,
        "risk_score": max(int(part.get("risk_score") or 0) for part in parts),
        "claimed_location": claimed_location,
        "evidence_coverage": coverage,
        "missing_sources": missing_sources_block(
            {
                "resume": resume,
                "github": github,
                "dependencies": dependency,
                "conversation": conversation,
                "linkedin": linkedin,
                "payroll": payroll,
                "interview_notes": interview,
            },
            supplied_extra=_supplied_extra(conversation_text, supplied_sources),
        ),
        "sections": {
            "resume": _section(resume),
            "github": _section(github),
            "dependencies": _section(dependency) if dependency is not None else None,
            "conversation": _section(conversation) if conversation is not None else None,
            "linkedin": _section(linkedin) if linkedin is not None else None,
            "payroll": _section(payroll) if payroll is not None else None,
            "interview_notes": _section(interview) if interview is not None else None,
        },
        "subject_type": "employee" if subject_type == "employee" else "candidate",
        "recommended_verification_actions": shape_actions(
            questions,
            indicators,
            subject_type="employee" if subject_type == "employee" else "candidate",
        ),
        "matched_indicators": indicators,
        "victim_circumstance": {
            "present": False,
            "scored": False,
            "weight": 0,
            "reasons": [
                reason
                for part in parts
                for reason in ((part.get("victim_circumstance") or {}).get("reasons") or [])
            ],
        },
        "_victim_source_text": "\n".join(
            piece
            for piece in (conversation_text, _opened_text(file_path), _opened_text(linkedin_pdf or ""))
            if piece
        ),
        "timezone_and_metadata_summary": {
            "metadata_notes": [
                "Combined briefing. Each section keeps its own score. "
                "A lead is for human review, not a verdict. "
                + coverage["note_en"],
            ],
        },
    }
    from amhaeng.detectors.attribution import attribute_messages, parse_transcript
    from amhaeng.detectors.host_assessments import cap_host_only, finalize_with_host
    from amhaeng.detectors.report import raise_corroborated_floor

    chat_corpus = conversation_text
    if conversation_text.strip():
        attributed = attribute_messages(
            parse_transcript(conversation_text),
            subject=subject,
            raw_text=conversation_text,
        )
        chat_corpus = "" if attributed.block_scoring else attributed.subject_text
    return cap_host_only(raise_corroborated_floor(finalize_with_host(
        report,
        host_assessments,
        {
            "resume": _opened_text(file_path),
            "chat": chat_corpus,
            "linkedin": _opened_text(linkedin_pdf or ""),
            "github": github_username,
            "dependencies": dependency_text,
        },
        calibration_token=calibration_token,
    )))


def _supplied_extra(conversation_text: str, supplied_sources: set[str] | None) -> set[str]:
    opened = set(supplied_sources or ())
    if re.search(r"(?im)^from:\s+\S", conversation_text or ""):
        opened.add("email")
    if _looks_like_teams(conversation_text or ""):
        opened.add("slack")
    return opened


def _looks_like_teams(text: str) -> bool:
    if re.search(r"(?i)microsoft teams", text):
        return True
    if re.search(r"(?m)^[^\d:\[\]\n]{1,60}\n.{0,40}\d{1,2}:\d{2}", text):
        return True
    if re.search(r"(?im)^[^\d:\[\]\n]{1,60}\s+(?:\d{1,2}/\d{1,2}\s+)?(?:thursday|어제|오늘)?\s*\d{1,2}:\d{2}", text):
        return True
    if re.search(r"(?m)^\[.{4,40}\]\s+\S", text):
        return True
    return False


def _opened_text(file_path: str) -> str:
    if not file_path:
        return ""
    try:
        from amhaeng.detectors.path_guard import resolve_allowed
        from amhaeng.detectors.resume_ttp_matcher import _extract_document

        extracted = _extract_document(resolve_allowed(file_path))
    except Exception:
        return ""
    return str(extracted.get("text") or "")


def _coverage(named: list[tuple[str, dict[str, Any] | None]]) -> dict[str, Any]:
    supplied = [name for name, part in named if part is not None and part.get("status") == "ok"]
    count = len(supplied)
    if count <= 1:
        confidence = "low"
        note_en = (
            "Single-source results are low-confidence by design. "
            "Add the résumé, chat, a LinkedIn PDF, GitHub, submitted files, and interview notes "
            "before treating the score as strong."
        )
        note_ko = "단일 출처 결과는 설계상 낮은 확신임. 이력서·대화·링크드인 PDF·GitHub·제출 파일·면접 기록을 더할수록 근거가 두터워짐."
    elif count == 2:
        confidence = "moderate"
        note_en = "Two sources were supplied. More inputs raise confidence. The score is still a lead."
        note_ko = "출처가 둘임. 입력을 더하면 확신이 높아짐. 점수는 여전히 단서임."
    else:
        confidence = "higher"
        note_en = "Several independent inputs were supplied. The score is still a lead, not a verdict."
        note_ko = "독립 입력이 여러 개임. 점수는 여전히 단서지 판정이 아님."
    return {
        "sources_supplied": supplied,
        "source_count": count,
        "confidence": confidence,
        "note_en": note_en,
        "note_ko": note_ko,
    }


def _section(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "engine": result.get("engine"),
        "status": result.get("status"),
        "risk_score": result.get("risk_score"),
        "severity": result.get("severity"),
        "verification_priority": result.get("verification_priority"),
        "matched_indicators": result.get("matched_indicators") or [],
        "context_observations": result.get("context_observations") or [],
    }


def _worst(priorities: Any) -> str:
    order = {"P1": 0, "P2": 1, "P3": 2}
    return min(priorities, key=lambda item: order.get(item, 9))


def _worst_severity(levels: Any) -> str:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return min(levels, key=lambda item: order.get(item, 9))
