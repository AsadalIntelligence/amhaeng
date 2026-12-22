"""Compare résumé text, a LinkedIn export, and pasted chat. No network calls."""

from __future__ import annotations

import re
from typing import Any

from amhaeng.detectors.linkedin_export import _parse
from amhaeng.detectors.regional_knowledge import repeated_across

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"\+\d[\d\s().-]{7,}\d|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b")
_NAME = re.compile(r"(?im)^(?:full\s*name|name|성명|이름)\s*[:：]\s*(.+)$")
_WORK = re.compile(r"\bI (?:work|worked) at ([A-Z][A-Za-z0-9&.' -]{2,40})")


def correlate(
    resume_text: str,
    linkedin_text: str,
    chat_text: str,
    *,
    subject: str = "",
) -> list[dict[str, Any]]:
    """Return indicators that appear only when two supplied records disagree.

    Chat comparison uses the subject's own lines. A recruiter header is not the subject.
    """
    from amhaeng.detectors.attribution import attribute_messages, parse_transcript

    found: list[dict[str, Any]] = []
    chat = chat_text
    if subject.strip() and chat_text.strip():
        rows = parse_transcript(chat_text)
        attributed = attribute_messages(rows, subject=subject, raw_text=chat_text)
        if attributed.status in {"matched", "single_speaker"}:
            chat = attributed.subject_text
        elif attributed.block_scoring:
            chat = ""
    emails = [item.casefold() for item in _collect(_EMAIL, resume_text, linkedin_text, chat)]
    if len(set(emails)) >= 2:
        shown = " vs ".join(_mask_email(item) for item in list(dict.fromkeys(emails))[:2])
        found.append(_item("identity_inconsistency", f"email differs across supplied records ({shown})", 16))
    phones = [_digits(item) for item in _collect(_PHONE, resume_text, linkedin_text, chat)]
    phones = [item for item in phones if len(item) >= 8]
    if len(set(phones)) >= 2:
        found.append(_item("identity_inconsistency", "phone differs across supplied records", 14))
    resume_name = _resume_name(resume_text)
    linkedin_name = _parse(linkedin_text)["name"] if linkedin_text.strip() else ""
    if resume_name and linkedin_name and _disjoint(resume_name, linkedin_name):
        found.append(_item("identity_inconsistency", "name differs across supplied records", 16))
    companies = [role["company"] for role in _parse(linkedin_text)["roles"]] if linkedin_text.strip() else []
    claims = _WORK.findall(f"{chat_text}\n{resume_text}")
    if companies and claims and _employers_disagree(claims, companies):
        found.append(
            _item(
                "employment_contradiction",
                "a stated employer is absent from the LinkedIn roles",
                14,
            )
        )
    found.extend(repeated_across([resume_text, linkedin_text, chat_text]))
    return found


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    if not domain:
        return value[:1] + "***"
    return f"{local[:1]}***@{domain}"


def _collect(pattern: re.Pattern[str], *texts: str) -> list[str]:
    found: list[str] = []
    for text in texts:
        found.extend(pattern.findall(text or ""))
    return found


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)[-8:]


def _resume_name(text: str) -> str:
    match = _NAME.search(text or "")
    return match.group(1).strip() if match else ""


def _disjoint(left: str, right: str) -> bool:
    left_parts = {part.casefold() for part in left.split() if len(part) > 1}
    right_parts = {part.casefold() for part in right.split() if len(part) > 1}
    return bool(left_parts and right_parts and left_parts.isdisjoint(right_parts))


def _employers_disagree(claims: list[str], companies: list[str]) -> bool:
    company_tokens = {part.casefold() for company in companies for part in company.split() if len(part) >= 4}
    if not company_tokens:
        return False
    for claim in claims:
        tokens = {part.casefold() for part in claim.split() if len(part) >= 4}
        if tokens and tokens.isdisjoint(company_tokens):
            return True
    return False


def _item(category: str, evidence: str, weight: int) -> dict[str, Any]:
    questions = {
        "identity_inconsistency": (
            "The supplied records do not share an email, a phone, or a name token. "
            "A second mailbox, a second number, or a legal name change is a benign explanation. "
            "Ask the person to open the record on camera. This is not an origin finding."
        ),
        "employment_contradiction": (
            "Chat or the résumé names an employer that the LinkedIn roles do not contain. "
            "A contract the export omitted is a benign explanation. "
            "Ask which month that employer paid a salary."
        ),
    }
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": weight,
        "source": "https://www.ic3.gov/",
        "description": questions.get(category, "Ask the person to reconcile the two records."),
    }
