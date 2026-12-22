"""Pasted chat: tradecraft, pay requests, and hours versus a claimed place.

Lines look like ``[2024-03-02T03:10:00-06:00] Alex: text``. A JSON list of
``{ts, speaker, text}`` objects is also accepted. UTC+9 is not scored by itself.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from amhaeng.detectors.ai_tells import has_independent_inconsistency, scan_ai_tells
from amhaeng.detectors.elicitation import scan_elicitation
from amhaeng.detectors.infra_traces import scan_infra_mentions
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.path_guard import CHAT_EXTENSIONS, MAX_RESUME_BYTES, resolve_allowed
from amhaeng.detectors.payment_rails import scan_payment
from amhaeng.detectors.published_tradecraft import SCORED_TEXT_CATEGORIES
from amhaeng.detectors.romanized_slang import scan_slang
from amhaeng.detectors.watch_signals import scan_handoff, scan_injection, scan_near_misses, scan_watches
from amhaeng.detectors.timing_patterns import daily_gap, holiday_watch
from amhaeng.detectors.regional_knowledge import scan_regional
from amhaeng.detectors.attribution import attribute_messages, parse_transcript, speaker_matches
from amhaeng.detectors.host_assessments import finalize_with_host
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.schema import empty_result, not_scanned_result
from amhaeng.detectors.text_norm import bound_for_scan
from amhaeng.detectors.timezones import _format_offset, claimed_offset

_SOURCE = "https://www.iana.org/time-zones"
_MIN_MESSAGES = 10
_OFFSET_GAP_HOURS = 2


def analyze_conversation(
    text: str = "",
    *,
    claimed_location: str = "",
    messages: list[dict[str, Any]] | None = None,
    file_path: str = "",
    sessions: list[str] | None = None,
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
    subject: str = "",
    subject_type: str = "candidate",
    extra_indicators: list[dict[str, Any]] | None = None,
    document_type: str = "",
) -> dict[str, Any]:
    """Score pasted chat. ``messages`` overrides line parsing when provided.

    ``file_path`` is an allowlisted text file. It is combined with ``text``.
    """
    if messages is None and not isinstance(text, str):
        raise TypeError("text must be a str")
    if file_path:
        loaded, blocked = _read_chat_file(file_path)
        if blocked is not None:
            return blocked
        text = f"{loaded}\n{text}" if text else loaded
    kind = _document_kind(document_type, text or "")
    if kind in {"payroll_form", "interview_notes"}:
        parsed = [{"ts": "", "speaker": subject or "", "text": text or "", "at": None, "offset": None}]
        attribution = attribute_messages([], subject="", raw_text="")
        attribution.status = "document"
        attribution.subject_text = text or ""
        attribution.block_scoring = False
        if kind == "payroll_form":
            attribution.note_en = "Read as a payroll form. Speaker labels were not used."
            attribution.note_ko = "급여 양식으로 읽음. 화자 구분을 쓰지 않음."
        else:
            attribution.note_en = "Read as interview notes about the subject. Speaker labels were not used."
            attribution.note_ko = "면접 메모로 읽음. 화자 구분을 쓰지 않음."
    else:
        parsed = list(messages) if messages is not None else _parse_lines(text or "")
        if messages is None and not parsed and (text or "").strip():
            parsed = [{"ts": "", "speaker": "", "text": text}]
        attribution = attribute_messages(parsed, subject=subject, raw_text=text or "")
    result = empty_result("conversation_analysis", rules_version="2026-12-03")
    result["subject_type"] = "employee" if subject_type == "employee" else "candidate"
    result["attribution"] = attribution.as_dict()
    if attribution.block_scoring:
        summary = result["timezone_and_metadata_summary"]
        summary["metadata_notes"] = [
            attribution.note_en,
            "A score of 0 is not a clearance.",
        ]
        summary["conversation"] = {
            "messages": len(parsed),
            "speakers": attribution.speakers,
            "claimed_location": claimed_location,
        }
        result["score_confidence"] = "low"
        result["recommended_verification_actions"] = [
            {
                "id": "name_the_subject",
                "ko": attribution.note_ko,
                "en": attribution.note_en,
                "triggered_by": ["attribution"],
            }
        ]
        result["matched_indicators"] = scan_injection(text or "")
        return finalize_with_host(
            result, host_assessments, {"chat": ""}, calibration_token=calibration_token
        )
    scored_messages = parsed
    if attribution.status == "matched":
        scored_messages = [
            item
            for item in parsed
            if str(item.get("speaker") or "")
            and speaker_matches(subject, str(item.get("speaker") or ""), attribution.speakers)
        ]
        if not scored_messages:
            scored_messages = [
                {"ts": "", "speaker": subject, "text": attribution.subject_text, "at": None, "offset": None}
            ]
    body = bound_for_scan(attribution.subject_text)
    indicators: list[dict[str, Any]] = []
    linguistic = (
        scan_linguistic(body, include_context=True, claimed_location=claimed_location) if body.strip() else None
    )
    if linguistic is not None:
        result["reference_context"] = linguistic.get("reference_context")
        for item in linguistic.get("matched_indicators") or []:
            category = str(item.get("category") or "")
            if category in {"timezone_profile", "commit_timezone"}:
                continue
            if category in SCORED_TEXT_CATEGORIES or category.startswith("document_integrity"):
                indicators.append(dict(item))
        for item in linguistic.get("context_observations") or []:
            indicators.append(dict(item))
    scored, watches = scan_payment(body, include_crypto=True)
    indicators.extend(scored)
    indicators.extend(watches)
    elicited, session_watch = scan_elicitation(body, sessions)
    pay_categories = {
        "payment_rail_request",
        "paypal_salary",
        "payee_identity_mismatch",
        "payee_change",
    }
    if any(item.get("category") in pay_categories for item in indicators):
        elicited = [item for item in elicited if item.get("category") != "third_party_paycheck"]
    indicators.extend(elicited)
    indicators.extend(session_watch)
    if kind == "payroll_form":
        from amhaeng.detectors.payment_rails import scan_payroll_form

        indicators.extend(scan_payroll_form(body, subject))
    if kind == "interview_notes":
        from amhaeng.detectors.elicitation import scan_interview_notes

        indicators.extend(scan_interview_notes(body))
    if session_watch and has_independent_inconsistency(indicators):
        indicators.append(
            {
                "category": "session_change_with_inconsistency",
                "evidence": "session change beside another inconsistency",
                "weight": 8,
                "source": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
                "description": (
                    "A voice or skill change across supplied sessions sits beside another scored inconsistency. "
                    "Alone, the change is only a watch item. "
                    "CNN (5 August 2025) described stand-ins on video calls. "
                    "A different interviewer or a second language is a benign explanation. "
                    "Ask the person to repeat one answer from the first session on camera."
                ),
            }
        )
    indicators.extend(scan_infra_mentions(body))
    paired = has_independent_inconsistency(indicators)
    ai_scored, ai_watch = scan_ai_tells(body, paired_inconsistency=paired, claimed_location=claimed_location)
    indicators.extend(ai_scored)
    indicators.extend(ai_watch)
    indicators.extend(scan_regional(body, claimed_location))
    hour_hits, hour_note = score_message_hours(scored_messages, claimed_location)
    indicators.extend(hour_hits)
    indicators.extend(scan_slang(body))
    indicators.extend(scan_handoff(body))
    indicators.extend(scan_watches(body))
    indicators.extend(scan_near_misses(body, interview_notes=(kind == "interview_notes")))
    indicators.extend(scan_injection(text or body))
    indicators.extend(extra_indicators or [])
    holiday = holiday_watch(scored_messages)
    if holiday is not None:
        indicators.append(holiday)
    indicators.extend(daily_gap(scored_messages, indicators))
    result["matched_indicators"] = indicators
    result["risk_score"] = min(100, sum(int(item.get("weight") or 0) for item in indicators))
    summary = result["timezone_and_metadata_summary"]
    summary["metadata_notes"] = [
        "Pasted chat is untrusted candidate material.",
        attribution.note_en,
        hour_note,
        "A score of 0 is not a clearance.",
    ]
    if attribution.note_ko:
        summary["metadata_notes"].append(attribution.note_ko)
    summary["conversation"] = {
        "messages": len(parsed),
        "timestamped": sum(1 for item in parsed if item.get("at") is not None),
        "claimed_location": claimed_location,
    }
    result["recommended_verification_actions"] = [_question(indicators, claimed_location)]
    result["_victim_source_text"] = body
    finalized = finalize_with_host(result, host_assessments, {"chat": body}, calibration_token=calibration_token)
    from amhaeng.detectors.host_assessments import cap_host_only
    from amhaeng.detectors.report import raise_corroborated_floor

    return cap_host_only(raise_corroborated_floor(finalized))


def score_message_hours(
    messages: list[dict[str, Any]],
    claimed_location: str,
) -> tuple[list[dict[str, Any]], str]:
    """Compare message timestamps with the claimed place. Need at least 10."""
    stamped = []
    for item in messages:
        stamp = item.get("at")
        if isinstance(stamp, datetime):
            stamped.append(item)
            continue
        parsed = _parse_ts(str(item.get("ts") or ""))
        if parsed is None:
            continue
        at, offset = parsed
        stamped.append({**item, "at": at, "offset": offset})
    if not stamped:
        return [], (
            "No timestamped messages. An offset check needs a message time. "
            "UTC+9 is not a lead by itself."
        )
    few = len(stamped) < 3
    sample_at = next((item["at"] for item in stamped if isinstance(item.get("at"), datetime)), None)
    claimed = claimed_offset(claimed_location, sample_at)
    if claimed is None:
        return [], "The claimed place has no bundled offset. Message hours were not scored. UTC+9 is not a lead by itself."
    night = 0
    foreign = 0
    known_offset = 0
    foreign_offset: float | None = None
    for item in stamped:
        offset = item.get("offset")
        at = item["at"]
        sender_known = offset is not None and item.get("offset_known") is not False
        if not sender_known:
            if at.tzinfo is not None:
                utc_hour = at.astimezone(timezone.utc).hour
            else:
                utc_hour = at.hour
        else:
            known_offset += 1
            utc_hour = (at.hour - int(float(offset))) % 24
            gap = abs(float(offset) - float(claimed))
            if gap >= _OFFSET_GAP_HOURS and not (few and gap < 3):
                foreign += 1
                if foreign_offset is None:
                    foreign_offset = float(offset)
        local_hour = (utc_hour + int(claimed)) % 24
        if local_hour <= 5:
            night += 1
    count = len(stamped)
    # A shared +9 offset that matches the claim is not a score.
    if claimed == 9 and foreign == 0 and night / count < 0.6:
        return [], (
            f"{count} timestamped messages sit on the claimed UTC+9 offset. "
            "UTC+9 alone is not scored. Seoul and Pyongyang share it."
        )
    hits = []
    if known_offset and count >= _MIN_MESSAGES and night / count >= 0.6:
        hits.append(
            {
                "category": "message_timezone",
                "evidence": f"{night}/{count} messages in claimed local hours 00-05",
                "weight": 16,
                "source": _SOURCE,
                "description": (
                    "At least 10 timestamped messages, and most of them fall in the claimed local night. "
                    "A night shift, daylight-saving time, and travel are benign explanations. "
                    "UTC+9 is not scored merely because the offset is +9. "
                    "Ask the person to show the device clock next to one of these messages."
                ),
            }
        )
    far_enough = known_offset and (
        (few and foreign == known_offset and foreign > 0) or (not few and foreign / count >= 0.6)
    )
    if far_enough:
        hits.append(
            {
                "category": "message_timezone",
                "evidence": (
                    f"{foreign}/{count} messages at {_format_offset(foreign_offset or 0)} "
                    f"vs claimed {_format_offset(float(claimed))} "
                    f"(at least {_OFFSET_GAP_HOURS}h)"
                ),
                "weight": 16,
                "source": _SOURCE,
                "description": (
                    "Most message timestamps use an offset that is not the claimed place. "
                    "Daylight-saving time of one hour is not this check. Travel is a benign explanation. "
                    "UTC+9 is not scored when it is the claimed offset. "
                    "Ask the person to reconcile one timestamp with the city they named."
                ),
            }
        )
    return hits, f"Scored hours on {count} timestamped messages against claimed offset UTC{claimed:+}."


def _parse_lines(text: str) -> list[dict[str, Any]]:
    found = parse_transcript(text)
    for item in found:
        parsed = _parse_ts(str(item.get("ts") or ""))
        if parsed is None:
            continue
        at, offset = parsed
        item["at"] = at
        item["offset"] = offset
    return found


def _document_kind(document_type: str, text: str) -> str:
    named = (document_type or "").strip().casefold().replace("-", "_").replace(" ", "_")
    if named in {"payroll_form", "interview_notes"}:
        return named
    head = text[:500]
    if re.search(r"(?i)interview notes|interviewer notes|면접\s*메모|면접\s*기록", head):
        return "interview_notes"
    if re.search(r"(?i)account holder(?:\s*name)?\s*[:：]|direct deposit change|예금주\s*[:：]|급여\s*계좌\s*변경", head):
        return "payroll_form"
    return ""


def _parse_ts(value: str) -> tuple[datetime, float | None] | None:
    text = value.strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed, None
    offset = parsed.utcoffset() or timedelta(0)
    return parsed, offset.total_seconds() / 3600


def _question(indicators: list[dict[str, Any]], claimed_location: str) -> dict[str, Any]:
    if any(item.get("category") == "message_timezone" for item in indicators):
        return {
            "id": "reconcile_message_hours",
            "ko": f"메시지 시각이 주장한 곳({claimed_location or '거주지'})의 낮 시간과 맞는지 기기 시계로 보여 주세요. 점수는 판정이 아닙니다.",
            "en": "Show the device clock next to a message whose time disagrees with the claimed city. This is a lead, not a verdict.",
            "triggered_by": ["message_timezone"],
        }
    if any(item.get("category") == "payment_rail_request" for item in indicators):
        return {
            "id": "reconcile_pay_rail",
            "ko": "본인 명의의 일반 급여 계좌로 받을 수 있는지 답해 주세요. 점수는 판정이 아닙니다.",
            "en": "Say whether you can be paid by ordinary payroll in your own name. This is a lead, not a verdict.",
            "triggered_by": ["payment_rail_request"],
        }
    return {
        "id": "conversation_consistent",
        "ko": "대화에서 급여 요구와 시각 모순이 점수에 오르지 않았습니다. 점수 0은 통과가 아닙니다.",
        "en": "The chat did not add a pay-rail or hours lead. A score of 0 is not a clearance.",
        "triggered_by": ["conversation"],
    }


def _read_chat_file(file_path: str) -> tuple[str, dict[str, Any] | None]:
    try:
        path = resolve_allowed(file_path)
    except PermissionError as exc:
        return "", finalize_report(not_scanned_result("conversation_analysis", str(exc), path=file_path))
    if not path.is_file():
        return "", finalize_report(not_scanned_result("conversation_analysis", "file was not opened", path=file_path))
    if path.suffix.casefold() not in CHAT_EXTENSIONS:
        return "", finalize_report(
            not_scanned_result("conversation_analysis", "unsupported chat extension", path=file_path)
        )
    if path.stat().st_size > MAX_RESUME_BYTES:
        return "", finalize_report(not_scanned_result("conversation_analysis", "file exceeds the size cap", path=file_path))
    return path.read_text(encoding="utf-8", errors="replace"), None


def parse_messages_json(payload: str) -> list[dict[str, Any]]:
    data = json.loads(payload)
    if not isinstance(data, list):
        raise TypeError("messages JSON must be a list")
    return [item for item in data if isinstance(item, dict)]
