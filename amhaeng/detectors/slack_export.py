"""Read a Slack export ZIP from disk, or a message list the caller already has.

Nothing is downloaded. Timestamps are shown in KST. Hours use the same
message-timezone check as pasted chat.
"""

from __future__ import annotations

import json
import re
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.path_guard import resolve_allowed
from amhaeng.detectors.schema import not_scanned_result
from amhaeng.detectors.report import finalize_report

_KST = timezone(timedelta(hours=9))
MAX_ZIP_BYTES = 32_000_000
MAX_ENTRY_BYTES = 8_000_000
MAX_TOTAL_UNCOMPRESSED = 64_000_000
MAX_ZIP_ENTRIES = 4_000
_SKIP = {
    "users.json",
    "channels.json",
    "dms.json",
    "mpims.json",
    "groups.json",
    "integration_logs.json",
    "file_conversations.json",
    "canvases.json",
    "lists.json",
    "huddle_transcripts.json",
}


def analyze_slack_export(
    *,
    file_path: str = "",
    member: str = "",
    claimed_location: str = "",
    claimed_name: str = "",
    messages: list[dict[str, Any]] | None = None,
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
    subject: str = "",
    subject_type: str = "candidate",
    language: str = "",
) -> dict[str, Any]:
    """Score one member's messages. ``messages`` skips the ZIP."""
    note = ""
    real_name = ""
    if messages is None and not str(member or "").strip():
        return _member_not_named(file_path, language)
    if messages is None:
        loaded, blocked = _read_zip(file_path, member)
        if blocked is not None:
            return blocked
        messages, note, real_name = loaded
    drafted = [_normalize(item) for item in messages]
    normalized: list[dict[str, Any]] = [item for item in drafted if item is not None]
    if real_name:
        for item in normalized:
            speaker = str(item.get("speaker") or "")
            if not speaker or re.fullmatch(r"U[A-Z0-9]+", speaker):
                item["speaker"] = real_name
    # The export is already limited to one member. Score that person.
    # claimed_name is only a name check, not the speaker id.
    score_subject = real_name or subject
    text = "\n".join(str(item.get("text") or "") for item in normalized)
    result = analyze_conversation(
        text,
        claimed_location=claimed_location,
        messages=normalized,
        host_assessments=host_assessments,
        calibration_token=calibration_token,
        subject=score_subject,
        subject_type=subject_type,
    )
    _name_watch(result, real_name, claimed_name)
    result["engine"] = "slack_export"
    summary = result.setdefault("timezone_and_metadata_summary", {})
    notes = list(summary.get("metadata_notes") or [])
    if note:
        notes.append(note)
    notes.append("Slack messages were read from a local export or a supplied list. Slack was not contacted.")
    summary["metadata_notes"] = notes
    summary["slack_activity"] = _activity(normalized)
    return result


def _member_not_named(file_path: str, language: str) -> dict[str, Any]:
    count = _roster_count(file_path)
    if language == "ko":
        detail = f"Slack 대상을 지정하지 않음. 메시지를 섞지 않음. 내보내기 멤버 수: {count}."
    else:
        detail = f"No Slack member was named. Messages were not mixed. Member count: {count}."
    result = finalize_report(not_scanned_result("slack_export", detail, path=file_path))
    result["note"] = detail
    result["member_count"] = count
    result["timezone_and_metadata_summary"]["metadata_notes"] = [detail]
    return result


def _roster_count(file_path: str) -> int:
    if not file_path:
        return 0
    try:
        path = resolve_allowed(file_path)
        if path.stat().st_size > MAX_ZIP_BYTES:
            return 0
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile, PermissionError):
        return 0
    with archive:
        return len(_users(archive))


def _read_zip(
    file_path: str, member: str
) -> tuple[tuple[list[dict[str, Any]], str, str], dict[str, Any] | None]:
    if not file_path:
        empty = not_scanned_result("slack_export", "no export was provided", path=file_path)
        empty["note"] = "No export was provided."
        return ([], "", ""), finalize_report(empty)
    try:
        path = resolve_allowed(file_path)
    except PermissionError as exc:
        blocked = not_scanned_result("slack_export", str(exc), path=file_path)
        blocked["note"] = "This path is outside AMHAENG_ALLOWED_DIRS. Nothing was read."
        blocked["status"] = "not_scanned"
        return ([], "", ""), finalize_report(blocked)
    if not path.is_file():
        return ([], "", ""), finalize_report(not_scanned_result("slack_export", "file was not opened", path=file_path))
    try:
        if path.stat().st_size > MAX_ZIP_BYTES:
            return ([], "", ""), finalize_report(not_scanned_result("slack_export", "zip exceeds the size cap", path=file_path))
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return ([], "", ""), finalize_report(not_scanned_result("slack_export", "not a zip export", path=file_path))
    with archive:
        capped = _zip_too_large(archive)
        if capped:
            return ([], "", ""), finalize_report(not_scanned_result("slack_export", capped, path=file_path))
        users = _users(archive)
        wanted = _member_ids(users, member)
        real_name = _real_name(users, wanted)
        profile_offset = _profile_offset(users, wanted)
        messages: list[dict[str, Any]] = []
        for info in archive.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            base = Path(info.filename).name.casefold()
            if base in _SKIP:
                continue
            try:
                payload = json.loads(_read_entry(archive, info).decode("utf-8", errors="replace"))
            except (json.JSONDecodeError, UnicodeError, OSError, ValueError):
                continue
            if not isinstance(payload, list):
                continue
            for item in payload:
                if not isinstance(item, dict):
                    continue
                if item.get("type") not in {None, "message"} or item.get("subtype") in {"channel_join", "bot_message"}:
                    continue
                if wanted and str(item.get("user") or "") not in wanted:
                    continue
                if profile_offset is not None:
                    item = dict(item)
                    item["_profile_offset"] = profile_offset
                messages.append(item)
    if member and not wanted:
        missing = not_scanned_result("slack_export", "no matching member", path=file_path)
        missing["note"] = "no matching member"
        missing["status"] = "not_scanned"
        return ([], "", ""), finalize_report(missing)
    return (messages, f"{len(messages)} messages for {member or 'the export'}.", real_name), None


def _profile_offset(users: list[dict[str, Any]], wanted: set[str]) -> float | None:
    """Slack profile tz, when the export actually stored one. Epoch time has none."""
    if not wanted:
        return None
    for user in users:
        if str(user.get("id") or "") not in wanted:
            continue
        tz_name = str(user.get("tz") or "")
        if tz_name:
            try:
                from zoneinfo import ZoneInfo
                from datetime import datetime, timezone

                offset = datetime(2026, 1, 15, tzinfo=timezone.utc).astimezone(ZoneInfo(tz_name)).utcoffset()
            except Exception:
                offset = None
            if offset is not None:
                return offset.total_seconds() / 3600
        raw = user.get("tz_offset")
        if isinstance(raw, (int, float)) and raw:
            return float(raw) / 3600 if abs(float(raw)) > 20 else float(raw)
    return None


def _real_name(users: list[dict[str, Any]], wanted: set[str]) -> str:
    if not wanted:
        return ""
    for user in users:
        user_id = str(user.get("id") or "")
        if user_id not in wanted:
            continue
        profile = user.get("profile") if isinstance(user.get("profile"), dict) else {}
        name = str(user.get("real_name") or profile.get("real_name") or "")
        if name.strip():
            return name.strip()
    return ""


def names_compatible(left: str, right: str) -> bool:
    """True when two names match aside from order or a short nickname."""
    a = _name_tokens(left)
    b = _name_tokens(right)
    if not a or not b:
        return True
    if set(a) <= set(b) or set(b) <= set(a):
        return True

    def close(token: str, options: list[str]) -> bool:
        for other in options:
            if token == other:
                return True
            if len(token) >= 3 and other.startswith(token):
                return True
            if len(other) >= 3 and token.startswith(other):
                return True
        return False

    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return all(close(token, longer) for token in shorter)


def _name_tokens(value: str) -> list[str]:
    cleaned = re.sub(r"[^0-9a-z가-힣\s]", " ", value.casefold())
    skip = {"mr", "ms", "mrs", "dr"}
    return [part for part in cleaned.split() if part and part not in skip]


def _name_watch(result: dict[str, Any], real_name: str, claimed_name: str) -> None:
    if not real_name.strip() or not claimed_name.strip() or names_compatible(real_name, claimed_name):
        return
    evidence = f"{real_name} / {claimed_name}"[:80]
    row = {
        "category": "slack_name_watch",
        "evidence": evidence,
        "weight": 0,
        "source": "https://www.ic3.gov/",
        "description": (
            "The Slack profile name and the résumé name do not look like the same person, "
            "even allowing for order and a short nickname. This is a watch item and adds no points. "
            "A preferred name or a legal name change is a benign explanation."
        ),
    }
    observations = list(result.get("context_observations") or [])
    observations.append(row)
    result["context_observations"] = observations
    block = result.setdefault(
        "watch_items",
        {"title_en": "Items of note", "title_ko": "눈여겨볼 사항", "items": [], "summary_en": "", "summary_ko": ""},
    )
    items = list(block.get("items") or [])
    items.append(
        {
            "attention": "note",
            "marker": "slack_name_watch",
            "scored": False,
            "summary_en": evidence,
            "summary_ko": "슬랙 이름과 이력서 이름이 별명이나 순서를 감안해도 달라 보여요.",
            "benign_explanations_en": ["a preferred name", "a legal name change"],
            "benign_explanations_ko": ["부르는 이름", "개명"],
        }
    )
    block["items"] = items
    block["summary_en"] = f"{len(items)} item(s) of note. Not a score."
    block["summary_ko"] = f"참고 {len(items)}건. 점수가 아님."


def _zip_too_large(archive: zipfile.ZipFile) -> str:
    infos = archive.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        return "zip has too many entries"
    total = 0
    for info in infos:
        size = int(info.file_size or 0)
        if size > MAX_ENTRY_BYTES:
            return "zip entry exceeds the size cap"
        total += size
        if total > MAX_TOTAL_UNCOMPRESSED:
            return "zip uncompressed size exceeds the cap"
    return ""


def _read_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if int(info.file_size or 0) > MAX_ENTRY_BYTES:
        raise ValueError("entry too large")
    with archive.open(info, "r") as handle:
        data = handle.read(MAX_ENTRY_BYTES + 1)
    if len(data) > MAX_ENTRY_BYTES:
        raise ValueError("entry too large")
    return data


def _users(archive: zipfile.ZipFile) -> list[dict[str, Any]]:
    for info in archive.infolist():
        if Path(info.filename).name.casefold() != "users.json":
            continue
        try:
            payload = json.loads(_read_entry(archive, info).decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError, ValueError):
            return []
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
    return []


def _member_ids(users: list[dict[str, Any]], member: str) -> set[str]:
    token = member.strip().casefold()
    if not token:
        return set()
    found: set[str] = set()
    for user in users:
        names = {
            str(user.get("id") or "").casefold(),
            str(user.get("name") or "").casefold(),
            str(user.get("real_name") or "").casefold(),
        }
        profile = user.get("profile")
        if isinstance(profile, dict):
            names.add(str(profile.get("display_name") or "").casefold())
            names.add(str(profile.get("real_name") or "").casefold())
        if token in names:
            user_id = str(user.get("id") or "")
            if user_id:
                found.add(user_id)
    if not found and token.startswith("u"):
        found.add(member.strip())
    return found


def _normalize(item: dict[str, Any]) -> dict[str, Any] | None:
    text = str(item.get("text") or "")
    stamp = _parse_stamp(item.get("ts") or item.get("timestamp") or "")
    speaker = str(item.get("user") or item.get("speaker") or item.get("username") or "")
    if stamp is None and not text:
        return None
    at, offset = stamp if stamp is not None else (None, None)
    shown = at.isoformat() if isinstance(at, datetime) else str(item.get("ts") or "")
    # Epoch stamps carry no sender offset. A KST conversion is a display choice, not a zone claim.
    known = offset is not None and not _epoch_stamp(item.get("ts") or item.get("timestamp"))
    profile = item.get("_profile_offset")
    if not known and isinstance(profile, (int, float)):
        offset = float(profile)
        known = True
    return {
        "ts": shown,
        "speaker": speaker,
        "text": text,
        "at": at,
        "offset": offset if known else None,
        "offset_known": known,
    }


def _epoch_stamp(value: Any) -> bool:
    if isinstance(value, (int, float)):
        return True
    text = str(value or "").strip()
    if not text:
        return False
    try:
        float(text)
    except ValueError:
        return False
    return True


def _parse_stamp(value: Any) -> tuple[datetime, float | None] | None:
    if isinstance(value, (int, float)):
        return _from_unix(float(value))
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return _from_unix(float(text))
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed, None
    offset = parsed.utcoffset()
    hours = None if offset is None else offset.total_seconds() / 3600
    return parsed, hours


def _from_unix(value: float) -> tuple[datetime, None]:
    return datetime.fromtimestamp(value, timezone.utc), None


def _activity(messages: list[dict[str, Any]]) -> dict[str, Any]:
    hours = [0] * 24
    stamps: list[datetime] = []
    for item in messages:
        stamp = item.get("at")
        if not isinstance(stamp, datetime):
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=_KST)
        else:
            stamp = stamp.astimezone(_KST)
        hours[stamp.hour] += 1
        stamps.append(stamp)
    stamps.sort()
    gaps: list[float] = []
    silences: list[dict[str, Any]] = []
    for earlier, later in zip(stamps, stamps[1:]):
        hours_apart = (later - earlier).total_seconds() / 3600
        if 0.008 <= hours_apart <= 6:
            gaps.append(round(hours_apart, 2))
        if hours_apart >= 18:
            silences.append(
                {
                    "from": earlier.isoformat(),
                    "to": later.isoformat(),
                    "hours": round(hours_apart, 1),
                }
            )
    return {
        "messages": len(messages),
        "timestamped": len(stamps),
        "active_hours_kst": hours,
        "median_response_gap_hours": _median(gaps),
        "long_silences": silences[:8],
        "timezone": "Asia/Seoul",
    }


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return round((ordered[mid - 1] + ordered[mid]) / 2, 2)
