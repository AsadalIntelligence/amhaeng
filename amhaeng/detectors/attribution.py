"""Attribute chat lines to the subject. Other speakers are not scored.

Supported shapes: ``[time] Name: text``, KakaoTalk PC (``[이름] [오후 2:03] text``),
KakaoTalk mobile (``YYYY년 M월 D일 오후 H:MM, 이름 : text``), Teams
(``Name M/D H:MM AM`` plus a body line), Slack-style lines, and email
``From:`` blocks with ``>`` quotes. A speaker name cannot contain ``[``.
When several people speak and the subject cannot be named, nothing is scored.
A single shared token, such as a surname, is not a match.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_KAKAO_PC = re.compile(
    r"^\[(?P<speaker>[^\[\]]{1,80})\]\s*\[(?P<ts>[^\[\]]+)\]\s*(?P<body>.*)$"
)
_BRACKET = re.compile(
    r"^\[(?P<ts>[^\[\]]+)\]\s*(?P<speaker>[^:\[\]\n]{1,80}?)\s*[:：]\s*(?P<body>.*)$"
)
_KAKAO_MOBILE = re.compile(
    r"^(?P<ts>\d{4}년\s*\d{1,2}월\s*\d{1,2}일(?:\s*[월화수목금토일]요일)?\s*(?:오전|오후)\s*\d{1,2}:\d{2})"
    r"\s*,\s*(?P<speaker>[^:\[\]\n]{1,40}?)\s*[:：]\s*(?P<body>.*)$"
)
_TEAMS = re.compile(
    r"^(?P<speaker>[^:\[\]\n]{1,60}?)\s+(?P<ts>\d{1,2}/\d{1,2}\s+\d{1,2}:\d{2}\s*[AP]M)\s*$",
    re.IGNORECASE,
)
_FROM = re.compile(r"(?i)^from:\s*(?P<speaker>.+?)\s*$")
_NAMED = re.compile(r"^(?P<speaker>[^:\[\]\n]{1,60}?)\s*[:：]\s*(?P<body>.*)$")
_QUOTE = re.compile(r"^>\s?(?P<body>.*)$")
_SKIP_SPEAKER = re.compile(
    r"(?i)^(http|https|re|fw|fwd|sent|to|cc|subject|date|on .+ wrote)$"
)
_HEADER = re.compile(r"(?i)^(date|sent|to|cc|subject|re|fw|fwd)\s*[:：]")
_BROKEN_SPEAKER = re.compile(
    r"[\[\]]|(?:오전|오후)|\d{1,2}:\d{2}|^\d{4}년|^\d{1,2}/\d{1,2}"
)
_STOP = frozenset({"the", "a", "an", "mr", "ms", "mrs"})


@dataclass
class Attribution:
    status: str
    subject_text: str
    speakers: list[str] = field(default_factory=list)
    note_en: str = ""
    note_ko: str = ""
    block_scoring: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "speakers": list(self.speakers),
            "subject_named": self.status == "matched",
            "scoring_blocked": self.block_scoring,
            "note_en": self.note_en,
            "note_ko": self.note_ko,
        }


def parse_transcript(text: str) -> list[dict[str, Any]]:
    """Split a pasted chat into ``{ts, speaker, text}`` rows."""
    lines = text.splitlines()
    found: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    index = 0
    while index < len(lines):
        raw = lines[index]
        line = raw.strip()
        index += 1
        if not line:
            continue
        if re.fullmatch(r"-{3,}", line):
            found.append(_row("", "---", ""))
            current = None
            continue
        quote = _QUOTE.match(line)
        if quote and current is not None and str(current.get("speaker") or "") not in {"quoted", ""}:
            current = _row("quoted", quote.group("body"), "")
            found.append(current)
            continue
        teams = _TEAMS.match(line)
        if teams is not None:
            body = ""
            if index < len(lines) and lines[index].strip() and _labeled(lines[index].strip()) is None and _TEAMS.match(lines[index].strip()) is None:
                body = lines[index].strip()
                index += 1
            current = _from_match(teams, body)
            found.append(current)
            continue
        if _HEADER.match(line) and current is not None:
            continue
        parsed = _labeled(line)
        if parsed is None:
            if current is None:
                current = _row("", line, "")
                found.append(current)
            else:
                current["text"] = f"{current.get('text') or ''} {line}".strip()
            continue
        current = parsed
        found.append(current)
    return found


def attribute_messages(
    messages: list[dict[str, Any]],
    *,
    subject: str = "",
    raw_text: str = "",
) -> Attribution:
    """Keep only the subject's lines.

    A transcript with no speaker labels is read as the subject's own text.
    Two or more speakers and no usable subject name blocks scoring.
    A parsed speaker that still contains a bracket or a clock fragment means
    the export was not read, which is not the same as a missing subject.
    """
    rows = [dict(item) for item in messages if str(item.get("text") or "").strip() or str(item.get("speaker") or "").strip()]
    if not rows and raw_text.strip():
        rows = parse_transcript(raw_text)
    elif rows and _needs_reparse(rows) and raw_text.strip():
        parsed = parse_transcript(raw_text)
        if (
            parsed
            and any(str(item.get("speaker") or "").strip() for item in parsed)
            and not _needs_reparse(parsed)
        ):
            rows = parsed
    elif rows and not any(str(item.get("speaker") or "").strip() for item in rows) and raw_text.strip():
        parsed = parse_transcript(raw_text)
        if any(str(item.get("speaker") or "").strip() for item in parsed):
            rows = parsed
    speakers = _distinct(str(item.get("speaker") or "") for item in rows)
    if speakers and any(_BROKEN_SPEAKER.search(name) for name in speakers):
        return Attribution(
            status="parse_failed",
            subject_text="",
            speakers=speakers,
            block_scoring=True,
            note_en=(
                "The chat format was not parsed, so no speaker was scored. "
                "Export the thread again, or paste lines as [time] Name: text."
            ),
            note_ko=(
                "대화 형식을 읽지 못함. 점수 산출 안 함. "
                "스레드를 다시 내보내거나 [시각] 이름: 내용 형태로 넣을 것."
            ),
        )
    if not speakers:
        return Attribution(
            status="unsegmented",
            subject_text="\n".join(str(item.get("text") or "") for item in rows).strip() or raw_text.strip(),
            note_en="No speaker labels. The whole text was read as the subject.",
            note_ko="화자 표기 없음. 전체 글을 대상자 발화로 읽음.",
        )
    wanted = subject.strip()
    if wanted:
        matched = [name for name in speakers if same_speaker(wanted, name)]
        if len(matched) >= 2:
            shown = ", ".join(matched[:8])
            return Attribution(
                status="ambiguous",
                subject_text="",
                speakers=speakers,
                block_scoring=True,
                note_en=(
                    f"More than one speaker matches {wanted} ({shown}). "
                    "Nothing was scored. Name one person and run the check again."
                ),
                note_ko=(
                    f"대상자 {wanted}와 맞는 화자가 둘 이상임({shown}). 점수 산출 안 함. 한 사람을 지정한 뒤 다시 확인 필요."
                ),
            )
        kept = [item for item in rows if same_speaker(wanted, str(item.get("speaker") or ""))]
        if not kept:
            return Attribution(
                status="subject_absent",
                subject_text="",
                speakers=speakers,
                block_scoring=True,
                note_en=f"Subject {wanted} was not among the speakers. Nothing was scored.",
                note_ko=f"대상자 {wanted}가 화자 목록에 없음. 점수 산출 안 함.",
            )
        return Attribution(
            status="matched",
            subject_text="\n".join(str(item.get("text") or "") for item in kept).strip(),
            speakers=speakers,
            note_en=f"Scored only lines from {wanted}.",
            note_ko=f"{wanted}의 발화만 점수에 반영함.",
        )
    if len(speakers) == 1:
        only = speakers[0]
        kept = [item for item in rows if str(item.get("speaker") or "") == only]
        return Attribution(
            status="single_speaker",
            subject_text="\n".join(str(item.get("text") or "") for item in kept).strip(),
            speakers=speakers,
            note_en=f"One speaker ({only}). Those lines were scored.",
            note_ko=f"화자 1명({only}). 해당 발화만 점수에 반영함.",
        )
    shown = ", ".join(speakers[:8])
    return Attribution(
        status="ambiguous",
        subject_text="",
        speakers=speakers,
        block_scoring=True,
        note_en=(
            f"Speakers could not be tied to the subject ({shown}). "
            "Nothing was scored. Name the subject and run the check again."
        ),
        note_ko=(
            f"화자 구분 불가({shown}). 점수 산출 안 함. 대상자 이름을 지정한 뒤 다시 확인 필요."
        ),
    )


def _needs_reparse(rows: list[dict[str, Any]]) -> bool:
    speakers = [str(item.get("speaker") or "") for item in rows if str(item.get("speaker") or "").strip()]
    if not speakers:
        return False
    return any(_BROKEN_SPEAKER.search(name) for name in speakers)


def _labeled(line: str) -> dict[str, Any] | None:
    for pattern in (_KAKAO_PC, _KAKAO_MOBILE, _BRACKET, _FROM, _NAMED):
        match = pattern.match(line)
        if match is None:
            continue
        return _from_match(match, match.groupdict().get("body") or "")
    return None


def _from_match(match: re.Match[str], body: str) -> dict[str, Any] | None:
    speaker = " ".join(match.group("speaker").split())
    if not speaker or _SKIP_SPEAKER.match(speaker):
        return None
    if "[" in speaker or speaker[:1] in {"(", '"', "'"} or re.match(r"(?i)^also\b", speaker):
        return None
    if "@" in speaker and " " not in speaker and match.re is not _FROM:
        return None
    return _row(speaker.strip(" <>"), body.strip(), match.groupdict().get("ts") or "")


def _row(speaker: str, body: str, ts: str) -> dict[str, Any]:
    return {"ts": ts, "speaker": speaker, "text": body, "at": None, "offset": None}


def _distinct(names: Any) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for name in names:
        token = " ".join(str(name).split())
        key = token.casefold()
        if not token or key in seen or key == "quoted":
            continue
        seen.add(key)
        found.append(token)
    return found


def same_speaker(subject: str, speaker: str) -> bool:
    """Order-insensitive full-name match.

    Every subject token must be present. One shared token, such as a surname,
    is not enough when either side has more tokens.
    """
    left = _tokens(subject)
    right = _tokens(speaker)
    if not left or not right:
        return False
    # Every subject token must appear. A shorter speaker (a shared surname) does not match.
    if left <= right:
        return True
    return False


def _tokens(value: str) -> set[str]:
    cleaned = re.sub(r"<[^>]*>", " ", value)
    cleaned = re.sub(r"\S+@\S+", " ", cleaned)
    cleaned = re.sub(r"[<>\"'()]", " ", cleaned).casefold()
    return {part for part in re.split(r"[\s,;]+", cleaned) if part and part not in _STOP}
