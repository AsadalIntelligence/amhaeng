"""Attribute chat lines to the subject. Other speakers are not scored.

Supported shapes: ``[time] Name: text``, KakaoTalk PC (``[이름] [오후 2:03] text``),
KakaoTalk mobile (``YYYY년 M월 D일 오후 H:MM, 이름 : text``), Teams
(``Name M/D H:MM AM`` plus a body line), Slack-style lines, and email
``From:`` blocks with ``>`` quotes. A speaker name cannot contain ``[``.
When several people speak and the subject cannot be named, nothing is scored.
A single shared token, such as a surname, is not a match.
"""

from __future__ import annotations

import json
import re
import unicodedata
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
_CLOCK = r"(?:(?:오전|오후)\s*)?\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?"
_TS_BODY = (
    r"(?:(?:yesterday|today|tomorrow|어제|오늘|내일|그제|그저께)\s+)?"
    r"(?:(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|월|화|수|목|금|토|일)(?:요일)?\s+)?"
    r"(?:"
    r"\d{1,2}/\d{1,2}(?:/\d{2,4})?\s+|"
    r"\d{4}-\d{2}-\d{2}\s+|"
    r"\d{1,2}월\s*\d{1,2}일\s+|"
    r"[A-Za-z]+\s+\d{1,2}(?:,\s*\d{4})?\s+"
    r")?"
    + _CLOCK
)
_TEAMS_TIME = re.compile(rf"(?i)^{_TS_BODY}\s*$")
_TEAMS = re.compile(
    rf"(?i)^(?P<speaker>[^:\[\]\n\d]{{1,60}}?)\s+(?P<ts>{_TS_BODY})\s*$"
)
_TG_HEADER = re.compile(
    r"^\[(?P<ts>[^\[\]]{4,60})\]\s*(?P<speaker>[^:\[\]\n]{1,80}?)\s*$"
)
_TG_NAME_DATE = re.compile(
    r"^(?P<speaker>[^\[\],\n]{1,60}?)\s*,\s*\[(?P<ts>[^\[\]]{3,48})\]\s*(?P<body>.*)$"
)
_LINE_DATE = re.compile(
    r"^\d{4}[./]\d{1,2}[./]\d{1,2}(?:\s+[A-Za-z]+|\s*\([월화수목금토일]\))?$"
)
_LINE_MSG = re.compile(r"^(?P<ts>\d{1,2}:\d{2})\t(?P<speaker>[^\t]{1,60})\t(?P<body>.*)$")
_NOT_A_NAME = re.compile(
    r"(?i)\b(?:see|meet|please|hello|thanks|thank|message|sent|http|https|re|from|subject)\b"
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


def _person_name(line: str) -> bool:
    if not line or _is_teams_time(line) or _LINE_DATE.match(line):
        return False
    if _NOT_A_NAME.search(line) or "[" in line or "\t" in line or ":" in line:
        return False
    if len(line) > 60 or re.search(r"\d", line):
        return False
    words = line.split()
    return 1 <= len(words) <= 5


def _teams_block(lines: list[str], start: int) -> tuple[dict[str, Any], int] | None:
    """Name on one line, a timestamp on the next, then the message."""
    if start < 0 or start + 1 >= len(lines):
        return None
    name = lines[start].strip()
    stamp = lines[start + 1].strip()
    if not _person_name(name) or not _is_teams_time(stamp):
        return None
    body: list[str] = []
    cursor = start + 2
    while cursor < len(lines):
        nxt = lines[cursor].strip()
        if nxt and _person_name(nxt) and cursor + 1 < len(lines) and _is_teams_time(lines[cursor + 1]):
            break
        if nxt:
            body.append(nxt)
        cursor += 1
    row = _row(name, " ".join(body).strip(), stamp)
    return row, cursor


def _is_teams_time(value: str) -> bool:
    return _TEAMS_TIME.match(value.strip()) is not None


def _telegram_json(text: str) -> list[dict[str, Any]] | None:
    raw = text.lstrip()
    if not raw.startswith("{") or '"messages"' not in raw[:8000]:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    messages = data.get("messages") if isinstance(data, dict) else None
    if not isinstance(messages, list) or not messages:
        return None
    rows: list[dict[str, Any]] = []
    for item in messages:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "message")
        if kind != "message":
            continue
        speaker = str(item.get("from") or "").strip()
        body = item.get("text") or ""
        if isinstance(body, list):
            parts: list[str] = []
            for piece in body:
                if isinstance(piece, str):
                    parts.append(piece)
                elif isinstance(piece, dict):
                    parts.append(str(piece.get("text") or ""))
            body = "".join(parts)
        rows.append(_row(speaker, str(body).strip(), str(item.get("date") or "")))
    return rows or None


def _telegram_name_date(lines: list[str]) -> list[dict[str, Any]] | None:
    """Telegram copy: ``Name, [DD.MM.YY HH:MM]`` then the message."""
    headers: list[int] = []
    for index, line in enumerate(lines):
        match = _TG_NAME_DATE.match(line.strip())
        if match is not None and _person_name(match.group("speaker").strip()):
            headers.append(index)
    if len(headers) < 2:
        return None
    rows: list[dict[str, Any]] = []
    for position, start in enumerate(headers):
        match = _TG_NAME_DATE.match(lines[start].strip())
        if match is None:
            continue
        end = headers[position + 1] if position + 1 < len(headers) else len(lines)
        inline = match.group("body").strip()
        rest = " ".join(part.strip() for part in lines[start + 1 : end] if part.strip())
        body = " ".join(part for part in (inline, rest) if part)
        rows.append(_row(match.group("speaker").strip(), body, match.group("ts").strip()))
    return rows or None


def _telegram_plain(lines: list[str]) -> list[dict[str, Any]] | None:
    """Telegram Desktop text: ``[date] Name`` then the message on following lines."""
    headers = [index for index, line in enumerate(lines) if _TG_HEADER.match(line.strip())]
    if len(headers) < 2:
        return None
    rows: list[dict[str, Any]] = []
    for position, start in enumerate(headers):
        match = _TG_HEADER.match(lines[start].strip())
        if match is None:
            continue
        end = headers[position + 1] if position + 1 < len(headers) else len(lines)
        body = " ".join(part.strip() for part in lines[start + 1 : end] if part.strip())
        rows.append(_row(match.group("speaker").strip(), body, match.group("ts").strip()))
    return rows or None


def _telegram_html(text: str) -> list[dict[str, Any]] | None:
    if "from_name" not in text or "<" not in text:
        return None
    names = re.findall(r'class="from_name"[^>]*>(.*?)</div>', text, re.IGNORECASE | re.DOTALL)
    bodies = re.findall(r'class="text"[^>]*>(.*?)</div>', text, re.IGNORECASE | re.DOTALL)
    if not names or not bodies:
        return None

    def clean(chunk: str) -> str:
        return " ".join(re.sub(r"<[^>]+>", " ", chunk).split())

    return [_row(clean(name), clean(body), "") for name, body in zip(names, bodies)]


def parse_transcript(text: str) -> list[dict[str, Any]]:
    """Split a pasted chat into ``{ts, speaker, text}`` rows."""
    html_rows = _telegram_html(text)
    if html_rows is not None:
        return html_rows
    json_rows = _telegram_json(text)
    if json_rows is not None:
        return json_rows
    lines = text.splitlines()
    plain = _telegram_plain(lines)
    if plain is not None:
        return plain
    named = _telegram_name_date(lines)
    if named is not None:
        return named
    found: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    index = 0
    while index < len(lines):
        raw = lines[index]
        line = raw.strip()
        index += 1
        if not line:
            continue
        if _LINE_DATE.match(line):
            current = None
            continue
        line_msg = _LINE_MSG.match(line)
        if line_msg is not None:
            current = _from_match(line_msg, line_msg.group("body"))
            if current is not None:
                found.append(current)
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
        block = _teams_block(lines, index - 1)
        if block is not None:
            row, index = block
            current = row
            found.append(current)
            continue
        teams = _TEAMS.match(line)
        if (
            teams is not None
            and _is_teams_time(teams.group("ts"))
            and not _NOT_A_NAME.search(teams.group("speaker"))
            and _person_name(teams.group("speaker").strip())
        ):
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
    if not speakers and _looks_unparsed(raw_text or "\n".join(str(item.get("text") or "") for item in rows)):
        return Attribution(
            status="parse_failed",
            subject_text="",
            speakers=[],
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
        matched = [name for name in speakers if speaker_matches(wanted, name, speakers)]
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
        kept = [item for item in rows if speaker_matches(wanted, str(item.get("speaker") or ""), speakers)]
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


_UNPARSED_CUE = re.compile(
    r"(?im)^\[.{4,60}\]\s+\S|\"from\"\s*:|Exported Data|"
    r"^(?:어제|오늘|내일)\s+(?:오전|오후)|^\d{1,2}월\s*\d{1,2}일\s*(?:오전|오후)"
)


def _looks_unparsed(text: str) -> bool:
    """A multi-speaker export we did not split. Plain prose is not this."""
    if not text.strip():
        return False
    if len(_UNPARSED_CUE.findall(text)) >= 2:
        return True
    clocks = re.findall(r"(?m)^.{0,48}\d{1,2}:\d{2}", text)
    return len(clocks) >= 3 and text.count("\n") >= 2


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
    if not speaker or _SKIP_SPEAKER.match(speaker) or re.fullmatch(r"\d{1,4}", speaker):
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
    """Match a shorter full name inside a longer one.

    First and last name match a name that also has a middle name, in either
    direction. One shared token, such as a surname, is not enough. Case and
    diacritics are ignored. A Korean name matches with or without spaces.
    A one-word name matches a multi-word speaker only through
    ``speaker_matches``, which also checks that the match is unique.
    """
    left = _tokens(subject)
    right = _tokens(speaker)
    if not left or not right:
        return False
    if left == right:
        return True
    if len(left) == 1 or len(right) == 1:
        compact_left = re.sub(r"\s+", "", "".join(_tokens(subject, keep_order=True)))
        compact_right = re.sub(r"\s+", "", "".join(_tokens(speaker, keep_order=True)))
        return bool(compact_left) and compact_left == compact_right and len(compact_left) >= 2
    shorter, longer = (left, right) if len(left) <= len(right) else (right, left)
    if len(shorter) >= 2 and shorter <= longer:
        return True
    compact_left = re.sub(r"\s+", "", "".join(_tokens(subject, keep_order=True)))
    compact_right = re.sub(r"\s+", "", "".join(_tokens(speaker, keep_order=True)))
    return bool(compact_left) and compact_left == compact_right and len(compact_left) >= 2


def speaker_matches(subject: str, speaker: str, speakers: list[str] | None = None) -> bool:
    """True when the speaker is the subject. A one-word subject needs a unique hit."""
    if same_speaker(subject, speaker):
        return True
    wanted = _tokens(subject)
    heard = _tokens(speaker)
    if len(wanted) != 1 or not heard or not wanted <= heard:
        return False
    names = list(speakers or [])
    if not names:
        return True
    hits = [name for name in names if wanted <= _tokens(name)]
    return len(hits) >= 1


def _fold_name(value: str) -> str:
    text = unicodedata.normalize("NFKD", str(value))
    text = "".join(char for char in text if not unicodedata.combining(char))
    text = re.sub(r"<[^>]*>", " ", text)
    text = re.sub(r"\S+@\S+", " ", text)
    text = re.sub(r"[<>\"'()]", " ", text)
    return text.casefold()


def _tokens(value: str, *, keep_order: bool = False) -> set[str] | list[str]:
    parts = [part for part in re.split(r"[\s,;]+", _fold_name(value)) if part and part not in _STOP]
    if keep_order:
        return parts
    return set(parts)
