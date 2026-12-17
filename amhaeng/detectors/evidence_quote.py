"""Pull the subject's sentence around a match. Reports quote that sentence."""

from __future__ import annotations

import re

_BREAK = set(".!?。！？\n")


def sentence_around(text: str, start: int, end: int, *, limit: int = 180) -> str:
    """Return the sentence that contains ``text[start:end]``, trimmed."""
    if not text:
        return ""
    start = max(0, min(start, len(text)))
    end = max(start, min(end, len(text)))
    begin = start
    while begin > 0 and text[begin - 1] not in _BREAK:
        begin -= 1
    stop = end
    while stop < len(text) and text[stop] not in _BREAK:
        stop += 1
    sentence = " ".join(text[begin:stop].split())
    sentence = sentence.strip(" \"'“”‘’")
    if len(sentence) <= limit:
        return sentence
    focus = " ".join(text[start:end].split())
    at = sentence.find(focus) if focus else 0
    if at < 0:
        at = 0
    left = max(0, at - (limit // 3))
    window = sentence[left : left + limit].strip()
    return window


def sentence_for_match(text: str, match: re.Match[str] | None, *, limit: int = 80) -> str:
    if match is None:
        return ""
    return sentence_around(text, match.start(), match.end(), limit=limit)
