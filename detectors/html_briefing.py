"""Write one offline HTML briefing. No network, no CDN, no mail is sent."""

from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime
from importlib.resources import files
from typing import Any, Awaitable, Callable
from zoneinfo import ZoneInfo

from pydantic import BaseModel, Field

from detectors.briefing import _opened_text, full_vetting_report
from detectors.briefing_labels import domain_for, label_for
from detectors.path_guard import resolve_allowed
from detectors.rules_loader import load_rules
from detectors.defector_possibility import NOTICE_EN as DEFECTOR_EN
from detectors.defector_possibility import NOTICE_KO as DEFECTOR_KO
from detectors.victim_circumstance import NOTICE_EN, NOTICE_KO

CONTACT = "asadalintelligence@gmail.com"
SHARE_KO = (
    "자유는 지켜보는 자들의 몫입니다.\n"
    "이 사례에서 확인된 위장과 은닉의 흔적은, 권위주의 정권의 불법 외화벌이와 억압의 그물을 한 칸 더 드러냅니다. "
    "당신이 공유하는 한 건의 사례가, 다음 피해를 막는 벽이 됩니다.\n"
    "아사달의 여정에 힘을 보태주세요. [이 사례 공유하기]\n"
    "(공유 여부는 전적으로 당신의 선택입니다. 전송 전 내용을 확인하고, 당사자 보호를 위해 민감 정보는 가려 주세요.)"
)
SHARE_EN = (
    "Freedom belongs to those who keep watch.\n"
    "The traces of disguise uncovered here expose one more thread in the web of state-backed illicit revenue "
    "and repression. A single case you share becomes a wall against the next victim.\n"
    "Stand with Asadal. [Share this case]\n"
    "(Sharing is entirely your choice. Review the contents before sending, and redact sensitive details "
    "to protect the individual.)"
)
_SEOUL = ZoneInfo("Asia/Seoul")
_STAMP_HOUR = re.compile(r"\[(?:\d{4}-\d{2}-\d{2}T)(\d{2})")
_DECLARED = re.compile(
    r"(?i)(?:available|work(?:ing)? hours|hours are|근무)[^\d]{0,20}"
    r"(\d{1,2})(?::\d{2})?\s*(?:am|pm|시)?\s*(?:to|-|–|~)\s*(\d{1,2})"
)
_PLAIN_RANGE = re.compile(r"^\s*(\d{1,2})\s*[-–]\s*(\d{1,2})\s*$")
_QUESTION_KO_DETECTED = "한국어로 보이는데 한국어로 브리핑을 만들까요? 다른 언어를 원하시면 알려주세요."
_QUESTION_EN_DETECTED = "This looks like English. Generate the briefing in English, or another language?"


class BriefingLanguageChoice(BaseModel):
    """Enum the host shows when the briefing language was not set."""

    language: str = Field(json_schema_extra={"enum": ["ko", "en"]})


def generate_briefing(
    output_path: str,
    *,
    result: dict[str, Any] | None = None,
    result_json: str = "",
    case_id: str = "",
    file_path: str = "",
    github_username: str = "",
    claimed_location: str = "",
    project_dir: str = "",
    linkedin_pdf: str = "",
    conversation_text: str = "",
    declared_hours: str = "",
    language: str = "auto",
    request_language: str = "",
) -> dict[str, Any]:
    """Write a self-contained HTML file. The caller sends any mail. This function does not.

    ``language`` must be ``ko`` or ``en``. ``auto`` or an empty value does not write a file.
    The caller asks the user first. See ``language_confirmation``.
    """
    if (language or "").strip().casefold() not in {"ko", "en"}:
        detected = choose_language("auto", request_language, _detection_texts(
            conversation_text, claimed_location, file_path, linkedin_pdf
        ))
        return language_confirmation(detected)
    if not isinstance(output_path, str) or not output_path.strip():
        raise TypeError("output_path must be a non-empty str")
    try:
        path = resolve_allowed(output_path)
    except PermissionError as exc:
        return _error(str(exc))
    loaded, error = _load_result(
        result,
        result_json,
        file_path=file_path,
        github_username=github_username,
        claimed_location=claimed_location,
        project_dir=project_dir,
        linkedin_pdf=linkedin_pdf,
        conversation_text=conversation_text,
    )
    if error is not None:
        return error
    assert loaded is not None
    inputs = {
        "resume_text": _opened_text(file_path),
        "github_username": github_username,
        "claimed_location": claimed_location or str(loaded.get("claimed_location") or ""),
        "project_dir": project_dir,
        "linkedin_text": _opened_text(linkedin_pdf),
        "conversation_text": conversation_text,
        "declared_hours": declared_hours,
    }
    version, rules_hash = _rules_fingerprint()
    digest = _input_hash(loaded, inputs)
    case = case_id.strip() or f"AMH-{digest[:8]}"
    generated = datetime.now(_SEOUL).isoformat(timespec="seconds")
    chosen = choose_language(
        language,
        request_language,
        [conversation_text, inputs["resume_text"], inputs["linkedin_text"], claimed_location],
    )
    page = render_html(
        loaded,
        inputs,
        case_id=case,
        input_hash=digest,
        rules_version=str(loaded.get("rules_version") or version),
        rules_hash=rules_hash,
        generated_at=generated,
        language=chosen,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")
    victim = bool((loaded.get("victim_circumstance") or {}).get("present"))
    share = _high(loaded) and not victim
    watch = loaded.get("watch_items") or _empty_watch()
    return {
        "engine": "html_briefing",
        "status": "ok",
        "output_path": str(path),
        "case_id": case,
        "input_hash": digest,
        "rules_version": str(loaded.get("rules_version") or version),
        "rules_hash": rules_hash,
        "generated_at": generated,
        "risk_score": loaded.get("risk_score"),
        "severity": loaded.get("severity"),
        "verification_priority": loaded.get("verification_priority"),
        "victim_circumstance": loaded.get("victim_circumstance") or {"present": False, "scored": False, "weight": 0},
        "language": chosen,
        "share_appeal": share,
        "watch_items": watch,
        "disclaimer": "Lead for human review, not a verdict.",
        "content_trust": "untrusted_candidate_material",
        "protected_attribute_guard": {
            "nationality_inferred": False,
            "linguistic_context_weighted": False,
            "linguistic_context_shown": True,
        },
    }


def _detection_texts(*parts: str) -> list[str]:
    texts = [part for part in parts[:2] if part]
    for path in parts[2:]:
        if path:
            texts.append(_opened_text(path))
    return texts


def language_confirmation(detected: str) -> dict[str, Any]:
    """Ask which language to use. No file is written."""
    if detected == "ko":
        question_ko = _QUESTION_KO_DETECTED
        question_en = "This looks like Korean. Generate the briefing in Korean, or another language?"
    else:
        question_ko = "영어로 보이는데 영어로 브리핑을 만들까요? 다른 언어를 원하시면 알려주세요."
        question_en = _QUESTION_EN_DETECTED
    return {
        "engine": "html_briefing",
        "status": "language_confirmation_needed",
        "detected_language": "ko" if detected == "ko" else "en",
        "question_ko": question_ko,
        "question_en": question_en,
        "options": ["ko", "en"],
        "share_appeal": False,
        "watch_items": _empty_watch(),
    }


async def resolve_briefing_language(
    *,
    language: str,
    request_language: str,
    texts: list[str],
    elicit: Callable[..., Awaitable[Any]] | None = None,
) -> str | dict[str, Any]:
    """Return ``ko`` or ``en``, or a confirmation payload when the user has not chosen."""
    picked = (language or "").strip().casefold()
    if picked in {"ko", "en"}:
        return picked
    detected = choose_language("auto", request_language, texts)
    payload = language_confirmation(detected)
    if elicit is None:
        return payload
    message = payload["question_ko"] if detected == "ko" else payload["question_en"]
    try:
        result = await elicit(message, BriefingLanguageChoice)
    except Exception:
        return payload
    action = getattr(result, "action", None)
    data = getattr(result, "data", None)
    chosen = str(getattr(data, "language", "") or "").strip().casefold() if data is not None else ""
    if action == "accept" and chosen in {"ko", "en"}:
        return chosen
    return payload


def choose_language(language: str, request_language: str, texts: list[str]) -> str:
    """Pick ko or en. Auto uses the request language, then the input script."""
    picked = (language or "auto").strip().casefold()
    if picked in {"ko", "en"}:
        return picked
    host = (request_language or "").strip().casefold()
    if host.startswith("ko") or "korean" in host:
        return "ko"
    if host.startswith("en") or "english" in host:
        return "en"
    blob = "\n".join(texts)
    hangul = len(re.findall(r"[가-힣]", blob))
    latin = len(re.findall(r"[A-Za-z]", blob))
    return "ko" if hangul > latin else "en"


def render_html(
    result: dict[str, Any],
    inputs: dict[str, str],
    *,
    case_id: str,
    input_hash: str,
    rules_version: str,
    rules_hash: str,
    generated_at: str,
    language: str = "en",
) -> str:
    """Return one-language HTML. Source URLs stay in the JSON, not here."""
    lang = "ko" if language == "ko" else "en"
    score = result.get("risk_score")
    score_text = "—" if score is None else str(int(score))
    width = 0 if score is None else max(0, min(100, int(score)))
    priority = str(result.get("verification_priority") or "P3")
    indicators = list(result.get("matched_indicators") or [])
    count = len(indicators)
    if lang == "ko":
        if count == 0:
            classification = f"확인된 불일치 없음 · {priority} 확인 필요"
        elif count == 1:
            classification = f"불일치 1건 · {priority} 확인 필요"
        else:
            classification = f"불일치 {count}건 · {priority} 확인 필요"
        title = "검증 브리핑"
        mark = "아사달 · 말투가 아니라 주장을 검증함"
        badge = f"확인 우선순위 {priority}"
        case_line = f"사례 {case_id}"
        low, high = "낮음", "높음"
    else:
        noun = "inconsistency" if count == 1 else "inconsistencies"
        classification = f"{count} {noun} · {priority} verification required"
        title = "Verification briefing"
        mark = "ASADAL · Verify the claim, not the accent"
        badge = f"Verification priority {priority}"
        case_line = f"Case {case_id}"
        low, high = "Low", "High"
    victim = bool((result.get("victim_circumstance") or {}).get("present"))
    appeal = _appeal_html(result, case_id, classification, lang) if _high(result) and not victim else ""
    protective = _protective_html(lang) if victim else ""
    parts = [
        "<!DOCTYPE html>",
        f'<html lang="{lang}">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>{html.escape(title)} {html.escape(case_id)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        "<header>",
        f'<p class="mark">{html.escape(mark)}</p>',
        f"<h1>{html.escape(title)}</h1>",
        '<p class="case">'
        f"<span>{html.escape(case_line)}</span>"
        f'<span class="badge">{html.escape(badge)}</span></p>',
        "</header>",
        "<main>",
        f'<p class="score">{html.escape(score_text)}<span>/100</span></p>',
        _score_math_html(result, lang),
        f'<div class="bar" aria-label="{html.escape(low)} {html.escape(high)}">'
        f'<i style="width:{width}%"></i></div>',
        f'<p class="scale"><span>{html.escape(low)}</span><span>{html.escape(high)}</span></p>',
        f'<p class="classification">{html.escape(classification)}</p>',
        _host_banner(result, lang),
        _defector_html(result, lang),
        _reference_html(result.get("reference_context"), lang),
        f"<h2>{html.escape('확인된 내용' if lang == 'ko' else 'What turned up')}</h2>",
        _table(indicators, lang),
        f"<h2>{html.escape('말한 근무 시간과 실제 활동' if lang == 'ko' else 'Declared hours and activity')}</h2>",
        _chart(result, inputs, lang),
        f"<h2>{html.escape('넣은 자료' if lang == 'ko' else 'How much was supplied')}</h2>",
        _coverage_html(result.get("evidence_coverage"), lang),
        f"<h2>{html.escape('눈여겨볼 사항' if lang == 'ko' else 'Items of note')}</h2>",
        _watch_html(result.get("watch_items"), lang),
        f"<h2>{html.escape('다음에 할 일' if lang == 'ko' else 'Next actions')}</h2>",
        _actions_html(result.get("recommended_verification_actions") or [], lang),
        f"<h2>{html.escape('원문' if lang == 'ko' else 'Supplied text')}</h2>",
        f"<p class=\"note\">{html.escape('넣은 이름과 회사는 그대로 보임.' if lang == 'ko' else 'Names and employers are shown as supplied.')}</p>",
        _inputs_html(inputs, lang),
        appeal,
        protective,
        "<footer>",
        f"<p>{html.escape(('입력 해시 ' if lang == 'ko' else 'Input hash ') + input_hash)}</p>",
        f"<p>{html.escape(('규칙 ' if lang == 'ko' else 'Rules ') + rules_version + ' · ' + rules_hash)}</p>",
        _print_button(lang),
        f"<p>{html.escape(('작성 ' if lang == 'ko' else 'Written ') + generated_at + ' Asia/Seoul')}</p>",
        f"<p>{html.escape('이 파일은 이 컴퓨터에만 있음. 메일을 보내지 않음.' if lang == 'ko' else 'This file stays on this computer. It does not send mail.')}</p>",
        "</footer>",
        "</main>",
        "<script>",
        "function printBriefing(){window.print();}",
        "</script>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts)


def _load_result(
    result: dict[str, Any] | None,
    result_json: str,
    **vetting: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if result is not None:
        if not isinstance(result, dict):
            return None, _error("result must be an object")
        return result, None
    if result_json.strip():
        try:
            parsed = json.loads(result_json)
        except json.JSONDecodeError:
            return None, _error("result_json is not JSON")
        if not isinstance(parsed, dict):
            return None, _error("result_json must be an object")
        return parsed, None
    if vetting.get("file_path"):
        return (
            full_vetting_report(
                vetting["file_path"],
                vetting.get("github_username") or "",
                vetting.get("claimed_location") or "",
                project_dir=vetting.get("project_dir") or None,
                linkedin_pdf=vetting.get("linkedin_pdf") or None,
                conversation_text=vetting.get("conversation_text") or "",
            ),
            None,
        )
    return None, _error("pass result_json or file_path")


def _high(result: dict[str, Any]) -> bool:
    score = result.get("risk_score")
    if isinstance(score, int) and score >= 50:
        return True
    return result.get("severity") in {"HIGH", "CRITICAL"}


def _appeal_html(result: dict[str, Any], case_id: str, classification: str, language: str) -> str:
    from urllib.parse import quote

    lines = [
        f"Case {case_id}",
        f"Score {result.get('risk_score')}/100",
        classification,
        f"Priority {result.get('verification_priority')}",
    ]
    for item in (result.get("matched_indicators") or [])[:8]:
        lines.append(f"{label_for(str(item.get('category') or ''), language)}: {item.get('evidence')}")
    lines.append("Review and redact before sending.")
    href = (
        f"mailto:{CONTACT}?subject={quote(f'Asadal case {case_id}')}"
        f"&body={quote(chr(10).join(lines))}"
    )
    copy = SHARE_KO if language == "ko" else SHARE_EN
    link = "이 사례 공유하기" if language == "ko" else "Share this case"
    return "\n".join(
        [
            '<section class="appeal" id="share-appeal">',
            f"<p>{html.escape(copy)}</p>",
            f'<p><a href="{html.escape(href, quote=True)}">{html.escape(link)}</a></p>',
            f'<p class="email">{html.escape(CONTACT)}</p>',
            _print_button(language),
            "</section>",
        ]
    )


def _defector_html(result: dict[str, Any], language: str) -> str:
    flag = result.get("defector_possibility") or {}
    if not flag.get("present"):
        return ""
    notice = DEFECTOR_KO if language == "ko" else DEFECTOR_EN
    return f'<p class="note" id="defector-possibility">{html.escape(notice)}</p>'


def _protective_html(language: str) -> str:
    if language == "ko":
        notice = NOTICE_KO
        caution = "이 기록을 일상적으로 전달하지 말 것. 보내기 전에 민감 정보를 가릴 것."
    else:
        notice = NOTICE_EN
        caution = "Do not forward this record casually. Redact sensitive details before any report leaves your machine."
    return "\n".join(
        [
            '<section class="protect" id="protective-notice">',
            f"<p>{html.escape(notice)}</p>",
            f"<p>{html.escape(caution)}</p>",
            f'<p class="email">{html.escape(CONTACT)}</p>',
            _print_button(language),
            "</section>",
        ]
    )


def _score_math_html(result: dict[str, Any], language: str) -> str:
    raw = result.get("raw_sum")
    adjusted = result.get("adjusted_score")
    caps = result.get("caps_applied") or []
    if raw is None and adjusted is None:
        raw = result.get("risk_score")
        adjusted = result.get("risk_score")
    if language == "ko":
        line = (
            f"더한 점수 {raw}, 조정 {adjusted}, 보이는 점수 {result.get('risk_score')}."
        )
        if any("cap" in str(item.get("reason") or "") for item in caps):
            why = "같은 종류의 적중이 겹치거나 출처가 하나라 점수를 깎았음."
        elif caps:
            why = "여러 출처가 같은 방향을 가리켜 점수를 조금 올렸음."
        else:
            why = "점수를 더 깎지 않음."
        heading = "점수가 바뀐 이유"
    else:
        line = f"Added points {raw}, adjusted {adjusted}, shown score {result.get('risk_score')}."
        if any("cap" in str(item.get("reason") or "") for item in caps):
            why = "Repeated hits of the same kind, or a single source, reduced the score."
        elif caps:
            why = "Several independent sources pointed the same way, so the score rose slightly."
        else:
            why = "No further cap was applied."
        heading = "Why the score changed"
    return f"<h2>{html.escape(heading)}</h2>\n<p>{html.escape(line)} {html.escape(why)}</p>"


def _table(indicators: list[dict[str, Any]], language: str) -> str:
    if language == "ko":
        heads = ("영역", "무슨 일", "적힌 말", "점수")
        empty = "확인된 불일치 없음."
    else:
        heads = ("Area", "What we saw", "Their words", "Points")
        empty = "No inconsistencies."
    rows = [
        "<table>",
        "<thead><tr>" + "".join(f"<th>{html.escape(head)}</th>" for head in heads) + "</tr></thead>",
        "<tbody>",
    ]
    if not indicators:
        rows.append(f'<tr><td colspan="4">{html.escape(empty)}</td></tr>')
    for item in indicators:
        category = str(item.get("category") or "")
        seen = label_for(category, language)
        if item.get("origin") == "host_inference":
            tag = "AI 추론" if language == "ko" else "AI inference"
            rationale = str(item.get("host_rationale") or "").strip().split(".")[0][:140]
            seen = f"{seen} · {tag}"
            if rationale:
                seen = f"{seen}. {rationale}"
        rows.append(
            "<tr>"
            f"<td>{html.escape(domain_for(category, language))}</td>"
            f"<td>{html.escape(seen)}</td>"
            f"<td>“{html.escape(str(item.get('evidence') or ''))}”</td>"
            f"<td>{html.escape(str(item.get('weight') if item.get('weight') is not None else ''))}</td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def _chart(result: dict[str, Any], inputs: dict[str, str], language: str = "en") -> str:
    actual = _activity(result, inputs.get("conversation_text") or "")
    declared = _declared_set(
        inputs.get("declared_hours") or "",
        inputs.get("conversation_text") or "",
        inputs.get("resume_text") or "",
    )
    if language == "ko":
        note = "말한 근무 시간이 없음. 막대는 실제 활동만 보임." if not declared else "와인색은 말한 근무 시간 안임. 검정은 그 밖임."
    else:
        note = (
            "Declared hours were not stated. Bars are activity only."
            if not declared
            else "Wine bars sit inside the declared hours. Black bars sit outside them."
        )
    peak = max(actual) if any(actual) else 1
    shapes: list[str] = []
    for hour, count in enumerate(actual):
        height = 0 if count == 0 else max(2, int(120 * count / peak))
        x = 36 + hour * 28
        y = 140 - height
        fill = "#58111A" if hour in declared else "#0B0B0C"
        shapes.append(f'<rect x="{x}" y="{y}" width="18" height="{height}" fill="{fill}"/>')
        if hour % 6 == 0:
            shapes.append(f'<text x="{x}" y="158" font-size="10" fill="#0B0B0C">{hour}</text>')
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 170" role="img" '
        'aria-label="Activity by hour">'
        + "".join(shapes)
        + "</svg>"
    )
    return f'<p class="note">{html.escape(note)}</p>\n{svg}'


def _activity(result: dict[str, Any], conversation: str) -> list[int]:
    total = [0] * 24
    local: list[list[int]] = []
    utc: list[list[int]] = []
    _collect_hists(result, local, utc)
    chosen = local if any(sum(hist) for hist in local) else utc
    for hist in chosen:
        for hour, count in enumerate(hist):
            total[hour] += int(count)
    for match in _STAMP_HOUR.finditer(conversation or ""):
        hour = int(match.group(1))
        if 0 <= hour <= 23:
            total[hour] += 1
    return total


def _collect_hists(value: Any, local: list[list[int]], utc: list[list[int]]) -> None:
    if isinstance(value, dict):
        for key, bucket in (("hour_of_day_local", local), ("hour_of_day_utc", utc)):
            hist = value.get(key)
            if (
                isinstance(hist, list)
                and len(hist) == 24
                and all(isinstance(item, int) for item in hist)
            ):
                bucket.append(hist)
        for item in value.values():
            _collect_hists(item, local, utc)
    elif isinstance(value, list):
        for item in value:
            _collect_hists(item, local, utc)


def _declared_set(*blobs: str) -> set[int]:
    hours: set[int] = set()
    for blob in blobs:
        if not blob:
            continue
        spans = list(_DECLARED.findall(blob))
        plain = _PLAIN_RANGE.match(blob)
        if plain:
            spans.append((plain.group(1), plain.group(2)))
        for start, end in spans:
            begin, stop = int(start), int(end)
            if not (0 <= begin <= 23 and 1 <= stop <= 24) or stop <= begin:
                continue
            hours.update(range(begin, min(stop, 24)))
    return hours


def _coverage_html(coverage: Any, language: str) -> str:
    if not isinstance(coverage, dict):
        return "<p>" + html.escape("넣은 자료 정보가 없음." if language == "ko" else "No coverage was recorded.") + "</p>"
    names = {
        "resume": ("이력서", "résumé"),
        "github": ("깃허브", "GitHub"),
        "conversation": ("대화", "chat"),
        "linkedin": ("링크드인", "LinkedIn"),
        "dependencies": ("제출 코드", "submitted code"),
    }
    shown = []
    for item in coverage.get("sources_supplied") or []:
        pair = names.get(str(item))
        if pair is None:
            shown.append(str(item))
        else:
            shown.append(pair[0] if language == "ko" else pair[1])
    sources = ", ".join(shown) or ("없음" if language == "ko" else "none")
    count = coverage.get("source_count")
    confidence = str(coverage.get("confidence") or "")
    if language == "ko":
        line = f"연 자료 {sources}. {count}개. 확신 {confidence}."
        extra = "자료가 많을수록 단서가 두터워짐."
    else:
        line = f"Opened {sources}. Count {count}. Confidence {confidence}."
        extra = "More opened records make a stronger lead."
    return f"<p>{html.escape(line)} {html.escape(extra)}</p>"


def _watch_html(block: Any, language: str) -> str:
    if not isinstance(block, dict):
        block = _empty_watch()
    items = _watch_first(list(block.get("items") or []))
    if language == "ko":
        summary = str(block.get("summary_ko") or "관찰된 사항 없음.")
        empty = "관찰된 사항 없음."
    else:
        summary = str(block.get("summary_en") or "None observed.")
        empty = "None observed."
    rows = [f"<p>{html.escape(summary)}</p>", "<ul>"]
    if not items:
        rows.append(f"<li>{html.escape(empty)}</li>")
    for item in items:
        marker = str(item.get("marker") or "")
        if marker in {"《》", "《", "》"}:
            name = "《》"
        else:
            name = label_for(marker, language)
        detail = str(item.get("summary_ko") if language == "ko" else item.get("summary_en") or "")
        if detail == name or "_" in detail:
            detail = ""
        rows.append(f"<li>{html.escape(name)}" + (f" — {html.escape(detail)}" if detail else "") + "</li>")
    rows.append("</ul>")
    return "\n".join(rows)


def _watch_first(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def rank(item: dict[str, Any]) -> int:
        blob = f"{item.get('marker') or ''} {item.get('summary_en') or ''}"
        return 0 if ("《" in blob or "》" in blob or "U+300A" in blob) else 1

    return sorted(items, key=rank)


def _print_button(language: str) -> str:
    label = "인쇄" if language == "ko" else "Print"
    return f'<p><button type="button" class="noprint" onclick="printBriefing()">{html.escape(label)}</button></p>'


def _host_banner(result: dict[str, Any], language: str) -> str:
    review = result.get("host_review") if isinstance(result.get("host_review"), dict) else {}
    if language == "ko":
        text = str(review.get("note_ko") or "고정 규칙만 돌았어요. 바꿔 말한 문장은 놓칠 수 있어요. 0점은 통과가 아니에요.")
    else:
        text = str(
            review.get("note_en")
            or "Only fixed rules ran. A paraphrase can be missed. A score of 0 is not a clearance."
        )
    return f'<p class="note" id="host-review">{html.escape(text)}</p>'


def _to_haeyo(text: str) -> str:
    line = text.strip()
    for old, new in (
        ("보여 줄 것", "보여 주세요"),
        ("맞춰 볼 것", "맞춰 보세요"),
        ("넣을 것", "넣어 주세요"),
        ("확인할 것", "확인해 주세요"),
        ("하지 말 것", "하지 마세요"),
        ("오르지 않았습니다", "오르지 않았어요"),
        ("통과가 아닙니다", "통과가 아니에요"),
        ("판정이 아닙니다", "판정이 아니에요"),
        ("판정이 아님", "판정이 아니에요"),
    ):
        line = line.replace(old, new)
    return line


def _actions_html(actions: list[dict[str, Any]], language: str) -> str:
    rows = ["<ul>"]
    for action in actions[:4]:
        text = str(action.get(language) or action.get("en") or action.get("ko") or "")
        text = text.split(".")[0].strip()
        if language == "ko":
            text = _to_haeyo(text)
        if text:
            rows.append(f"<li>{html.escape(text)}.</li>")
    if language == "ko":
        extras = [
            "신분증을 화상으로 보여 주세요.",
            "본인 명의 급여 기록을 보여 주세요.",
            "메시지 옆에 기기 시계를 보여 주세요.",
        ]
    else:
        extras = [
            "Show an identity document on camera.",
            "Show a payroll record in their own name.",
            "Show the device clock beside one message.",
        ]
    rows.extend(f"<li>{html.escape(line)}</li>" for line in extras)
    rows.append("</ul>")
    return "\n".join(rows)


def _inputs_html(inputs: dict[str, str], language: str = "en") -> str:
    rows = []
    for key, value in inputs.items():
        if not str(value).strip():
            continue
        title = {
            "resume_text": "이력서" if language == "ko" else "Résumé",
            "linkedin_text": "링크드인" if language == "ko" else "LinkedIn",
            "conversation_text": "대화" if language == "ko" else "Chat",
            "github_username": "깃허브" if language == "ko" else "GitHub",
            "claimed_location": "말한 도시" if language == "ko" else "Claimed city",
            "declared_hours": "말한 근무 시간" if language == "ko" else "Declared hours",
            "project_dir": "제출 코드" if language == "ko" else "Submitted code",
        }.get(key, "자료" if language == "ko" else "Record")
        rows.append(f"<h3>{html.escape(title)}</h3>")
        rows.append(f"<pre>{html.escape(value)}</pre>")
    if not rows:
        return "<p>" + html.escape("따로 넣은 원문이 없음." if language == "ko" else "No separate text was supplied.") + "</p>"
    return "\n".join(rows)


def _reference_html(reference: Any, language: str) -> str:
    if language == "ko":
        heading = "<h2>참고</h2><p class=\"note\">점수가 아님. 출신 판정이 아님.</p>"
        empty = "참고할 말투 기록이 없음."
        text = str(reference.get("summary_ko") or "") if isinstance(reference, dict) else ""
    else:
        heading = "<h2>Reference</h2><p class=\"note\">Not a score. Not a finding about origin.</p>"
        empty = "No language note on this result."
        text = str(reference.get("summary_en") or "") if isinstance(reference, dict) else ""
    if not text:
        return heading + f"<p>{html.escape(empty)}</p>"
    return heading + f"<p>{html.escape(text)}</p>"


def _rules_fingerprint() -> tuple[str, str]:
    chunks: list[str] = []
    root = files("rules")
    for item in sorted(root.iterdir(), key=lambda entry: entry.name):
        if item.name.endswith(".json"):
            chunks.append(item.name + "\n" + item.read_text(encoding="utf-8"))
    digest = hashlib.sha256("".join(chunks).encode("utf-8")).hexdigest()
    version = str(load_rules().get("meta", {}).get("version") or "")
    return version, digest


def _input_hash(result: dict[str, Any], inputs: dict[str, str]) -> str:
    payload = {
        "inputs": inputs,
        "risk_score": result.get("risk_score"),
        "indicators": [
            {
                "category": item.get("category"),
                "evidence": item.get("evidence"),
                "weight": item.get("weight"),
            }
            for item in result.get("matched_indicators") or []
        ],
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _empty_watch() -> dict[str, Any]:
    return {
        "title_en": "Items of note",
        "title_ko": "눈여겨볼 사항",
        "items": [],
        "summary_en": "None observed.",
        "summary_ko": "관찰된 사항 없음.",
    }


def _error(detail: str) -> dict[str, Any]:
    return {
        "engine": "html_briefing",
        "status": "error",
        "disclaimer": "Lead for human review, not a verdict.",
        "detail": detail,
        "watch_items": _empty_watch(),
        "share_appeal": False,
        "victim_circumstance": {"present": False, "scored": False, "weight": 0, "reasons": []},
    }


_CSS = """
:root { --black:#0B0B0C; --paper:#F4F3EF; --wine:#58111A; }
* { box-sizing:border-box; }
body { margin:0; background:var(--paper); color:var(--black);
  font:16px/1.45 Georgia, "Iowan Old Style", "Times New Roman", serif; }
header, main { max-width:920px; margin:0 auto; padding:28px 24px; }
.mark { letter-spacing:.12em; font-size:12px; text-transform:uppercase; }
h1 { font-size:32px; font-weight:700; margin:0 0 8px; }
h2 { font-size:18px; border-top:1px solid var(--black); padding-top:16px; margin-top:28px; }
h2 span, .note { font-weight:400; color:var(--wine); }
.case { display:flex; justify-content:space-between; gap:12px; align-items:center; }
.badge { background:var(--wine); color:var(--paper); padding:4px 10px; font-size:13px; }
.score { font-size:72px; line-height:1; margin:12px 0 4px; font-weight:700; }
.score span { font-size:22px; }
.bar { height:10px; background:#d9d6cf; }
.bar i { display:block; height:10px; background:var(--wine); }
.scale { display:flex; justify-content:space-between; font-size:12px; margin-top:4px; }
.classification { font-size:18px; margin:8px 0; }
table { width:100%; border-collapse:collapse; }
th, td { text-align:left; vertical-align:top; padding:8px 6px; border-bottom:1px solid #d9d6cf; }
th { border-bottom:1px solid var(--black); font-size:13px; }
pre { white-space:pre-wrap; background:#fff; padding:12px; border:1px solid #d9d6cf; }
.appeal, .protect { margin-top:28px; padding:16px; border:1px solid var(--wine); }
.appeal p, .protect p { white-space:pre-line; }
.email { font-weight:700; }
a { color:var(--wine); }
button { background:var(--black); color:var(--paper); border:0; padding:8px 14px; }
footer { font-size:12px; margin-top:32px; }
svg { width:100%; height:auto; background:#fff; }
@media print {
  .noprint, button { display:none; }
  body { background:#fff; }
  header, main { max-width:none; }
}
"""
