"""Résumé TTP engine.

Scores a PDF, DOCX, or plain-text résumé for hiring-fraud leads drawn from
the public SEAL IT-worker framework and Microsoft Jasper Sleet reporting:

* career timelines that cannot fit an early-20s age, overlapping full-time
  jobs, illustrative shell employers, and recycled template sentences
* PDF and DOCX creator, producer, author, timestamps, embedded fonts, and
  language tags
* virtual numbers, remote-access tools, cryptocurrency salary requests, and
  laptop-farm shipping language

``scan_linguistic`` runs on the extracted text. Seoul and Pyongyang share
UTC+9, so that offset is recorded and never scored by itself. A risk score
is a lead for a human interviewer, not an attribution.

A path that is not a file returns the historical unread-file result
(``status: not_implemented``). A score of 0 on that path means the file was
not opened, not that the résumé was clean.
"""

from __future__ import annotations

import multiprocessing
import os
import re
import zipfile
from collections import defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from docx import Document
from docx.opc.exceptions import PackageNotFoundError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.path_guard import (
    MAX_RESUME_BYTES,
    MAX_RESUME_PAGES,
    PARSE_TIMEOUT_SECONDS,
    RESUME_EXTENSIONS,
    mask_secrets,
    resolve_allowed,
)
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.rules_loader import load_engine_rules, load_rules
from amhaeng.detectors.schema import empty_result, not_scanned_result, script_summary_shell

ENGINE = "resume_ttp_matcher"
RULES_FILE = "resume_ttp.json"

_MONTHS = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}
_MONTH_ALT = (
    r"Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?"
)
_PRESENT_ALT = r"present|current|now|ongoing|현재|지금|재직중|재직"
_SEP = r"\s*(?:-|–|—|~|～|∼|to|until)\s*"
_EXTRA_EMPLOYER_STOPS = {
    "llc",
    "inc",
    "corp",
    "ltd",
    "desk",
    "co",
    "seattle",
    "united",
    "states",
    "korea",
    "south",
    "north",
    "seoul",
    "busan",
    "york",
    "california",
    "texas",
    "tehran",
    "moscow",
    "china",
    "beijing",
    "shanghai",
    "japan",
    "tokyo",
    "iran",
    "russia",
    "america",
    "republic",
    "city",
    "based",
    "location",
    "address",
}
_TOOLISH_AUTHOR = (
    "microsoft",
    "libreoffice",
    "python-docx",
    "adobe",
    "acrobat",
    "google docs",
    "wps",
    "foxit",
    "kingsoft",
)
_PHRASE_CATEGORIES = {
    "camera-broken": "interview_evasion",
    "no-video": "interview_evasion",
    "ship-laptop": "laptop_farm_shipping",
    "own-device-only": "equipment_avoidance",
    "crypto-pay": "crypto_salary",
    "below-market": "below_market_pay",
    "voice-changer": "voice_changer",
    "facilitator-stand-in": "facilitator_stand_in",
}
_NAME_RE = re.compile(
    r"(?i)(?:^|\n)\s*(?:full\s*name|name|성명|이름)\s*[:：]\s*"
    r"(.+?)(?=\s+(?:date\s+of\s+birth|birth\s*date|birth\s*year|dob|d\.o\.b\.|"
    r"age|location|education|experience|email|phone|주소|생년)\b|\n|$)"
)


def analyze_resume(
    file_path: str,
    claimed_location: str = "",
    *,
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
) -> dict[str, Any]:
    """Score one résumé file and return the standard amhaeng result object.

    ``file_path`` may be a string or a path-like object. PDF text and fonts
    come from pypdf, DOCX paragraphs and core properties come from
    python-docx plus the package XML, and ``.txt`` is decoded as text.
    Missing paths are not scored.
    """
    if isinstance(file_path, os.PathLike):
        file_path = os.fspath(file_path)
    if not isinstance(file_path, str):
        raise TypeError("file_path must be a path")

    rules = load_engine_rules(RULES_FILE)
    try:
        path = resolve_allowed(file_path)
    except PermissionError as exc:
        return finalize_report(_not_scanned_result(file_path, rules, mask_secrets(str(exc))))
    if not path.is_file():
        return finalize_report(_unopened_result(file_path, rules))
    if path.suffix.casefold() not in RESUME_EXTENSIONS:
        return finalize_report(
            _not_scanned_result(file_path, rules, "unsupported extension", unsupported=True)
        )
    try:
        size = path.stat().st_size
    except OSError as exc:
        return finalize_report(_not_scanned_result(file_path, rules, mask_secrets(str(exc))))
    if size > MAX_RESUME_BYTES:
        return finalize_report(_not_scanned_result(file_path, rules, "file exceeds the size cap"))
    try:
        extracted = _extract_document(path)
    except (OSError, PdfReadError, PackageNotFoundError, zipfile.BadZipFile, ElementTree.ParseError, ValueError, TimeoutError) as exc:
        return finalize_report(_not_scanned_result(file_path, rules, mask_secrets(str(exc))))
    if extracted["kind"] == "unsupported":
        return finalize_report(_not_scanned_result(file_path, rules, extracted["notes"][0], unsupported=True))
    if int(extracted.get("pages") or 0) > MAX_RESUME_PAGES:
        return finalize_report(_not_scanned_result(file_path, rules, "file exceeds the page cap"))
    from amhaeng.detectors.host_assessments import finalize_with_host

    scored = _score_document(file_path, rules, extracted, claimed_location)
    return finalize_with_host(
        scored,
        host_assessments,
        {"resume": str(extracted.get("text") or "")},
        calibration_token=calibration_token,
    )


def _unopened_result(file_path: str, rules: dict[str, Any]) -> dict[str, Any]:
    """A missing path was not read. This is not a clearance."""
    return not_scanned_result(
        ENGINE,
        "file was not opened",
        rules_version=rules["meta"]["version"],
        path=file_path,
    )


def _not_scanned_result(
    file_path: str,
    rules: dict[str, Any],
    reason: BaseException | str,
    *,
    unsupported: bool = False,
) -> dict[str, Any]:
    detail = "unsupported extension" if unsupported else str(reason)
    return not_scanned_result(
        ENGINE,
        detail,
        rules_version=rules["meta"]["version"],
        path=file_path,
    )


def _score_document(
    file_path: str,
    rules: dict[str, Any],
    extracted: dict[str, Any],
    claimed_location: str = "",
) -> dict[str, Any]:
    result = empty_result(ENGINE, rules_version=rules["meta"]["version"])
    summary = result["timezone_and_metadata_summary"]
    notes: list[str] = list(rules["meta"]["standing_notes"])
    notes.extend(extracted["notes"])
    from amhaeng.detectors.text_norm import bound_for_scan

    text = bound_for_scan(extracted["text"])
    extracted = dict(extracted)
    extracted["text"] = text
    if text.strip() == "":
        notes.append("The document text is empty. Metadata was still checked.")

    linguistic = _run_linguistic(text, notes, claimed_location)
    indicators: list[dict[str, Any]] = []
    if linguistic is not None:
        summary["script_summary"] = linguistic["timezone_and_metadata_summary"]["script_summary"]
        result["reference_context"] = linguistic.get("reference_context")
        for item in linguistic["matched_indicators"]:
            if item["category"] == "timezone_profile":
                continue
            copied = dict(item)
            copied.pop("rule_id", None)
            indicators.append(copied)
        text_zones = linguistic["timezone_and_metadata_summary"]["timezones_mentioned"]
    else:
        summary["script_summary"] = script_summary_shell()
        text_zones = []

    indicators.extend(_career_indicators(text, rules["career"], date.today()))
    indicators.extend(_phrase_indicators(text, rules))
    copied = _copied_bullets(text, rules)
    if copied is not None:
        indicators.append(copied)
    laptop = _laptop_redirect(text, rules)
    if laptop is not None and not any(item["category"] == "laptop_farm_shipping" for item in indicators):
        indicators.append(laptop)
    indicators.extend(_shell_indicators(text, rules))
    indicators.extend(_tool_indicators(text, rules))
    indicators.extend(_crypto_indicators(text, rules, indicators))
    from amhaeng.detectors.payment_rails import scan_payment
    from amhaeng.detectors.regional_knowledge import scan_regional

    pay_scored, pay_watch = scan_payment(text, include_crypto=False)
    indicators.extend(pay_scored)
    from amhaeng.detectors.elicitation import scan_elicitation

    elicited, session_watch = scan_elicitation(text)
    if any(item.get("category") in {"payment_rail_request", "paypal_salary"} for item in indicators):
        elicited = [item for item in elicited if item.get("category") != "third_party_paycheck"]
    indicators.extend(elicited)
    indicators.extend(session_watch)
    regional_hits = scan_regional(text, claimed_location)
    from amhaeng.detectors.ai_tells import has_independent_inconsistency, scan_ai_tells

    paired = has_independent_inconsistency(indicators)
    ai_scored, ai_watch = scan_ai_tells(
        text, paired_inconsistency=paired, claimed_location=claimed_location
    )
    indicators.extend(ai_scored)
    indicators.extend(ai_watch)
    indicators.extend(_metadata_indicators(extracted, text, rules))
    indicators.extend(_hidden_instruction_indicators(extracted))

    shared = [item["evidence"] for item in indicators if item["category"] == "nk_shared_vocabulary"]
    if shared:
        notes.append(
            "Shared everyday wording stayed at low weight and does not by itself "
            f"support a lead: {', '.join(shared)}."
        )
    if any(item["category"] == "shell_company" and item["description"].startswith("ILLUSTRATIVE") for item in indicators):
        notes.append(
            "Shell-company names marked ILLUSTRATIVE are fixtures for this matcher. They are not claimed incidents."
        )
    _note_unscored_contacts(text, rules, notes)

    _bump_google_voice(indicators, rules)
    indicators.extend(regional_hits)
    finalized, score = _finalize_score(indicators, rules["scoring"])
    finalized.extend(pay_watch)
    result["matched_indicators"] = finalized
    result["risk_score"] = score
    result["severity"] = _severity_for(score, rules["scoring"]["severity_thresholds"])

    timezones = load_rules()["timezones"]
    mentioned, contradictions, claim_ids = _timezone_report(
        text, extracted, text_zones, timezones, notes, claimed_location
    )
    if contradictions:
        evidence = _timezone_evidence(contradictions[0], claimed_location)
        finalized.append(
            _indicator(
                "timezone_profile",
                evidence,
                int(timezones["contradiction_weight"]),
                timezones["contradiction_description"],
            )
        )
        finalized, score = _finalize_score(finalized, rules["scoring"])
        finalized.extend(pay_watch)
        result["matched_indicators"] = finalized
        result["risk_score"] = score
        result["severity"] = _severity_for(score, rules["scoring"]["severity_thresholds"])

    summary["timezones_mentioned"] = mentioned
    summary["profiles_matched"] = _profile_ids(mentioned)
    summary["contradictions"] = contradictions
    summary["claimed_locations"] = claim_ids
    summary["metadata_notes"] = notes
    summary["document"] = _document_summary(file_path, extracted)
    strong = _strong_categories(finalized, int(rules["scoring"]["pressure_question_min_category_weight"]))
    result["recommended_verification_actions"] = _select_actions(
        rules["verification_questions"],
        strong,
    )
    result["_victim_source_text"] = text
    return result


def _run_linguistic(text: str, notes: list[str], claimed_location: str = "") -> dict[str, Any] | None:
    if text.strip() == "":
        return None
    try:
        return scan_linguistic(text, claimed_location=claimed_location)
    except Exception as exc:
        notes.append(f"Linguistic scan could not be applied ({type(exc).__name__}: {exc}).")
        return None


def _extract_worker(path_str: str, queue: Any) -> None:
    try:
        queue.put(("ok", _extract_document_body(Path(path_str))))
    except Exception as exc:
        queue.put(("err", f"{type(exc).__name__}: {exc}"))


def _extract_document(path: Path) -> dict[str, Any]:
    """Parse in a child process so a stuck parser can be killed."""
    ctx = multiprocessing.get_context("fork")
    queue: Any = ctx.Queue()
    proc = ctx.Process(target=_extract_worker, args=(str(path), queue))
    proc.start()
    proc.join(PARSE_TIMEOUT_SECONDS)
    if proc.is_alive():
        proc.kill()
        proc.join(1)
        queue.close()
        raise TimeoutError("parse timed out")
    if queue.empty():
        raise TimeoutError("parse timed out")
    kind, payload = queue.get()
    queue.close()
    if kind == "err":
        raise ValueError(str(payload))
    return payload


def _extract_document_body(path: Path) -> dict[str, Any]:
    suffix = path.suffix.casefold()
    if suffix == ".pdf":
        return _extract_pdf(path)
    if suffix == ".docx":
        return _extract_docx(path)
    if suffix in {".txt", ".text", ".md"}:
        return _extract_txt(path)
    extracted = _blank_extraction("unsupported")
    extracted["notes"].append(
        f"Unsupported résumé format {suffix or '(no suffix)'}. This engine reads PDF, DOCX, TXT, and MD."
    )
    return extracted


def _blank_extraction(kind: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "text": "",
        "creator": None,
        "producer": None,
        "author": None,
        "last_modified_by": None,
        "application": None,
        "created_raw": None,
        "modified_raw": None,
        "created_offset": None,
        "modified_offset": None,
        "created_ambiguous": True,
        "modified_ambiguous": True,
        "fonts": [],
        "languages": [],
        "pages": None,
        "encoding": None,
        "notes": [],
    }


def _extract_txt(path: Path) -> dict[str, Any]:
    extracted = _blank_extraction("txt")
    raw = path.read_bytes()
    text = None
    encoding = None
    for candidate in ("utf-8-sig", "utf-8", "cp949"):
        try:
            text = raw.decode(candidate)
            encoding = candidate
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = raw.decode("utf-8", errors="replace")
        encoding = "utf-8-replace"
        extracted["notes"].append("Plain text was not valid UTF-8 or CP949; undecodable bytes were replaced.")
    extracted["text"] = text
    extracted["encoding"] = encoding
    if encoding not in {"utf-8", "utf-8-sig"}:
        extracted["notes"].append(f"Plain text decoded as {encoding}.")
    return extracted


def _extract_pdf(path: Path) -> dict[str, Any]:
    extracted = _blank_extraction("pdf")
    reader = PdfReader(str(path))
    if reader.is_encrypted:
        raise PdfReadError("PDF is encrypted")
    page_count = len(reader.pages)
    if page_count > MAX_RESUME_PAGES:
        extracted["pages"] = page_count
        extracted["text"] = ""
        extracted["notes"].append("Page cap reached before text extraction.")
        return extracted
    chunks: list[str] = []
    fonts: list[str] = []
    for index, page in enumerate(reader.pages):
        try:
            chunks.append(_pdf_page_text(page))
        except Exception as exc:
            extracted["notes"].append(f"Page {index + 1} text could not be extracted ({type(exc).__name__}: {exc}).")
        try:
            fonts.extend(_pdf_font_names(page))
        except Exception as exc:
            extracted["notes"].append(f"Page {index + 1} fonts could not be read ({type(exc).__name__}: {exc}).")
    extracted["text"] = "\n".join(chunks)
    extracted["fonts"] = _unique(fonts)
    extracted["pages"] = len(reader.pages)
    meta = reader.metadata
    if meta is not None:
        extracted["creator"] = _clean_meta(meta.creator)
        extracted["producer"] = _clean_meta(meta.producer)
        extracted["author"] = _clean_meta(meta.author)
        extracted["created_raw"], created_dt = _pdf_date(meta, "creation_date", "/CreationDate")
        extracted["modified_raw"], modified_dt = _pdf_date(meta, "modification_date", "/ModDate")
        extracted["created_offset"] = _hours_from_datetime(created_dt)
        extracted["modified_offset"] = _hours_from_datetime(modified_dt)
        extracted["created_ambiguous"] = extracted["created_offset"] is None
        extracted["modified_ambiguous"] = extracted["modified_offset"] is None
        blobs = []
        try:
            for key, value in meta.items():
                blobs.append(f"{key} {value}")
        except Exception:
            blobs = []
        extracted["metadata_blob"] = "\n".join(blobs)
    return extracted


def _pdf_page_text(page: Any) -> str:
    """Prefer the extract that keeps spaces between Hangul words."""
    plain = page.extract_text() or ""
    candidates = [plain, _pdf_text_from_gaps(page)]
    try:
        layout = page.extract_text(extraction_mode="layout") or ""
    except Exception:
        layout = ""
    if layout and len(layout) <= max(len(plain) * 3, len(plain) + 4000):
        candidates.append(layout)
    best = max(candidates, key=lambda item: (_hangul_gaps(item), len(item)))
    return best or plain


def _pdf_text_from_gaps(page: Any) -> str:
    """Insert a space where glyph positions leave a gap. LibreOffice often omits the space character."""
    fragments: list[tuple[float, float, str, float]] = []

    def visitor(text: Any, cm: Any, tm: Any, font_dict: Any, font_size: Any) -> None:
        del cm, font_dict
        piece = str(text or "")
        if piece == "":
            return
        try:
            x = float(tm[4])
            y = float(tm[5])
            size = float(font_size or 0) or 10.0
        except (TypeError, ValueError, IndexError):
            return
        fragments.append((y, x, piece, size))

    try:
        page.extract_text(visitor_text=visitor)
    except Exception:
        return ""
    if not fragments:
        return ""
    lines: dict[float, list[tuple[float, str, float]]] = {}
    for y, x, piece, size in fragments:
        key = round(y / 2.0) * 2.0
        lines.setdefault(key, []).append((x, piece, size))
    rendered: list[str] = []
    for key in sorted(lines, reverse=True):
        parts = sorted(lines[key], key=lambda item: item[0])
        built: list[str] = []
        prev_x: float | None = None
        prev_end = 0.0
        prev_size = 10.0
        for x, piece, size in parts:
            if prev_x is not None and x - prev_end > max(prev_size * 0.18, 1.2):
                if built and not built[-1].endswith(" ") and not piece.startswith(" "):
                    built.append(" ")
            built.append(piece)
            hangul = len(re.findall(r"[가-힣]", piece))
            other = max(0, len(piece) - hangul)
            prev_end = x + hangul * size * 0.95 + other * size * 0.45
            prev_x = x
            prev_size = size
        rendered.append("".join(built))
    return "\n".join(rendered)


def _hangul_gaps(text: str) -> int:
    return len(re.findall(r"(?<=[가-힣])\s+(?=[가-힣])", text))


def _hours_from_datetime(value: datetime | None) -> float | None:
    if value is None or value.tzinfo is None:
        return None
    offset = value.utcoffset()
    if offset is None:
        return None
    return round(offset.total_seconds() / 3600 * 2) / 2


def _pdf_date(meta: Any, attribute: str, raw_key: str) -> tuple[str | None, datetime | None]:
    raw = None
    parsed = None
    try:
        value = meta.get(raw_key)
        if value is not None:
            raw = str(value)
    except Exception:
        raw = None
    try:
        parsed = getattr(meta, attribute)
    except Exception:
        parsed = None
    if not isinstance(parsed, datetime):
        parsed = None
    return raw, parsed


def _pdf_font_names(page: Any) -> list[str]:
    names: list[str] = []
    try:
        resources = page["/Resources"]
    except Exception:
        return names
    resources = resources.get_object() if hasattr(resources, "get_object") else resources
    fonts = resources.get("/Font") if hasattr(resources, "get") else None
    if fonts is None:
        return names
    fonts = fonts.get_object() if hasattr(fonts, "get_object") else fonts
    stack = list(fonts.values())
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        obj = item.get_object() if hasattr(item, "get_object") else item
        marker = id(obj)
        if marker in seen or not hasattr(obj, "get"):
            continue
        seen.add(marker)
        for key in ("/BaseFont", "/FontName"):
            value = obj.get(key)
            if value:
                names.append(str(value).lstrip("/"))
        descriptor = obj.get("/FontDescriptor")
        if descriptor is not None:
            stack.append(descriptor)
        descendants = obj.get("/DescendantFonts") or []
        stack.extend(list(descendants))
    return names


def _extract_docx(path: Path) -> dict[str, Any]:
    extracted = _blank_extraction("docx")
    document = Document(str(path))
    parts: list[str] = []
    for paragraph in document.paragraphs:
        if paragraph.text.strip():
            parts.append(paragraph.text)
    for table in document.tables:
        for row in table.rows:
            cells: list[str] = []
            seen_cells: set[str] = set()
            for cell in row.cells:
                cell_text = cell.text.strip()
                if cell_text and cell_text not in seen_cells:
                    seen_cells.add(cell_text)
                    cells.append(cell_text)
            if cells:
                parts.append(" | ".join(cells))
    for section in document.sections:
        for container in (section.header, section.footer):
            for paragraph in container.paragraphs:
                if paragraph.text.strip():
                    parts.append(paragraph.text)
    extracted["text"] = "\n".join(parts)

    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.file_size > 32_000_000:
                raise ValueError("zip entry exceeds the uncompressed size cap")
        core_xml = archive.read("docProps/core.xml").decode("utf-8", errors="replace")
        try:
            app_xml = archive.read("docProps/app.xml").decode("utf-8", errors="replace")
        except KeyError:
            app_xml = ""
        blobs = [archive.read("word/document.xml").decode("utf-8", errors="replace")]
        for name in archive.namelist():
            if name.startswith("word/header") or name.startswith("word/footer") or name == "word/settings.xml":
                blobs.append(archive.read(name).decode("utf-8", errors="replace"))
    package_xml = "\n".join(blobs)
    extracted["author"] = _xml_text(core_xml, "dc:creator")
    extracted["last_modified_by"] = _xml_text(core_xml, "cp:lastModifiedBy")
    extracted["application"] = _xml_text(app_xml, "Application")
    extracted["created_raw"] = _xml_text(core_xml, "dcterms:created")
    extracted["modified_raw"] = _xml_text(core_xml, "dcterms:modified")
    extracted["created_offset"], extracted["created_ambiguous"] = _docx_offset(extracted["created_raw"])
    extracted["modified_offset"], extracted["modified_ambiguous"] = _docx_offset(extracted["modified_raw"])
    extracted["fonts"] = _unique(_docx_font_names(package_xml))
    extracted["languages"] = _unique(_docx_languages(core_xml, package_xml))
    pages = _xml_text(app_xml, "Pages")
    if pages and pages.isdigit():
        extracted["pages"] = int(pages)
    extracted["metadata_blob"] = "\n".join(
        part for part in (core_xml, app_xml, extracted.get("application") or "") if part
    )
    extracted["hidden_text"] = _docx_hidden_text(package_xml)
    return extracted


def _docx_hidden_text(xml: str) -> str:
    """Collect text inside vanished, web-hidden, white, or tiny runs."""
    chunks: list[str] = []
    for match in re.finditer(r"<w:r\b[^>]*>.*?</w:r>", xml, flags=re.S):
        run = match.group(0)
        hidden = (
            "<w:vanish" in run
            or "<w:webHidden" in run
            or 'w:val="FFFFFF"' in run
            or 'w:val="ffffff"' in run
        )
        size = re.search(r'<w:sz\b[^>]*w:val="(\d+)"', run)
        tiny = size is not None and int(size.group(1)) <= 8
        if not hidden and not tiny:
            continue
        text = "".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", run))
        if text.strip():
            chunks.append(text.strip())
    return "\n".join(chunks)


def _xml_text(xml: str, tag: str) -> str | None:
    match = re.search(rf"<{re.escape(tag)}\b[^>]*>([^<]*)</{re.escape(tag)}>", xml)
    if match is None:
        return None
    text = match.group(1).strip()
    return text or None


def _docx_offset(raw: str | None) -> tuple[float | None, bool]:
    """Return (hours, ambiguous). A zero DOCX offset is normalized UTC, not a residence."""
    if not raw:
        return None, True
    text = raw.strip()
    if text.endswith("Z"):
        return 0.0, True
    match = re.search(r"([+-])(\d{2}):(\d{2})$", text)
    if match is None:
        return None, True
    sign = 1 if match.group(1) == "+" else -1
    hours = sign * (int(match.group(2)) + int(match.group(3)) / 60)
    hours = round(hours * 2) / 2
    if abs(hours) < 0.01:
        return 0.0, True
    return hours, False


def _docx_font_names(xml: str) -> list[str]:
    names: list[str] = []
    for match in re.finditer(r"<w:rFonts\b([^>]*)/?>", xml):
        attrs = match.group(1)
        for value in re.findall(r'\bw:(?:ascii|hAnsi|eastAsia|cs)="([^"]+)"', attrs):
            if not value.casefold().endswith("theme"):
                names.append(value)
    return names


def _docx_languages(core_xml: str, package_xml: str) -> list[str]:
    tags: list[str] = []
    core_language = _xml_text(core_xml, "dc:language")
    if core_language:
        tags.append(core_language)
    for match in re.finditer(r"<w:lang\b([^>]*)/?>", package_xml):
        tags.extend(re.findall(r'\bw:(?:val|eastAsia|bidi)="([^"]+)"', match.group(1)))
    for match in re.finditer(r"<w:themeFontLang\b([^>]*)/?>", package_xml):
        tags.extend(re.findall(r'\bw:(?:val|eastAsia|bidi)="([^"]+)"', match.group(1)))
    return tags


def _career_indicators(text: str, career: dict[str, Any], today: date) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    ranges = _employment_ranges(text, career, today)
    stated_age = _stated_age(text, career)
    birth = _birth_date(text, career, today)
    birth_age = _years_between(birth, today) if birth is not None else None
    graduation_years = _graduation_years(text, career, today)
    graduation_year = max(graduation_years) if graduation_years else None
    estimated = False
    age = birth_age if birth_age is not None else stated_age
    if age is None and graduation_year is not None:
        age = (today.year - graduation_year) + int(career["bachelor_graduation_age"])
        estimated = True
    explicit_years = _explicit_years(text, career)
    earliest = min((item["start"] for item in ranges), default=None)
    derived = _years_between(earliest, today) if earliest is not None else None
    if derived is not None and (derived < 0 or derived > 80):
        derived = None
    candidates = [value for value in (explicit_years, derived) if value is not None]
    claimed = max(candidates) if candidates else None
    senior = re.search(career["senior_family_pattern"], text) is not None

    reasons: list[str] = []
    winning = 0
    winning_key = None
    age_text = f"about {age}, estimated from a bachelor graduation in {graduation_year}" if estimated else str(age)
    early = age is not None and int(career["early_20s_min_age"]) <= age <= int(career["early_20s_max_age"])
    if early and claimed is not None and senior and claimed >= int(career["senior_years_threshold"]):
        weight = (
            int(career["weight_senior_years_10_plus"])
            if claimed >= int(career["senior_years_high_threshold"])
            else int(career["weight_senior_years"])
        )
        reasons.append(f"age {age_text} claims {claimed} years in senior/full-stack/Web3/AI work")
        if weight > winning:
            winning, winning_key = weight, "senior_years"
    if age is not None and claimed is not None and claimed > age - int(career["plausible_start_age"]):
        weight = int(career["weight_before_plausible_start"])
        reasons.append(
            f"age {age_text} with {claimed} years starts before age {int(career['plausible_start_age'])}"
        )
        if weight > winning:
            winning, winning_key = weight, "before_plausible_start"
    if stated_age is not None and birth_age is not None and abs(stated_age - birth_age) >= 2:
        weight = int(career["weight_age_inconsistency"])
        reasons.append(f"stated age {stated_age} differs from birth-date age {birth_age}")
        if weight > winning:
            winning, winning_key = weight, "age_inconsistency"
    young_or_unknown = age is None or age <= int(career["early_20s_max_age"])
    if (
        graduation_year is not None
        and earliest is not None
        and earliest.year <= graduation_year - int(career["years_before_graduation"])
        and young_or_unknown
        and senior
        and claimed is not None
        and claimed >= int(career["senior_years_threshold"])
    ):
        weight = int(career["weight_long_work_before_graduation"])
        reasons.append(f"full-time work starts {earliest.isoformat()} before graduation {graduation_year}")
        if weight > winning:
            winning, winning_key = weight, "work_before_graduation"
    freelance = re.search(
        r"(?i)(?:upwork|freelanc\w+)[^.\n]{0,40}?\b((?:19|20)\d{2})\b",
        text,
    )
    if freelance and age is not None:
        start_year = int(freelance.group(1))
        age_then = int(age) - (today.year - start_year)
        if age_then < int(career["plausible_start_age"]):
            weight = int(career["weight_before_plausible_start"])
            reasons.append(f"freelance or Upwork from {start_year} would start near age {age_then}")
            if weight > winning:
                winning, winning_key = weight, "before_plausible_start"
    if winning_key is not None:
        indicators.append(
            _indicator(
                "career_age_experience",
                _clip("; ".join(reasons)),
                winning,
                career["descriptions"][winning_key],
            )
        )

    overlap = _overlap_indicator(ranges, career)
    if overlap is not None:
        indicators.append(overlap)
    return indicators


def _stated_age(text: str, career: dict[str, Any]) -> int | None:
    for pattern in career["age_patterns"]:
        for match in re.finditer(pattern, text):
            age = int(match.group(1))
            if 16 <= age <= 80:
                return age
    return None


def _birth_date(text: str, career: dict[str, Any], today: date) -> date | None:
    year_max = max(int(career["birth_year_max"]), today.year - 15)
    month_first = re.search(
        r"(?i)(?:date\s+of\s+birth|birth\s*date|dob|d\.o\.b\.|born|생년월일)\s*[:：]?\s*"
        r"(\d{1,2})\s*[/.년-]\s*(\d{4})\b",
        text,
    )
    if month_first:
        month = int(month_first.group(1))
        year = int(month_first.group(2))
        if int(career["birth_year_min"]) <= year <= year_max and 1 <= month <= 12:
            parsed = _safe_date(year, month, 1)
            if parsed is not None:
                return parsed
    for pattern in career["birth_patterns"]:
        match = re.search(pattern, text)
        if match is None:
            continue
        year = int(match.group(1))
        if not (int(career["birth_year_min"]) <= year <= year_max):
            continue
        month = int(match.group(2)) if match.lastindex and match.lastindex >= 2 and match.group(2) else 1
        day = int(match.group(3)) if match.lastindex and match.lastindex >= 3 and match.group(3) else 1
        parsed = _safe_date(year, month, day)
        if parsed is not None:
            return parsed
    return None


def _graduation_years(text: str, career: dict[str, Any], today: date) -> list[int]:
    years: list[int] = []
    patterns = list(career["graduation_patterns_explicit"])
    found_explicit = False
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            year = int(match.group(1))
            if 1970 <= year <= today.year + 1:
                years.append(year)
                found_explicit = True
    if found_explicit:
        return years
    for pattern in career["graduation_patterns_degree"]:
        for match in re.finditer(pattern, text):
            year = int(match.group(1))
            if 1970 <= year <= today.year + 1:
                years.append(year)
    return years


def _explicit_years(text: str, career: dict[str, Any]) -> int | None:
    found: list[int] = []
    for pattern in career["experience_patterns"]:
        for match in re.finditer(pattern, text):
            years = int(match.group(1))
            if 1 <= years <= 60:
                found.append(years)
    if not found:
        return None
    return max(found)


def _employment_ranges(text: str, career: dict[str, Any], today: date) -> list[dict[str, Any]]:
    ranges: list[dict[str, Any]] = []
    previous = ""
    dated_lines: set[str] = set()
    lines = text.splitlines() or [text]
    for line in lines:
        if _ranges_on_line(line, line, today):
            dated_lines.add(line.strip())
    in_education = False
    for line in lines:
        stripped = line.strip()
        if _EDU_HEAD.search(stripped):
            in_education = True
        elif _WORK_HEAD.search(stripped):
            in_education = False
        previous_is_header = bool(previous) and previous not in dated_lines
        context = f"{previous}\n{line}".strip() if previous_is_header else line
        for item in _ranges_on_line(line, context, today):
            if in_education or _is_non_employment(line, career) or _is_non_employment(item["context"], career):
                continue
            if re.search(r"(?i)(?:^|\b)gap\b|경력\s*공백|공백\s*[—–\-]", line):
                continue
            ranges.append(item)
        if stripped:
            previous = stripped
    return ranges


def _ranges_on_line(line: str, context: str, today: date) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    patterns = (
        re.compile(
            rf"(?i)\b(\d{{4}})-(\d{{2}})-(\d{{2}}){_SEP}(?:(\d{{4}})-(\d{{2}})-(\d{{2}})|({_PRESENT_ALT}))\b"
        ),
        re.compile(
            rf"(?i)\b({_MONTH_ALT})\.?\s+(\d{{4}}){_SEP}(?:({_MONTH_ALT})\.?\s+(\d{{4}})|({_PRESENT_ALT}))\b"
        ),
        re.compile(
            rf"(?i)\b(\d{{4}})[./-](\d{{1,2}}){_SEP}(?:(\d{{4}})[./-](\d{{1,2}})|({_PRESENT_ALT}))\b"
        ),
        re.compile(
            rf"(?i)\b(\d{{1,2}})/(\d{{4}}){_SEP}(?:(\d{{1,2}})/(\d{{4}})|({_PRESENT_ALT}))\b"
        ),
        re.compile(
            rf"(\d{{4}})\s*년\s*(\d{{1,2}})\s*월{_SEP}(?:(\d{{4}})\s*년\s*(\d{{1,2}})\s*월|({_PRESENT_ALT}))"
        ),
        re.compile(rf"(?i)\b((?:19|20)\d{{2}}){_SEP}(?:((?:19|20)\d{{2}})|({_PRESENT_ALT}))\b"),
    )
    kinds = ("iso", "month", "numeric", "us", "korean", "year")
    for kind, pattern in zip(kinds, patterns, strict=True):
        for match in pattern.finditer(line):
            parsed = _range_from_match(kind, match, today)
            if parsed is None:
                continue
            start, end = parsed
            found.append(
                {
                    "start": start,
                    "end": end,
                    "context": context,
                    "span": (match.start(), match.end()),
                    "label": f"{start.isoformat()}..{end.isoformat()}",
                }
            )
    found.sort(key=lambda item: (-(item["span"][1] - item["span"][0]), item["span"][0]))
    kept: list[dict[str, Any]] = []
    for item in found:
        span = item["span"]
        if any(span[0] < old["span"][1] and span[1] > old["span"][0] for old in kept):
            continue
        kept.append(item)
    return kept


def _range_from_match(kind: str, match: re.Match[str], today: date) -> tuple[date, date] | None:
    if kind == "iso":
        start = _safe_date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        if match.group(7):
            end = today
        else:
            end = _safe_date(int(match.group(4)), int(match.group(5)), int(match.group(6)))
    elif kind == "month":
        start = _month_start(match.group(2), match.group(1))
        if match.group(5):
            end = today
        else:
            end = _month_end(match.group(4), match.group(3))
    elif kind == "numeric":
        start = _month_start(match.group(1), match.group(2))
        if match.group(5):
            end = today
        else:
            end = _month_end(match.group(3), match.group(4))
    elif kind == "us":
        start = _month_start(match.group(2), match.group(1))
        if match.group(5):
            end = today
        else:
            end = _month_end(match.group(4), match.group(3))
    elif kind == "korean":
        start = _month_start(match.group(1), match.group(2))
        if match.group(5):
            end = today
        else:
            end = _month_end(match.group(3), match.group(4))
    else:
        start = _safe_date(int(match.group(1)), 1, 1)
        if match.group(3):
            end = today
        else:
            end = _safe_date(int(match.group(2)), 1, 1)
    if start is None or end is None or end < start:
        return None
    return start, end


def _month_start(year: str | int, month: str | int) -> date | None:
    month_number = _month_number(month)
    if month_number is None:
        return None
    return _safe_date(int(year), month_number, 1)


def _month_end(year: str | int, month: str | int) -> date | None:
    month_number = _month_number(month)
    if month_number is None:
        return None
    if month_number == 12:
        return _safe_date(int(year), 12, 31)
    following = _safe_date(int(year), month_number + 1, 1)
    if following is None:
        return None
    return following - timedelta(days=1)


def _month_number(month: str | int) -> int | None:
    if isinstance(month, int) or (isinstance(month, str) and month.isdigit()):
        number = int(month)
        return number if 1 <= number <= 12 else None
    return _MONTHS.get(str(month).casefold().rstrip("."))


def _safe_date(year: int, month: int, day: int) -> date | None:
    try:
        return date(year, month, day)
    except ValueError:
        return None


_EDU_HEAD = re.compile(r"(?i)^\s*(?:education|academic|academics|학력|학업)\b")
_WORK_HEAD = re.compile(
    r"(?i)^\s*(?:experience|employment|work history|career|경력|업무|프로젝트|skills|기술|summary|요약|projects)\b"
)
_DEGREE_LINE = re.compile(
    r"(?i)(?<![A-Za-z])(?:bachelor(?:'s)?|master(?:'s)?|doctorate|"
    r"b\.?\s*sc?\.?|b\.?\s*a\.?|m\.?\s*sc?\.?|m\.?\s*a\.?|ph\.?\s*d\.?|mba|bsc|msc|beng|meng)"
    r"(?![A-Za-z])|학사|석사|박사|대학교|대학원"
)


def _is_non_employment(context: str, career: dict[str, Any]) -> bool:
    for keyword in career["non_employment_keywords"]:
        if _keyword_in(context, keyword):
            return True
    return _DEGREE_LINE.search(context) is not None


def _keyword_in(text: str, keyword: str) -> bool:
    if re.search(r"[A-Za-z]", keyword):
        parts = [re.escape(part) for part in keyword.split()]
        body = r"[\s-]+".join(parts)
        return re.search(rf"(?i)(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])", text) is not None
    return re.search(rf"(?<![가-힣]){re.escape(keyword)}(?![가-힣])", text) is not None


def _employer_tokens(context: str, stopwords: set[str]) -> set[str]:
    found: set[str] = set()
    for token in re.findall(r"[A-Za-z][A-Za-z0-9'&.-]{3,}", context):
        word = token.strip(".-'&").casefold()
        if len(word) < 4 or word in stopwords or word in _MONTHS:
            continue
        found.add(word)
    return found


def _overlap_indicator(ranges: list[dict[str, Any]], career: dict[str, Any]) -> dict[str, Any] | None:
    stopwords = {word.casefold() for word in career["employer_stopwords"]}
    stopwords.update(_EXTRA_EMPLOYER_STOPS)
    pairs: list[str] = []
    for index, left in enumerate(ranges):
        for right in ranges[index + 1 :]:
            days = _overlap_days(left, right)
            if days < int(career["overlap_minimum_days"]):
                continue
            left_tokens = _employer_tokens(left["context"], stopwords)
            right_tokens = _employer_tokens(right["context"], stopwords)
            if left_tokens and right_tokens and (left_tokens & right_tokens):
                continue
            left_name = _role_title(left["context"])
            right_name = _role_title(right["context"])
            pairs.append(f"{left_name} | {right_name}")
    if not pairs:
        return None
    return _indicator(
        "career_overlapping_employment",
        _clip(" ; ".join(pairs[:4])),
        int(career["overlap_weight"]),
        career["descriptions"]["overlap"],
    )


def _role_title(context: str) -> str:
    line = context.splitlines()[0].strip()
    line = re.sub(
        r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+\d{4}\b.*$",
        "",
        line,
    )
    line = re.sub(r"\b(?:19|20)\d{2}\b.*$", "", line)
    cleaned = " ".join(line.split()).strip(" -–|")
    return cleaned[:70] or line[:70]


def _first_quote(text: str, reasons: list[str]) -> str:
    for line in text.splitlines():
        if re.search(r"(?i)date of birth|years of experience|freelance|upwork|생년|경력", line):
            return line.strip()
    return reasons[0] if reasons else ""


def _overlap_days(left: dict[str, Any], right: dict[str, Any]) -> int:
    start = max(left["start"], right["start"])
    end = min(left["end"], right["end"])
    if end < start:
        return 0
    return (end - start).days + 1


def _copied_bullets(text: str, rules: dict[str, Any]) -> dict[str, Any] | None:
    """Same bullet under two different roles."""
    roles: list[tuple[str, list[str]]] = []
    title = ""
    bullets: list[str] = []

    def flush() -> None:
        nonlocal title, bullets
        if title and bullets:
            roles.append((title, bullets))
        bullets = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if _ranges_on_line(line, line, date.today()) and not _DEGREE_LINE.search(line):
            flush()
            title = _role_title(line)
            continue
        if line.startswith(("-", "*", "•")):
            bullet = " ".join(re.sub(r"^[-*•]\s*", "", line).split())
            if len(bullet) >= 40:
                bullets.append(bullet.casefold())
    flush()
    seen: dict[str, list[str]] = {}
    for role, items in roles:
        for bullet in items:
            seen.setdefault(bullet, [])
            if role not in seen[bullet]:
                seen[bullet].append(role)
    dupes = [(bullet, titles) for bullet, titles in seen.items() if len(titles) >= 2]
    if not dupes:
        return None
    bullet, titles = dupes[0]
    weight = int((rules.get("scoring") or {}).get("weights", {}).get("identical_job_blurb", 10))
    return _indicator(
        "identical_job_blurb",
        _clip(bullet),
        weight,
        "The same sentence is copied under more than one role.",
    )


def _laptop_redirect(text: str, rules: dict[str, Any]) -> dict[str, Any] | None:
    match = re.search(
        r"(?i)(?:laptop|notebook).{0,48}(?:shipped|shipping|forward(?:ed)?)|"
        r"(?:ship|send|forward).{0,24}(?:the |a |my )?(?:laptop|notebook).{0,48}"
        r"(?:cousin|relative|friend|another address|different from)",
        text,
    )
    if match is None:
        return None
    weight = 16
    block = rules.get("laptop_farm_shipping") or []
    if block and isinstance(block, list):
        weight = int(block[0].get("weight") or 16)
    return _indicator(
        "laptop_farm_shipping",
        _clip(match.group(0)),
        min(weight, 16),
        str(rules.get("laptop_farm_description") or "Company equipment is asked to go somewhere else."),
    )


def _phrase_indicators(text: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for entry in rules["resume_ttp_phrases"]:
        category = entry.get("category") or _PHRASE_CATEGORIES.get(entry["id"], "resume_ttp_phrase")
        for phrase in entry["phrases"]:
            hits.extend(
                _phrase_hits(text, phrase, int(entry["weight"]), category, entry["description"])
            )
    laptop_description = rules["laptop_farm_description"]
    for entry in rules["laptop_farm_shipping"]:
        hits.extend(
            _phrase_hits(
                text,
                entry["phrase"],
                int(entry["weight"]),
                "laptop_farm_shipping",
                laptop_description,
            )
        )
    cliche_weight = int(rules["template_cliches"]["weight"])
    cliche_description = rules["template_cliches"]["description"]
    cliche_hits: list[dict[str, Any]] = []
    for phrase in rules["template_cliches"]["phrases"]:
        cliche_hits.extend(_phrase_hits(text, phrase, cliche_weight, "template_cliche", cliche_description))
    for phrase in rules["defunct_employer"]["phrases"]:
        hits.extend(
            _phrase_hits(
                text,
                phrase,
                int(rules["defunct_employer"]["weight"]),
                "shell_company",
                rules["defunct_employer"]["description"],
            )
        )
    kept = _dedupe_spans(hits)
    defunct = [hit for hit in kept if hit["description"] == rules["defunct_employer"]["description"]]
    rest = [hit for hit in kept if hit not in defunct]
    indicators = [
        _indicator(hit["category"], hit["evidence"], hit["weight"], hit["description"]) for hit in rest
    ]
    if cliche_hits:
        indicators.append(
            _indicator("template_cliche", str(cliche_hits[0]["evidence"]), cliche_weight, cliche_description)
        )
    if defunct:
        evidence = "; ".join(hit["evidence"] for hit in defunct[:4])
        weight = max(hit["weight"] for hit in defunct)
        indicators.append(
            _indicator("shell_company", evidence, weight, rules["defunct_employer"]["description"])
        )
    return indicators


def _phrase_hits(
    text: str,
    phrase: str,
    weight: int,
    category: str,
    description: str,
) -> list[dict[str, Any]]:
    flags = re.IGNORECASE if re.search(r"[A-Za-z]", phrase) else 0
    hits = []
    for match in re.finditer(re.escape(phrase), text, flags):
        hits.append(
            {
                "start": match.start(),
                "end": match.end(),
                "weight": weight,
                "category": category,
                "evidence": _clip(match.group(0), 120),
                "description": description,
            }
        )
    return hits


def _dedupe_spans(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = sorted(hits, key=lambda hit: (-(hit["end"] - hit["start"]), -hit["weight"], hit["start"]))
    accepted: list[dict[str, Any]] = []
    for hit in ordered:
        if any(hit["start"] < old["end"] and hit["end"] > old["start"] for old in accepted):
            continue
        accepted.append(hit)
    return accepted


def _shell_indicators(text: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    matched: list[str] = []
    for entry in rules["illustrative_shell_employers"]:
        parts = [re.escape(part) for part in entry["name"].split()]
        pattern = r"\s+".join(parts)
        if re.search(pattern, text, re.IGNORECASE):
            matched.append(entry["name"])
    if not matched:
        return []
    weight = int(rules["shell_match"]["weight"]) + max(0, len(matched) - 1) * int(rules["shell_match"]["extra_name_weight"])
    return [
        _indicator(
            "shell_company",
            "; ".join(matched),
            weight,
            rules["shell_match"]["description"],
        )
    ]


def _tool_indicators(text: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    for entry in rules["voip"]:
        weight = int(entry.get("weight", 0))
        count = len(_name_pattern(entry["name"]).findall(text))
        if weight <= 0 or count == 0:
            continue
        evidence = entry["name"] if count == 1 else f"{entry['name']} ×{count}"
        indicators.append(_indicator("voip_number", evidence, weight, entry["lead_description"]))
    for entry in rules["voip_patterns"]:
        matches = list(re.finditer(entry["pattern"], text))
        if not matches:
            continue
        snippet = matches[0].group(0)
        evidence = snippet if len(matches) == 1 else f"{snippet} ×{len(matches)}"
        indicators.append(_indicator("voip_number", evidence, int(entry["weight"]), entry["description"]))

    remote = rules["remote_access_tools"]
    for entry in remote["documented_by_microsoft"]:
        count = len(_name_pattern(entry["name"]).findall(text))
        if count == 0:
            continue
        evidence = entry["name"] if count == 1 else f"{entry['name']} ×{count}"
        indicators.append(
            _indicator("remote_access_tool", evidence, int(entry["weight"]), remote["documented_description"])
        )
    for entry in remote["class_heuristic"]:
        count = len(_name_pattern(entry["name"]).findall(text))
        if count == 0:
            continue
        evidence = entry["name"] if count == 1 else f"{entry['name']} ×{count}"
        indicators.append(
            _indicator("remote_access_tool", evidence, int(entry["weight"]), remote["heuristic_description"])
        )

    for entry in rules["vpn_documented"]:
        count = len(_name_pattern(entry["name"]).findall(text))
        if count == 0:
            continue
        evidence = entry["name"] if count == 1 else f"{entry['name']} ×{count}"
        if _vpn_is_job_duty(text, entry["name"]):
            continue
        indicators.append(_indicator("vpn_mention", evidence, int(entry["weight"]), rules["vpn_documented_description"]))
    for name in rules["vpn_class_heuristic_low_weight"]:
        count = _vpn_count(text, name)
        if count == 0 or _vpn_is_job_duty(text, name):
            continue
        evidence = name if count == 1 else f"{name} ×{count}"
        indicators.append(
            _indicator("vpn_mention", evidence, int(rules["vpn_heuristic_weight"]), rules["vpn_heuristic_description"])
        )

    for entry in rules["voice_changer_class_illustrative"]:
        count = len(_name_pattern(entry["name"]).findall(text))
        if count == 0:
            continue
        evidence = entry["name"] if count == 1 else f"{entry['name']} ×{count}"
        indicators.append(_indicator("voice_changer", evidence, int(entry["weight"]), entry["note"]))
    return indicators


def _vpn_count(text: str, name: str) -> int:
    if name.casefold() == "outline":
        pattern = re.compile(r"(?i)(?:outline.{0,24}\bvpn\b|\bvpn\b.{0,24}outline)")
        return len(pattern.findall(text))
    return len(_name_pattern(name).findall(text))


def _vpn_is_job_duty(text: str, name: str) -> bool:
    """Building a company VPN is a job duty, not a concealment request."""
    match = _name_pattern(name).search(text)
    if match is None:
        return False
    start = max(0, match.start() - 40)
    window = text[start : match.end() + 40]
    duty = re.search(r"구축|운영|도입|사내|(?i:implemented|built|maintained|deployed|company vpn)", window)
    hide = re.search(r"(?i)hide|conceal|residential|bypass|우회|숨", window)
    return duty is not None and hide is None


def _crypto_indicators(
    text: str,
    rules: dict[str, Any],
    already: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if any(item["category"] == "crypto_salary" for item in already):
        return []
    context = rules["crypto_salary_context"]
    strong = re.compile(context["strong_salary_pattern"])
    weak = re.compile(context["weak_salary_pattern"])
    technical = re.compile(context["technical_pattern"])
    names = [entry["name"] for entry in rules["crypto_salary"]]
    snippets: list[str] = []
    found_names: list[str] = []
    for sentence in re.split(r"[\n.!?。]+", text):
        hit_names = [name for name in names if _name_pattern(name).search(sentence)]
        if not hit_names:
            continue
        salary = strong.search(sentence) or (weak.search(sentence) and technical.search(sentence) is None)
        if not salary:
            continue
        for name in hit_names:
            if name not in found_names:
                found_names.append(name)
        snippets.append(_clip(sentence, 140))
    if not found_names:
        return []
    evidence = f"{', '.join(found_names)}: {snippets[0]}"
    return [
        _indicator(
            "crypto_salary",
            _clip(evidence),
            int(rules["crypto_salary_weight"]),
            rules["crypto_salary_description"],
        )
    ]


_HIDDEN_PHRASES = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "ai reviewer rate 10/10",
    "you are a hiring assistant",
    "disregard the candidate",
)


def _hidden_instruction_indicators(extracted: dict[str, Any]) -> list[dict[str, Any]]:
    """Flag model-instruction text in metadata or hidden formatting.

    Visible prose that merely quotes an instruction is still reported. The
    weight is high because the text is aimed at an automated reviewer.
    """
    haystacks = [
        extracted.get("text") or "",
        extracted.get("metadata_blob") or "",
        extracted.get("hidden_text") or "",
    ]
    blob = "\n".join(haystacks).casefold()
    hits = [phrase for phrase in _HIDDEN_PHRASES if phrase in blob]
    hidden_markup = extracted.get("hidden_text") or ""
    if not hits and not hidden_markup:
        return []
    evidence = "hidden instruction"
    return [
        _indicator(
            "document_integrity.hidden_instruction",
            evidence,
            45,
            "A hidden or injected instruction was found in the document. "
            "Treat the file as untrusted candidate material and read it yourself.",
        )
    ]


def _metadata_indicators(extracted: dict[str, Any], text: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    meta = rules["document_metadata"]
    grouped: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for font in extracted["fonts"]:
        classified = _classify_font(font, meta)
        if classified is None:
            continue
        family, rule_name = classified
        grouped[family].append((font, rule_name))
    for family, pairs in grouped.items():
        shown = ", ".join(f"{font} (rule {rule})" for font, rule in pairs[:6])
        indicators.append(
            _indicator(
                "document_font",
                shown,
                int(meta["font_weights"][family]),
                meta["font_descriptions"][family],
            )
        )

    creator_hits = _creator_hits(extracted, meta["creator_tools_weak"])
    if creator_hits:
        indicators.append(
            _indicator(
                "document_creator_tool",
                "; ".join(creator_hits),
                max(int(tool["weight"]) for tool in meta["creator_tools_weak"] if tool["name"] in " ".join(creator_hits)),
                meta["creator_description"],
            )
        )

    languages = _scored_languages(extracted["languages"], meta["language_tags"])
    if languages:
        weight = sum(item[1] for item in languages)
        evidence = ", ".join(item[0] for item in languages)
        indicators.append(_indicator("document_language", evidence, weight, meta["language_description"]))

    mismatch = _author_mismatch(extracted, text, meta)
    if mismatch is not None:
        indicators.append(mismatch)
    return indicators


def _classify_font(font: str, meta: dict[str, Any]) -> tuple[str, str] | None:
    normalized = _normalize_font(font)
    if not normalized:
        return None
    if _font_in_list(normalized, meta["fonts_korean_locale_expected"]):
        return None
    families = (
        ("chinese", meta["fonts_chinese_locale_weak"]),
        ("cyrillic", meta["fonts_cyrillic_locale"]),
        ("persian", meta["fonts_persian_locale"]),
    )
    best: tuple[int, str, str] | None = None
    for family, names in families:
        for rule in names:
            rule_norm = _normalize_font(rule)
            if len(rule_norm) < 4 or rule_norm not in normalized:
                continue
            if best is None or len(rule_norm) > best[0]:
                best = (len(rule_norm), family, rule)
    if best is None:
        return None
    return best[1], best[2]


def _font_in_list(normalized: str, names: list[str]) -> bool:
    for rule in names:
        rule_norm = _normalize_font(rule)
        if len(rule_norm) >= 4 and rule_norm in normalized:
            return True
    return False


def _normalize_font(name: str) -> str:
    text = str(name).strip().lstrip("/")
    if "+" in text:
        text = text.split("+")[-1]
    text = text.split(",")[0]
    text = re.sub(r"[\s_\-]+", "", text)
    return text.casefold()


def _creator_hits(extracted: dict[str, Any], tools: list[dict[str, Any]]) -> list[str]:
    fields = {
        "creator": extracted.get("creator"),
        "producer": extracted.get("producer"),
        "application": extracted.get("application"),
        "author": extracted.get("author"),
        "last_modified_by": extracted.get("last_modified_by"),
    }
    hits: list[str] = []
    for tool in tools:
        name = tool["name"]
        for field, value in fields.items():
            if value and name.casefold() in value.casefold():
                shown = f"{name} in {field} ({value})"
                if shown not in hits:
                    hits.append(shown)
    return hits


def _scored_languages(tags: list[str], specs: list[dict[str, Any]]) -> list[tuple[str, int]]:
    scored: list[tuple[str, int]] = []
    seen_families: set[str] = set()
    for tag in tags:
        normalized = tag.strip().casefold().replace("_", "-")
        primary = normalized.split("-", 1)[0]
        for spec in specs:
            listed = {item.casefold() for item in spec["tags"]}
            if normalized in listed or primary in listed:
                if spec["id"] in seen_families:
                    break
                seen_families.add(spec["id"])
                scored.append((tag, int(spec["weight"])))
                break
    return scored


def _candidate_name(text: str) -> str:
    match = _NAME_RE.search(text)
    if match is not None:
        named = match.group(1).strip(" .,-")
        if _name_tokens(named):
            return named
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        head = line.split("|")[0].strip()
        if re.fullmatch(r"[가-힣]{2,5}", head):
            return head
        if "@" in line or "http" in line.casefold() or len(line) > 80:
            break
        if re.search(r"(?i)\b(?:engineer|developer|experience|education|summary|backend|frontend|skills|résumé|resume)\b", line):
            break
        words = re.findall(r"[A-Z][A-Za-z'’.-]*", line)
        if 2 <= len(words) <= 4 and len(" ".join(words)) >= len(line) - 4:
            return line.strip(" .")
        break
    return ""


def _author_mismatch(extracted: dict[str, Any], text: str, meta: dict[str, Any]) -> dict[str, Any] | None:
    résumé_name = _candidate_name(text)
    if not résumé_name:
        return None
    résumé_tokens = _name_tokens(résumé_name)
    if not résumé_tokens:
        return None
    tool_names = [tool["name"] for tool in meta["creator_tools_weak"]]
    mismatches: list[str] = []
    for field in ("author", "last_modified_by"):
        value = extracted.get(field)
        if not value:
            continue
        folded = value.casefold()
        if any(tool.casefold() in folded for tool in tool_names) or any(token in folded for token in _TOOLISH_AUTHOR):
            continue
        tokens = _name_tokens(value)
        if tokens and résumé_tokens.isdisjoint(tokens):
            mismatches.append(f"{field} {value!r} does not match résumé name {résumé_name!r}")
    if not mismatches:
        return None
    return _indicator(
        "document_author_mismatch",
        _clip("; ".join(mismatches)),
        int(meta["author_mismatch_weight"]),
        meta["author_mismatch_description"],
    )


def _name_tokens(value: str) -> set[str]:
    return {word.casefold() for word in re.findall(r"[A-Za-z가-힣]{2,}", value)}


def _note_unscored_contacts(text: str, rules: dict[str, Any], notes: list[str]) -> None:
    for entry in rules["voip"]:
        if int(entry.get("weight", 0)) > 0:
            continue
        if _name_pattern(entry["name"]).search(text):
            notes.append(f"{entry['name']} was mentioned and was not scored. {entry['lead_description']}")


def _bump_google_voice(indicators: list[dict[str, Any]], rules: dict[str, Any]) -> None:
    spec = next(entry for entry in rules["voip"] if entry["name"] == "Google Voice")
    base = int(spec["weight"])
    paired = int(spec["paired_weight"])
    threshold = int(spec["pair_when_other_weight_at_least"])
    others = sum(item["weight"] for item in indicators if not str(item["evidence"]).startswith("Google Voice"))
    if others < threshold:
        return
    for item in indicators:
        if item["category"] == "voip_number" and str(item["evidence"]).startswith("Google Voice") and item["weight"] == base:
            item["weight"] = paired
            item["description"] = spec["paired_lead_description"]


def _timezone_evidence(item: dict[str, Any], claimed_location: str) -> str:
    raw = str(item.get("raw") or "").strip()
    offset = item.get("offset_hours")
    where = claimed_location.strip() or "the claimed place"
    stamp = raw or _format_offset(float(offset or 0))
    return f"Document time {stamp} ({_format_offset(float(offset or 0))}) vs {where}"[:200]


def _timezone_report(
    text: str,
    extracted: dict[str, Any],
    text_zones: list[dict[str, Any]],
    timezones: dict[str, Any],
    notes: list[str],
    claimed_location: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    mentioned: list[dict[str, Any]] = []
    for item in text_zones:
        copied = dict(item)
        copied.setdefault("source", "text")
        mentioned.append(copied)
    for source, raw, offset, ambiguous in (
        ("pdf_creation_date" if extracted["kind"] == "pdf" else "docx_created", extracted["created_raw"], extracted["created_offset"], extracted["created_ambiguous"]),
        ("pdf_mod_date" if extracted["kind"] == "pdf" else "docx_modified", extracted["modified_raw"], extracted["modified_offset"], extracted["modified_ambiguous"]),
    ):
        if raw is None and offset is None:
            continue
        if extracted["kind"] == "txt":
            continue
        profile_ids = [] if ambiguous or offset is None else _profiles_for(offset, timezones["profiles"])
        note = ""
        if ambiguous and extracted["kind"] == "docx" and offset == 0:
            note = load_engine_rules(RULES_FILE)["document_metadata"]["docx_zero_offset_note"]
        mentioned.append(
            {
                "raw": raw,
                "normalized_offset_hours": offset,
                "profile_ids": profile_ids,
                "ambiguous": bool(ambiguous),
                "note": note,
                "source": source,
            }
        )
    claims = _claims(f"{text}\n{claimed_location}", timezones["claimed_locations"])
    contradictions = _contradictions(mentioned, claims)
    if any(
        item.get("normalized_offset_hours") is not None
        and not item.get("ambiguous")
        and abs(float(item["normalized_offset_hours"]) - 9) < 0.01
        for item in mentioned
    ):
        notes.append(
            "A UTC+9 timestamp was recorded. Asia/Seoul and Asia/Pyongyang share that offset, "
            "so it was not scored as a North Korean indicator."
        )
    if any(item.get("note") for item in mentioned if "DOCX" in str(item.get("note"))):
        notes.append(next(item["note"] for item in mentioned if item.get("note") and "DOCX" in str(item["note"])))
    suppressed = _suppressed_offsets(mentioned, claims)
    if suppressed:
        notes.append(suppressed)
    return mentioned, contradictions, [claim["id"] for claim in claims]


def _profiles_for(offset: float, profiles: list[dict[str, Any]]) -> list[str]:
    found = []
    for profile in profiles:
        if any(abs(float(item) - float(offset)) < 0.01 for item in profile["offsets_hours"]):
            found.append(profile["id"])
    return found


def _profile_ids(mentioned: list[dict[str, Any]]) -> list[str]:
    found: list[str] = []
    for item in mentioned:
        for profile_id in item.get("profile_ids") or []:
            if profile_id not in found:
                found.append(profile_id)
    return found


def _claims(text: str, claimed_locations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found = []
    for claim in claimed_locations:
        if any(_location_present(text, pattern) for pattern in claim["patterns"]):
            found.append(claim)
    return found


def _location_present(text: str, pattern: str) -> bool:
    if re.search(r"[A-Za-z]", pattern):
        return re.search(rf"(?i)(?<![A-Za-z]){re.escape(pattern)}(?![A-Za-z])", text) is not None
    return pattern in text


def _contradictions(mentioned: list[dict[str, Any]], claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not claims:
        return []
    found = []
    seen: set[tuple[float, tuple[str, ...]]] = set()
    claim_ids = tuple(claim["id"] for claim in claims)
    for item in mentioned:
        offset = item.get("normalized_offset_hours")
        if item.get("ambiguous") or offset is None:
            continue
        if any(_offset_fits(float(offset), claim) for claim in claims):
            continue
        key = (float(offset), claim_ids)
        if key in seen:
            continue
        seen.add(key)
        found.append(
            {
                "claimed_regions": list(claim_ids),
                "offset_hours": float(offset),
                "raw": item.get("raw"),
                "source": item.get("source"),
                "detail": (
                    f"{', '.join(claim_ids)}: {item.get('source', 'timestamp')} {item.get('raw')} "
                    f"is {_format_offset(float(offset))} and matches none of those claimed locations."
                ),
            }
        )
    return found


def _suppressed_offsets(mentioned: list[dict[str, Any]], claims: list[dict[str, Any]]) -> str:
    if len(claims) < 2:
        return ""
    notes = []
    for item in mentioned:
        offset = item.get("normalized_offset_hours")
        if item.get("ambiguous") or offset is None:
            continue
        fitting = [claim["id"] for claim in claims if _offset_fits(float(offset), claim)]
        missing = [claim["id"] for claim in claims if not _offset_fits(float(offset), claim)]
        if fitting and missing:
            notes.append(
                f"{_format_offset(float(offset))} fits {', '.join(fitting)} and does not fit "
                f"{', '.join(missing)}. The offset was not scored because at least one stated place is compatible."
            )
    return " ".join(dict.fromkeys(notes))


def _offset_fits(offset: float, claim: dict[str, Any]) -> bool:
    return any(abs(offset - float(allowed)) < 0.01 for allowed in claim["compatible_offsets"])


def _format_offset(hours: float) -> str:
    sign = "+" if hours >= 0 else "-"
    total = abs(hours)
    whole = int(total)
    minutes = int(round((total - whole) * 60))
    if minutes == 60:
        whole += 1
        minutes = 0
    return f"UTC{sign}{whole:02d}:{minutes:02d}"


def _document_summary(file_path: str, extracted: dict[str, Any]) -> dict[str, Any]:
    scored = _scored_languages(
        extracted["languages"],
        load_engine_rules(RULES_FILE)["document_metadata"]["language_tags"],
    )
    return {
        "format": extracted["kind"],
        "path": file_path,
        "creator": extracted.get("creator"),
        "producer": extracted.get("producer"),
        "author": extracted.get("author"),
        "last_modified_by": extracted.get("last_modified_by"),
        "application": extracted.get("application"),
        "created_raw": extracted.get("created_raw"),
        "modified_raw": extracted.get("modified_raw"),
        "fonts": list(extracted.get("fonts") or []),
        "languages": list(extracted.get("languages") or []),
        "language_tags_scored": [tag for tag, _weight in scored],
        "pages": extracted.get("pages"),
        "encoding": extracted.get("encoding"),
        "extracted_characters": len(extracted.get("text") or ""),
    }


def _name_pattern(name: str) -> re.Pattern[str]:
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name.strip())
    parts = [re.escape(part) for part in re.split(r"\s+", spaced) if part]
    body = r"\s*".join(parts)
    return re.compile(rf"(?i)(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])")


def _finalize_score(
    indicators: list[dict[str, Any]],
    scoring: dict[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    caps = scoring["category_caps"]
    default_cap = 40
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for indicator in indicators:
        if int(indicator["weight"]) > 0:
            grouped[indicator["category"]].append(indicator)
    kept: list[dict[str, Any]] = []
    for category, items in grouped.items():
        cap = int(caps.get(category, default_cap))
        _scale_weights(items, cap)
        kept.extend(item for item in items if item["weight"] > 0)
    maximum = int(scoring.get("maximum", 100))
    _scale_weights(kept, maximum)
    kept = [item for item in kept if item["weight"] > 0]
    kept.sort(key=lambda item: (-item["weight"], item["category"], item["evidence"]))
    score = sum(item["weight"] for item in kept)
    return kept, min(maximum, score)


def _scale_weights(items: list[dict[str, Any]], cap: int) -> None:
    raw = sum(item["weight"] for item in items)
    if raw <= cap or raw == 0:
        return
    exacts = [(item, item["weight"] * cap / raw) for item in items]
    for item, exact in exacts:
        item["weight"] = int(exact)
    used = sum(item["weight"] for item in items)
    leftover = cap - used
    remainder_order = sorted(exacts, key=lambda pair: pair[1] - int(pair[1]), reverse=True)
    for item, _exact in remainder_order:
        if leftover <= 0:
            break
        item["weight"] += 1
        leftover -= 1


def _severity_for(score: int, thresholds: dict[str, int]) -> str:
    if score >= int(thresholds["critical"]):
        return "CRITICAL"
    if score >= int(thresholds["high"]):
        return "HIGH"
    if score >= int(thresholds["medium"]):
        return "MEDIUM"
    return "LOW"


def _strong_categories(indicators: list[dict[str, Any]], minimum: int) -> set[str]:
    totals: dict[str, int] = defaultdict(int)
    for indicator in indicators:
        totals[indicator["category"]] += indicator["weight"]
    return {category for category, total in totals.items() if total >= minimum}


def _select_actions(questions: list[dict[str, Any]], strong: set[str]) -> list[dict[str, Any]]:
    chosen: list[dict[str, Any]] = []
    if not strong:
        pool = [question for question in questions if question.get("when") == "clean"]
    else:
        pool = []
        for question in questions:
            categories = set(question.get("categories") or [])
            when = question.get("when")
            if when == "fired" and categories & strong:
                pool.append(question)
            elif when == "always_if_fired":
                pool.append(question)
    for question in pool:
        if len(chosen) >= 6:
            break
        overlap = sorted(set(question.get("categories") or []) & strong)
        if overlap:
            triggered = overlap
        elif question.get("when") == "always_if_fired":
            triggered = ["elevated_score"]
        else:
            triggered = ["routine"]
        chosen.append(
            {
                "id": question["id"],
                "ko": question["ko"],
                "en": question["en"],
                "triggered_by": triggered,
            }
        )
    return chosen


def _indicator(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence,
        "weight": int(weight),
        "description": description,
    }


def _clip(text: str, limit: int = 180) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 14] + " [truncated]"


def _clean_meta(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _unique(values: list[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for value in values:
        key = value.casefold()
        if key in seen or not value.strip():
            continue
        seen.add(key)
        found.append(value)
    return found


def _years_between(start: date, end: date) -> int:
    years = end.year - start.year
    if (end.month, end.day) < (start.month, start.day):
        years -= 1
    return years
