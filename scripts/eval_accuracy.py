"""Run the 40 fictional accuracy cases and print the metrics table.

Expectations come from tests/accuracy/cases.json and EXPECTED.md.
They are not rewritten to match a run.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "tests" / "accuracy"
INPUTS = CASES / "fixtures"

# As-shipped column from the 2026-12-17 report on main 0235967.
BEFORE = {
    "benign_fp_cases": "8/24 (33%)",
    "benign_above_low": "2/24",
    "fp_share": "13/39 (33%)",
    "suspicious_bands": "CRITICAL 1, HIGH 3, MEDIUM 3, LOW 9",
    "in_band": "6/16",
    "signals": "21 / 3 / 43 of 67",
    "language_json": "15/40",
    "weight_leaks": "16/40",
    "add_more_redundant": "11/40",
    "actions_tied": "23/95",
}

SEV = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
HANGUL = re.compile(r"[가-힣]")
INTERNAL = re.compile(r"\b[a-z]+(?:_[a-z]+)+\b")
LEAK_KEYS = {"weight", "raw_sum", "adjusted_score", "category_contribution", "caps_applied", "points"}
ALIAS = {
    "payee_identity_mismatch": "third_party payee paycheck",
    "payee_change": "payee third_party",
    "major_coin_salary": "crypto",
    "payment_rail_request": "pay rail crypto",
    "applicant_network_overlap": "applicant_network overlap",
    "document_author_mismatch": "author document",
    "timezone_profile": "timezone",
    "message_timezone": "timezone",
    "commit_timezone": "timezone commit",
    "interview_camera_evasion": "camera video interview",
    "device_redirect": "device laptop ship",
    "remote_access_tool": "remote",
    "identity_inconsistency": "identity",
    "claim_language_contradiction": "claim_language",
    "prc_script_contradiction": "chinese claim_language script simplified punct",
    "ru_script_contradiction": "russian keyboard layout claim_language",
    "multiple_git_authors": "author identity account",
    "facilitator_stand_in": "handoff stand_in facilitator",
    "account_rental": "handoff account_rental",
    "interview_voice_mismatch": "proxy voice identity session",
    "session_skill_change": "session skill proxy",
    "session_recall_gap": "session skill proxy",
    "proxy_interview": "proxy stand_in facilitator",
    "laptop_farm_shipping": "laptop_farm laptop ship",
    "identical_job_blurb": "identical template blurb",
    "off_platform_move": "off_platform",
    "face_swap_instruction": "face_swap camera deepfake identity",
}


def catkey(category: str) -> str:
    return f"{category} {ALIAS.get(category, '')}"


def _load_cases() -> list[dict]:
    return json.loads((CASES / "cases.json").read_text(encoding="utf-8"))


def _texts(case: dict) -> str:
    parts = []
    for chat in case["chats"]:
        path = INPUTS / chat["file"]
        if path.suffix in {".txt", ".md"}:
            parts.append(path.read_text(encoding="utf-8"))
    return "\n".join(parts)


def run_case(case: dict) -> dict:
    os.environ["AMHAENG_ALLOWED_DIRS"] = os.pathsep.join(
        [str(INPUTS), str(CASES), tempfile.gettempdir()]
    )
    from amhaeng.detectors.briefing import full_vetting_report
    from amhaeng.detectors.html_briefing import generate_briefing
    from amhaeng.detectors.infra_traces import analyze_supplied_infra
    from amhaeng.detectors.slack_export import analyze_slack_export
    from amhaeng.server import _shown

    lang = case["lang"]
    subject = case["subject"]
    claimed = case["claimed"]
    kind = "employee" if case["subject_type"] == "employee" else "candidate"
    chats = case["chats"]
    main = next((item for item in chats if item["kind"] in {"chat", "email"}), None)
    convo = (INPUTS / main["file"]).read_text(encoding="utf-8") if main else ""
    payroll = "\n".join(
        (INPUTS / item["file"]).read_text(encoding="utf-8") for item in chats if item["kind"] == "payroll"
    )
    notes = "\n".join(
        (INPUTS / item["file"]).read_text(encoding="utf-8") for item in chats if item["kind"] == "interview_notes"
    )
    supplied = set()
    if any(item["kind"] == "email" for item in chats):
        supplied.add("email")
    if case.get("slack"):
        supplied.add("slack")
    if payroll:
        supplied.add("payroll")
    if notes:
        supplied.add("interview_notes")
    snap = None
    if case.get("github"):
        snap = json.loads((INPUTS / case["github"]).read_text(encoding="utf-8"))
    raw = full_vetting_report(
        str(INPUTS / case["resume"]),
        "",
        claimed,
        github_snapshot=snap,
        conversation_text=convo,
        subject=subject,
        subject_type=kind,
        payroll_text=payroll,
        interview_notes=notes,
        supplied_sources=supplied,
    )
    shown = _shown(raw, lang, "", [convo, claimed, payroll, notes])
    calls = [{"tool": "full", "score": int(shown.get("risk_score") or 0), "severity": shown.get("severity") or "LOW", "raw": raw, "shown": shown}]
    if case.get("slack"):
        slack = case["slack"]
        slack_raw = analyze_slack_export(
            file_path=str(INPUTS / slack["file"]),
            member=slack["member"],
            claimed_location=claimed,
            claimed_name=slack["claimed_name"],
            subject=subject,
            subject_type=kind,
            language=lang,
        )
        slack_shown = _shown(slack_raw, lang, "", [claimed, subject])
        calls.append(
            {
                "tool": "slack",
                "score": int(slack_shown.get("risk_score") or 0),
                "severity": slack_shown.get("severity") or "LOW",
                "raw": slack_raw,
                "shown": slack_shown,
            }
        )
    infra = case.get("infra") or {}
    if infra or notes:
        infra_raw = analyze_supplied_infra(
            claimed_location=claimed,
            applicants=list(infra.get("applicants") or []),
            notes="\n".join(part for part in (infra.get("notes") or "", notes) if part),
        )
        infra_shown = _shown(infra_raw, lang, "", [claimed, notes])
        calls.append(
            {
                "tool": "infra",
                "score": int(infra_shown.get("risk_score") or 0),
                "severity": infra_shown.get("severity") or "LOW",
                "raw": infra_raw,
                "shown": infra_shown,
            }
        )
    html_path = Path(tempfile.gettempdir()) / "amhaeng-accuracy-briefing.html"
    generate_briefing(
        str(html_path),
        result=raw,
        file_path=str(INPUTS / case["resume"]),
        claimed_location=claimed,
        conversation_text=convo,
        language=lang,
        subject_type=kind,
    )
    return {"calls": calls, "html": html_path.read_text(encoding="utf-8"), "inputs": _texts(case)}


def _findings(payload: dict) -> list[dict]:
    found = []
    for call in payload["calls"]:
        raw_items = call["raw"].get("matched_indicators") or []
        shown_items = call["shown"].get("matched_indicators") or []
        for index, item in enumerate(raw_items):
            weight = int(item.get("weight") or 0)
            if weight <= 0:
                continue
            shown = shown_items[index] if index < len(shown_items) else {}
            found.append(
                {
                    "tool": call["tool"],
                    "category": str(item.get("category") or ""),
                    "weight": weight,
                    "evidence": str(item.get("evidence") or ""),
                    "shown": str(shown.get("evidence") or item.get("evidence") or ""),
                }
            )
    return found


def _signals(case: dict, findings: list[dict]) -> tuple[set[str], set[str], list[str]]:
    required = [item for item in case["expect"].get("should") or [] if not item.get("optional")]
    hit: set[str] = set()
    wrong: set[str] = set()
    for finding in findings:
        key = catkey(finding["category"])
        blob = f"{finding['evidence']} {finding['shown']}"
        internal = bool(INTERNAL.search(finding["shown"]))
        matched = []
        for signal in required:
            if not re.search(signal["cats"], key, re.I):
                continue
            quote = signal.get("quote") or ""
            if quote and quote.casefold() in blob.casefold():
                matched.append(signal["id"])
            elif not quote:
                matched.append(signal["id"])
        if internal and matched:
            wrong.update(matched)
            continue
        hit.update(matched)
    missed = [item["id"] for item in required if item["id"] not in hit and item["id"] not in wrong]
    return hit, wrong, missed


def _fp(case: dict, findings: list[dict]) -> int:
    if case["truth"] != "benign":
        return 0
    allowed = case["expect"].get("allow_watch") or []
    count = 0
    for finding in findings:
        key = catkey(finding["category"])
        if any(re.search(item["cats"], key, re.I) for item in allowed):
            continue
        count += 1
    return count


def _impure(text: str, lang: str, inputs: str) -> bool:
    if not text.strip():
        return False
    if lang == "en":
        for run in re.findall(r"[가-힣][가-힣\s·,]*", text):
            if run.strip() and run.strip() not in inputs:
                return True
        return False
    words = re.findall(r"[A-Za-z][A-Za-z'\-]+", text)
    if len(words) >= 4 and len(HANGUL.findall(text)) < 0.2 * max(1, len(re.findall(r"\w", text))):
        return True
    return False


def _walk(value, path=""):
    skip = {
        "evidence",
        "quote",
        "source",
        "url",
        "id",
        "category",
        "engine",
        "status",
        "severity",
        "untrusted_excerpt",
    }
    if isinstance(value, dict):
        for key, item in value.items():
            if key in skip:
                continue
            yield from _walk(item, f"{path}.{key}")
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, path)
    elif isinstance(value, str):
        yield path, value


def _leaks(value) -> int:
    count = 0
    if isinstance(value, dict):
        for key, item in value.items():
            if key in LEAK_KEYS and item not in (None, 0, [], {}, False):
                count += 1
            count += _leaks(item)
    elif isinstance(value, list):
        for item in value:
            count += _leaks(item)
    return count


def summarize(rows: list[dict]) -> dict[str, str]:
    benign = [row for row in rows if row["truth"] == "benign"]
    suspicious = [row for row in rows if row["truth"] == "suspicious"]
    fp_cases = sum(1 for row in benign if row["fp"])
    above = sum(1 for row in benign if row["severity"] != "LOW")
    fp_findings = sum(row["fp"] for row in benign)
    scored = sum(row["scored"] for row in rows)
    bands = {name: sum(1 for row in suspicious if row["severity"] == name) for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    in_band = sum(1 for row in suspicious if row["in_band"])
    hit = sum(row["hit"] for row in rows)
    wrong = sum(row["wrong"] for row in rows)
    missed = sum(row["missed"] for row in rows)
    required = sum(row["required"] for row in rows)
    lang = sum(1 for row in rows if row["impure"])
    leaks = sum(1 for row in rows if row["leaks"])
    stale = sum(1 for row in rows if row["stale"])
    tied = sum(row["tied"] for row in rows)
    actions = sum(row["actions"] for row in rows)
    band_text = ", ".join(f"{name} {bands[name]}" for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    return {
        "benign_fp_cases": f"{fp_cases}/24 ({round(100 * fp_cases / 24)}%)",
        "benign_above_low": f"{above}/24",
        "fp_share": f"{fp_findings}/{scored} ({round(100 * fp_findings / scored) if scored else 0}%)",
        "suspicious_bands": band_text,
        "in_band": f"{in_band}/16",
        "signals": f"{hit} / {wrong} / {missed} of {required}",
        "language_json": f"{lang}/40",
        "weight_leaks": f"{leaks}/40",
        "add_more_redundant": f"{stale}/40",
        "actions_tied": f"{tied}/{actions}",
    }


def evaluate() -> list[dict]:
    rows = []
    for case in _load_cases():
        payload = run_case(case)
        findings = _findings(payload)
        hit, wrong, missed = _signals(case, findings)
        best = max(payload["calls"], key=lambda item: item["score"])
        required = [item for item in case["expect"].get("should") or [] if not item.get("optional")]
        shown = payload["calls"][0]["shown"]
        inputs = payload["inputs"] + case["claimed"] + case["subject"]
        impure = 0
        for _path, text in _walk(shown):
            if _impure(text, case["lang"], inputs):
                impure += 1
        missing = (shown.get("missing_sources") or {}).get("items") or []
        kinds = {item["kind"] for item in case["chats"]}
        if case.get("slack"):
            kinds.add("slack")
        listed = {item.get("id") for item in missing}
        stale = sorted((kinds & {"email", "payroll", "interview_notes", "slack"}) & listed)
        actions = shown.get("recommended_verification_actions") or []
        fired = {item["category"] for item in findings if item["tool"] == "full"}
        tied = sum(1 for action in actions if set(action.get("triggered_by") or []) & fired)
        rows.append(
            {
                "id": case["id"],
                "truth": case["truth"],
                "severity": best["severity"],
                "score": best["score"],
                "in_band": best["severity"] in case["expect"]["band"],
                "fp": _fp(case, findings),
                "scored": len(findings) if case["truth"] == "suspicious" else _fp(case, findings),
                "hit": len(hit),
                "wrong": len(wrong - hit),
                "missed": len(missed),
                "missed_ids": missed,
                "required": len(required),
                "impure": impure,
                "leaks": _leaks(shown),
                "stale": stale,
                "tied": tied,
                "actions": len(actions),
            }
        )
    return rows


def main() -> int:
    rows = evaluate()
    after = summarize(rows)
    labels = [
        ("benign_fp_cases", "Benign cases with a scored false positive"),
        ("benign_above_low", "Benign cases above LOW"),
        ("fp_share", "FP share of scored findings"),
        ("suspicious_bands", "Suspicious band distribution"),
        ("in_band", "Suspicious cases inside the expected band"),
        ("signals", "Expected signals hit / wrong-evidence / missed"),
        ("language_json", "Language purity failures (JSON cases)"),
        ("weight_leaks", "Weight leaks (JSON cases)"),
        ("add_more_redundant", "Add-more prompts listing a supplied source"),
        ("actions_tied", "Next actions tied to a fired finding"),
    ]
    print("| Metric | As shipped | After |")
    print("|---|---|---|")
    for key, label in labels:
        print(f"| {label} | {BEFORE[key]} | {after[key]} |")
    print()
    for row in rows:
        flag = "ok" if row["in_band"] else "OUT"
        print(
            f"{row['id']} {row['score']} {row['severity']} {flag} "
            f"fp={row['fp']} hit={row['hit']}/{row['required']} miss={','.join(row['missed_ids'])} "
            f"impure={row['impure']} leak={row['leaks']} stale={','.join(row['stale'])} "
            f"actions={row['tied']}/{row['actions']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
