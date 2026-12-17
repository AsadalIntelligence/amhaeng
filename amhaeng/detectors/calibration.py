"""A short capability check for the connected AI. The server does not call a model.

The answer key stays in this process. A passing token is an HMAC kept in memory
for this process only. A failed try demotes later host rows. No try at all
leaves today's scoring in place and marks the review unverified.
"""

from __future__ import annotations

import base64
import contextvars
import hashlib
import hmac
import json
import random
import secrets
import time
from contextlib import contextmanager
from typing import Any, Iterator

_DRAW = 14
_PASS_AT = 13
_BENIGN_IN_DRAW = 4
_MAX_FAILS = 4
_LOCK_SECONDS = 30 * 60
_NONCE_TTL = 30 * 60
_TOKEN_TTL = 7 * 24 * 60 * 60
_SIBLINGS = (
    frozenset({"device_redirect", "laptop_farm_shipping"}),
    frozenset({"proxy_interview", "proxy_verification"}),
    frozenset({"major_coin_salary", "crypto_salary"}),
    frozenset({"install_hook", "document_integrity.hidden_instruction", "hidden_instruction"}),
    frozenset({"payee_identity_mismatch", "payee_change", "third_party_paycheck"}),
)

_secret = secrets.token_bytes(32)
_failures = 0
_locked_until = 0.0
_passed = False
_attempted = False
_cached_token = ""
_pending: dict[str, dict[str, Any]] = {}
_tokens: dict[str, int] = {}
_scope_token: contextvars.ContextVar[str] = contextvars.ContextVar("amhaeng_cal_token", default="")
_scope_assessments: contextvars.ContextVar[bool] = contextvars.ContextVar("amhaeng_cal_assess", default=False)


def reset_calibration() -> None:
    """Clear the in-memory session. Tests use this between cases."""
    global _secret, _failures, _locked_until, _passed, _attempted, _cached_token, _pending, _tokens
    _secret = secrets.token_bytes(32)
    _failures = 0
    _locked_until = 0.0
    _passed = False
    _attempted = False
    _cached_token = ""
    _pending = {}
    _tokens = {}


@contextmanager
def calibration_scope(token: str, assessments_present: bool) -> Iterator[None]:
    """Let finalize_report see the token when a tool does not take host notes."""
    token_reset = _scope_token.set(token or "")
    assess_reset = _scope_assessments.set(assessments_present)
    try:
        yield
    finally:
        _scope_token.reset(token_reset)
        _scope_assessments.reset(assess_reset)


def current_scope() -> tuple[str, bool]:
    return _scope_token.get(), _scope_assessments.get()


def load_cases() -> list[dict[str, Any]]:
    from amhaeng.detectors.rules_loader import load_engine_rules

    rows = load_engine_rules("calibration_cases.json").get("cases") or []
    return [
        row
        for row in rows
        if isinstance(row, dict) and row.get("id") and row.get("text") and row.get("indicator_sha256")
    ]


def draw_cases() -> dict[str, Any]:
    """Return 14 cases and a nonce. The answer key is not included.

    Drawing cases does not count as an attempt. Only a submitted answer does.
    """
    if _passed and _cached_token:
        return {"status": "already_passed", "passed": True, "retry_available": False}
    if _is_locked():
        return {"status": "locked", "passed": False, "retry_available": False}
    cases = load_cases()
    none_hash = _sha("none")
    benign = [row for row in cases if str(row.get("indicator_sha256")) == none_hash]
    positive = [row for row in cases if str(row.get("indicator_sha256")) != none_hash]
    rng = random.SystemRandom()
    take_benign = min(_BENIGN_IN_DRAW, len(benign))
    take_positive = min(_DRAW - take_benign, len(positive))
    chosen = rng.sample(benign, take_benign) + rng.sample(positive, take_positive)
    rng.shuffle(chosen)
    nonce = secrets.token_hex(16)
    _pending.clear()
    _pending[nonce] = {"cases": chosen, "created": time.time()}
    return {
        "status": "ok",
        "passed": False,
        "nonce": nonce,
        "cases": [{"id": str(row["id"]), "text": str(row["text"])} for row in chosen],
        "attempt": _failures + 1,
        "retries_remaining": max(0, _MAX_FAILS - _failures - 1),
        "note": (
            "Answer every case. indicator_id is one indicator id, or none when nothing should score. "
            "A sibling id with the same meaning is accepted. Copy quote from that case. "
            "13 of 14 must be right, and a benign case marked as a finding fails the draw. "
            "A miss names the categories to review. You can draw again until the session locks."
        ),
    }


def submit_answers(nonce: str, answers_json: str) -> dict[str, Any]:
    """Grade one draw. A pass returns a process-local token."""
    global _failures, _passed, _cached_token, _attempted
    if _passed and _cached_token:
        return {"passed": True, "retry_available": False, "status": "already_passed"}
    if _is_locked():
        return {"passed": False, "retry_available": False, "status": "locked", "reason": "locked"}
    pending = _pending.get(str(nonce or ""))
    if pending is None:
        return {"passed": False, "retry_available": not _is_locked(), "status": "error", "reason": "unknown_nonce"}
    if time.time() - float(pending["created"]) > _NONCE_TTL:
        _pending.pop(str(nonce), None)
        return {"passed": False, "retry_available": not _is_locked(), "status": "error", "reason": "expired_nonce"}
    _attempted = True
    try:
        parsed = json.loads(answers_json)
    except json.JSONDecodeError:
        return _fail("json")
    if not isinstance(parsed, list):
        return _fail("json")
    graded = _grade(pending["cases"], parsed)
    _pending.pop(str(nonce), None)
    if graded["passed"]:
        _passed = True
        _cached_token = issue_token()
        return {
            "passed": True,
            "status": "passed",
            "calibration_token": _cached_token,
            "correct": graded["correct"],
            "of": graded["of"],
            "false_positives": 0,
            "retry_available": False,
        }
    return _fail(
        graded["reason"],
        correct=graded["correct"],
        of=graded["of"],
        false_positives=graded["false_positives"],
        missed_categories=graded["missed_categories"],
    )


def issue_token(*, ttl: float = _TOKEN_TTL, mark_passed: bool = False) -> str:
    """Sign a token. Tests pass a negative ttl to build an expired token."""
    global _passed, _cached_token, _attempted
    now = int(time.time())
    payload = json.dumps({"v": 1, "iat": now, "exp": now + int(ttl), "ok": 1}, separators=(",", ":")).encode()
    mac = hmac.new(_secret, payload, hashlib.sha256).digest()
    token = _b64(payload) + "." + _b64(mac)
    _tokens[token] = now + int(ttl)
    if mark_passed or ttl > 0:
        if mark_passed or _passed:
            _passed = True
            _attempted = True
            _cached_token = token
    if mark_passed:
        _passed = True
        _attempted = True
        _cached_token = token
    return token


def token_status(token: str) -> str:
    """Return missing, valid, tampered, or expired."""
    text = str(token or "").strip()
    if not text:
        return "missing"
    parts = text.split(".")
    if len(parts) != 2:
        return "tampered"
    try:
        payload = _unb64(parts[0])
        mac = _unb64(parts[1])
    except (ValueError, TypeError):
        return "tampered"
    expect = hmac.new(_secret, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, mac):
        return "tampered"
    try:
        data = json.loads(payload)
        exp = int(data["exp"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return "tampered"
    if exp < time.time() or text not in _tokens:
        return "expired"
    return "valid"


def session_attempted() -> bool:
    return _attempted


def plan_for_call(token: str, assessments_present: bool) -> dict[str, Any]:
    """Decide the host_review block and whether host rows lose their points."""
    kind = token_status(token)
    valid = kind == "valid"
    if valid and assessments_present:
        return _plan("context_reviewed", "passed", demote=False, cap=False, assessments_present=True)
    if not _attempted:
        if assessments_present:
            calibration = "not_attempted" if kind == "missing" else "invalid_token"
            return _plan("host_review_unverified", calibration, demote=False, cap=False, assessments_present=True)
        calibration = "not_attempted" if kind == "missing" else "invalid_token"
        return _plan("rule_only_low_confidence", calibration, demote=False, cap=True, assessments_present=False)
    if valid and not assessments_present:
        return _plan("rule_only_low_confidence", "passed", demote=False, cap=True, assessments_present=False)
    if _passed and kind == "missing":
        return _plan(
            "rule_only_low_confidence",
            "token_missing",
            demote=assessments_present,
            cap=True,
            assessments_present=assessments_present,
        )
    if _failures > 0 and not valid:
        calibration = "failed"
    elif kind in {"tampered", "expired"}:
        calibration = "invalid_token"
    else:
        calibration = "not_passed"
    return _plan(
        "rule_only_low_confidence",
        calibration,
        demote=assessments_present,
        cap=True,
        assessments_present=assessments_present,
    )


def apply_host_review(result: dict[str, Any], token: str, assessments_present: bool) -> dict[str, Any]:
    plan = plan_for_call(token, assessments_present)
    result["host_review"] = plan["block"]
    if plan["cap"]:
        _cap_coverage(result, str(plan["block"].get("calibration") or ""))
    return plan


_RULE_ONLY_NOTES = {
    "not_attempted": (
        "Only fixed rules ran. A reworded sentence can be missed. A score of 0 is not a clearance.",
        "고정 규칙만 적용됨. 표현을 바꾼 문장은 놓칠 수 있음. 0점은 통과가 아님.",
    ),
    "failed": (
        "Calibration did not pass. Context judgments are shown as notes only. A score of 0 is not a clearance.",
        "보정 확인 통과 못 함. 문맥 판단 결과는 참고용으로만 표시됨. 0점은 통과가 아님.",
    ),
    "not_passed": (
        "Calibration did not pass. Context judgments are shown as notes only. A score of 0 is not a clearance.",
        "보정 확인 통과 못 함. 문맥 판단 결과는 참고용으로만 표시됨. 0점은 통과가 아님.",
    ),
    "token_missing": (
        "Calibration passed. This call has no token. Context judgments are shown as notes only. A score of 0 is not a clearance.",
        "보정은 통과함. 이번 호출에 토큰이 없음. 문맥 판단 결과는 참고용으로만 표시됨. 0점은 통과가 아님.",
    ),
    "invalid_token": (
        "The calibration token is not valid. Context judgments are shown as notes only. A score of 0 is not a clearance.",
        "보정 토큰이 유효하지 않음. 문맥 판단 결과는 참고용으로만 표시됨. 0점은 통과가 아님.",
    ),
    "passed": (
        "Calibration passed. No host notes were sent, so only fixed rules ran. A reworded sentence can be missed. A score of 0 is not a clearance.",
        "보정 확인은 통과함. 호스트 메모는 없음. 고정 규칙만 적용됨. 표현을 바꾼 문장은 놓칠 수 있음. 0점은 통과가 아님.",
    ),
}


def _plan(status: str, calibration: str, *, demote: bool, cap: bool, assessments_present: bool) -> dict[str, Any]:
    notes = {
        "context_reviewed": (
            "A connected AI reviewed this case. Calibration passed.",
            "연결된 AI가 이 사례를 검토함. 보정 확인 통과함.",
        ),
        "host_review_unverified": (
            "A connected AI sent notes. This session is not calibrated. The notes stay in the score and are unverified.",
            "연결된 AI 메모 있음. 이번 세션은 보정 안 됨. 메모는 점수에 남음. 확인 안 됨.",
        ),
    }
    if status == "rule_only_low_confidence":
        en, ko = _RULE_ONLY_NOTES.get(calibration, _RULE_ONLY_NOTES["not_attempted"])
    else:
        en, ko = notes[status]
    return {
        "demote": demote,
        "cap": cap,
        "block": {
            "status": status,
            "calibration": calibration,
            "assessments_passed": assessments_present,
            "host_rows_demoted": demote,
            "note_en": en,
            "note_ko": ko,
        },
    }


def _cap_coverage(result: dict[str, Any], calibration: str = "not_attempted") -> None:
    coverage = result.get("evidence_coverage")
    if not isinstance(coverage, dict):
        return
    if coverage.get("confidence") != "low":
        coverage["source_confidence"] = coverage.get("confidence")
    coverage["confidence"] = "low"
    if calibration in {"failed", "not_passed"}:
        extra_en = " Calibration did not pass, so confidence stays low."
        extra_ko = " 보정 확인 통과 못 함. 확신은 낮음."
        marker = "보정 확인 통과 못 함"
    elif calibration == "token_missing":
        extra_en = " The calibration token is missing, so confidence stays low."
        extra_ko = " 보정 토큰 없음. 확신은 낮음."
        marker = "보정 토큰 없음"
    elif calibration == "invalid_token":
        extra_en = " The calibration token is not valid, so confidence stays low."
        extra_ko = " 보정 토큰이 유효하지 않음. 확신은 낮음."
        marker = "보정 토큰이 유효하지 않음"
    elif calibration == "passed":
        extra_en = " No host notes were sent, so confidence stays low."
        extra_ko = " 호스트 메모 없음. 확신은 낮음."
        marker = "호스트 메모 없음"
    else:
        extra_en = " Fixed rules only, so confidence stays low."
        extra_ko = " 고정 규칙만 적용됨. 확신은 낮음."
        marker = "고정 규칙만 적용됨"
    note_en = str(coverage.get("note_en") or "")
    note_ko = str(coverage.get("note_ko") or "")
    if extra_en.strip() not in note_en:
        coverage["note_en"] = (note_en + extra_en).strip()
    if marker not in note_ko:
        coverage["note_ko"] = (note_ko + extra_ko).strip()


def _is_locked() -> bool:
    global _failures, _locked_until
    if _failures < _MAX_FAILS:
        return False
    if _locked_until and time.time() >= _locked_until:
        _failures = 0
        _locked_until = 0.0
        return False
    return True


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _id_matches(submitted: str, expected_hash: str) -> bool:
    if _sha(submitted) == expected_hash:
        return True
    for group in _SIBLINGS:
        hashes = {_sha(item) for item in group}
        if expected_hash in hashes and _sha(submitted) in hashes:
            return True
    return False


def _category_for_hash(digest: str) -> str:
    from amhaeng.detectors.briefing_labels import domain_for
    from amhaeng.detectors.indicator_guide import scoring_indicator_ids

    for name in [*sorted(scoring_indicator_ids()), "none"]:
        if _sha(name) == digest:
            if name == "none":
                return "benign"
            return domain_for(name, "en")
    return "other"


def _fail(
    reason: str,
    *,
    correct: int = 0,
    of: int = _DRAW,
    false_positives: int = 0,
    missed_categories: list[str] | None = None,
) -> dict[str, Any]:
    global _failures, _locked_until
    _failures += 1
    if _failures >= _MAX_FAILS:
        _locked_until = time.time() + _LOCK_SECONDS
    return {
        "passed": False,
        "status": "failed",
        "reason": reason,
        "correct": correct,
        "of": of,
        "false_positives": false_positives,
        "missed_categories": missed_categories or [],
        "retry_available": _failures < _MAX_FAILS,
        "note": (
            "Review the categories that did not match. Sibling indicator ids that mean the same thing are accepted. "
            "13 of 14 are required, and a benign case marked as a finding fails the draw."
        ),
    }


def _grade(cases: list[dict[str, Any]], answers: list[Any]) -> dict[str, Any]:
    from amhaeng.detectors.host_assessments import normalize_span

    by_id: dict[str, dict[str, Any]] = {}
    for item in answers:
        if isinstance(item, dict) and item.get("case_id"):
            by_id[str(item["case_id"])] = item
    correct = 0
    false_positives = 0
    quotes_valid = True
    missed: list[str] = []
    none_hash = _sha("none")
    for case in cases:
        answer = by_id.get(str(case["id"]))
        indicator = ""
        quote = ""
        if answer is not None:
            indicator = str(answer.get("indicator_id") or answer.get("category") or "").strip()
            quote = str(answer.get("quote") or "")
        expected_hash = str(case.get("indicator_sha256") or "")
        benign = expected_hash == none_hash
        named = indicator.casefold() not in {"", "none", "n/a"}
        if named:
            folded_quote = normalize_span(quote)
            if not folded_quote or folded_quote not in normalize_span(str(case.get("text") or "")):
                quotes_valid = False
        if benign and named:
            false_positives += 1
            missed.append("benign")
            continue
        if benign:
            correct += 1
            continue
        key = normalize_span(str(case.get("quote") or ""))
        folded = normalize_span(quote)
        overlaps = bool(key) and bool(folded) and (key in folded or folded in key)
        in_text = bool(folded) and folded in normalize_span(str(case.get("text") or ""))
        if _id_matches(indicator, expected_hash) and overlaps and in_text:
            correct += 1
        else:
            label = _category_for_hash(expected_hash)
            if label not in missed:
                missed.append(label)
    total = len(cases)
    passed = correct >= _PASS_AT and false_positives == 0 and quotes_valid and total > 0
    if not quotes_valid:
        reason = "quotes"
    elif false_positives:
        reason = "false_positive"
    else:
        reason = "score"
    return {
        "passed": passed,
        "correct": correct,
        "of": total,
        "false_positives": false_positives,
        "reason": reason,
        "missed_categories": missed,
    }


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)
