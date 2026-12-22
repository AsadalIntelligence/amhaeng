"""Case-specific next actions. Routine clear-screen lines do not fill the list."""

from __future__ import annotations

import re
from typing import Any

_ROUTINE = re.compile(
    r"(?i)(rose above|background band|did not add a pay-rail|"
    r"두드러진 이상|기준 아래|위험 신호로 볼 만한|점수에 오르지)"
)
_PAY = {
    "paypal_salary",
    "major_coin_salary",
    "payment_rail_request",
    "privacy_coin_salary",
    "payee_identity_mismatch",
    "payee_change",
    "third_party_paycheck",
    "gift_card_salary",
    "crypto_advance",
    "intermediary_billing",
    "shell_contracting_party",
}
_IDENTITY = {
    "proxy_interview",
    "proxy_verification",
    "interview_camera_evasion",
    "facilitator_stand_in",
    "identity_inconsistency",
}
_CLOCK = {
    "message_timezone",
    "commit_timezone",
    "timezone_profile",
    "hours_outside_declaration",
    "header_timezone",
}
_DEVICE = {"device_redirect", "laptop_farm_shipping", "remote_access_tool", "network_obscurity_hint"}


def is_routine_clear(action: dict[str, Any]) -> bool:
    triggered = [str(item) for item in (action.get("triggered_by") or [])]
    if triggered and set(triggered) <= {"routine", "conversation"}:
        return True
    blob = f"{action.get('en') or ''} {action.get('ko') or ''}"
    return _ROUTINE.search(blob) is not None and not _has_specific_ask(action)


def _has_specific_ask(action: dict[str, Any]) -> bool:
    triggered = set(str(item) for item in (action.get("triggered_by") or []))
    return bool(triggered & (_PAY | _IDENTITY | _CLOCK | _DEVICE | {"not_provided", "source_not_checked"}))


def unchecked_action(source: str) -> dict[str, Any]:
    """Say a source was not checked. Do not imply a clean result."""
    labels = {
        "github": (
            "GitHub was not supplied. Public commit history was not checked.",
            "GitHub 미제공. 공개 커밋 기록 확인 안 됨.",
        ),
        "resume": (
            "Résumé was not supplied. The document was not checked.",
            "이력서 미제공. 문서 확인 안 됨.",
        ),
        "conversation": (
            "Chat was not supplied. Interview lines were not checked.",
            "대화 미제공. 면접 발화 확인 안 됨.",
        ),
        "linkedin": (
            "LinkedIn export was not supplied. The profile was not checked.",
            "LinkedIn 내보내기 미제공. 프로필 확인 안 됨.",
        ),
        "dependencies": (
            "Take-home files were not supplied. The submission was not checked.",
            "과제 파일 미제공. 제출물 확인 안 됨.",
        ),
        "slack": (
            "Slack export was not scanned. Messages were not mixed together.",
            "Slack 내보내기 미확인. 메시지를 섞지 않음.",
        ),
    }
    en, ko = labels.get(
        source,
        ("This source was not supplied. It was not checked.", "해당 자료 미제공. 확인 안 됨."),
    )
    return {
        "id": f"{source}_not_checked",
        "ko": ko,
        "en": en,
        "triggered_by": ["not_provided"],
    }


def shape_actions(
    actions: list[dict[str, Any]],
    indicators: list[dict[str, Any]],
    *,
    subject_type: str = "candidate",
    drop_routine: bool | None = None,
) -> list[dict[str, Any]]:
    """Full actions, findings first. Generic asks only when a finding calls for them."""
    categories = {str(item.get("category") or "") for item in indicators if int(item.get("weight") or 0) > 0}
    routine = drop_routine if drop_routine is not None else bool(categories)
    kept: list[dict[str, Any]] = []
    seen: set[str] = set()
    for action in actions:
        if not isinstance(action, dict):
            continue
        if routine and is_routine_clear(action):
            continue
        key = str(action.get("id") or action.get("en") or action.get("ko") or "")
        if key in seen:
            continue
        seen.add(key)
        kept.append(dict(action))
    for extra in _generics(categories, subject_type):
        if extra["id"] in seen:
            continue
        seen.add(str(extra["id"]))
        kept.append(extra)
    weights = {str(item.get("category") or ""): int(item.get("weight") or 0) for item in indicators}

    def rank(action: dict[str, Any]) -> tuple[int, int]:
        triggered = [str(item) for item in (action.get("triggered_by") or [])]
        if "not_provided" in triggered:
            return (1, 0)
        if is_routine_clear(action):
            return (2, 0)
        best = max((weights.get(name, 0) for name in triggered), default=0)
        if categories and not (set(triggered) & categories):
            return (9, 0)
        return (0, -best)

    kept.sort(key=rank)
    if categories:
        tied = []
        for item in kept:
            triggered = {str(name) for name in (item.get("triggered_by") or [])}
            if not triggered or triggered & categories:
                tied.append(item)
        kept = tied
    if not routine:
        kept = [item for item in kept if not is_routine_clear(item)] + [
            item for item in kept if is_routine_clear(item)
        ][:1]
    return kept[:8]


def _generics(categories: set[str], subject_type: str) -> list[dict[str, Any]]:
    employee = subject_type == "employee"
    found: list[dict[str, Any]] = []
    if categories & _IDENTITY:
        found.append(
            {
                "id": "show_id_on_camera",
                "ko": "본인 신분증을 화상으로 제시 필요." if not employee else "인사 기록의 신원 서류와 본인 대조 필요.",
                "en": (
                    "Show an identity document on camera."
                    if not employee
                    else "Compare the identity document on file with the person."
                ),
                "triggered_by": sorted(categories & _IDENTITY),
            }
        )
    if categories & _PAY:
        found.append(
            {
                "id": "show_payroll_record",
                "ko": "본인 명의 급여 기록 제시 필요." if not employee else "급여 수취인 변경 기록 확인 필요.",
                "en": (
                    "Show a payroll record in the person's own name."
                    if not employee
                    else "Review the payee-change record."
                ),
                "triggered_by": sorted(categories & _PAY),
            }
        )
    if categories & _CLOCK:
        found.append(
            {
                "id": "show_device_clock",
                "ko": "메시지 옆에 기기 시계 제시 필요." if not employee else "접속 기록의 시간대와 주장 거주지 대조 필요.",
                "en": (
                    "Show the device clock beside one message."
                    if not employee
                    else "Compare access-log time zones with the claimed residence."
                ),
                "triggered_by": sorted(categories & _CLOCK),
            }
        )
    if employee and categories & _DEVICE:
        found.append(
            {
                "id": "review_device_shipping",
                "ko": "장비 배송지와 원격 접속 기록 확인 필요.",
                "en": "Review device shipping and remote-access records.",
                "triggered_by": sorted(categories & _DEVICE),
            }
        )
    return found
