"""Tell the reader which materials are still missing, and what each one checks."""

from __future__ import annotations

from typing import Any

# id, engine section, reason_en, reason_ko
_CATALOG: tuple[tuple[str, str, str, str], ...] = (
    (
        "resume",
        "resume",
        "Résumé: employment dates, document metadata, and the written claims.",
        "이력서: 경력 기간, 문서 정보, 글로 된 주장 확인 가능.",
    ),
    (
        "interview_chat",
        "conversation",
        "Interview chat or transcript: what the person themselves said about pay, devices, and hours.",
        "면접 대화·녹취: 본인이 말한 급여, 장비, 근무 시간 확인 가능.",
    ),
    (
        "email",
        "email",
        "Email thread: headers the company already exported, plus pay and shipping wording.",
        "이메일 스레드: 회사가 내보낸 헤더, 급여·배송 문장 확인 가능.",
    ),
    (
        "github",
        "github",
        "GitHub username or repository: public commit history and author identity.",
        "GitHub 사용자 이름 또는 저장소: 공개 커밋 기록과 작성자 신원 확인 가능.",
    ),
    (
        "slack",
        "slack",
        "Slack or Teams export: that person's messages, hours, and display name.",
        "Slack·Teams 내보내기: 해당 인원 메시지, 활동 시간, 표시 이름 확인 가능.",
    ),
    (
        "take_home",
        "dependencies",
        "Take-home files: install scripts and loaders in the submission.",
        "과제 제출 파일: 설치 스크립트와 로더 확인 가능.",
    ),
    (
        "payroll",
        "payroll",
        "Payment or payroll request: who would be paid, and by which rail.",
        "급여·수취 요청: 수취인과 지급 수단 확인 가능.",
    ),
    (
        "linkedin",
        "linkedin",
        "LinkedIn export the person saved: career dates against the résumé.",
        "본인이 저장한 LinkedIn 내보내기: 이력서와 경력 기간 대조 가능.",
    ),
    (
        "interview_notes",
        "interview_notes",
        "Interview notes: who was on camera, and whether answers changed across rounds.",
        "면접 메모: 화면에 나온 사람, 회차 사이 답변 변화 확인 가능.",
    ),
    (
        "login_records",
        "login_records",
        "Login and time-zone records the company already has: hours against the claimed residence.",
        "회사가 이미 가진 접속·시간대 기록: 주장 거주지와 근무 시간 대조 가능.",
    ),
)


def missing_sources_block(
    sections: dict[str, Any] | None,
    *,
    supplied_extra: set[str] | None = None,
) -> dict[str, Any]:
    """List sources that were not opened. A thin set is not a clearance."""
    opened = set(supplied_extra or ())
    for name, section in (sections or {}).items():
        if isinstance(section, dict) and section.get("status") == "ok":
            opened.add(str(name))
    items: list[dict[str, Any]] = []
    for source_id, section_name, reason_en, reason_ko in _CATALOG:
        supplied = section_name in opened or source_id in opened
        if supplied:
            continue
        items.append(
            {
                "id": source_id,
                "supplied": False,
                "reason_en": reason_en,
                "reason_ko": reason_ko,
            }
        )
    supplied_count = len(_CATALOG) - len(items)
    thin = supplied_count < 4
    return {
        "thin": thin,
        "supplied_count": supplied_count,
        "low_score_is_not_clearance": True,
        "prompt_en": (
            "Coverage is thin. A low score is not a clearance. Add the missing materials. "
            "More materials make stronger evidence."
            if thin
            else "Some materials are still missing. More materials make stronger evidence. A low score is not a clearance."
        ),
        "prompt_ko": (
            "자료가 얇음. 낮은 점수는 통과가 아님. 빠진 자료 추가 필요. 자료가 늘면 근거가 두터워짐."
            if thin
            else "아직 빠진 자료 있음. 자료가 늘면 근거가 두터워짐. 낮은 점수는 통과가 아님."
        ),
        "items": items,
    }
