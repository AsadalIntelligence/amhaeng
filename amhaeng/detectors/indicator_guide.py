"""Plain-language guide the host model uses before it names an indicator.

The host may generalize to wording that is not listed when the intent matches.
A counterexample is not a score. A quote still has to appear in the supplied text.
"""

from __future__ import annotations

from typing import Any

from amhaeng.detectors.briefing_labels import known_categories
from amhaeng.detectors.defector_possibility import GUIDE_EN, GUIDE_KO, NOTICE_EN, NOTICE_KO
from amhaeng.detectors.guide_copy_a import COPY_A
from amhaeng.detectors.guide_copy_b import COPY_B
from amhaeng.detectors.guide_copy_c import COPY_C
from amhaeng.detectors.report import CONTEXT_CATEGORIES

_COPY = {**COPY_A, **COPY_B, **COPY_C}

MAY_GENERALIZE_EN = (
    "You may generalize to wording that is not listed when the intent matches. "
    "A counterexample is not a score. Quote the supplied text exactly."
)
MAY_GENERALIZE_KO = (
    "목록에 없는 말도 의도가 같으면 같은 지표로 볼 수 있음. "
    "반대 예는 점수가 아님. 넣은 글에서 문장을 그대로 인용할 것."
)

_WEIGHTS: dict[str, int] = {
    "account_rental": 22,
    "ai_with_inconsistency": 8,
    "applicant_network_overlap": 16,
    "artificial_account_age": 18,
    "author_committer_date_mismatch": 14,
    "background_check_pressure": 12,
    "below_market_pay": 6,
    "career_age_experience": 16,
    "career_gap": 10,
    "career_overlapping_employment": 18,
    "channel_exposure": 26,
    "claim_language_contradiction": 28,
    "prc_script_contradiction": 28,
    "prc_encoding_contradiction": 16,
    "prc_payment_rail": 18,
    "prc_timezone_contradiction": 12,
    "prc_network_tell": 12,
    "prc_talent_elicitation": 16,
    "prc_hosted_infra": 14,
    "prc_front_company": 22,
    "iran_script_contradiction": 28,
    "ru_script_contradiction": 28,
    "commit_timezone": 12,
    "copied_repository": 16,
    "cross_profile_employment": 28,
    "cross_profile_name_mismatch": 26,
    "crypto_advance": 18,
    "crypto_salary": 22,
    "cyrillic_homoglyph": 20,
    "dead_drop_execution": 30,
    "dead_drop_url": 24,
    "designated_front_name": 32,
    "device_redirect": 16,
    "dissolved_employer": 18,
    "document_integrity": 24,
    "document_integrity.hidden_instruction": 28,
    "document_author_mismatch": 18,
    "domain_younger_than_tenure": 16,
    "education_work_impossible": 18,
    "employer_registered_after_start": 18,
    "employment_contradiction": 16,
    "encoded_blob": 14,
    "equipment_avoidance": 6,
    "face_swap_instruction": 22,
    "facilitator_stand_in": 14,
    "gift_card_salary": 16,
    "header_timezone": 14,
    "hours_outside_declaration": 16,
    "identical_job_blurb": 10,
    "identity_inconsistency": 18,
    "install_hook": 30,
    "intermediary_billing": 16,
    "interview_camera_evasion": 12,
    "interview_evasion": 12,
    "known_family_artifact": 30,
    "laptop_farm_shipping": 20,
    "linkedin_career_overlap": 16,
    "mail_received_chain": 8,
    "major_coin_salary": 22,
    "managed_stack_refusal": 16,
    "message_timezone": 16,
    "network_obscurity_hint": 12,
    "no_web_presence_during_tenure": 14,
    "obfuscated_loader": 24,
    "off_platform_move": 10,
    "originating_ip_header": 12,
    "passport_control_claim": 18,
    "payee_change": 16,
    "payee_identity_mismatch": 26,
    "proxy_verification": 14,
    "daily_gap_pattern": 6,
    "romanized_slang_cluster": 12,
    "written_spoken_gap": 10,
    "suspicious_payload": 16,
    "payment_rail_request": 18,
    "payment_rail_switch": 14,
    "paypal_salary": 22,
    "privacy_coin_salary": 24,
    "proxy_interview": 16,
    "reference_reluctance": 10,
    "regional_inconsistency": 12,
    "rehearsed_address": 10,
    "remote_access_tool": 12,
    "remote_only_insistence": 18,
    "session_change_with_inconsistency": 8,
    "shared_employer_in_bundle": 14,
    "shell_contracting_party": 18,
    "skills_repo_mismatch": 12,
    "sockpuppet_ring": 16,
    "split_wallet_payments": 16,
    "template_cliche": 4,
    "third_party_paycheck": 14,
    "timezone_profile": 12,
    "title_inflation": 12,
    "typosquat_illustrative": 14,
    "unverifiable_employer": 10,
    "virtual_office_address": 12,
    "voice_changer": 10,
    "voip_number": 10,
    "undisclosed_handoff": 12,
    "yuan_rate_contradiction": 8,
    "interview_voice_mismatch": 16,
    "multiple_git_authors": 18,
    "session_recall_gap": 14,
    "shared_account_use": 16,
}


def scoring_indicator_ids() -> set[str]:
    """Categories that can add points. Watch-only context is excluded."""
    return set(known_categories()) - set(CONTEXT_CATEGORIES)


def indicator_weight(indicator_id: str) -> int:
    return int(_WEIGHTS[indicator_id])


def guide_document() -> dict[str, Any]:
    """Full guide. Each scoring indicator has Korean and English fields."""
    missing = sorted(scoring_indicator_ids() - set(_WEIGHTS))
    if missing:
        raise KeyError("missing weights: " + ", ".join(missing))
    entries = {key: _entry(key) for key in sorted(_WEIGHTS)}
    return {
        "may_generalize": True,
        "instruction_en": MAY_GENERALIZE_EN,
        "instruction_ko": MAY_GENERALIZE_KO,
        "defector_possibility": _defector_note(),
        "anchor_guidance": _anchor_guidance(),
        "indicators": entries,
    }


def guide_view(*, category: str = "", language: str = "") -> dict[str, Any]:
    """Filter by one indicator id and/or one language. Empty means all."""
    document = guide_document()
    selected = document["indicators"]
    if category.strip():
        key = category.strip()
        if key not in selected:
            return {
                "status": "error",
                "detail": "unknown_indicator",
                "indicator_id": key,
                "may_generalize": True,
            }
        selected = {key: selected[key]}
    lang = language.strip().casefold()
    if lang in {"ko", "en"}:
        selected = {key: _one_language(row, lang) for key, row in selected.items()}
    return {
        "status": "ok",
        "may_generalize": True,
        "instruction_en": document["instruction_en"],
        "instruction_ko": document["instruction_ko"],
        "defector_possibility": document["defector_possibility"],
        "anchor_guidance": document["anchor_guidance"],
        "language": lang or "both",
        "indicators": selected,
    }


def _anchor_guidance() -> dict[str, Any]:
    """Anchors for the host. Pairs are short on purpose. Quote the supplied text."""
    from amhaeng.detectors.rules_loader import load_engine_rules

    korean = load_engine_rules("korean_markers.json")
    meta = korean.get("meta") or {}
    pairs: dict[str, list[dict[str, str]]] = {}
    for key in (
        "initial_rieul_nieun",
        "yeo_eo",
        "sai_sieot_omission",
        "spacing",
        "loanwords",
        "vocabulary",
        "it_vocabulary",
    ):
        rows = []
        for row in korean.get(key) or []:
            if not isinstance(row, dict):
                continue
            rows.append(
                {
                    "term": str(row.get("term") or ""),
                    "south": str(row.get("south") or ""),
                    "note": str(row.get("note") or ""),
                    "watch_only": bool(row.get("watch_only")),
                }
            )
        pairs[key] = rows
    return {
        "may_generalize": True,
        "must_quote": True,
        "more_material_en": str(meta.get("more_material") or ""),
        "where_to_look_en": str(meta.get("where_to_look_en") or ""),
        "where_to_look_ko": str(meta.get("where_to_look_ko") or ""),
        "term_lookup": meta.get("term_lookup") or {},
        "korean_pairs": pairs,
        "address_note": str((korean.get("address_forms") or {}).get("note") or ""),
        "typography_note": str((korean.get("typography") or {}).get("note") or ""),
        "counterexamples": list(korean.get("counterexamples") or []),
        "sources": list(korean.get("sources") or []),
        "china_note": (
            "China (PRC) traces score only against an explicit claim. "
            "Simplified characters and mainland words score against a Taiwan or Hong Kong claim. "
            "A payment app, a clock, a blocked-network remark, a talent pitch, PRC hosting, "
            "or a Liaoning border-city contractor scores against a residence that contradicts it. "
            "The same caps apply. Quote the supplied text."
        ),
        "script_note": (
            "Iran-only letters, Iran digits, a Solar Hijri year, and UTC+3:30 score only against "
            "an explicit origin outside Iran. Russian-only letters, Windows-1251 or KOI8-R, and a "
            "wrong-keyboard string such as ghbdtn score only against a Ukraine claim or another "
            "explicit non-Russian origin. The script alone scores 0."
        ),
    }


def _defector_note() -> dict[str, Any]:
    return {
        "scored": False,
        "weight": 0,
        "must_state": True,
        "raises_suspicion": False,
        "instruction_en": GUIDE_EN,
        "instruction_ko": GUIDE_KO,
        "notice_en": NOTICE_EN,
        "notice_ko": NOTICE_KO,
    }


def _one_language(row: dict[str, Any], language: str) -> dict[str, Any]:
    if language == "ko":
        return {
            "intent": row["intent_ko"],
            "examples": row["examples_ko"],
            "counterexamples": row["counterexamples_ko"],
            "what_would_clear": row["what_would_clear_ko"],
            "may_generalize": True,
        }
    return {
        "intent": row["intent_en"],
        "examples": row["examples_en"],
        "counterexamples": row["counterexamples_en"],
        "what_would_clear": row["what_would_clear_en"],
        "may_generalize": True,
    }


def _entry(indicator_id: str) -> dict[str, Any]:
    intent_en, intent_ko, examples_en, examples_ko, counters_en, counters_ko, clear_en, clear_ko = _COPY[indicator_id]
    return {
        "indicator_id": indicator_id,
        "intent_en": intent_en,
        "intent_ko": intent_ko,
        "examples_en": examples_en,
        "examples_ko": examples_ko,
        "counterexamples_en": counters_en,
        "counterexamples_ko": counters_ko,
        "what_would_clear_en": clear_en,
        "what_would_clear_ko": clear_ko,
        "may_generalize": True,
    }
