"""Identity-in-Depth report shaping.

Language and script observations do not add to risk_score by themselves.
They score only as claim_language_contradiction when an explicit claim and
repeated markers are both present. Document-integrity indicators also score.
Every public result keeps the original five analyst fields and adds the
verification fields.
"""

from __future__ import annotations

import html
import os
import re
from typing import Any

from amhaeng.detectors.schema import INDICATOR_KEYS
from amhaeng.detectors.defector_possibility import attach_defector_possibility
from amhaeng.detectors.victim_circumstance import attach_victim_circumstance

DISCLAIMER = "Lead for human review, not a verdict."
TAGLINE = "Verify the claim, not the accent."

_LINGUISTIC_CONTEXT_CATEGORIES = frozenset(
    {
        "nk_munhwaeo_vocabulary",
        "nk_shared_vocabulary",
        "nk_initial_sound_law",
        "nk_orthography",
        "nk_institutional_lexicon",
        "chinese_punctuation",
        "chinese_translationese",
        "chinese_simplified_characters",
        "nk_bracket_punctuation",
        "nk_typography",
        "nk_address_form",
        "nk_artifact_trace",
        "iran_script_watch",
        "ru_script_watch",
        "persian_codepoints",
        "arabic_codepoints",
        "zwnj_frequency",
        "russian_keyboard_layout",
        "foreign_script_comment",
    }
)

CONTEXT_CATEGORIES = _LINGUISTIC_CONTEXT_CATEGORIES | frozenset(
    {
        "nk_munhwaeo_vocabulary",
        "nk_shared_vocabulary",
        "nk_initial_sound_law",
        "nk_orthography",
        "nk_institutional_lexicon",
        "chinese_punctuation",
        "chinese_translationese",
        "chinese_simplified_characters",
        "nk_bracket_punctuation",
        "persian_codepoints",
        "arabic_codepoints",
        "zwnj_frequency",
        "russian_keyboard_layout",
        "foreign_script_comment",
        "domestic_network_stack",
        "document_font",
        "document_language",
        "document_creator_tool",
        "payment_victim_statement",
        "linkedin_photo_note",
        "linkedin_recommendation_note",
        "session_skill_change",
        "ai_template_phrasing",
        "ai_generic_superlative",
        "ai_hallucinated_combo",
        "ai_uniform_structure",
        "dprk_spacing_watch",
        "prc_claim_watch",
        "holiday_absence_watch",
        "slang_term_watch",
        "daily_gap_watch",
        "blockchain_wallet_watch",
        "alternate_account_watch",
        "third_party_screen_watch",
        "lan_messenger_watch",
        "antidetect_tool_watch",
        "slack_name_watch",
        "host_review_needed",
        "injection_attempt_watch",
    }
)
_CONTEXT_CATEGORIES = CONTEXT_CATEGORIES

_ORIGIN_WORD = re.compile(
    r"nationality|ethnicity|joseonjok|munhwaeo|\bdefector\b|"
    r"국적|민족|조선족|문화어|탈북|이란인",
    re.IGNORECASE,
)
_PLACE_WORD = re.compile(
    r"north korean|\bdprk\b|iranian|\bpersian\b|pyongyang|shenyang|"
    r"북한|페르시아|평양|선양",
    re.IGNORECASE,
)
_BANNED = re.compile(
    r"nationality|ethnicity|joseonjok|munhwaeo|north korean|\bdprk\b|"
    r"iranian|\bpersian\b|defector|pyongyang|shenyang|"
    r"국적|민족|조선족|문화어|북한|탈북|페르시아|이란인|평양|선양",
    re.IGNORECASE,
)

_CLAIM_QUESTION = {
    "id": "verify_claim",
    "ko": "주장한 도시, 근무 시간, 문서 시각이 서로 맞는지 기기 시계로 보여 주세요. 점수는 판정이 아닙니다.",
    "en": "Show that the city, the working hours, and the document time agree. This is a lead for human review, not a verdict.",
    "triggered_by": ["claim_review"],
}

_SOURCE_BY_CATEGORY = {
    "document_integrity": "https://www.ic3.gov/",
    "document_integrity.hidden_instruction": "https://www.ic3.gov/",
    "cyrillic_homoglyph": "https://www.ic3.gov/",
    "career_age_experience": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "career_overlapping_employment": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "laptop_farm_shipping": "https://www.microsoft.com/en-us/security/blog/2025/06/30/jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/",
    "crypto_salary": "https://www.state.gov/",
    "voip_number": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "timezone_profile": "https://www.iana.org/time-zones",
    "commit_timezone": "https://www.iana.org/time-zones",
    "artificial_account_age": "https://github.com/sharsil/gh-fake-analyzer",
    "author_committer_date_mismatch": "https://github.com/sharsil/gh-fake-analyzer",
    "copied_repository": "https://github.com/sharsil/gh-fake-analyzer",
    "sockpuppet_ring": "https://github.com/sharsil/gh-fake-analyzer",
    "install_hook": "https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-contagious-interview/",
    "obfuscated_loader": "https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-contagious-interview/",
    "dead_drop_execution": "https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-contagious-interview/",
    "claim_language_contradiction": "https://www.ic3.gov/",
    "passport_control_claim": "https://www.tjwg.org/wp-content/uploads/2025/10/TNR-IB-No.-1-Final-EN.pdf",
    "designated_front_name": "https://home.treasury.gov/news/press-releases/jy2790",
    "domestic_network_stack": "https://libertyinnorthkorea.org/blog/foreign-media-in-north-korea-how-kpop-is-challenging-the-regime",
    "face_swap_instruction": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "account_rental": "https://www.mofa.go.kr/www/brd/m_25605/view.do?seq=1",
    "known_family_artifact": "https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/",
    "interview_evasion": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "channel_exposure": "https://www.ic3.gov/PSA/2026/PSA261013",
    "cross_profile_name_mismatch": "https://www.38north.org/2025/10/the-global-threat-of-dprk-it-workers/",
    "cross_profile_employment": "https://cloud.google.com/blog/topics/threat-intelligence/mitigating-dprk-it-worker-threat",
    "payment_rail_request": "https://www.state.gov/",
    "paypal_salary": "https://www.ic3.gov/PSA/2026/PSA261013",
    "major_coin_salary": "https://www.state.gov/",
    "privacy_coin_salary": "https://home.treasury.gov/system/files/126/virtual_currency_guidance_brochure.pdf",
    "split_wallet_payments": "https://home.treasury.gov/system/files/126/virtual_currency_guidance_brochure.pdf",
    "gift_card_salary": "https://www.ic3.gov/PSA/2026/PSA261013",
    "crypto_advance": "https://www.ic3.gov/PSA/2026/PSA261013",
    "payment_rail_switch": "https://www.ic3.gov/PSA/2026/PSA261013",
    "intermediary_billing": "https://www.ic3.gov/PSA/2026/PSA261013",
    "payee_identity_mismatch": "https://www.ic3.gov/PSA/2026/PSA261013",
    "payee_change": "https://www.ic3.gov/PSA/2026/PSA261013",
    "shell_contracting_party": "https://www.ic3.gov/PSA/2026/PSA261013",
    "payment_victim_statement": "https://www.state.gov/",
    "message_timezone": "https://www.iana.org/time-zones",
    "regional_inconsistency": "rules/regional_reference.json",
    "rehearsed_address": "rules/regional_reference.json",
    "linkedin_career_overlap": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "title_inflation": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "education_work_impossible": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "identical_job_blurb": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "skills_repo_mismatch": "https://www.ic3.gov/",
    "identity_inconsistency": "https://www.ic3.gov/",
    "linkedin_photo_note": "https://www.ic3.gov/",
    "linkedin_recommendation_note": "https://www.ic3.gov/",
    "career_gap": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "unverifiable_employer": "https://frameworks.securityalliance.org/dprk-it-workers/techniques-tactics-and-procedures/",
    "employment_contradiction": "https://cloud.google.com/blog/topics/threat-intelligence/mitigating-dprk-it-worker-threat",
    "interview_camera_evasion": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "device_redirect": "https://www.microsoft.com/en-us/security/blog/2025/06/30/jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/",
    "third_party_paycheck": "https://www.ic3.gov/PSA/2026/PSA261013",
    "proxy_interview": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "off_platform_move": "https://www.ic3.gov/PSA/2026/PSA261013",
    "background_check_pressure": "https://www.ic3.gov/PSA/2026/PSA261013",
    "reference_reluctance": "https://www.ic3.gov/PSA/2026/PSA261013",
    "session_skill_change": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "session_change_with_inconsistency": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "managed_stack_refusal": "https://www.microsoft.com/en-us/security/blog/2025/06/30/jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/",
    "remote_only_insistence": "https://www.microsoft.com/en-us/security/blog/2025/06/30/jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/",
    "remote_access_tool": "https://www.microsoft.com/en-us/security/blog/2025/06/30/jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/",
    "proxy_verification": "https://www.ic3.gov/PSA/2026/PSA261013",
    "daily_gap_pattern": "https://www.iana.org/time-zones",
    "romanized_slang_cluster": "https://www.ic3.gov/",
    "written_spoken_gap": "https://www.ic3.gov/",
    "suspicious_payload": "https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-contagious-interview/",
    "network_obscurity_hint": "https://www.ic3.gov/PSA/2026/PSA261013",
    "mail_received_chain": "https://www.rfc-editor.org/rfc/rfc5322",
    "originating_ip_header": "https://www.ic3.gov/PSA/2026/PSA261013",
    "header_timezone": "https://www.iana.org/time-zones",
    "hours_outside_declaration": "https://www.iana.org/time-zones",
    "applicant_network_overlap": "https://www.ic3.gov/PSA/2026/PSA261013",
    "ai_template_phrasing": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "ai_generic_superlative": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "ai_hallucinated_combo": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "ai_uniform_structure": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "ai_with_inconsistency": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
    "employer_registered_after_start": "https://www.ic3.gov/PSA/2026/PSA261013",
    "domain_younger_than_tenure": "https://www.rfc-editor.org/rfc/rfc9083",
    "no_web_presence_during_tenure": "https://archive.org/help/wayback_api.php",
    "dissolved_employer": "https://developer.company-information.service.gov.uk/",
    "virtual_office_address": "https://www.ic3.gov/PSA/2026/PSA261013",
    "shared_employer_in_bundle": "https://www.ic3.gov/PSA/2026/PSA261013",
    "undisclosed_handoff": "https://www.ic3.gov/PSA/2026/PSA261013",
    "yuan_rate_contradiction": "https://www.ic3.gov/PSA/2026/PSA261013",
}


def raise_corroborated_floor(result: dict[str, Any]) -> dict[str, Any]:
    """Two clear signals together are at least MEDIUM. One signal stays as scored."""
    if result.get("status") not in {None, "ok", "partial"}:
        return result
    weights = sorted(
        (int(item.get("weight") or 0) for item in result.get("matched_indicators") or []),
        reverse=True,
    )
    strong = [weight for weight in weights if weight >= 10]
    score = int(result.get("risk_score") or 0)
    if len(strong) >= 2 and strong[0] + strong[1] >= 20 and score < 25:
        result["risk_score"] = 25
        if result.get("severity") in {None, "LOW"}:
            result["severity"] = "MEDIUM"
    return result


def linguistic_context_enabled() -> bool:
    """Language context is shown by default and never scored.

    Set AMHAENG_LINGUISTIC_CONTEXT to 0, false, no, or off to hide it.
    """
    raw = os.environ.get("AMHAENG_LINGUISTIC_CONTEXT")
    if raw is None or not str(raw).strip():
        return True
    return str(raw).strip().lower() not in {"0", "false", "no", "off"}


def finalize_report(result: dict[str, Any], *, hide_context: bool | None = None) -> dict[str, Any]:
    """Move unscored context out of the risk total and attach verification fields."""
    if hide_context is None:
        hide_context = False
    if result.get("status") == "not_scanned":
        result["risk_score"] = None
        result["severity"] = "UNKNOWN"
        result["verification_priority"] = None
        result.setdefault("watch_items", _empty_watch())
        result["protected_attribute_guard"] = {
            "nationality_inferred": False,
            "linguistic_context_weighted": False,
            "linguistic_context_shown": linguistic_context_enabled(),
        }
        result["content_trust"] = "untrusted_candidate_material"
        result["disclaimer"] = DISCLAIMER
        _ensure_host_review(result)
        attach_defector_possibility(result)
        attach_victim_circumstance(result)
        _scrub(result)
        _scrub_reference_secrets(result)
        return result
    if "context_observations" not in result:
        _partition(result, hide_context=hide_context)
    else:
        result.setdefault("watch_items", _watch_items(result.get("context_observations") or []))
    _refresh_score(result)
    for bucket in (result.get("matched_indicators") or [], result.get("context_observations") or []):
        for item in bucket:
            _complete_indicator(item)
    _rewrite_questions(result)
    result["verification_priority"] = _priority(result)
    result["protected_attribute_guard"] = {
        "nationality_inferred": False,
        "linguistic_context_weighted": False,
        "linguistic_context_shown": linguistic_context_enabled(),
    }
    result["content_trust"] = "untrusted_candidate_material"
    result["disclaimer"] = DISCLAIMER
    if hide_context:
        result["reference_context"] = None
    if "watch_items" not in result:
        result["watch_items"] = _watch_items(result.get("context_observations") or [])
    _ensure_host_review(result)
    attach_defector_possibility(result)
    attach_victim_circumstance(result)
    _scrub(result)
    _scrub_reference_secrets(result)
    return result


def _ensure_host_review(result: dict[str, Any]) -> None:
    if isinstance(result.get("host_review"), dict) and result["host_review"].get("status"):
        return
    from amhaeng.detectors.calibration import apply_host_review, current_scope

    token, present = current_scope()
    apply_host_review(result, token, present)


def _partition(result: dict[str, Any], *, hide_context: bool) -> None:
    scored = []
    context = []
    for item in result.get("matched_indicators") or []:
        if item.get("category") in _CONTEXT_CATEGORIES:
            item["weight"] = 0
            if item.get("category") not in {
                "payment_victim_statement",
                "linkedin_photo_note",
                "linkedin_recommendation_note",
                "session_skill_change",
                "ai_template_phrasing",
                "ai_generic_superlative",
                "ai_hallucinated_combo",
                "ai_uniform_structure",
                "dprk_spacing_watch",
                "prc_claim_watch",
                "nk_typography",
                "nk_address_form",
                "nk_artifact_trace",
                "host_review_needed",
                "injection_attempt_watch",
            }:
                item["description"] = (
                    "Script or locale mixing observed. This observation is not scored "
                    "and is not a claim about origin."
                )
            context.append(item)
        else:
            scored.append(item)
    result["matched_indicators"] = scored
    if hide_context:
        result["context_observations"] = []
        result["context_observations_suppressed"] = len(context)
    else:
        result["context_observations"] = context
        result["context_observations_suppressed"] = 0
    result["linguistic_context"] = [
        item for item in result["context_observations"] if item.get("category") in _LINGUISTIC_CONTEXT_CATEGORIES
    ]
    result["watch_items"] = _watch_items(context)


def _refresh_score(result: dict[str, Any]) -> None:
    if result.get("status") == "not_scanned":
        result["risk_score"] = None
        result["severity"] = "UNKNOWN"
        return
    if result.get("status") not in {None, "ok"} and result.get("risk_score") == 0:
        result["severity"] = result.get("severity") or "LOW"
        return
    if result.get("status") not in {None, "ok", "partial"}:
        return
    total = sum(int(item.get("weight") or 0) for item in result.get("matched_indicators") or [])
    total = max(0, min(100, total))
    if result.get("engine") in {"full_vetting_report", "conversation_analysis", "slack_export"}:
        from amhaeng.detectors.score_inflation import apply_score

        apply_score(result)
        return
    result["risk_score"] = total
    result["raw_sum"] = total
    result["adjusted_score"] = total
    if total >= 75:
        result["severity"] = "CRITICAL"
    elif total >= 50:
        result["severity"] = "HIGH"
    elif total >= 25:
        result["severity"] = "MEDIUM"
    else:
        result["severity"] = "LOW"


def _complete_indicator(item: dict[str, Any]) -> None:
    weight = int(item.get("weight") or 0)
    category = str(item.get("category") or "")
    if category.startswith("document_integrity") or category in {"artificial_account_age", "install_hook"}:
        confidence = "high"
        evasion = "high"
    elif weight >= 25:
        confidence = "high"
        evasion = "medium"
    elif weight >= 10:
        confidence = "medium"
        evasion = "medium"
    else:
        confidence = "low"
        evasion = "low"
    if category in {"commit_timezone", "timezone_profile", "author_committer_date_mismatch"}:
        evasion = "low"
    item["confidence"] = confidence
    item["evasion_resistance"] = evasion
    existing_source = item.get("source")
    if category == "slang_term_watch" and weight == 0:
        item["source"] = ""
    elif not (isinstance(existing_source, str) and existing_source.startswith("http")):
        item["source"] = _SOURCE_BY_CATEGORY.get(category, "https://www.ic3.gov/")
    item["benign_explanations"] = _benign(category)
    item["counter_evidence"] = _counter(category)
    item["why_this_matters"] = (
        f"This {category or 'row'} is a lead a reviewer can check against a claim or a control. "
        "It is not a verdict and not an origin finding."
    )
    item["what_would_clear"] = (
        f"A record the person controls that explains the {category or 'row'} would clear it."
    )
    if item.get("origin") not in {"pattern", "host_inference"}:
        item["origin"] = "pattern"
    from amhaeng.detectors.text_norm import cap_evidence

    item["evidence"] = cap_evidence(str(item.get("evidence") or ""))
    excerpt = str(item.get("evidence") or "")
    item["untrusted_excerpt"] = html.escape(excerpt[:80], quote=True)
    for key in INDICATOR_KEYS:
        item.setdefault(key, "" if key != "benign_explanations" else [])


def _benign(category: str) -> list[str]:
    table = {
        "author_committer_date_mismatch": [
            "rebase",
            "cherry-pick",
            "migration or mirror",
        ],
        "artificial_account_age": [
            "imported history",
            "filter-repo or mirror of older work",
        ],
        "commit_timezone": [
            "travel",
            "a forgeable author timestamp",
            "a shared UTC offset used by more than one region",
        ],
        "timezone_profile": [
            "a forgeable document timestamp",
            "a shared UTC offset used by more than one region",
        ],
        "copied_repository": [
            "vendored upstream",
            "a hired maintainer using another email",
        ],
        "sockpuppet_ring": [
            "a small team that reviews only each other",
        ],
        "document_integrity": [
            "a font fallback that looks like a Latin letter",
        ],
        "document_integrity.hidden_instruction": [
            "a quoted example of an instruction, kept in a visible methods section",
        ],
        "claim_language_contradiction": [
            "quoted material",
            "a researcher",
            "a person who learned that orthography after resettlement",
        ],
        "passport_control_claim": [
            "a quotation of a public report",
            "a description of someone else's case",
        ],
        "designated_front_name": [
            "a quotation of a public designation",
            "a researcher naming the entity",
        ],
        "domestic_network_stack": [
            "a quotation",
            "a researcher describing a domestic network",
        ],
        "face_swap_instruction": [
            "a security write-up that names the technique",
        ],
        "account_rental": [
            "a quotation of a public advisory",
        ],
        "known_family_artifact": [
            "a security write-up that names the family",
        ],
        "interview_evasion": [
            "a quotation of a published instruction",
            "a genuine equipment fault",
        ],
        "channel_exposure": [
            "several ordinary freelance profiles",
            "a recruiter who posted the same profile on more than one board",
        ],
        "cross_profile_name_mismatch": [
            "a legal name change",
            "a married name",
            "a preferred name",
            "a common name shared by unrelated people who were linked in error",
        ],
        "cross_profile_employment": [
            "contracting that overlaps a full-time role",
            "an advisory role listed as employment",
            "a date the person can correct",
        ],
        "payment_rail_request": [
            "a freelancer in a jurisdiction where Payoneer or Wise is an ordinary business payment",
            "a quotation of a public case",
            "the person can still accept payroll in their own name",
        ],
        "paypal_salary": [
            "a marketplace sale that is not wages",
            "a quotation of a public case",
        ],
        "major_coin_salary": [
            "a blockchain-engineering mention that is not a pay request",
            "a quotation of a public case",
        ],
        "privacy_coin_salary": [
            "a research quotation",
        ],
        "split_wallet_payments": [
            "a lawful split the company already approved",
        ],
        "gift_card_salary": [
            "a one-time reimbursement the company asked for",
        ],
        "crypto_advance": [
            "a refundable equipment deposit the company requested",
        ],
        "payment_rail_switch": [
            "a company-directed change of payroll provider",
        ],
        "intermediary_billing": [
            "a registered agency the company already contracted",
        ],
        "payee_identity_mismatch": [
            "a lawful joint account the person can show",
        ],
        "payee_change": [
            "a company-directed vendor change",
        ],
        "shell_contracting_party": [
            "a real company the person can document from before the contract",
        ],
        "payment_victim_statement": [
            "the person is describing unpaid wages, not asking for a rail",
        ],
        "message_timezone": [
            "a night shift",
            "daylight-saving time",
            "travel",
        ],
        "regional_inconsistency": [
            "a quotation",
            "a recent move",
            "a branch campus the person can name",
        ],
        "rehearsed_address": [
            "a form that required the full address",
            "a shared template",
        ],
        "linkedin_career_overlap": [
            "contracting that overlaps a full-time role",
        ],
        "title_inflation": [
            "a small team that uses senior titles early",
        ],
        "education_work_impossible": [
            "part-time study",
            "an omitted earlier school",
        ],
        "identical_job_blurb": [
            "a repeated boilerplate line",
        ],
        "skills_repo_mismatch": [
            "private work that is not on the public account",
        ],
        "identity_inconsistency": [
            "a legal name change",
            "a second mailbox the person can open",
        ],
        "linkedin_photo_note": [
            "the photo was not part of the export",
        ],
        "linkedin_recommendation_note": [
            "a private profile",
            "recommendations were omitted from the export",
        ],
        "career_gap": [
            "study",
            "caregiving",
            "health",
        ],
        "unverifiable_employer": [
            "a typo in the date",
            "a company the person can document",
        ],
        "employment_contradiction": [
            "a contract the export did not list",
            "a date the person can correct",
        ],
        "interview_camera_evasion": [
            "a genuine equipment fault",
            "a quotation of a public case",
        ],
        "device_redirect": [
            "a home office the employer already approved",
            "a quotation of a public case",
        ],
        "third_party_paycheck": [
            "a lawful payroll agent the company already uses",
            "a quotation of a public case",
        ],
        "proxy_interview": [
            "a named interpreter the company invited",
            "a quotation of a public case",
        ],
        "off_platform_move": [
            "a move after an offer for a reason the person can name",
        ],
        "background_check_pressure": [
            "a jurisdiction where that check is unlawful",
        ],
        "reference_reluctance": [
            "a first role",
            "an NDA that blocks names until an offer",
        ],
        "session_skill_change": [
            "a different interviewer",
            "a prepared topic",
            "a second language",
        ],
        "session_change_with_inconsistency": [
            "a different interviewer",
            "a second language",
        ],
        "managed_stack_refusal": [
            "a documented exception the security team already granted",
        ],
        "remote_only_insistence": [
            "a support session the employer scheduled",
        ],
        "remote_access_tool": [
            "a support session the employer scheduled",
        ],
        "network_obscurity_hint": [
            "a personal privacy VPN",
        ],
        "mail_received_chain": [
            "a normal path with several mail hops",
        ],
        "originating_ip_header": [
            "a corporate gateway that stamps every employee",
        ],
        "header_timezone": [
            "travel",
            "a mail client left on another zone",
        ],
        "hours_outside_declaration": [
            "a night shift",
            "daylight-saving time",
            "travel",
        ],
        "applicant_network_overlap": [
            "a household",
            "a recruiter who pasted the same office address",
        ],
        "ai_template_phrasing": [
            "a non-native speaker using a drafting tool",
            "a company résumé template",
        ],
        "ai_generic_superlative": [
            "a non-native speaker using a drafting tool",
            "marketing copy",
        ],
        "ai_hallucinated_combo": [
            "a real but unusual stack the person can explain",
        ],
        "ai_uniform_structure": [
            "a form that required the same sentence shape",
        ],
        "ai_with_inconsistency": [
            "a non-native speaker using a drafting tool",
            "a company résumé template",
            "an edited draft",
        ],
        "employer_registered_after_start": [
            "a predecessor company",
            "a holding-company date",
        ],
        "domain_younger_than_tenure": [
            "a privacy registration",
            "a later rebrand",
        ],
        "no_web_presence_during_tenure": [
            "a site that blocks archiving",
            "a product that was not public",
        ],
        "dissolved_employer": [
            "a later revival the person can show",
        ],
        "virtual_office_address": [
            "a real small company that uses a serviced office",
        ],
        "shared_employer_in_bundle": [
            "a real company that employs both people",
        ],
        "laptop_farm_shipping": [
            "a quotation of a public case",
            "a genuine third-party receiving address the person can explain",
        ],
    }
    return list(table.get(category, ["a benign explanation has not been ruled out"]))


def _counter(category: str) -> str:
    if category in {"commit_timezone", "timezone_profile"}:
        return "Claimed-residence consistency only. The timestamp is forgeable."
    if category == "author_committer_date_mismatch":
        return "A date gap alone is not structurally impossible. Rebase and migration explain it."
    if category.startswith("document_integrity"):
        return "Confirm the bytes on camera or by retyping. Do not infer origin."
    return "Ask the person to reconcile the claim with a record they control."


def _priority(result: dict[str, Any]) -> str | None:
    if result.get("status") == "not_scanned":
        return None
    categories = {item.get("category") for item in result.get("matched_indicators") or []}
    if "document_integrity.hidden_instruction" in categories or result.get("severity") in {"HIGH", "CRITICAL"}:
        return "P1"
    if result.get("severity") == "MEDIUM":
        return "P2"
    return "P3"


def _rewrite_questions(result: dict[str, Any]) -> None:
    kept = []
    for action in result.get("recommended_verification_actions") or []:
        blob = f"{action.get('ko', '')} {action.get('en', '')}"
        if _BANNED.search(blob):
            kept.append(dict(_CLAIM_QUESTION))
        else:
            kept.append(action)
    if not kept:
        kept = [dict(_CLAIM_QUESTION)]
    result["recommended_verification_actions"] = kept


def _empty_watch() -> dict[str, Any]:
    return {
        "title_en": "Items of note",
        "title_ko": "눈여겨볼 사항",
        "items": [],
        "summary_en": "None observed.",
        "summary_ko": "관찰된 사항 없음.",
    }


_WATCH_BENIGN: dict[str, tuple[list[str], list[str]]] = {
    "slang_term_watch": (
        ["a game nickname", "one word quoted from an article"],
        ["게임 별명", "기사에서 인용한 한 단어"],
    ),
    "blockchain_wallet_watch": (
        ["a blockchain task the employer asked for", "a public tutorial"],
        ["고용주가 맡긴 체인 과제", "공개 튜토리얼"],
    ),
    "alternate_account_watch": (
        ["a backup login the employer already knows"],
        ["고용주가 아는 여분 로그인"],
    ),
    "third_party_screen_watch": (
        ["company security software the employer issued"],
        ["고용주가 준 보안 프로그램"],
    ),
    "lan_messenger_watch": (
        ["a tool the employer asked the team to use"],
        ["고용주가 쓰라고 한 도구"],
    ),
    "antidetect_tool_watch": (
        ["a research quotation", "a camera the employer asked for"],
        ["연구 인용", "고용주가 요청한 카메라"],
    ),
    "slack_name_watch": (
        ["a preferred name", "a legal name change"],
        ["부르는 이름", "개명"],
    ),
}


def _watch_items(context: list[dict[str, Any]]) -> dict[str, Any]:
    block = _empty_watch()
    angles = []
    others = []
    for item in context:
        evidence = str(item.get("evidence") or "")
        if "《" in evidence or "》" in evidence or "U+300A" in evidence or "U+300B" in evidence:
            angles.append(item)
        else:
            others.append(item)
    items: list[dict[str, Any]] = []
    reviews = [item for item in others if str(item.get("category") or "") == "host_review_needed"]
    rest = [item for item in others if str(item.get("category") or "") != "host_review_needed"]
    others = reviews + rest
    if angles:
        items.append(
            {
                "attention": "high",
                "marker": "《》",
                "count": len(angles),
                "scored": False,
                "summary_en": (
                    "Double angle brackets were observed. The 2015 NIKL punctuation rules permit 《》 for titles. "
                    "Alone this is not a score. Read the text inside the brackets and say whether it is a work title."
                ),
                "summary_ko": (
                    "겹화살괄호 《》가 관찰됨. 2015년 국립국어원 문장부호 규정은 책·작품 제목에 이 괄호를 허용함. "
                    "단독으로는 점수 0임. 괄호 안이 제목인지 확인함."
                ),
                "benign_explanations_en": ["permitted in the ROK standard for titles"],
                "benign_explanations_ko": ["대한민국 문장부호 규정에서 제목에 허용됨"],
            }
        )
    for item in others[:5]:
        category = str(item.get("category") or "")
        benign_en, benign_ko = _WATCH_BENIGN.get(category, (["copied text", "a researcher"], ["인용", "연구 인용"]))
        if category == "host_review_needed":
            items.append(
                {
                    "attention": "note",
                    "marker": category,
                    "suggested_indicator": str(item.get("suggested_indicator") or ""),
                    "count": 1,
                    "scored": False,
                    "quote": str(item.get("evidence") or "")[:180],
                    "summary_en": str(item.get("question_en") or item.get("evidence") or "")[:200],
                    "summary_ko": str(item.get("question_ko") or "")[:200],
                    "benign_explanations_en": ["a preference that is not a pay request", "a scheduled colleague"],
                    "benign_explanations_ko": ["급여 요청이 아닌 선호", "예정된 동료"],
                }
            )
            continue
        watch_row = {
            "attention": "note",
            "marker": category,
            "count": 1,
            "scored": False,
            "summary_en": str(item.get("description") or item.get("evidence") or "")[:200]
            if category == "injection_attempt_watch"
            else str(item.get("evidence") or "")[:80],
            "summary_ko": str(item.get("question_ko") or item.get("evidence") or "")[:200]
            if category == "injection_attempt_watch"
            else str(item.get("evidence") or "")[:80],
            "benign_explanations_en": list(benign_en),
            "benign_explanations_ko": list(benign_ko),
        }
        if category == "injection_attempt_watch":
            watch_row["quote"] = str(item.get("evidence") or "")[:180]
        items.append(watch_row)
    block["items"] = items
    if items:
        block["summary_en"] = f"{len(items)} item(s) of note. Not a score."
        block["summary_ko"] = f"눈여겨볼 사항 {len(items)}건. 점수가 아님."
    return block


def _scrub_reference_secrets(result: dict[str, Any]) -> None:
    from amhaeng.detectors.text_norm import scrub_secrets

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            return scrub_secrets(value)
        if isinstance(value, dict):
            return {key: walk(item) for key, item in value.items()}
        if isinstance(value, list):
            return [walk(item) for item in value]
        return value

    if "reference_context" in result and result["reference_context"] is not None:
        result["reference_context"] = walk(result["reference_context"])
    if "watch_items" in result and result["watch_items"] is not None:
        result["watch_items"] = walk(result["watch_items"])


_FIXED_NOTES: frozenset[str] | None = None


def _fixed_notes() -> frozenset[str]:
    """Rule-authored sentences. The scrubber must not rewrite them."""
    global _FIXED_NOTES
    if _FIXED_NOTES is not None:
        return _FIXED_NOTES
    from amhaeng.detectors.rules_loader import load_engine_rules, load_rules

    found: set[str] = set()
    for filename in ("github_forensics.json", "resume_ttp.json", "supply_chain_ioc.json"):
        rules = load_engine_rules(filename)
        for note in rules.get("standing_notes") or []:
            found.add(str(note))
        meta = rules.get("meta")
        if isinstance(meta, dict):
            for note in meta.get("standing_notes") or []:
                found.add(str(note))
    meta = load_rules().get("meta")
    if isinstance(meta, dict):
        for note in meta.get("standing_notes") or []:
            found.add(str(note))
    found.update(
        {
            "A UTC+9 timestamp was recorded. Asia/Seoul and Asia/Pyongyang share that offset, "
            "so it was not scored as a North Korean indicator.",
            "UTC+9 is both Seoul and Pyongyang and is not a North Korean indicator.",
            "UTC+9 alone is not scored. Seoul and Pyongyang share it.",
        }
    )
    _FIXED_NOTES = frozenset(found)
    return _FIXED_NOTES


_SKIP_SCRUB_KEYS = {
    "category",
    "id",
    "indicator_id",
    "source",
    "url",
    "engine",
    "marker",
    "rules_version",
    "case_id",
    "status",
    "severity",
    "content_trust",
    "origin",
    "reference_context",
    "defector_possibility",
}
_ID_VALUE = re.compile(r"^[A-Za-z0-9_.:/-]+$")


def _scrub_text(text: str, *, keep_places: bool = False) -> str:
    if "://" in text or text.startswith("www."):
        return text
    if " " not in text and _ID_VALUE.match(text):
        return text
    replacement = "보호 속성" if re.search(r"[가-힣]", text) else "a protected attribute"
    cleaned = _ORIGIN_WORD.sub(replacement, text)
    if keep_places:
        return cleaned
    return _PLACE_WORD.sub(replacement, cleaned)


def _scrub(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in list(value.items()):
            # The reference block is an observation, including the benign
            # populations a reviewer must consider. It is not a conclusion.
            if key in _SKIP_SCRUB_KEYS:
                continue
            if isinstance(item, str):
                if item not in _fixed_notes():
                    value[key] = _scrub_text(item, keep_places=key in {"evidence", "untrusted_excerpt"})
            else:
                _scrub(item)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                if item not in _fixed_notes():
                    value[index] = _scrub_text(item)
            else:
                _scrub(item)
