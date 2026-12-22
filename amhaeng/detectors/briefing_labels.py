"""Plain labels for the HTML briefing. Internal ids stay in the JSON."""

from __future__ import annotations

import re

# domain, ko, en
_LABELS: dict[str, tuple[str, str, str]] = {
    "paypal_salary": ("payment", "급여를 페이팔로 받겠다고 요구함", "Asked to be paid salary through PayPal"),
    "major_coin_salary": ("payment", "급여를 코인(테더·트론 등)으로 받겠다고 요구함", "Asked to be paid salary in crypto (USDT on TRON or similar)"),
    "crypto_salary": ("payment", "급여를 암호화폐로 받겠다고 함", "Asked to be paid in cryptocurrency"),
    "payment_rail_request": ("payment", "일반 급여 대신 다른 지급 수단을 요구함", "Asked for a pay method other than ordinary payroll"),
    "privacy_coin_salary": ("payment", "추적이 어려운 코인으로 급여를 요구함", "Asked to be paid in a privacy coin or mixer"),
    "split_wallet_payments": ("payment", "급여를 여러 지갑으로 나누자고 함", "Asked to split pay across many wallets"),
    "gift_card_salary": ("payment", "상품권이나 선불카드로 급여를 요구함", "Asked to be paid in gift cards or a cash app"),
    "crypto_advance": ("payment", "일하기 전에 코인 선금을 요구함", "Asked for a crypto advance before work starts"),
    "payment_rail_switch": ("payment", "도중에 받는 방법을 바꾸자고 함", "Asked to change how they are paid mid-engagement"),
    "intermediary_billing": ("payment", "회계사나 중간 업체가 대신 청구하겠다고 함", "Said an accountant or agency will invoice"),
    "payee_identity_mismatch": ("payment", "받는 사람 이름이 본인 이름과 다름", "The payee name does not match the person"),
    "proxy_verification": ("elicitation", "신원 확인을 다른 사람에게 맡기겠다고 함", "Asked someone else to take an identity check"),
    "daily_gap_pattern": ("timing", "하루 중 같은 시각에 반복해서 비는 구간이 있음", "The same hours go quiet on many days"),
    "romanized_slang_cluster": ("linguistic", "영어 문장에 같은 계열의 속어가 여러 개 있음", "Several related slang terms appear in the English chat"),
    "written_spoken_gap": ("identity", "글은 유창한데 통화 영어가 많이 다름", "Polished writing and a weak or different spoken sample"),
    "suspicious_payload": ("infra", "실행 파일, 압축, 매크로, 바로가기가 들어 있음", "The project contains an executable, archive, macro, or launcher"),
    "holiday_absence_watch": ("timing", "특정 날짜에 활동이 눈에 띄게 줄었음", "Activity dropped on dates worth a second look"),
    "slang_term_watch": ("linguistic", "속어 한 단어. 점수 아님", "One slang word. Not a score."),
    "daily_gap_watch": ("timing", "하루 중 비는 구간이 보이지만 다른 시간 단서는 없음", "Quiet hours showed up without another timing lead"),
    "blockchain_wallet_watch": ("infra", "지갑이나 체인 관련 코드가 보임", "Wallet or chain code is present"),
    "payee_change": ("payment", "도중에 받는 계좌나 회사 이름을 바꾸자고 함", "Asked to change the payee or account mid-engagement"),
    "shell_contracting_party": ("payment", "새로 만든 회사가 계약 당사자라고 함", "A newly formed company would be the contracting party"),
    "third_party_paycheck": ("payment", "급여를 다른 사람에게 보내 달라고 함", "Asked for the paycheck to go to someone else"),
    "payment_victim_statement": ("payment", "임금을 못 받았다고 말함", "Describes unpaid wages"),
    "passport_control_claim": ("identity", "여권을 빼앗겼다고 말함", "Says their passport was taken"),
    "proxy_interview": ("identity", "다른 사람이 면접을 보거나 남의 신분증을 씀", "Someone else would join the interview, or another person's ID"),
    "identity_inconsistency": ("identity", "자료마다 이름이나 연락처가 다름", "Name or contact details differ across the records"),
    "session_skill_change": ("identity", "면접마다 말투나 실력이 달라 보임", "Voice or skills differ across interview rounds"),
    "session_change_with_inconsistency": ("identity", "면접마다 달라 보이는데 다른 모순도 있음", "Voice or skills changed, and something else does not fit"),
    "designated_front_name": ("identity", "공개된 위장 업체 이름이 문서에 있음", "A publicly named front company appears in the text"),
    "face_swap_instruction": ("identity", "영상에서 얼굴을 바꾸라는 지시가 있음", "The text tells someone to swap faces on a call"),
    "account_rental": ("identity", "남의 계정을 빌리거나 팔겠다고 함", "Offers to rent or sell someone else's account"),
    "interview_camera_evasion": ("elicitation", "화상 면접을 미루거나 카메라가 고장났다고 함", "Refused or postponed video, or said the camera is broken"),
    "interview_evasion": ("elicitation", "신원 확인을 피하려는 말이 있음", "Tried to avoid an identity check"),
    "off_platform_move": ("elicitation", "채용 채널 밖으로 대화를 옮기자고 함", "Asked to move the conversation off the hiring channel"),
    "background_check_pressure": ("elicitation", "신원 조회를 빼 달라고 함", "Asked to skip a background check"),
    "reference_reluctance": ("elicitation", "추천인을 대기 어렵다고 함", "Said they cannot give references"),
    "device_redirect": ("device_control", "회사 장비를 다른 주소로 보내 달라고 함", "Asked to ship the company laptop to another address"),
    "managed_stack_refusal": ("device_control", "회사 보안 프로그램 설치를 거부함", "Refused company security software (VPN/MDM)"),
    "remote_only_insistence": ("device_control", "회사 망 대신 원격제어로만 일하겠다고 함", "Insisted on working only through a remote-access tool"),
    "remote_access_tool": ("device_control", "원격제어 프로그램이 언급됨", "A remote-access tool is mentioned"),
    "laptop_farm_shipping": ("device_control", "회사 노트북을 다른 곳으로 보내자는 말", "Talks about shipping a company laptop to someone else"),
    "equipment_avoidance": ("device_control", "회사 장비 사용을 피하겠다고 함", "Tried to avoid company equipment"),
    "network_obscurity_hint": ("device_control", "가상사설망이나 프록시로 위치를 가리자는 말", "Mentions a VPN, proxy, or rented server"),
    "message_timezone": ("timing", "메시지 시각이 말한 거주지와 맞지 않음", "Message times do not match the claimed place"),
    "header_timezone": ("timing", "메일 시각이 말한 도시와 다름", "The mail date is hours away from the claimed city"),
    "hours_outside_declaration": ("timing", "말한 근무 시간 밖에 작업 기록이 몰림", "Work timestamps fall outside the hours they declared"),
    "timezone_profile": ("timing", "문서 시각이 말한 도시와 다름", "A document time does not match the claimed city"),
    "commit_timezone": ("timing", "코드 기록 시각이 말한 도시와 다름", "Code timestamps do not match the claimed city"),
    "career_gap": ("history_registry", "경력 사이에 긴 공백이 있음", "A long gap sits between two jobs"),
    "career_age_experience": ("history_registry", "나이와 경력 연수가 맞지 않음", "Age and years of experience do not fit"),
    "career_overlapping_employment": ("history_registry", "풀타임 직장이 서로 겹침", "Two full-time jobs overlap"),
    "linkedin_career_overlap": ("history_registry", "링크드인 재직 기간이 겹침", "LinkedIn jobs overlap"),
    "title_inflation": ("history_registry", "짧은 경력에 높은 직함", "A senior title after a very short tenure"),
    "education_work_impossible": ("history_registry", "학교 시작보다 직장이 먼저임", "A job starts before the school record"),
    "employer_registered_after_start": ("history_registry", "회사가 입사일보다 나중에 생김", "The company was registered after the claimed start"),
    "domain_younger_than_tenure": ("history_registry", "회사 웹주소가 재직 기간보다 새로움", "The company web address is newer than the job"),
    "no_web_presence_during_tenure": ("history_registry", "재직 기간에 회사 웹 기록이 없음", "No public web capture during the claimed job"),
    "dissolved_employer": ("history_registry", "등록부에서 폐업으로 보임", "The registry lists the company as closed"),
    "virtual_office_address": ("history_registry", "회사 주소가 가상 사무실 형태임", "The registry address looks like a virtual office"),
    "shared_employer_in_bundle": ("history_registry", "같은 회사를 여러 사람이 말함", "Two people in this bundle name the same employer"),
    "unverifiable_employer": ("history_registry", "고용주를 확인하기 어려움", "The employer is hard to verify"),
    "employment_contradiction": ("history_registry", "말한 회사가 다른 자료에 없음", "A stated employer is missing from another record"),
    "identical_job_blurb": ("history_registry", "서로 다른 직무 설명이 같음", "The same job description is copied across roles"),
    "skills_repo_mismatch": ("history_registry", "적은 기술과 코드가 맞지 않음", "Listed skills do not appear in the code"),
    "rehearsed_address": ("history_registry", "주소를 지나치게 자세하고 똑같이 반복함", "A full address is unusually precise or copied"),
    "regional_inconsistency": ("history_registry", "말한 도시와 지역 정보가 맞지 않음", "A place detail does not fit the claimed city"),
    "claim_language_contradiction": ("linguistic", "명시적 언어·출생 주장과 글의 표기가 어긋남", "An explicit language or birth claim does not match the writing"),
    "prc_script_contradiction": ("linguistic", "대만이나 홍콩 출신이라면서 대륙식 글자를 씀", "Says Taiwan or Hong Kong, but the writing is mainland"),
    "prc_encoding_contradiction": ("linguistic", "말한 거주지와 GB 계열 인코딩이 다름", "A GB-family encoding does not match the claimed place"),
    "prc_payment_rail": ("payment", "대륙 밖 거주라면서 위챗페이·알리페이·은련으로 급여를 요구함", "Asked for WeChat Pay, Alipay, or UnionPay while claiming to live outside the mainland"),
    "prc_timezone_contradiction": ("timing", "말한 도시와 UTC+8이 맞지 않음", "UTC+8 does not match the claimed place"),
    "prc_network_tell": ("device_control", "막힌 망 이야기를 하면서 그 망이 없는 곳에 산다고 함", "Talks about a blocked network while claiming a place that does not have it"),
    "prc_talent_elicitation": ("elicitation", "대륙 밖 거주라면서 인재 유치나 민감 기술을 요구함", "A talent pitch or a sensitive-tech ask against a residence outside the mainland"),
    "prc_hosted_infra": ("infra", "대륙 밖 거주라면서 자기 서버가 중국 호스팅임", "Their own server or mailbox is on PRC hosting while they claim to live elsewhere"),
    "prc_front_company": ("identity", "다른 곳에 산다며 국경 도시 회사가 계약 당사자라고 함", "A border-city company would contract while they claim to live elsewhere"),
    "iran_script_contradiction": ("linguistic", "이란 밖 출신이라면서 이란식 문자를 씀", "Claims an origin outside Iran but uses Iran-only letters"),
    "ru_script_contradiction": ("linguistic", "우크라이나 또는 러시아 밖이라면서 러시아식 문자를 씀", "Claims Ukraine or a non-Russian origin but uses Russian-only letters"),
    "nk_typography": ("linguistic", "한국어 안의 전각 숫자나 특별한 공백이 보임", "Full-width digits or a special space inside Korean"),
    "nk_address_form": ("linguistic", "이름 뒤에 동지라고 부름", "A name or title is followed by the address 동지"),
    "nk_artifact_trace": ("linguistic", "파일 인코딩이나 로마자 표기가 남아 있음", "A file encoding or a romanized surname is left in the text"),
    "prc_claim_watch": ("linguistic", "중국 관련 흔적이 보임", "A China-related trace is present"),
    "iran_script_watch": ("linguistic", "이란식 문자가 보임", "Iran-only letters are present"),
    "ru_script_watch": ("linguistic", "러시아식 문자가 보임", "Russian-only letters are present"),
    "nk_munhwaeo_vocabulary": ("linguistic", "북한식 단어가 보임", "North Korean vocabulary is present"),
    "nk_shared_vocabulary": ("linguistic", "남북이 함께 쓰는 단어가 보임", "A word shared by both standards is present"),
    "nk_initial_sound_law": ("linguistic", "남한 두음 법칙을 따르지 않은 철자가 보임", "Spelling skips the South Korean initial-sound rule"),
    "nk_orthography": ("linguistic", "북한식 철자가 보임", "North Korean spelling is present"),
    "nk_institutional_lexicon": ("linguistic", "북한 기관 용어가 보임", "Institutional wording from the north is present"),
    "nk_bracket_punctuation": ("linguistic", "겹화살괄호가 보임", "Double angle brackets are present"),
    "dprk_spacing_watch": ("linguistic", "북한식 띄어쓰기가 보임", "North Korean spacing is present"),
    "chinese_punctuation": ("linguistic", "중국식 문장부호가 보임", "Chinese punctuation is present"),
    "chinese_translationese": ("linguistic", "번역투 문장이 보임", "The wording reads like a translation"),
    "chinese_simplified_characters": ("linguistic", "간체자가 보임", "Simplified Chinese characters are present"),
    "persian_codepoints": ("linguistic", "페르시아 문자가 보임", "Persian letters are present"),
    "arabic_codepoints": ("linguistic", "아랍 문자가 보임", "Arabic letters are present"),
    "zwnj_frequency": ("linguistic", "보이지 않는 문자가 자주 끼어 있음", "Invisible joiners appear often"),
    "russian_keyboard_layout": ("linguistic", "러시아 자판 문자가 보임", "Russian keyboard letters are present"),
    "foreign_script_comment": ("linguistic", "다른 문자로 된 주석이 보임", "A comment is in another script"),
    "cyrillic_homoglyph": ("linguistic", "라틴 글자 자리에 다른 문자가 섞임", "A lookalike letter sits inside a Latin word"),
    "document_font": ("linguistic", "문서 글꼴이 특이함", "The document font is unusual"),
    "document_language": ("linguistic", "문서 언어 설정이 특이함", "The document language setting is unusual"),
    "document_creator_tool": ("linguistic", "문서를 만든 프로그램이 기록됨", "The program that created the file is noted"),
    "domestic_network_stack": ("linguistic", "특정 국내망 이름이 보임", "A domestic network name is present"),
    "ai_template_phrasing": ("ai_tells", "틀에 박힌 문장이 보임", "The wording looks like a template"),
    "ai_generic_superlative": ("ai_tells", "과장된 수식어가 반복됨", "Generic praise is repeated"),
    "ai_hallucinated_combo": ("ai_tells", "같이 쓰기 어려운 기술이 한 문장에 있음", "Unlikely technologies are named together"),
    "ai_uniform_structure": ("ai_tells", "문장 시작이 똑같이 반복됨", "Sentences open the same way"),
    "ai_with_inconsistency": ("ai_tells", "틀에 박힌 문장과 다른 모순이 함께 있음", "Template wording sits beside another inconsistency"),
    "install_hook": ("infra", "설치할 때 외부 코드를 실행함", "Install step runs outside code"),
    "obfuscated_loader": ("infra", "읽기 어렵게 숨긴 코드가 있음", "Code is packed so it is hard to read"),
    "dead_drop_execution": ("infra", "외부에서 코드를 받아 실행함", "The project fetches code and runs it"),
    "dead_drop_url": ("infra", "코드를 받아 오는 주소가 있음", "A remote address supplies code"),
    "typosquat_illustrative": ("infra", "유명 패키지와 이름이 비슷한 의존성", "A dependency name is close to a known package"),
    "encoded_blob": ("infra", "긴 암호문 같은 문자열이 있음", "A long encoded block is present"),
    "document_author_mismatch": ("identity", "문서 작성자 이름이 이력서 이름과 다름", "The file author name does not match the résumé name"),
    "document_integrity": ("infra", "문서가 읽기 어렵게 바뀌어 있음", "The document was altered in a way that is hard to read"),
    "document_integrity.hidden_instruction": ("infra", "숨은 지시문이 문서에 있음", "A hidden instruction is inside the document"),
    "known_family_artifact": ("infra", "알려진 악성 도구 이름이 있음", "A known malware family name is present"),
    "voip_number": ("contact", "인터넷 전화 번호가 연락처로 있음", "The contact number is an internet phone"),
    "below_market_pay": ("payment", "시세보다 훨씬 낮은 보수를 말함", "The stated pay is far below the usual range"),
    "voice_changer": ("identity", "음성 변조 도구가 언급됨", "A voice-changing tool is mentioned"),
    "facilitator_stand_in": ("identity", "대신 면접을 봐 주는 사람이 언급됨", "A stand-in for the interview is mentioned"),
    "artificial_account_age": ("history_registry", "코드 계정이 경력보다 너무 새로움", "The code account is much newer than the claimed career"),
    "author_committer_date_mismatch": ("history_registry", "코드 기록의 두 시각이 많이 다름", "Two timestamps on the same code change disagree"),
    "copied_repository": ("history_registry", "다른 사람 코드와 같음", "The code matches someone else's repository"),
    "sockpuppet_ring": ("history_registry", "서로만 검토하는 계정 모임", "A small set of accounts only reviews each other"),
    "channel_exposure": ("history_registry", "여러 구인 사이트에 같은 프로필이 있음", "The same profile appears on several job sites"),
    "cross_profile_name_mismatch": ("identity", "공개 프로필의 이름이 서로 다름", "Public profiles use different names"),
    "cross_profile_employment": ("history_registry", "공개 프로필의 회사가 서로 다름", "Public profiles name different employers"),
    "mail_received_chain": ("infra", "메일이 여러 서버를 거침", "The mail passed through several servers"),
    "originating_ip_header": ("infra", "메일에 보낸 주소 표시가 있음", "The mail header marks where it was sent from"),
    "applicant_network_overlap": ("identity", "다른 지원자와 연락처가 같음", "A contact detail is shared with another person in this bundle"),
    "linkedin_photo_note": ("identity", "프로필 사진은 직접 대조해야 함", "The profile photo still needs a live comparison"),
    "linkedin_recommendation_note": ("history_registry", "추천 글이 없음", "The export shows no recommendations"),
    "template_cliche": ("ai_tells", "흔히 베껴 쓰는 문장이 있음", "The wording is a common copied phrase"),
    "undisclosed_handoff": ("elicitation", "혼자 한다고 해 놓고 일을 다른 팀에 넘김", "A solo claim is contradicted by handing the work to a team"),
    "yuan_rate_contradiction": ("payment", "중국 밖 거주라면서 위안화 단가를 말함", "A yuan price or rate contradicts a residence outside China"),
    "alternate_account_watch": ("identity", "같은 서비스에 계정이 더 있다고 함", "Another account on the same service is mentioned"),
    "third_party_screen_watch": ("device_control", "고용주가 아닌 사람이 화면을 봄", "Someone other than the employer watches the screen"),
    "lan_messenger_watch": ("device_control", "내부망 메신저나 중계 도구가 언급됨", "A local messenger or relay tool is mentioned"),
    "antidetect_tool_watch": ("device_control", "가상 카메라나 우회 브라우저가 언급됨", "A virtual camera or an anti-detect browser is mentioned"),
    "slack_name_watch": ("identity", "슬랙 이름과 이력서 이름이 달라 보임", "The Slack name and the résumé name do not match"),
    "multiple_git_authors": ("identity", "한 계정의 커밋 작성자 이름이 둘 이상임", "One account's commits use more than one author name"),
    "interview_voice_mismatch": ("identity", "면접 회차 사이에 목소리가 다름", "The voice did not match an earlier round"),
    "session_recall_gap": ("identity", "이전 회차의 답을 기억하지 못함", "Could not recall an answer from an earlier round"),
    "host_review_needed": ("elicitation", "호스트가 문장을 보고 판단할 항목", "A sentence for the host to judge"),
    "injection_attempt_watch": ("elicitation", "자동 검토를 겨냥한 문장이 있음", "A line aimed at an automated reviewer is present"),
    "shared_account_use": ("identity", "다른 사람이 회사 계정이나 장비를 씀", "Another person uses the company account or device"),
}

_DOMAINS = {
    "payment": ("급여·결제", "Pay"),
    "device_control": ("장비·보안", "Devices and security"),
    "identity": ("신원", "Identity"),
    "elicitation": ("면접·대화", "Interview"),
    "timing": ("시간대", "Time of day"),
    "history_registry": ("경력·회사", "Work history"),
    "linguistic": ("말투·언어", "Language"),
    "ai_tells": ("문장 습관", "Writing habits"),
    "infra": ("설치·코드", "Install and code"),
    "contact": ("연락처", "Contact"),
}

_SNAKE = re.compile(r"\b[a-z]+_[a-z0-9_]+\b")


def label_for(category: str, language: str) -> str:
    row = _LABELS.get(category)
    if row is None:
        return "그 밖의 단서" if language == "ko" else "Other lead"
    return row[1] if language == "ko" else row[2]


def domain_for(category: str, language: str) -> str:
    row = _LABELS.get(category)
    domain = row[0] if row else "history_registry"
    pair = _DOMAINS.get(domain, ("기타", "Other"))
    return pair[0] if language == "ko" else pair[1]


def known_categories() -> set[str]:
    return set(_LABELS)


def label_pair(category: str) -> tuple[str, str] | None:
    row = _LABELS.get(category)
    if row is None:
        return None
    return row[1], row[2]


def has_snake_case(text: str) -> bool:
    return _SNAKE.search(text) is not None
