"""Contrastive Korean forms score only against an explicit claim."""

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.korean_markers import scan_korean
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.payment_rails import scan_payment


def test_two_marker_types_and_a_seoul_claim_score_once():
    text = "서울에서 태어났습니다. 로동과 리용을 적고 쏘프트웨어를 씁니다."
    obs, _types = scan_korean(text)
    assert any(item["category"] == "claim_language_contradiction" and item["weight"] == 28 for item in obs)
    result = scan_linguistic(text)
    contradictions = [item for item in result["matched_indicators"] if item["category"] == "claim_language_contradiction"]
    assert len(contradictions) == 1
    assert result["protected_attribute_guard"]["nationality_inferred"] is False


def test_spacing_alone_is_a_watch_item_even_with_a_claim():
    text = "서울에서 태어났습니다. 할수 있다."
    result = scan_linguistic(text)
    assert not any(item["category"] == "claim_language_contradiction" for item in result["matched_indicators"])
    assert any(item["marker"] == "dprk_spacing_watch" for item in result["watch_items"]["items"])


def test_ordinary_southern_spacing_and_sai_sieot_do_not_match():
    obs, found = scan_korean("서울에서 태어났습니다. 할 수 있다. 나뭇잎이 떨어진다.")
    assert "spacing" not in found
    assert "sai_sieot_omission" not in found
    assert not any(item["category"] == "claim_language_contradiction" for item in obs)


def test_markers_without_a_claim_do_not_score():
    result = scan_linguistic("인터네트를 열었다. 나무잎도 있다. 자료기지를 적었다.")
    assert result["risk_score"] == 0
    assert not any(item["category"] == "claim_language_contradiction" for item in result["matched_indicators"])


def test_removed_anchors_are_gone_and_lookalikes_do_not_score():
    from amhaeng.detectors.rules_loader import load_engine_rules

    blob = load_engine_rules("korean_markers.json")
    raw = str(blob)
    for gone in ("수집다", "린직원", "월경"):
        assert gone not in raw
    surname = scan_linguistic("서울에서 태어났습니다. 류현진과 리정후와 라모란을 응원합니다.")
    assert surname["risk_score"] == 0
    literary = scan_linguistic("서울에서 태어났습니다. 옛 동무와 시를 읽었습니다. 그거 일없다.")
    assert literary["risk_score"] == 0
    quoted = scan_linguistic('서울에서 태어났습니다. 로동신문 인용: 「로동」과 「리용」과 「콤퓨터」를 이렇게 적습니다.')
    assert not any(item["category"] == "claim_language_contradiction" for item in quoted["matched_indicators"])
    assert quoted["risk_score"] == 0


def test_spacing_plus_another_anchor_can_score_and_brackets_add_22():
    paired = scan_linguistic("서울에서 태어났습니다. 로동을 하고 할수 있다.")
    assert any(item["category"] == "claim_language_contradiction" for item in paired["matched_indicators"])
    brackets = scan_linguistic("서울에서 태어났습니다. 로동과 리용과 콤퓨터를 적습니다. 《경력》")
    hit = next(item for item in brackets["matched_indicators"] if item["category"] == "claim_language_contradiction")
    assert hit["weight"] == 50
    assert brackets["watch_items"]["items"][0]["marker"] == "《》"


def test_typography_is_deterministic_and_scores_zero_alone():
    digits = scan_linguistic("회의 날짜는 ２０２５년 １２월６일입니다.")
    assert digits["risk_score"] == 0
    assert any(item["category"] == "nk_typography" for item in digits["context_observations"])
    space = scan_linguistic("오늘\u3000회의가 있습니다.")
    assert space["risk_score"] == 0
    assert any("ideographic space" in item["evidence"] for item in space["context_observations"])
    angles = scan_linguistic("오늘 읽은 글은 《경력》입니다.")
    assert angles["risk_score"] == 0
    assert angles["watch_items"]["items"][0]["marker"] == "《》"


def test_address_and_artifacts_are_watches_until_a_claim_has_company():
    address = scan_linguistic("김철수 동지, 자료를 보냈습니다.")
    assert address["risk_score"] == 0
    assert any(item["category"] == "nk_address_form" for item in address["context_observations"])
    solstice = scan_linguistic("동짓날에 팥죽을 먹었습니다.")
    assert not any(item["category"] == "nk_address_form" for item in solstice["context_observations"])
    artifact = scan_linguistic("메타데이터에 KPS 9566 이라고 적혀 있습니다. Ri Sol 이라는 이름도 있습니다.")
    assert artifact["risk_score"] == 0
    assert any(item["category"] == "nk_artifact_trace" for item in artifact["context_observations"])


def test_seashore_subject_is_not_the_place_anchor():
    subject = scan_korean("서울에서 태어났습니다. 바다가 푸르다.")
    assert "sai_sieot_omission" not in subject[1]
    place = scan_korean("바다가에 갔습니다. 나무잎이 있습니다.")
    assert "바다가" in place[1].get("sai_sieot_omission", [])
    assert "나무잎" in place[1].get("sai_sieot_omission", [])


def test_term_lookup_is_off_unless_the_caller_enables_it():
    off = scan_linguistic("hello")
    assert off["term_lookup"]["enabled"] is False
    assert off["term_lookup"]["sends_candidate_text"] is False
    on = scan_linguistic("hello", allow_term_lookup=True)
    assert on["term_lookup"]["enabled"] is True
    assert on["term_lookup"]["max_terms"] == 1
    guide = __import__("amhaeng.detectors.indicator_guide", fromlist=["guide_view"]).guide_view()
    assert guide["anchor_guidance"]["term_lookup"]["default"] is False
    assert "GitHub" in guide["anchor_guidance"]["where_to_look_en"]


def test_korean_payment_and_device_phrases_use_the_english_categories():
    pay, _ = scan_payment("급여를 페이팔로 받고 지갑을 나눠 주세요. 사촌 계좌로 보내 주세요.")
    categories = {item["category"] for item in pay}
    assert "paypal_salary" in categories
    assert "split_wallet_payments" in categories
    chat = analyze_conversation("회사 노트북은 거부합니다. 다른 주소로 배송해 주세요. 다른 사람이 면접을 봅니다.")
    chat_categories = {item["category"] for item in chat["matched_indicators"]}
    assert "device_redirect" in chat_categories
    assert "proxy_interview" in chat_categories
