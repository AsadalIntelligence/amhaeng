"""Language-model tells stay at weight 0 unless another inconsistency is present."""

from amhaeng.detectors.ai_tells import scan_ai_tells
from amhaeng.detectors.conversation_analysis import analyze_conversation


def test_template_alone_is_a_watch_item():
    scored, watches = scan_ai_tells("I am a highly motivated and results-driven engineer.")
    assert scored == []
    assert watches[0]["category"] == "ai_template_phrasing"
    assert watches[0]["weight"] == 0
    assert watches[0]["source"].startswith("https://")
    quoted, quoted_watch = scan_ai_tells('The sample reads "I am a highly motivated engineer."')
    assert quoted == []
    assert quoted_watch == []


def test_combo_and_superlatives_are_watches():
    text = "\n".join(
        [
            "World-class cutting-edge best-in-class synergy on the COBOL services.",
            "Those COBOL jobs run on Kubernetes.",
        ]
    )
    _scored, watches = scan_ai_tells(text)
    categories = {item["category"] for item in watches}
    assert "ai_generic_superlative" in categories
    assert "ai_hallucinated_combo" in categories


def test_tell_scores_only_beside_another_inconsistency():
    alone = analyze_conversation("I am a highly motivated engineer who writes Python.")
    assert not any(item["category"] == "ai_with_inconsistency" for item in alone["matched_indicators"])
    assert any(item["marker"] == "ai_template_phrasing" for item in alone["watch_items"]["items"])
    paired = analyze_conversation(
        "I am a highly motivated engineer. Please ship the laptop to a different address."
    )
    hit = [item for item in paired["matched_indicators"] if item["category"] == "ai_with_inconsistency"]
    assert hit and hit[0]["weight"] == 8
    assert "drafting tool" in " ".join(hit[0]["benign_explanations"])
