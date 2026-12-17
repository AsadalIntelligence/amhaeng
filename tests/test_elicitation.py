"""Chat elicitation scores requests, not quotations."""

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.elicitation import scan_elicitation


def test_camera_refusal_scores_and_a_quotation_does_not():
    scored, _watch = scan_elicitation("My camera is broken. Let's do this voice only.")
    assert any(item["category"] == "interview_camera_evasion" and item["weight"] == 12 for item in scored)
    assert scored[0]["source"].startswith("https://")
    quoted, _watch = scan_elicitation('The article says "my camera is broken, voice only".')
    assert quoted == []


def test_device_proxy_platform_background_and_references():
    text = "\n".join(
        [
            "Please ship the laptop to a different address.",
            "I will use my own laptop.",
            "My colleague will join the interview.",
            "Can we move this to Telegram?",
            "Please skip the background check.",
            "I cannot provide references.",
        ]
    )
    scored, _watch = scan_elicitation(text)
    categories = {item["category"] for item in scored}
    assert categories >= {
        "device_redirect",
        "proxy_interview",
        "off_platform_move",
        "background_check_pressure",
        "reference_reluctance",
    }
    assert all(item["source"].startswith("https://") for item in scored)
    explained = analyze_conversation(text)
    row = next(item for item in explained["matched_indicators"] if item["category"] == "device_redirect")
    assert row["why_this_matters"]
    assert row["what_would_clear"]
    assert row["source"].startswith("https://")


def test_paycheck_is_not_double_counted_in_conversation():
    result = analyze_conversation("Please pay my cousin instead of me.")
    categories = [item["category"] for item in result["matched_indicators"]]
    assert categories.count("payment_rail_request") == 1
    assert "third_party_paycheck" not in categories


def test_managed_stack_refusal_and_remote_only_insistence():
    scored, _watch = scan_elicitation(
        "I refuse the company VPN and the MDM. I will only work through AnyDesk."
    )
    categories = {item["category"] for item in scored}
    assert "managed_stack_refusal" in categories
    assert "remote_only_insistence" in categories
    assert "device_redirect" not in categories
    mention, _watch = scan_elicitation("I use AnyDesk for support.")
    assert not any(item["category"] == "remote_only_insistence" for item in mention)
    quoted, _watch = scan_elicitation('The note says "I refuse the company VPN".')
    assert not any(item["category"] == "managed_stack_refusal" for item in quoted)


def test_stand_in_and_borrowed_documents_score_and_a_quotation_does_not():
    scored, _watch = scan_elicitation("Someone else will take the call. Use my friend's passport.")
    assert any(item["category"] == "proxy_interview" for item in scored)
    quoted, _watch = scan_elicitation('The article says "my colleague will join the interview".')
    assert quoted == []


def test_session_change_scores_only_beside_another_inconsistency():
    alone = analyze_conversation(
        "I ship Python Django and Postgres on AWS.\n---\nI only write Solidity and Hadoop now. The voice changed."
    )
    assert not any(item["category"] == "session_change_with_inconsistency" for item in alone["matched_indicators"])
    paired = analyze_conversation(
        "I ship Python Django and Postgres on AWS.\n---\n"
        "I only write Solidity and Hadoop now. Please ship the laptop to a different address."
    )
    hit = [item for item in paired["matched_indicators"] if item["category"] == "session_change_with_inconsistency"]
    assert hit and hit[0]["weight"] == 8
    assert any(item["marker"] == "session_skill_change" for item in paired["watch_items"]["items"])


def test_session_change_is_a_watch_item_not_a_score():
    sessions = [
        "I ship Python Django and Postgres on AWS.",
        "I only write Solidity and Hadoop now. The voice changed.",
    ]
    result = analyze_conversation("\n---\n".join(sessions))
    assert not any(item["category"] == "session_skill_change" for item in result["matched_indicators"])
    assert any(item["marker"] == "session_skill_change" for item in result["watch_items"]["items"])
    assert result["watch_items"]["items"]
