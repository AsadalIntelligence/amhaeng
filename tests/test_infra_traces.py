"""Supplied headers and bundles. No geolocation and no probing."""

from amhaeng.detectors.conversation_analysis import analyze_conversation
from amhaeng.detectors.infra_traces import analyze_supplied_infra

_HEADERS = """Date: Tue, 02 Apr 2024 03:14:00 -0600
From: Riley Example <riley@example.com>
To: hiring@example.com
X-Originating-IP: 203.0.113.10
Received: from mail.example.com by mx.example.net
Received: from laptop.example by mail.example.com

Body is not fetched.
"""


def test_headers_record_ip_presence_without_looking_it_up():
    austin = analyze_supplied_infra(headers_text=_HEADERS, claimed_location="Austin, United States")
    categories = {item["category"] for item in austin["matched_indicators"]}
    assert "originating_ip_header" in categories
    assert "header_timezone" not in categories
    blob = " ".join(item["evidence"] for item in austin["matched_indicators"])
    assert "203.0.113.10" not in blob
    seoul = analyze_supplied_infra(headers_text=_HEADERS, claimed_location="Seoul")
    assert any(item["category"] == "header_timezone" for item in seoul["matched_indicators"])
    assert any(item["source"].startswith("https://") for item in seoul["matched_indicators"])


def test_remote_tool_in_chat_and_declared_hours():
    chat = analyze_conversation("I will open AnyDesk on the work machine.")
    assert any(item["category"] == "remote_access_tool" for item in chat["matched_indicators"])
    stamps = [f"2024-05-{day:02d}T03:00:00-06:00" for day in range(1, 13)]
    outside = analyze_supplied_infra(commit_timestamps=stamps, declared_hours="9-18")
    assert any(item["category"] == "hours_outside_declaration" for item in outside["matched_indicators"])
    inside = [f"2024-05-{day:02d}T11:00:00-06:00" for day in range(1, 13)]
    quiet = analyze_supplied_infra(commit_timestamps=inside, declared_hours="9-18")
    assert not any(item["category"] == "hours_outside_declaration" for item in quiet["matched_indicators"])


def test_overlap_is_only_across_the_rows_passed_in():
    shared = analyze_supplied_infra(
        applicants=[
            {"id": "a", "emails": ["shared@example.com"], "phones": ["+14155550100"]},
            {"id": "b", "emails": ["shared@example.com"], "phones": ["+821012345678"]},
        ]
    )
    assert any(item["category"] == "applicant_network_overlap" for item in shared["matched_indicators"])
    alone = analyze_supplied_infra(applicants=[{"id": "a", "emails": ["only@example.com"]}])
    assert not any(item["category"] == "applicant_network_overlap" for item in alone["matched_indicators"])
    assert alone["watch_items"]["title_ko"] == "눈여겨볼 사항"
