"""Official employer APIs. Refusals become a manual packet, not a bypass."""

import httpx

from amhaeng.detectors.blocked_paths import USER_AGENT
from amhaeng.detectors.employer_records import verify_employers


def test_registry_dates_score_and_a_missing_key_names_the_source():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["user-agent"] == USER_AGENT
        assert "linkedin.com" not in request.url.host
        assert "facebook.com" not in request.url.host
        host = request.url.host
        if host == "api.company-information.service.gov.uk":
            assert request.headers["authorization"].startswith("Basic ")
            assert "house-secret" not in str(request.url)
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "date_of_creation": "2020-05-01",
                            "company_status": "dissolved",
                            "address_snippet": "Regus, London",
                        }
                    ]
                },
            )
        if host == "rdap.org":
            return httpx.Response(
                200,
                json={"events": [{"eventAction": "registration", "eventDate": "2019-06-01T00:00:00Z"}]},
            )
        if host == "web.archive.org":
            return httpx.Response(200, json=[["timestamp", "statuscode"], ["20220101000000", "200"]])
        if host == "efts.sec.gov":
            return httpx.Response(403, json={})
        raise AssertionError(host)

    result = verify_employers(
        [
            {
                "name": "Example Payments",
                "person": "Riley Example",
                "person_id": "riley",
                "start": "2018-01",
                "end": "2019-01",
                "domain": "example-payments.example",
                "linkedin_url": "https://www.linkedin.com/in/riley-example",
            },
            {
                "name": "Example Payments",
                "person": "Alex Example",
                "person_id": "alex",
                "start": "2018-01",
            },
        ],
        transport=httpx.MockTransport(handler),
        environ={"COMPANIES_HOUSE_API_KEY": "house-secret"},
        allow_external_lookups=True,
    )
    categories = {item["category"] for item in result["matched_indicators"]}
    assert "employer_registered_after_start" in categories
    assert "dissolved_employer" in categories
    assert "virtual_office_address" in categories
    assert "domain_younger_than_tenure" in categories
    assert "no_web_presence_during_tenure" in categories
    assert "shared_employer_in_bundle" in categories
    sources = {item["source_blocked"] for item in result["blocked_paths"]}
    assert "OpenCorporates" in sources
    assert "OpenDART" in sources
    assert "SEC EDGAR" in sources
    edgar = next(item for item in result["blocked_paths"] if item["source_blocked"] == "SEC EDGAR")
    assert "HTTP 403" in edgar["reason"]
    assert "BRAVE_SEARCH_KEY" in edgar["if_no_builtin_search"]
    packet = result["manual_verification_packet"]
    assert packet["fetched_by_server"] is False
    assert any(step["source"] == "OpenCorporates" and "opencorporates.com" in step["url"] for step in packet["steps"])
    assert any("linkedin.com/in/riley-example" in step["url"] for step in packet["steps"])
    assert "does not rotate" in packet["no_evasion"]
    assert any(item["source"].startswith("https://") for item in result["matched_indicators"])
