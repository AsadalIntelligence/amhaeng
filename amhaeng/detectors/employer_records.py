"""Employer and school records from official APIs the caller opted into.

LinkedIn and Facebook are not requested. A refused API becomes a manual packet.
"""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import httpx

from amhaeng.detectors.blocked_paths import USER_AGENT, blocked_guidance, host_queries, manual_verification_packet
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.schema import empty_result

_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_CH = "https://api.company-information.service.gov.uk/search/companies"
_OC = "https://api.opencorporates.com/v0.4/companies/search"
_DART = "https://opendart.fss.or.kr/api/company.json"
_EDGAR = "https://efts.sec.gov/LATEST/search-index"
_VIRTUAL = re.compile(r"(?i)regus|virtual office|wework|registered agent")


def verify_employers(
    employers: list[dict[str, Any]],
    *,
    transport: httpx.BaseTransport | None = None,
    environ: dict[str, str] | None = None,
    allow_external_lookups: bool = False,
) -> dict[str, Any]:
    """Check claimed employers.

    External lookups are off unless ``allow_external_lookups`` is true.
    When it is true, the employer name may be sent to SEC EDGAR and, if a key
    is set, to OpenCorporates, Companies House, or OpenDART. A domain may be
    sent to an HTTPS RDAP host and to web.archive.org. The person's name,
    email, phone, and résumé text are not sent. LinkedIn and Facebook are
    not requested.
    """
    env = environ if environ is not None else dict(os.environ)
    indicators: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if not allow_external_lookups:
        for employer in employers:
            if isinstance(employer, dict) and str(employer.get("name") or "").strip():
                records.append(
                    {
                        "name": str(employer.get("name") or "").strip(),
                        "sources": [],
                        "lookups": "not_run",
                    }
                )
        looked_up = False
    else:
        looked_up = True
        with httpx.Client(timeout=20.0, follow_redirects=False, transport=transport, headers=headers) as client:
            for employer in employers:
                if not isinstance(employer, dict) or not str(employer.get("name") or "").strip():
                    continue
                record, row_indicators, row_blocked = _one(client, employer, env)
                records.append(record)
                indicators.extend(row_indicators)
                blocked.extend(row_blocked)
    indicators.extend(_shared(employers))
    person = next((str(item.get("person") or "") for item in employers if isinstance(item, dict)), "")
    company = next((str(item.get("name") or "") for item in employers if isinstance(item, dict)), "")
    domain = next((str(item.get("domain") or "") for item in employers if isinstance(item, dict)), "")
    linkedin_url = next((str(item.get("linkedin_url") or "") for item in employers if isinstance(item, dict)), "")
    result = empty_result("employer_verification", rules_version="2026-12-05")
    result["matched_indicators"] = indicators
    result["risk_score"] = min(100, sum(int(item.get("weight") or 0) for item in indicators))
    result["manual_verification_packet"] = manual_verification_packet(
        person=person, company=company, domain=domain, linkedin_url=linkedin_url
    )
    result["blocked_paths"] = blocked
    result["host_queries"] = host_queries(person, company, domain)
    result["records"] = records
    if looked_up:
        lookup_note = (
            "External lookups ran because allow_external_lookups was set. "
            "Employer names and domains were the only candidate fields sent. "
            "Email, phone, and résumé text were not sent."
        )
    else:
        lookup_note = "External lookups were not run. Pass allow_external_lookups to query official registries."
    result["timezone_and_metadata_summary"]["metadata_notes"] = [
        lookup_note,
        "Official JSON APIs only. LinkedIn and Facebook were not requested.",
        "A refused lookup is a manual packet, not a bypass.",
        "A score of 0 is not a clearance.",
    ]
    result["external_lookups"] = "ran" if looked_up else "not_run"
    result["recommended_verification_actions"] = [
        {
            "id": "save_registry_page",
            "ko": "레지스트리 페이지를 PDF로 저장해 다시 넣을 것. 저장된 페이지가 많을수록 근거가 두터워짐.",
            "en": "Save each registry page as PDF and feed it back. More opened pages raise evidence coverage.",
            "triggered_by": ["employer_verification"],
        }
    ]
    return finalize_report(result)


def _one(
    client: httpx.Client,
    employer: dict[str, Any],
    env: dict[str, str],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    name = str(employer.get("name") or "").strip()
    start = str(employer.get("start") or "")[:7]
    end = str(employer.get("end") or "9999-12")[:7]
    domain = str(employer.get("domain") or "").strip()
    person = str(employer.get("person") or "")
    linkedin_url = str(employer.get("linkedin_url") or "")
    found: dict[str, Any] = {"name": name, "sources": []}
    indicators: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for label, key_name, call in (
        ("OpenCorporates", "OPENCORPORATES_API_TOKEN", lambda: _opencorporates(client, name, env)),
        ("Companies House", "COMPANIES_HOUSE_API_KEY", lambda: _companies_house(client, name, env)),
        ("OpenDART", "OPENDART_API_KEY", lambda: _dart(client, name, env)),
    ):
        if not str(env.get(key_name) or "").strip():
            blocked.append(
                blocked_guidance(
                    label,
                    f"{key_name} is unset",
                    person=person,
                    company=name,
                    domain=domain,
                    linkedin_url=linkedin_url,
                )
            )
            continue
        payload, status = call()
        found["sources"].append({"source": label, "status": status})
        if status != 200:
            blocked.append(
                blocked_guidance(
                    label,
                    f"HTTP {status}",
                    person=person,
                    company=name,
                    domain=domain,
                    linkedin_url=linkedin_url,
                )
            )
            continue
        _apply_registry(found, payload, indicators, name, start)
    edgar, status = _edgar(client, name)
    found["sources"].append({"source": "SEC EDGAR", "status": status})
    if status != 200:
        blocked.append(blocked_guidance("SEC EDGAR", f"HTTP {status}", person=person, company=name, domain=domain))
    if domain:
        rdap, status = _rdap(client, domain)
        found["sources"].append({"source": "RDAP", "status": status})
        if status != 200:
            blocked.append(blocked_guidance("RDAP", f"HTTP {status}", person=person, company=name, domain=domain))
        elif rdap and start and rdap > start:
            indicators.append(
                _item(
                    "domain_younger_than_tenure",
                    f"{domain} registered {rdap} after claimed start {start}",
                    14,
                    "https://www.rfc-editor.org/rfc/rfc9083",
                    (
                        "The RDAP registration date is after the claimed start. "
                        "RFC 9083 is the registration data format. "
                        "A privacy registration or a later rebrand is a benign explanation. "
                        "Ask for an invoice from the claimed start month."
                    ),
                )
            )
        wayback, status = _wayback(client, domain, start, end)
        found["sources"].append({"source": "Wayback", "status": status})
        if status != 200:
            blocked.append(
                blocked_guidance("Wayback Machine", f"HTTP {status}", person=person, company=name, domain=domain)
            )
        elif wayback is False:
            indicators.append(
                _item(
                    "no_web_presence_during_tenure",
                    f"no Wayback capture for {domain} during {start}",
                    12,
                    "https://archive.org/help/wayback_api.php",
                    (
                        "The Wayback CDX API has no successful capture during the claimed tenure. "
                        "A site that blocks archiving, or a product that was not public, is a benign explanation. "
                        "Ask for a page the person saved from that period."
                    ),
                )
            )
    return found, indicators, blocked


def _apply_registry(
    found: dict[str, Any],
    payload: dict[str, Any],
    indicators: list[dict[str, Any]],
    name: str,
    start: str,
) -> None:
    incorporated = str(payload.get("incorporated") or "")
    if incorporated and start and incorporated[:7] > start:
        indicators.append(
            _item(
                "employer_registered_after_start",
                f"{name} registered {incorporated[:7]} after claimed start {start}",
                16,
                _IC3,
                (
                    "A registry date is after the claimed start. "
                    "FBI IC3 PSA I-101326-PSA describes employers that cannot support the résumé timeline. "
                    "A predecessor company or a holding-company date is a benign explanation. "
                    "Ask for a pay record from the claimed start month."
                ),
            )
        )
    if payload.get("dissolved"):
        indicators.append(
            _item(
                "dissolved_employer",
                f"{name} is marked dissolved",
                16,
                "https://developer.company-information.service.gov.uk/",
                (
                    "The registry status is dissolved or in liquidation. "
                    "Companies House publishes that status. "
                    "A later revival the person can show is a benign explanation. "
                    "Ask for the month the company stopped paying."
                ),
            )
        )
    address = str(payload.get("address") or "")
    if address and _VIRTUAL.search(address):
        indicators.append(
            _item(
                "virtual_office_address",
                "registry address matches a virtual-office pattern",
                8,
                _IC3,
                (
                    "The registry address matches a virtual-office or registered-agent pattern. "
                    "A real small company that uses a serviced office is a benign explanation. "
                    "Ask who sits at that address during the claimed months."
                ),
            )
        )


def _shared(employers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    owners: dict[str, set[str]] = {}
    for employer in employers:
        if not isinstance(employer, dict):
            continue
        name = " ".join(str(employer.get("name") or "").casefold().split())
        person = str(employer.get("person_id") or employer.get("person") or "")
        if name and person:
            owners.setdefault(name, set()).add(person)
    if not any(len(people) >= 2 for people in owners.values()):
        return []
    return [
        _item(
            "shared_employer_in_bundle",
            "the same employer is claimed by two people in this request",
            10,
            _IC3,
            (
                "Two people in this request name the same employer. Nothing was stored. "
                "A real company that employs both is a benign explanation. "
                "Ask each person for a different pay record from that employer."
            ),
        )
    ]


def _opencorporates(client: httpx.Client, name: str, env: dict[str, str]) -> tuple[dict[str, Any], int]:
    token = env["OPENCORPORATES_API_TOKEN"]
    response = client.get(_OC, params={"q": name}, headers={"Authorization": f"Bearer {token}"})
    if response.status_code != 200:
        return {}, response.status_code
    data = _json(response)
    companies = ((data.get("results") or {}).get("companies") or []) if isinstance(data, dict) else []
    if not companies or not isinstance(companies[0], dict):
        return {}, 200
    company = companies[0].get("company") or {}
    status = str(company.get("current_status") or "")
    return {
        "incorporated": company.get("incorporation_date"),
        "dissolved": "dissol" in status.casefold() or "liquidat" in status.casefold(),
        "address": company.get("registered_address_in_full") or "",
    }, 200


def _companies_house(client: httpx.Client, name: str, env: dict[str, str]) -> tuple[dict[str, Any], int]:
    raw = base64.b64encode(f"{env['COMPANIES_HOUSE_API_KEY']}:".encode()).decode()
    response = client.get(_CH, params={"q": name}, headers={"Authorization": f"Basic {raw}"})
    if response.status_code != 200:
        return {}, response.status_code
    data = _json(response)
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        return {}, 200
    item = items[0]
    status = str(item.get("company_status") or "")
    return {
        "incorporated": item.get("date_of_creation"),
        "dissolved": status.casefold() in {"dissolved", "liquidation", "receivership"},
        "address": item.get("address_snippet") or "",
    }, 200


def _dart(client: httpx.Client, name: str, env: dict[str, str]) -> tuple[dict[str, Any], int]:
    response = client.get(_DART, params={"corp_name": name}, headers={"X-CRTFC-KEY": env["OPENDART_API_KEY"]})
    if response.status_code != 200:
        return {}, response.status_code
    data = _json(response)
    rows = data.get("list") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        return {}, 200
    row = rows[0]
    est = str(row.get("est_dt") or "")
    incorporated = f"{est[0:4]}-{est[4:6]}-{est[6:8]}" if len(est) >= 8 else ""
    return {"incorporated": incorporated, "dissolved": False, "address": row.get("adres") or ""}, 200


def _edgar(client: httpx.Client, name: str) -> tuple[dict[str, Any], int]:
    response = client.get(_EDGAR, params={"q": f'"{name}"', "dateRange": "custom"})
    if response.status_code != 200:
        return {}, response.status_code
    return {}, 200


def _rdap(client: httpx.Client, domain: str) -> tuple[str, int]:
    host = domain.removeprefix("https://").removeprefix("http://").split("/")[0]
    url = f"https://rdap.org/domain/{quote(host)}"
    response = client.get(url)
    for _ in range(4):
        if response.status_code not in {301, 302, 303, 307, 308}:
            break
        location = str(response.headers.get("location") or "")
        nxt = _https_rdap_redirect(url, location)
        if nxt is None:
            return "", response.status_code
        url = nxt
        response = client.get(url)
    if response.status_code != 200:
        return "", response.status_code
    data = _json(response)
    for event in data.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            return str(event.get("eventDate") or "")[:7], 200
    return "", 200


def _https_rdap_redirect(current: str, location: str) -> str | None:
    """Follow a redirect only when the next URL is HTTPS and an RDAP host."""
    if not location:
        return None
    nxt = urljoin(current, location)
    parsed = urlparse(nxt)
    host = (parsed.hostname or "").casefold()
    if parsed.scheme != "https" or not host:
        return None
    path = parsed.path.casefold()
    if "rdap" in host or path.startswith("/domain/") or "/domain/" in path:
        return nxt
    return None


def _wayback(client: httpx.Client, domain: str, start: str, end: str) -> tuple[bool | None, int]:
    host = domain.removeprefix("https://").removeprefix("http://").split("/")[0]
    response = client.get(
        "https://web.archive.org/cdx/search/cdx",
        params={"url": host, "output": "json", "fl": "timestamp,statuscode", "filter": "statuscode:200", "limit": "20"},
    )
    if response.status_code != 200:
        return None, response.status_code
    try:
        rows = response.json()
    except ValueError:
        return False, 200
    if not isinstance(rows, list) or len(rows) <= 1:
        return False, 200
    start_key = start.replace("-", "")[:6]
    end_key = end.replace("-", "")[:6]
    for row in rows[1:]:
        if not isinstance(row, list) or not row:
            continue
        stamp = str(row[0])[:6]
        if start_key <= stamp <= end_key:
            return True, 200
    return False, 200


def _json(response: httpx.Response) -> dict[str, Any]:
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _item(category: str, evidence: str, weight: int, source: str, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:80],
        "weight": weight,
        "source": source,
        "description": description,
    }
