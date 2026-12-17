"""Traces from data the caller already has. No probing and no IP geolocation."""

from __future__ import annotations

import re
from datetime import datetime
from email.parser import Parser
from typing import Any

from amhaeng.detectors.evidence_quote import sentence_for_match

_IC3 = "https://www.ic3.gov/PSA/2026/PSA261013"
_MS = (
    "https://www.microsoft.com/en-us/security/blog/2025/06/30/"
    "jasper-sleet-north-korean-remote-it-workers-evolving-tactics-to-infiltrate-organizations/"
)
_IANA = "https://www.iana.org/time-zones"
_OFFSETS = {
    "seoul": 9, "korea": 9, "austin": -6, "chicago": -6, "dallas": -6,
    "new york": -5, "united states": -5, "seattle": -8, "los angeles": -8, "london": 0,
}
_REMOTE = re.compile(
    r"(?i)\b(anydesk|rustdesk|teamviewer|chrome remote desktop|pikvm|tinypilot)\b"
    r"|edid emulator|hdmi dummy(?:\s+plug)?|dummy plug|kvm[-\s]?over[-\s]?ip"
    r"|(?:zoom|webex)\s+remote\s+control|remote\s+control\s+(?:in|on|via)\s+(?:zoom|webex)"
)
_VPN = re.compile(
    r"(?i)\b(mullvad|expressvpn|astrill(?:\s+vpn)?|residential proxy|brightdata|bright data|my vps|contabo)\b"
)
_DATE_TZ = re.compile(r"([+-])(\d{2})(\d{2})\s*$")
_HELPDESK = re.compile(r"(?i)help\s*desk|helpdesk|ticket\s*[A-Z]*-?\d|it support|사내\s*지원|티켓\s*[A-Z]*-?\d")
_THIRD_HAND = re.compile(r"(?i)\b(?:friend|cousin|brother|sister)\b|친구|사촌|지인")


def _helpdesk_session(text: str, match: re.Match[str]) -> bool:
    """A ticketed IT session is not a third party operating the account."""
    start = max(0, match.start() - 80)
    window = text[start : match.end() + 80]
    return _HELPDESK.search(window) is not None and _THIRD_HAND.search(window) is None


def scan_infra_mentions(text: str) -> list[dict[str, Any]]:
    """Remote-access and VPN phrases in text the caller pasted."""
    if not text:
        return []
    found: list[dict[str, Any]] = []
    remote = _REMOTE.search(text)
    if remote and not _helpdesk_session(text, remote):
        found.append(
            _item(
                "remote_access_tool",
                sentence_for_match(text, remote) or (remote.group(1) or remote.group(0) or ""),
                14,
                _MS,
                (
                    "The supplied text names a remote-access or KVM tool. "
                    "Microsoft's Jasper Sleet note (30 June 2025) describes remote-access tooling "
                    "used to operate a machine the employer does not hold. "
                    "A legitimate support session the employer scheduled is a benign explanation. "
                    "Ask who owns the machine on the other end. This is not an origin finding."
                ),
            )
        )
    vpn = _VPN.search(text)
    if vpn:
        found.append(
            _item(
                "network_obscurity_hint",
                sentence_for_match(text, vpn) or (vpn.group(1) or ""),
                8,
                _IC3,
                (
                    "The supplied text names a VPN, a residential proxy, or a VPS. "
                    "FBI IC3 PSA I-101326-PSA describes operators hiding the machine that does the work. "
                    "A personal privacy VPN is a benign explanation. "
                    "Ask whether the work machine itself is behind that path."
                ),
            )
        )
    return found


def analyze_supplied_infra(
    *,
    headers_text: str = "",
    claimed_location: str = "",
    commit_timestamps: list[str] | None = None,
    declared_hours: str = "",
    applicants: list[dict[str, Any]] | None = None,
    notes: str = "",
    host_assessments: list[dict[str, Any]] | None = None,
    calibration_token: str = "",
) -> dict[str, Any]:
    """Score only the records passed in this call. Nothing is stored."""
    from amhaeng.detectors.host_assessments import finalize_with_host
    from amhaeng.detectors.schema import empty_result

    indicators: list[dict[str, Any]] = []
    from amhaeng.detectors.text_norm import bound_for_scan

    headers_text = bound_for_scan(headers_text)
    notes = bound_for_scan(notes)
    indicators.extend(parse_email_headers(headers_text, claimed_location))
    indicators.extend(scan_infra_mentions(notes))
    indicators.extend(scan_infra_mentions(headers_text))
    indicators.extend(_laptop_farm_note(notes))
    indicators.extend(compare_declared_hours(commit_timestamps or [], declared_hours))
    indicators.extend(applicant_overlaps(applicants or []))
    result = empty_result("infra_traces", rules_version="2026-12-05")
    result["matched_indicators"] = indicators
    result["risk_score"] = min(100, sum(int(item.get("weight") or 0) for item in indicators))
    result["timezone_and_metadata_summary"]["metadata_notes"] = [
        "Only caller-supplied headers, notes, timestamps, and applicant rows were read.",
        "No IP geolocation lookup was made. No host was probed.",
        "A score of 0 is not a clearance.",
    ]
    result["recommended_verification_actions"] = [
        {
            "id": "reconcile_supplied_infra",
            "ko": "넣은 메일 헤더와 근무 시간, 기기 위치를 화면으로 맞춰 볼 것. 점수는 판정이 아님.",
            "en": "Reconcile the supplied mail headers and the declared hours on camera. This is a lead, not a verdict.",
            "triggered_by": ["infra_traces"],
        }
    ]
    return finalize_with_host(
        result,
        host_assessments,
        {"other": "\n".join(part for part in (headers_text, notes) if part)},
        calibration_token=calibration_token,
    )


def parse_email_headers(headers_text: str, claimed_location: str) -> list[dict[str, Any]]:
    if not headers_text.strip():
        return []
    message = Parser().parsestr(headers_text if "\n\n" in headers_text else headers_text + "\n\n")
    found: list[dict[str, Any]] = []
    received = message.get_all("Received") or []
    if len(received) >= 1:
        found.append(
            _item(
                "mail_received_chain",
                f"{len(received)} Received hops in the supplied header",
                0,
                "https://www.rfc-editor.org/rfc/rfc5322",
                (
                    "The supplied header has a Received chain. RFC 5322 is the date and header format. "
                    "This row is not a score. A normal mail path has several hops. "
                    "Ask the sender to open the original message. No server was contacted."
                ),
            )
        )
    origin = message.get("X-Originating-IP")
    if origin:
        found.append(
            _item(
                "originating_ip_header",
                "X-Originating-IP header is present",
                8,
                _IC3,
                (
                    "The supplied header includes X-Originating-IP. The value was not looked up. "
                    "FBI IC3 PSA I-101326-PSA treats the machine that sent the mail as a lead, not an identity. "
                    "A corporate gateway that stamps every employee is a benign explanation. "
                    "Ask which network the message was sent from, without a geolocation query from this tool."
                ),
            )
        )
    date_header = message.get("Date") or ""
    offset = _header_offset(date_header)
    claimed = _claimed_offset(claimed_location)
    if offset is not None and claimed is not None and abs(offset - claimed) >= 3:
        found.append(
            _item(
                "header_timezone",
                f"Date offset {offset:+} vs claimed {claimed:+}",
                12,
                _IANA,
                (
                    "The Date header offset is at least three hours from the claimed place. "
                    "IANA publishes the offsets. UTC+9 is not scored when it is the claimed offset. "
                    "Travel and a mail client left on another zone are benign explanations. "
                    "Ask the person to show the device clock beside this message."
                ),
            )
        )
    return found


def compare_declared_hours(timestamps: list[str], declared_hours: str) -> list[dict[str, Any]]:
    match = re.search(r"(\d{1,2})\s*[-–]\s*(\d{1,2})", declared_hours or "")
    if match is None:
        return []
    start, end = int(match.group(1)), int(match.group(2))
    if not (0 <= start < end <= 24):
        return []
    hours: list[int] = []
    for stamp in timestamps:
        parsed = _parse_hour(stamp)
        if parsed is not None:
            hours.append(parsed)
    if len(hours) < 10:
        return []
    outside = sum(1 for hour in hours if hour < start or hour >= end)
    if outside / len(hours) < 0.6:
        return []
    return [
        _item(
            "hours_outside_declaration",
            f"{outside}/{len(hours)} commits outside declared {start:02d}-{end:02d}",
            12,
            _IANA,
            (
                "Most supplied commit timestamps fall outside the hours the caller said were declared. "
                "A night shift, daylight-saving time, and travel are benign explanations. "
                "UTC+9 is not a lead by itself. Ask the person to reconcile one commit with the declared range."
            ),
        )
    ]


def applicant_overlaps(applicants: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Shared values across the rows in this call only. Nothing is written to disk."""
    buckets: dict[str, dict[str, set[str]]] = {
        "email": {},
        "phone": {},
        "address": {},
        "device_id": {},
        "payment_account": {},
    }
    for row in applicants:
        if not isinstance(row, dict):
            continue
        label = str(row.get("id") or row.get("name") or "row")
        _add(buckets["email"], label, row.get("emails"))
        _add(buckets["phone"], label, row.get("phones"))
        _add(buckets["address"], label, row.get("addresses"))
        _add(buckets["device_id"], label, row.get("device_ids"))
        _add(buckets["payment_account"], label, row.get("payment_accounts"))
    found: list[dict[str, Any]] = []
    for kind, values in buckets.items():
        shared = [(value, owners) for value, owners in values.items() if len(owners) >= 2]
        if not shared:
            continue
        label = kind.replace("_", " ")
        shown = "; ".join(
            f"{label} {_mask_value(value)} ({', '.join(sorted(owners))})" for value, owners in shared[:3]
        )
        found.append(
            _item(
                "applicant_network_overlap",
                shown,
                18,
                _IC3,
                (
                    "The same email, phone, address, device id, or payment account appears on two people "
                    "in the bundle the caller passed in. Nothing was stored. "
                    "FBI IC3 PSA I-101326-PSA describes facilitators reusing contact points. "
                    "A household, or a recruiter who pasted the same office address, is a benign explanation. "
                    "Ask each person to open the shared record on their own device."
                ),
            )
        )
    return found


_FARM_NOTE = re.compile(
    r"(?i)(?:laptop|notebook)s?.{0,80}(?:ship|address|deliver)|"
    r"(?:three|several|\d).{0,40}(?:hires|people|laptops).{0,80}(?:ship|address|laptop)"
)


def _laptop_farm_note(notes: str) -> list[dict[str, Any]]:
    match = _FARM_NOTE.search(notes or "")
    if match is None:
        return []
    quote = sentence_for_match(notes, match) or match.group(0)
    several = re.search(
        r"(?i)(?:three|several|multiple|two|\d+)\s+(?:hires|people|laptops|workers)|"
        r"(?:same|one)\s+address.{0,30}(?:hires|laptops|people)|"
        r"(?:hires|laptops|people).{0,30}(?:same|one)\s+address|"
        r"여러\s*(?:명|대)|같은\s*주소|한\s*주소로\s*(?:여러|두)",
        quote,
    )
    own_move = re.search(
        r"(?i)my new (?:apartment|address)|i moved|새로\s*이사|제\s*새\s*(?:집|주소)",
        quote,
    )
    if own_move and several is None:
        return []
    return [
        _item(
            "laptop_farm_shipping",
            quote,
            26 if several else 18,
            _MS,
            (
                "The supplied note says more than one laptop was shipped to one address. "
                "A household the employer already approved is a benign explanation. "
                "Ask who is at that address during work hours."
            ),
        )
    ]


def _mask_value(value: str) -> str:
    text = " ".join(str(value).split())
    if "@" in text:
        local, _, domain = text.partition("@")
        return f"{local[:1]}***@{domain}"
    if len(text) > 16:
        return text[:6] + "…" + text[-4:]
    return text


def _add(bucket: dict[str, set[str]], label: str, values: Any) -> None:
    if values is None:
        return
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return
    for value in values:
        token = " ".join(str(value).casefold().split())
        if len(token) < 4:
            continue
        bucket.setdefault(token, set()).add(label)


def _header_offset(value: str) -> int | None:
    match = _DATE_TZ.search(value.strip())
    if match is None:
        return None
    sign = 1 if match.group(1) == "+" else -1
    return sign * int(match.group(2))


def _claimed_offset(claimed: str) -> float | None:
    from amhaeng.detectors.timezones import claimed_offset

    return claimed_offset(claimed)


def _parse_hour(value: str) -> int | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.hour


def _item(category: str, evidence: str, weight: int, source: str, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence[:200],
        "weight": weight,
        "source": source,
        "description": description,
    }
