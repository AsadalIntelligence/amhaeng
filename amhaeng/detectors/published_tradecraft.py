"""Phrase and name checks backed by a cited public source.

A hit is a string match in material the person submitted. It is not an
inference of nationality. Each rule records org, title, date, and URL.
"""

from __future__ import annotations

import re
from typing import Any

RULES: list[dict[str, Any]] = [
    {
        "id": "passport_held_by_manager",
        "category": "passport_control_claim",
        "weight": 18,
        "patterns": [
            r"passport (?:was |is )?confiscated",
            r"they took my passport",
            r"i (?:do not|don't) have my passport",
            r"여권을\s*맡",
            r"여권을\s*압수",
            r"여권을?\s*빼앗",
        ],
        "source": {
            "org": "Transitional Justice Working Group",
            "title": "Transnational Repression, Issue Brief No. 1",
            "date": "2025-10",
            "url": "https://www.tjwg.org/wp-content/uploads/2025/10/TNR-IB-No.-1-Final-EN.pdf",
        },
        "description": (
            "The text says a passport is held or was confiscated by a manager or authority. "
            "TJWG's October 2025 issue brief describes that practice for people sent abroad. "
            "A researcher quoting the brief, or a person describing someone else's case, is a benign explanation."
        ),
    },
    {
        "id": "designated_front_chonsurim",
        "category": "designated_front_name",
        "weight": 32,
        "patterns": [r"chonsurim trading", r"천수림"],
        "source": {
            "org": "US Treasury OFAC",
            "title": "Treasury Targets IT Worker Network Generating Revenue for DPRK Weapons Programs (press release JY2790)",
            "date": "2025-01-16",
            "url": "https://home.treasury.gov/news/press-releases/jy2790",
        },
        "description": (
            "The text names Chonsurim Trading Corporation, which OFAC designated on 16 January 2025 "
            "as a front that directed IT workers in Laos to use falsified credentials. "
            "This is a string match to a public designation, not an origin finding."
        ),
    },
    {
        "id": "designated_front_osong",
        "category": "designated_front_name",
        "weight": 32,
        "patterns": [r"korea osong shipping", r"osong shipping"],
        "source": {
            "org": "US Treasury OFAC",
            "title": "Treasury Targets IT Worker Network Generating Revenue for DPRK Weapons Programs (press release JY2790)",
            "date": "2025-01-16",
            "url": "https://home.treasury.gov/news/press-releases/jy2790",
        },
        "description": (
            "The text names Korea Osong Shipping, which OFAC designated on 16 January 2025 "
            "for maintaining IT-worker delegations in Laos. String match only."
        ),
    },
    {
        "id": "designated_front_yanbian_silverstar",
        "category": "designated_front_name",
        "weight": 32,
        "patterns": [r"yanbian silverstar", r"volasys silver star"],
        "source": {
            "org": "38 North",
            "title": "The Global Threat of DPRK IT Workers",
            "date": "2025-10-07",
            "url": "https://www.38north.org/2025/10/the-global-threat-of-dprk-it-workers/",
        },
        "description": (
            "The text names Yanbian Silverstar or Volasys Silver Star. "
            "38 North (7 October 2025) identifies both as sanctioned fronts that laundered IT-worker earnings. "
            "String match only."
        ),
    },
    {
        "id": "red_star_or_kwangmyong",
        "category": "domestic_network_stack",
        "weight": 0,
        "patterns": [r"red star os", r"붉은별", r"kwangmyong", r"광명망"],
        "source": {
            "org": "Liberty in North Korea",
            "title": "Foreign Media in North Korea - How Kpop is Challenging the Regime",
            "date": "2022-04-22",
            "url": "https://libertyinnorthkorea.org/blog/foreign-media-in-north-korea-how-kpop-is-challenging-the-regime",
        },
        "description": (
            "The text names Red Star OS or Kwangmyong. LiNK's 22 April 2022 article describes that "
            "OS and intranet in a media-control piece. It does not say remote IT workers leave the "
            "string in hiring material. No stronger primary page read for this register ties the "
            "string to a hiring artifact. It is not scored by itself. A quotation or a researcher is a benign explanation."
        ),
    },
    {
        "id": "face_swap_instruction",
        "category": "face_swap_instruction",
        "weight": 22,
        "patterns": [
            r"face[\s-]?swap",
            r"face[\s-]?masking",
            r"deepfake",
            r"얼굴\s*바꾸",
            r"딥페이크",
        ],
        "source": {
            "org": "CNN",
            "title": "How North Korean IT workers leverage AI and vulnerable Americans to infiltrate US companies",
            "date": "2025-08-05",
            "url": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
        },
        "description": (
            "The text instructs or describes live face-swap or face-masking. "
            "CNN (5 August 2025) reported that remote IT workers used that software on video calls. "
            "A security write-up that quotes the technique is a benign explanation."
        ),
    },
    {
        "id": "pay_to_host_laptop",
        "category": "laptop_farm_shipping",
        "weight": 20,
        "patterns": [
            r"pay (?:you|me) to host (?:the |my )?laptop",
            r"\$\s*400 (?:per|a) month to host",
            r"host (?:four|4) laptops",
        ],
        "source": {
            "org": "38 North",
            "title": "What We Learned Inside a North Korean Internet Server: How Well Do You Know Your Partners?",
            "date": "2024-04-22",
            "url": "https://www.38north.org/2024/04/what-we-learned-inside-a-north-korean-internet-server-how-well-do-you-know-your-partners/",
        },
        "description": (
            "The text offers payment to host company laptops. "
            "38 North (22 April 2024) described a US law-enforcement case in which workers paid a host about $400 a month for four laptops. "
            "A quotation of that case is a benign explanation."
        ),
    },
    {
        "id": "laptop_reported_stolen",
        "category": "laptop_farm_shipping",
        "weight": 20,
        "patterns": [
            r"police report.{0,60}(?:laptop|computer).{0,40}stolen",
            r"(?:laptop|computer).{0,40}stolen.{0,40}police report",
            r"노트북.{0,20}도난",
        ],
        "source": {
            "org": "CrowdStrike",
            "title": "U.S. Government Disrupts FAMOUS CHOLLIMA Operation with CrowdStrike Assistance",
            "date": "2026-10-13",
            "url": "https://www.crowdstrike.com/en-us/blog/fbi-disrupts-famous-chollima-operation-with-crowdstrike-assistance/",
        },
        "description": (
            "The text ties a police report to a stolen company laptop. "
            "CrowdStrike (13 October 2026) reported that Famous Chollima operatives filed that kind of report "
            "to send a replacement device to a laptop farm. A quotation is a benign explanation."
        ),
    },
    {
        "id": "rented_freelancer_account",
        "category": "account_rental",
        "weight": 22,
        "patterns": [
            r"pre-verified (?:upwork|freelancer) account",
            r"rent(?:ing|ed)? (?:my |an |the )?(?:upwork|freelancer) account",
            r"계정\s*대여",
            r"계정을\s*빌",
        ],
        "source": {
            "org": "Republic of Korea Ministry of Foreign Affairs",
            "title": "Government joint advisory on DPRK IT workers (posted text)",
            "date": "2023-02-22",
            "url": "https://www.mofa.go.kr/www/brd/m_25605/view.do?seq=1",
        },
        "description": (
            "The text offers to rent or buy a pre-verified freelance account. "
            "The ROK joint advisory posted 22 February 2023 describes account rental on hiring platforms, "
            "and 38 North (7 October 2025) describes purchase of pre-verified freelancer accounts. "
            "A quotation is a benign explanation."
        ),
    },
    {
        "id": "two_device_microphone_excuse",
        "category": "interview_evasion",
        "weight": 12,
        "patterns": [
            r"using two devices",
            r"microphone on (?:your |the )?laptop (?:does not|doesn't|doesn’t) work",
            r"마이크가\s*(?:안|고장)",
        ],
        "source": {
            "org": "CNN",
            "title": "How North Korean IT workers leverage AI and vulnerable Americans to infiltrate US companies",
            "date": "2025-08-05",
            "url": "https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html",
        },
        "description": (
            "The text coaches a second person to explain two devices or a dead laptop microphone. "
            "CNN (5 August 2025) published a facilitator instruction with that excuse. "
            "A quotation of the article is a benign explanation."
        ),
    },
    {
        "id": "known_family_artifact",
        "category": "known_family_artifact",
        "weight": 30,
        "patterns": [
            r"\bbeavertail\b",
            r"\binvisibleferret\b",
            r"(?:~/|/)\\.npl\b",
        ],
        "source": {
            "org": "Palo Alto Networks Unit 42",
            "title": "Hacking Employers and Seeking Employment: Two Job-Related Campaigns Bear Hallmarks of North Korean Threat Actors",
            "date": "2023-12-01",
            "url": "https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/",
        },
        "description": (
            "The text names BeaverTail, InvisibleFerret, or the ~/.npl stage path Unit 42 described for that loader. "
            "A security write-up that names the family is a benign explanation. This is not an origin finding."
        ),
    },
]


SCORED_TEXT_CATEGORIES = frozenset(rule["category"] for rule in RULES) | {
    "claim_language_contradiction",
    "prc_script_contradiction",
    "prc_encoding_contradiction",
    "prc_payment_rail",
    "prc_timezone_contradiction",
    "prc_network_tell",
    "prc_talent_elicitation",
    "prc_hosted_infra",
    "prc_front_company",
    "yuan_rate_contradiction",
    "iran_script_contradiction",
    "ru_script_contradiction",
}


def scan_tradecraft(text: str, *, where: str = "submitted_text") -> list[dict[str, Any]]:
    """Return one indicator per matched rule. Patterns are case-insensitive."""
    if not text:
        return []
    found: list[dict[str, Any]] = []
    for rule in RULES:
        for pattern in rule["patterns"]:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match is None:
                continue
            source = rule["source"]
            found.append(
                {
                    "category": rule["category"],
                    "evidence": f"{where}: {match.group(0)[:80]}",
                    "weight": int(rule["weight"]),
                    "description": rule["description"],
                    "source": source["url"],
                }
            )
            break
    return found
