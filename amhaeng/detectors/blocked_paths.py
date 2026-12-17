"""What to do when an official lookup is missing or refused.

No proxy, no rotating user agent, no headless browser, and no CAPTCHA
solving. A blocked site is a manual step, not a bypass.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote_plus

USER_AGENT = "amhaeng/0.1.0"
_NO_EVASION = (
    "This server does not bypass access controls. It does not rotate user agents or proxies, "
    "does not run a headless browser, and does not solve CAPTCHAs. "
    "LinkedIn and Facebook forbid scraping. Use the candidate's own export or a page the operator saved."
)


def host_queries(person: str = "", company: str = "", domain: str = "") -> list[str]:
    """Exact queries a host model can run with its own web search."""
    queries: list[str] = []
    if person.strip():
        queries.append(f'site:linkedin.com/in "{person.strip()}"')
    if company.strip():
        queries.append(f'"{company.strip()}" company registry')
        queries.append(f'"{company.strip()}" site:opencorporates.com')
        queries.append(f'"{company.strip()}" site:find-and-update.company-information.service.gov.uk')
    if domain.strip():
        queries.append(f"site:{domain.strip()}")
    return queries


def manual_verification_packet(
    *,
    person: str = "",
    company: str = "",
    domain: str = "",
    linkedin_url: str = "",
) -> dict[str, Any]:
    """Public URLs the operator opens. This function does not fetch them."""
    company_q = quote_plus(company.strip())
    steps: list[dict[str, str]] = []
    if company.strip():
        steps.extend(
            [
                _step(
                    "OpenCorporates",
                    f"https://opencorporates.com/companies?q={company_q}",
                    "Save the company page as PDF or HTML.",
                ),
                _step(
                    "SEC EDGAR",
                    "https://efts.sec.gov/LATEST/search-index?q=" + company_q,
                    "Save the filing list as PDF or HTML.",
                ),
                _step(
                    "UK Companies House",
                    "https://find-and-update.company-information.service.gov.uk/search/companies?q=" + company_q,
                    "Save the company overview as PDF or HTML.",
                ),
                _step(
                    "Korea DART",
                    "https://dart.fss.or.kr/",
                    f"Search {company.strip()} and save the company outline as PDF or HTML.",
                ),
            ]
        )
    if domain.strip():
        host = domain.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
        steps.append(_step("RDAP", f"https://rdap.org/domain/{quote_plus(host)}", "Save the JSON page."))
        steps.append(
            _step(
                "Wayback Machine",
                f"https://web.archive.org/web/*/{quote_plus(host)}",
                "Save a capture from inside the claimed employment dates.",
            )
        )
    if linkedin_url.strip().startswith("http"):
        steps.append(
            _step(
                "LinkedIn profile supplied by the operator",
                linkedin_url.strip(),
                "Open it in your own browser. Save to PDF and pass that file to amhaeng_analyze_linkedin_pdf.",
            )
        )
    elif person.strip():
        steps.append(
            _step(
                "LinkedIn via a search query, not a crawl",
                "https://www.google.com/search?q=" + quote_plus(f'site:linkedin.com/in "{person.strip()}"'),
                "Open the query yourself. Do not scrape linkedin.com. Save the candidate's own PDF export.",
            )
        )
    for query in host_queries(person, company, domain):
        steps.append(
            _step(
                "Search query for a host model or a browser",
                "https://www.google.com/search?q=" + quote_plus(query),
                "Run the query in a browser or in a host AI that already has web search. Save useful hits.",
            )
        )
    return {
        "title_en": "Manual verification packet",
        "title_ko": "수동 확인 묶음",
        "fetched_by_server": False,
        "no_evasion": _NO_EVASION,
        "instructions_en": (
            "Open each URL yourself. Save the page as PDF, HTML, or a screenshot. "
            "Feed the saved file into amhaeng_analyze_resume, amhaeng_analyze_linkedin_pdf, "
            "amhaeng_analyze_conversation, or amhaeng_full_vetting_report. "
            "More saved pages that actually open raise evidence_coverage. "
            "A single saved page stays low-confidence. "
            "LinkedIn and Facebook block crawling and forbid scraping in their terms. "
            "Do not automate those sites. Use the candidate's Save-to-PDF export or a page you saved."
        ),
        "instructions_ko": (
            "각 URL은 사람이 직접 염. PDF·HTML·화면 캡처로 저장함. "
            "저장 파일을 amhaeng_analyze_resume, amhaeng_analyze_linkedin_pdf, "
            "amhaeng_analyze_conversation, amhaeng_full_vetting_report 에 다시 넣음. "
            "실제로 열린 저장 페이지가 많을수록 evidence_coverage 가 두터워짐. "
            "저장 페이지 하나만으로는 낮은 확신임. "
            "링크드인과 페이스북은 크롤링을 막고 약관에서 스크레이프를 금함. "
            "그 사이트를 자동화하지 말 것. 지원자의 PDF 저장본이나 사람이 저장한 페이지만 씀."
        ),
        "steps": steps,
    }


def blocked_guidance(
    source: str,
    reason: str,
    *,
    person: str = "",
    company: str = "",
    domain: str = "",
    linkedin_url: str = "",
) -> dict[str, Any]:
    """Situation-specific next step. Names the source that was not available."""
    queries = host_queries(person, company, domain)
    return {
        "source_blocked": source,
        "reason": reason,
        "host_ai": {
            "if_you_have_builtin_web_search": (
                f"{source} is not available to this server ({reason}). "
                "Run these queries with the host AI's own web search. "
                "Do not scrape LinkedIn, Facebook, or a search-result page."
            ),
            "queries": queries,
        },
        "if_no_builtin_search": (
            f"{source} is blocked or unset ({reason}). "
            "Connect one sanctioned search API and put the key in the environment, not in the chat: "
            "BRAVE_SEARCH_KEY (Brave), TAVILY_API_KEY (Tavily), EXA_API_KEY (Exa), "
            "SERPAPI_KEY (SerpAPI), or GOOGLE_CSE_KEY plus GOOGLE_CSE_CX (Google Programmable Search). "
            "Keys are sent in HTTP headers."
        ),
        "manual_verification_packet": manual_verification_packet(
            person=person,
            company=company,
            domain=domain,
            linkedin_url=linkedin_url,
        ),
        "evasion": _NO_EVASION,
    }


def _step(source: str, url: str, save_as: str) -> dict[str, str]:
    return {
        "source": source,
        "url": url,
        "save_as": save_as,
        "feed_into": "an amhaeng file tool, after you save the page",
    }
