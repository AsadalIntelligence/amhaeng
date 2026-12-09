# Use policy

**Verify the claim, not the accent.**

This software is a second set of eyes on a claim. A score, a priority, or a language note is not, by itself, a lawful reason to refuse work, pull an offer, or file a report that names a nationality.

The scope is hiring claims connected with disguised state-backed IT work from the DPRK, Iran, Russia, and China (PRC). This policy binds operators of this repository's server. It is not a statute. If a local rule is stricter, follow the local rule.

## Allowed

1. A reviewer may run the tools on material the organization is already allowed to hold: a résumé the person sent, a public GitHub login they gave, or a take-home they sent.
2. The reviewer may use high-priority items to decide which claim to test live: a clock, a retype, a shipping address, a commit the person says they wrote.
3. A security team may refuse to run a take-home when the dependency scan reports an install hook or a remote `eval`, and may ask for a clean diff instead.
4. The output may sit in the hiring file as an untrusted note, with the disclaimer still attached.

## Not allowed

1. No adverse hiring decision based only on the tool. `risk_score`, `severity`, and `verification_priority` do not authorize a rejection, a pulled offer, or a referral to law enforcement.
2. A person reviews the note before any step that affects the candidate.
3. No nationality or ethnicity inference. `protected_attribute_guard.nationality_inferred` is false by construction. Do not set it true downstream. Do not treat `linguistic_context` or `reference_context` as origin. `linguistic_context_weighted` stays false. Script and spelling score only as a claim contradiction, and only when an explicit claim is present. That indicator is still not an origin finding.
4. Do not run it on people who did not submit the material, and do not point `AMHAENG_ALLOWED_DIRS` at unrelated personal drives.
5. Do not rank a slate and drop the bottom without a person reading the indicators and the benign explanations.
6. Do not strip the disclaimer, the guard, or `content_trust` before another reviewer sees the note.

## Language notes

The section is on by default so a reviewer can see observations in `reference_context`. Those observations are not a score. They contribute one moderate claim-contradiction indicator only when the same text also makes an explicit claim about birth, education, native language, or location, and the markers repeat. Set `AMHAENG_LINGUISTIC_CONTEXT=0` to hide the section. Hiding it does not allow a private copy of those hits to be used as a nationality screen. The contradiction check can still score.

A northern Korean note next to a claim of living in South Korea, or of being Korean, can raise `defector_possibility`. That flag adds no points and must not be used to raise suspicion.

## Public job sites

`amhaeng_cross_check_public_profiles` compares records the candidate or the reviewer already saved. It does not log into LinkedIn, Upwork, Freelancer, Toptal, Wellfound, Indeed, Remote OK, or any other board, and it does not fetch those pages.

Search is optional and uses an official JSON API only: Google Programmable Search, Brave Search, Tavily, Exa, SerpAPI, Firecrawl search (`POST https://api.firecrawl.dev/v1/search`, without `ignoreRobotsTxt` or `scrapeOptions`), or a legacy Bing Web Search v7 key. Microsoft retired the public Bing Web Search API on 11 August 2025. The tool does not request `google.com/search` or `bing.com/search` HTML. No key means the search step stays offline and the result carries `manual_search_guide` links. The server does not request those URLs. Queries are built from the supplied name, email, handle, and phone, with `site:` filters from `rules/job_portals.json`. Hits are cached, capped, and stored as URLs. A portal count is a lead. Several ordinary freelance profiles, a recruiter posting the same profile twice, and a hit about a different person are benign explanations.

The lawful basis is the hiring review of identifiers the person provided, or another basis counsel records in the DPIA. Do not add data-broker enrichment. Do not keep the search key in the report.

## Shared clocks

Do not brief a +9 timestamp as proof of a city inside Korea. Asia/Seoul and Asia/Pyongyang share that offset. The software does not score it. Do not add that score back in a spreadsheet. UTC+8 is shared by several places too. It scores only when the claimed place does not use it.

## Confidence

Sole-basis use and nationality inference are outside the design. This document does not certify compliance with the EEOC, NYC Local Law 144, 채용절차법, 개인정보보호법, GDPR, or the EU AI Act. Counsel still has to read the deployment.
