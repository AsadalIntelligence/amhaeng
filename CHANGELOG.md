# Changelog

## 0.3.0 (2026-12-24)

- Optional remote mode serves Streamable HTTP at `/mcp` for an operator who hosts the server. Default `amhaeng` still starts stdio. Remote mode needs `SLACK_SIGNING_SECRET`, checks Slack identity signatures, and binds to `127.0.0.1` unless the operator chooses another address.
- `pypdf` is updated to 7.2.0.

## 0.2.0 (2026-12-22)

- Host notes score only with a valid calibration token. Without it, the notes are shown and add no points.
- Near-miss sentences stay notes with the quote. They do not change the level.
- Search and employer lookups stay off unless that call opts in. Email, phone, name, and candidate text are not sent.
- Briefings are `.html` only and do not replace an existing file. Unset `AMHAENG_ALLOWED_DIRS` opens nothing.
- Scanner input is length-capped. Slack export zips are size-capped. Document parsing can be killed on timeout.
- Briefings and tool text come out in one language, Korean or English. Pass `language`. If it is omitted, pass the user's language as `request_language`. Any other code is answered in English, and the result says so.
- Korean reports use noun-style bullets. English reports use short fragments.
- When materials are thin, the briefing names each missing source and what it would check. A low score is not a clearance.
- `subject_type` is `candidate` or `employee`. An employee review is one-time, on records the company supplies. It does not schedule scans.
- Next actions stay specific to the findings. A source that was not supplied is described as not checked.
- Chat is scored from the subject's own lines. Name the subject when several people speak.
- The share block asks the reader to report a case. It opens a draft the reader reviews. It is hidden when the level is low.
- Interview questions cover family, the town the person grew up in, concrete details of where they live now, and a device-clock check. Those questions are not scored.
- The connected AI should be that vendor's top model, with reasoning on. Small and fast tiers are not enough. `amhaeng_calibrate` is the check that matters, because model names change.
- A session can calibrate once, then pass the token with host notes. A missing token after a pass is reported as missing, not as a failed try. A draw that is never submitted is not an attempt. A failed try turns host notes into notes with no points. Fixed rules still score. A score of 0 is not a clearance.
- Every analysis result now says whether a host reviewed it. Rule-only results keep evidence confidence low.
- `amhaeng_semantic_review` is a tool as well as a prompt.
- Quotes match after width, curly-quote, and Korean punctuation folding.
- A Slack export outside the allowlist says so. An unknown member is not a score of 0. An empty GitHub username is `not_provided`.
- Slang and chain-code notes have their own benign explanations. A few more watch items add no points. A solo claim contradicted by handing work off, and a yuan rate against a residence outside China, can score.
- The host is told to run a semantic review and to send verbatim quotes back.
- Take-home file text can be quoted through host assessments.
- A lifecycle install script that downloads and runs code is flagged.
- A clear request to be paid into an account that is not the person's own name is a lead on its own. Salary routed to a relative still scores when rent or bills are mentioned. Personal transfers, living costs, and job-duty coin mentions stay notes.
- The conversation tool and the combined report use the same score path.
- The getting-started text and a recruiter-lure checklist ship inside the package. The checklist is for offers aimed at your own staff and does not score a candidate.
- `GITHUB_TOKEN` is documented. Without it, public GitHub quota runs out after about two audits an hour.
- Fixed notes that explain a shared time zone are left as written.
- A local Slack export can be read for hours, gaps, and silences. Slack is not contacted.

## 0.1.0

First public cut of `amhaeng`. The package name and the console script are `amhaeng`. `uvx amhaeng` starts the MCP server on stdin. It does not open a port, send mail, or phone home.

Scope is disguised state-backed IT work tied to the DPRK, Iran, Russia, and China (PRC).

What this release does:

1. Claim checks on a résumé, a pasted chat, a LinkedIn Save-to-PDF export, public GitHub metadata, and a submitted project. The combined report is `amhaeng_full_vetting_report`. More opened material makes stronger evidence and higher confidence. The score is still not a verdict.
2. Payment-rail requests, device and interview evasion, and published hiring tradecraft. A quotation of a public case is not a score. A person describing unpaid wages or coercion is a non-scoring victim flag, not points.
3. Korean anchors, a short pair list rather than a word dump. They score only when they contradict an explicit Seoul or native-Korean claim. Spacing alone is a watch item. Surnames, literary 동무, colloquial 일없다, ordinary spacing slips, and a quotation of a northern source do not score. `《》` alone scores 0. With other markers it adds 22 to that one claim check. The host is pointed at leftovers in GitHub source, take-home outputs, and document metadata, including KPS 9566 and DPRK-style romanization.
4. A deterministic typography check for full-width digits inside Korean, an ideographic space between Korean words, and `《》` / `≪≫`.
5. China checks: simplified characters or mainland words against a Taiwan or Hong Kong claim, GB-family encoding names, WeChat Pay / Alipay / UnionPay against a non-mainland residence, UTC+8 against an incompatible place, a blocked-network remark, a talent pitch or a sensitive-tech ask, PRC hosting, and a Liaoning border-city contractor. Each scores only when the claim contradicts it.
6. Iran and Russia script checks. Iran-only letters, Iran digits, a Solar Hijri year, and UTC+3:30 score only against an explicit origin outside Iran. Russian-only letters, Windows-1251 or KOI8-R, and a wrong-keyboard string such as `ghbdtn` score only against a Ukraine claim or another explicit non-Russian origin. The script alone never scores. A Cyrillic lookalike inside a Latin word stays a document-integrity lead.
7. A non-scoring `defector_possibility` notice when northern Korean language features appear together with a claim of residence in South Korea or of being Korean. The notice does not raise the score.
8. Anti-inflation scoring on the combined report: one span keeps its highest weight, later hits in a category shrink, each category has a cap, and one source cannot reach CRITICAL.
9. Host judgments through `amhaeng_indicator_guide` and `host_assessments`. A quote that is not in the supplied text is rejected. If every scored row is host inference, severity stays at HIGH or below. `allow_term_lookup` is off. When the user turns it on, the host may look up one term. The server does not send candidate text.
10. Korean, China, Iran, and Russia anchors are curated at build time. The tool does not contact those sources at runtime.
11. One offline HTML briefing, in Korean or English, after the caller confirms the language. Internal identifiers are shown as plain labels. Source links stay in the JSON and are not written into the page.
12. Employer and profile checks that use official APIs or pages the operator already saved. The server does not crawl LinkedIn or Facebook and does not bypass access controls.

License: MIT. Copyright 2026 Asadal Intelligence. Feedback: asadalintelligence@gmail.com. The sender is the person writing the message.
