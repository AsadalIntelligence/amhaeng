# Methodology

**Product:** amhaeng  
**Status:** The numbers are not calibrated. A labeled set of cases is planned and is not built.

## In short

The numeric weights are a review aid. Language and script stay at weight 0 unless an explicit claim and repeated markers are both present. That single check is `claim_language_contradiction` (weight 28), plus 22 when double angle brackets sit in the same contradicting text. It is not an origin finding. No threshold below was fit to a labeled corpus.

The scope is the DPRK, Iran, Russia, and China (PRC).

## Where the rules come from

Weights live in `rules/*.json` and in a few constants in the detectors. If this file and the JSON disagree, the JSON and the code win.

The Korean anchors, the China checks, and the Iran and Russia script checks are curated when the package is built. The tool never contacts those sources at runtime. It does not download articles, and it does not copy their text into the rules. Names only:

- 평양문화어보호법, 18 January 2023, 65 articles, through the NK Law Information Center (nk-law.kr), for research. The anchors follow articles 2, 20, 21, 22, 44, 40–42, and 46. The statute is paraphrased, not redistributed.
- 국립국어원 표준국어대사전 and 겨레말큰사전 (gyeoremal.or.kr), for the southern form next to the northern form.
- KCNA Watch copies of 조선중앙통신, 로동신문, 민주조선, 내나라, and DPRK foreign-ministry statements. Outlet names only. No KCNA links are shipped.
- FBI IC3 PSA I-101326-PSA, 13 October 2026. No single indicator is enough.

`allow_term_lookup` is off. When the user turns it on, the host may look up one suspicious term with its own sanctioned search. The candidate's text, name, email, and other personal data are not sent. The result comes back as a host assessment and goes through the same quote check and caps.

The anchor list is short on purpose. The host generalizes and must quote text the user actually supplied. Hiring chats are rarely in Korean, so the useful leftovers are in GitHub source, take-home outputs, and document metadata.

## Score and priority

1. `risk_score` is the sum of scored indicator weights after per-category caps, clipped to 0–100. The combined briefing also shrinks repeated hits and refuses CRITICAL from one source.
2. Severity bands: LOW 0–24, MEDIUM 25–49, HIGH 50–74, CRITICAL 75–100.
3. `verification_priority` is P1 for HIGH, CRITICAL, or a hidden instruction; P2 for MEDIUM; P3 otherwise.
4. Language and script hits are forced to weight 0. They add weight only through one claim-contradiction indicator. Font, locale tag, and creator-tool hits stay at weight 0. `《》` alone is a watch item and scores 0. With other markers and a contradicting claim it adds 22 to that one check.

## What is scored

Résumé, GitHub, take-home, and chat checks live in their own modules and rule files. Representative ideas, not a second source of truth:

- A laptop shipped to someone else, crypto or unusual payroll, timelines that cannot fit, and VoIP product names. Missing age is not a hit. UTC+9 is not scored.
- A Cyrillic lookalike inside a Latin word, stray zero-width characters outside ordinary script, and a hidden instruction. These are document integrity, not origin.
- Install hooks, a fetch next to `eval` / `exec`, long opaque blobs, and package names tied to a public report. Foreign-script comments are weight 0.
- GitHub account age, copied history, and a one-hop ring count. Unauthenticated collection stops at 30 HTTP calls.

China checks (simplified characters or mainland words against a Taiwan or Hong Kong claim, GB-family encoding names, WeChat Pay / Alipay / UnionPay against a non-mainland residence, UTC+8 against an incompatible place, a blocked-network remark, a talent pitch or sensitive-tech ask, PRC hosting, a Liaoning border-city contractor) score only when the claim contradicts them. Iran-only letters, Iran digits, a Solar Hijri year, and UTC+3:30 score only against an explicit origin outside Iran. Russian-only letters, Windows-1251 or KOI8-R, and a wrong-keyboard string such as `ghbdtn` score only against a Ukraine claim or another explicit non-Russian origin. The script alone never scores.

`reference_context` states the observation in Korean and English and lists benign explanations: a resettled person, a Joseonjok writer, a Yanbian quotation, a researcher, copied text. The block is non-determinative. `linguistic_context_weighted` stays false.

`protected_attribute_guard` on every result: `nationality_inferred` is false, `linguistic_context_weighted` is false, and `linguistic_context_shown` is true when the section is on.

## Sources already in the code

| Topic | Source |
| --- | --- |
| No single indicator; high false-positive risk | FBI IC3 PSA I-101326-PSA, 13 October 2026, https://www.ic3.gov/ |
| Facilitators, laptop farms, remote tools | Microsoft Jasper Sleet, 30 June 2025 |
| Interview heuristics | SEAL DPRK IT-worker framework |
| Fake assignment malware | Palo Alto Networks Unit 42 |
| UTC+9 shared | IANA, Asia/Seoul and Asia/Pyongyang |
| Account-age and ring checklist shape | https://github.com/sharsil/gh-fake-analyzer (not vendored) |
| Hiring-law exposure the design avoids | EEOC, NYC Local Law 144, 채용절차법, 개인정보보호법, GDPR, EU AI Act |
| Phrase register | `docs/SOURCE_REVIEW.md` |

## Calibration

Uncalibrated. Precision and recall on real cases are not estimated. The synthetic personas in `tests/demo_simulation.py` lock behavior: a consistent developer stays LOW, a bundle of contradictions and a hidden instruction reaches P1, a take-home trap reaches CRITICAL, and a control that only shows script stays at score 0. Until a labeled set exists, treat every threshold as a review aid.

## Known limits

1. Phrase hits false-positive. "TextNow" and "USDT" appear in legitimate work. The indicator says so. Do not use it alone.
2. Timeline hits miss when the résumé omits dates. The tool does not invent an age.
3. Timestamps can be forged. UTC+9 is never a hit.
4. Author/committer gaps from rebase are capped low on purpose.
5. A real small team can look like a closed ring. The result keeps a count, not names.
6. Any rewrite removes spelling. That is why spelling does not score by itself.
7. Hidden-instruction detection is a phrase list. A novel instruction that shares no listed string is missed.
8. A comment in another script does not score. A payload that is only a comment is context.
9. Surnames 리, 류, and 라, literary 동무, colloquial 일없다, ordinary spacing slips, and a southern text quoting the north do not score.
10. One simplified character, Japanese text, Arabic letters, and Ukrainian letters do not score as the Iran, Russia, or China checks.

## Confidence

Moderate that this note matches the code on this branch. Low that any weight is the right number. Read the JSON before quoting a number outside the repository.
