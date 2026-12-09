# Source review

**Product:** amhaeng  
**Cut-off for the phrase register:** 24 November 2026  
**Rule:** A phrase enters `detectors/published_tradecraft.py` only when this note can name the organization, the title, the date, and the URL of a page that was actually read. Living in a country, a personal name, and an income figure are not applicant indicators.

The product scope is the DPRK, Iran, Russia, and China (PRC). This register is about phrases, not about residence.

## Counts

Twenty-seven sources were read for the phrase register, in that pass or the one just before it. Nine of them cite a rule added there. Five more describe tradecraft the repository already scored, and they did not add a phrase. Thirteen were read and not encoded. Thirty-three named outlets were not opened. They contribute no rule.

The Microsoft Jasper Sleet post of 30 June 2025 is already cited in `rules/resume_ttp.json`. That page was not re-opened for this register, so it is not inside the 27.

## 1. Encoded

| Indicator | Weight | What the text must contain | Source |
| --- | --- | --- | --- |
| `passport_control_claim` | 18 | The writer says a passport was taken or is held | TJWG, Transnational Repression Issue Brief No. 1, October 2025. https://www.tjwg.org/wp-content/uploads/2025/10/TNR-IB-No.-1-Final-EN.pdf |
| `designated_front_name` | 32 | `Chonsurim Trading` or `Korea Osong Shipping` | US Treasury, press release JY2790, 16 January 2025. https://home.treasury.gov/news/press-releases/jy2790 |
| `designated_front_name` | 32 | `Yanbian Silverstar` or `Volasys Silver Star` | 38 North, "The Global Threat of DPRK IT Workers," 7 October 2025. https://www.38north.org/2025/10/the-global-threat-of-dprk-it-workers/ |
| `laptop_farm_shipping` | 20 | An offer to pay someone to host a laptop | 38 North, "What We Learned Inside a North Korean Internet Server," 22 April 2024. https://www.38north.org/2024/04/what-we-learned-inside-a-north-korean-internet-server-how-well-do-you-know-your-partners/ |
| `laptop_farm_shipping` | 20 | A police report that a company laptop was stolen | CrowdStrike, "U.S. Government Disrupts FAMOUS CHOLLIMA Operation," 13 October 2026. https://www.crowdstrike.com/en-us/blog/fbi-disrupts-famous-chollima-operation-with-crowdstrike-assistance/ |
| `account_rental` | 22 | Renting an Upwork or Freelancer account, or a pre-verified account | ROK Ministry of Foreign Affairs, joint advisory posted 22 February 2023. https://www.mofa.go.kr/www/brd/m_25605/view.do?seq=1 — and the 7 October 2025 38 North article |
| `domestic_network_stack` | 0 in the current code | `Red Star OS` or `Kwangmyong` | Liberty in North Korea, "Foreign Media in North Korea," 22 April 2022. https://libertyinnorthkorea.org/blog/foreign-media-in-north-korea-how-kpop-is-challenging-the-regime |
| `face_swap_instruction` | 22 | Face-swap, face-masking, or the Korean equivalents | CNN, 5 August 2025. https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html |
| `interview_evasion` | 12 | A coaching line about two devices or a dead laptop microphone | Same CNN article |
| `known_family_artifact` | 30 | `BeaverTail`, `InvisibleFerret`, or the `~/.npl` stage path | Palo Alto Networks Unit 42, page updated 1 December 2023. https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/ |
| `claim_language_contradiction` | 28 | An explicit claim plus repeated orthographic markers | Analytic gate. FBI IC3 PSA I-101326-PSA, 13 October 2026, https://www.ic3.gov/ . Not an origin finding |

A string match on a designated name is a lead about the name. It is not a finding about the person who typed it. Quotation and research are benign explanations.

`Osong` alone does not match. The rule requires `Korea Osong Shipping` or `Osong Shipping`.

The Red Star / Kwangmyong row is weight 0 in the code. The page describes the OS in a media-control piece. It does not tie the string to a hiring artifact. The table keeps the citation. The weight in code wins.

## 2. Already covered, no new phrase

| Source | What it said | Already present |
| --- | --- | --- |
| CrowdStrike 2025 Global Threat Report, Famous Chollima section | Coding-challenge delivery of BeaverTail and InvisibleFerret; laptops sent to a farm | `rules/supply_chain_ioc.json`; `laptop_farm_shipping` |
| INSS Issue Brief No. 914, 13 November 2026 | False résumés, a proxy interview, laptops at a facilitator's site | `laptop_farm_shipping`, `interview_evasion` |
| Okta, "How AI services power the DPRK's IT contracting scams," April 2025 | Facilitators receive laptops and install remote-management tools | `laptop_farm_shipping`, remote-tool names in `rules/resume_ttp.json` |
| US State Department public alert | Third-party accounts, crypto pay, laptop farms | `crypto_salary`, `laptop_farm_shipping` |
| Chainalysis note on DPRK IT-worker laundering | Stablecoin salary and an OTC off-ramp | `crypto_salary`. No new phrase |

## 3. Read, and not encoded

| Source | Why it did not become a rule |
| --- | --- |
| TJWG, Transnational Repression: China | Passport control is already the rule above. A named repatriation case is not an applicant indicator. "Lives in China" is not scored |
| TJWG, "13 Years of the Death Penalty," April 2026 | People sent as students who then do other work is too coarse. A student visa plus an IT job is an ordinary biography |
| TJWG paper for the Special Rapporteur, 15 February 2024 | No new text pattern |
| ROK MOFA press note, 31 July 2026 | Announces a joint advisory. The note itself has no operational phrase |
| Yonhap, 23 October 2026 | Overlaps the CNN and MOFA rules. No stable new string |
| Microsoft, Sapphire Sleet macOS write-up, 16 April 2026 | Hashes and lure filenames were not copied into the hiring matcher |
| Microsoft, Cyberwarcon write-up, 22 November 2024 | No résumé phrase in the excerpt |
| CSIS, two DPRK IT-worker analyses | Country lists. Residence is not scored |
| Reuters, 21 November 2023 | Fake names and interview scripts. A generic "script" phrase is too weak |
| Daily NK English, MSMT 2025, 38 North December 2024 | Country lists, a quota sentence that was not in the article body, an income range. Not text detectors |

The 7 October 2025 38 North article also says workers use ChatGPT to prepare for interviews. That habit is ordinary and is not a rule.

## 4. Not opened, so not encoded

Nothing from these outlets is in the rules, because the pages were not opened: NIS as a standalone product, NCSC, KISA, Ministry of Unification publications, KINU, Asan Institute, a MOFA sanctions list, AhnLab ASEC, S2W, Genians, the Financial Security Institute, the UN Panel of Experts PDF, Rewards for Justice, a US-ROK-Japan joint statement, UK NCSC, RAND, CNAS, RUSI, Recorded Future, a Mandiant article body, Sophos, Elliptic, TRM Labs, Wall Street Journal, Bloomberg, Wired, The Record, NK News, NK Pro, KBS, MBC, Hankyoreh, JoongAng Ilbo.

OtterCookie was not encoded. No page read for this register used that name next to a stable string.

## 5. Search providers

`detectors/search_providers.py` calls official JSON APIs only. It does not request `google.com/search` or `bing.com/search` HTML. Microsoft retired the public Bing Web Search API on 11 August 2025. A legacy `BING_SEARCH_KEY` still goes only to the Bing v7 JSON endpoint.

`rules/job_portals.json` lists hosts that answered an HTTPS request from the build environment on 24 November 2026. Freemoa and NaukriGulf did not answer and are omitted.

## 6. Where the same text rules run

The same text rules run on résumé PDF, DOCX, TXT, and MD; on code comments, docstrings, string literals, and README files in a take-home; and on GitHub commit messages, README bodies, and issue or pull-request text when that text is already in the snapshot. The live GitHub audit fetches one README and one issue page when the request budget still allows it. All of that text is untrusted.

`reference_context` is shown by default. It is not a decision. Hiding it with `AMHAENG_LINGUISTIC_CONTEXT=0` hides the observation. It does not turn the markers into a nationality score.

## 7. Anchors added later, curated at build time

The Korean anchor file, the China checks, and the Iran and Russia script checks were added after this phrase register. They are curated when the package is built. The running tool does not contact the sources.

Named, not copied:

- 평양문화어보호법 (18 January 2023, 65 articles), via the NK Law Information Center, research use. Paraphrased. Articles 2, 20, 21, 22, 44, 40–42, and 46.
- 국립국어원 표준국어대사전 and 겨레말큰사전.
- KCNA Watch copies of 조선중앙통신, 로동신문, 민주조선, 내나라, and DPRK foreign-ministry statements. Outlet names only. No article text and no KCNA links.
- FBI IC3 PSA I-101326-PSA, for the rule that one weak indicator is not enough.

No sanctions list is ingested. A city name in a company line is a claim check, not a list lookup.
