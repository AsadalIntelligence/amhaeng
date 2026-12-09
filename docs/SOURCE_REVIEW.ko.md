# 출처 메모

**제품:** amhaeng  
**문장 등재부를 닫은 날:** 2026년 11월 24일  
**규칙:** 문장이 `detectors/published_tradecraft.py`에 들어가려면, 실제로 읽은 페이지의 기관, 제목, 날짜, URL을 이 메모가 댈 수 있어야 합니다. 어느 나라에 산다는 말, 사람 이름, 소득 숫자는 지원자 지표가 아닙니다.

제품 범위는 북한, 이란, 러시아, 중국(PRC)입니다. 이 등재부는 문장에 대한 것이고, 거주에 대한 것이 아닙니다.

## 개수

문장 등재부를 위해 스물일곱 곳을 읽었습니다. 그중 아홉이 그때 더한 규칙의 인용입니다. 다섯은 저장소가 이미 점수로 두던 수법이라 새 문장을 더하지 않았습니다. 열세 곳은 읽고 규칙으로 만들지 않았습니다. 서른세 곳은 열지 않았고, 그래서 규칙이 없습니다.

Microsoft Jasper Sleet 글(2025년 6월 30일)은 이미 `rules/resume_ttp.json`에 인용되어 있습니다. 이 등재부를 위해 다시 열지 않았으므로 스물일곱에 넣지 않습니다.

## 1. 규칙으로 넣은 것

| 지표 | 가중치 | 글에 있어야 하는 것 | 출처 |
| --- | --- | --- | --- |
| `passport_control_claim` | 18 | 여권을 빼앗겼거나 보관 중이라고 함 | TJWG, 2025년 10월. https://www.tjwg.org/wp-content/uploads/2025/10/TNR-IB-No.-1-Final-EN.pdf |
| `designated_front_name` | 32 | `Chonsurim Trading` 또는 `Korea Osong Shipping` | 미국 재무부 JY2790, 2025-01-16. https://home.treasury.gov/news/press-releases/jy2790 |
| `designated_front_name` | 32 | `Yanbian Silverstar` 또는 `Volasys Silver Star` | 38 North, 2025-10-07. https://www.38north.org/2025/10/the-global-threat-of-dprk-it-workers/ |
| `laptop_farm_shipping` | 20 | 노트북을 맡아 주면 돈을 주겠다는 제안 | 38 North, 2024-04-22. https://www.38north.org/2024/04/what-we-learned-inside-a-north-korean-internet-server-how-well-do-you-know-your-partners/ |
| `laptop_farm_shipping` | 20 | 회사 노트북을 도둑맞았다는 경찰 기록 | CrowdStrike, 2026-10-13. https://www.crowdstrike.com/en-us/blog/fbi-disrupts-famous-chollima-operation-with-crowdstrike-assistance/ |
| `account_rental` | 22 | Upwork나 Freelancer 계정을 빌리거나, 이미 인증된 계정을 빌림 | 외교부 공동 권고, 2023-02-22 게시. https://www.mofa.go.kr/www/brd/m_25605/view.do?seq=1 와 위 38 North 글 |
| `domestic_network_stack` | 현재 코드에서는 0 | `Red Star OS` 또는 `Kwangmyong` | LiNK, 2022-04-22. https://libertyinnorthkorea.org/blog/foreign-media-in-north-korea-how-kpop-is-challenging-the-regime |
| `face_swap_instruction` | 22 | 얼굴 바꾸기, 페이스 마스킹, 또는 같은 뜻의 한국어 | CNN, 2025-08-05. https://www.cnn.com/interactive/2025/08/05/world/north-korea-it-worker-scheme-vis-intl-hnk/index.html |
| `interview_evasion` | 12 | 기기 두 대, 또는 노트북 마이크가 죽었다는 연습 문장 | 같은 CNN 글 |
| `known_family_artifact` | 30 | `BeaverTail`, `InvisibleFerret`, 또는 `~/.npl` 단계 경로 | Unit 42, 2023-12-01 갱신. https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/ |
| `claim_language_contradiction` | 28 | 명시적 주장과 반복된 철자 표지 | 분석용 문. FBI IC3 PSA, 2026-10-13, https://www.ic3.gov/ . 출신 판정이 아님 |

지정된 이름이 일치하는 것은 그 이름에 대한 단서입니다. 그 글을 친 사람에 대한 결론이 아닙니다. 인용과 연구는 정상 해명입니다.

`Osong`만으로는 맞지 않습니다. `Korea Osong Shipping` 또는 `Osong Shipping`이 있어야 합니다.

붉은별과 광명 줄은 코드에서 가중치 0입니다. 그 페이지는 매체 통제 이야기지, 채용 자료에 그 문자열이 남는다고 말하지 않습니다. 표에는 인용을 남기고, 가중치는 코드가 이깁니다.

## 2. 이미 있어서 문장을 더하지 않은 것

| 출처 | 무슨 이야기였나 | 이미 있는 것 |
| --- | --- | --- |
| CrowdStrike 2025 위협 보고서, Famous Chollima | 코딩 과제로 BeaverTail과 InvisibleFerret를 전달하고, 노트북을 팜으로 보냄 | `rules/supply_chain_ioc.json`, `laptop_farm_shipping` |
| INSS 이슈브리프 914, 2026-11-13 | 거짓 이력서, 대리 면접, 조력자 자리의 노트북 | `laptop_farm_shipping`, `interview_evasion` |
| Okta, 2025년 4월 | 조력자가 노트북을 받고 원격 관리 도구를 설치 | `laptop_farm_shipping`, `rules/resume_ttp.json`의 원격 도구 이름 |
| 미국 국무부 공개 경보 | 제3자 계정, 코인 급여, 노트북 팜 | `crypto_salary`, `laptop_farm_shipping` |
| Chainalysis의 IT 근로 세탁 메모 | 스테이블코인 급여와 장외 출금 | `crypto_salary`. 새 문장 없음 |

## 3. 읽었지만 규칙으로 만들지 않은 것

| 출처 | 왜 규칙이 아닌가 |
| --- | --- |
| TJWG, 중국 초국적 탄압 | 여권 통제는 이미 위의 규칙입니다. 송환 사건 이름은 지원자 지표가 아닙니다. "중국에 산다"는 점수가 아닙니다 |
| TJWG, 사형 13년, 2026년 4월 | 학생으로 보냈다가 다른 일을 했다는 이야기는 너무 넓습니다. 학생 비자와 IT 직장은 평범한 이력입니다 |
| TJWG, 특별보고관 제출, 2024-02-15 | 새 문장 패턴이 없습니다 |
| 외교부 보도자료, 2026-07-31 | 공동 권고를 알릴 뿐, 운영 문장이 없습니다 |
| 연합뉴스, 2026-10-23 | CNN·외교부 규칙과 겹칩니다. 안정된 새 문자열이 없습니다 |
| Microsoft, Sapphire Sleet macOS, 2026-04-16 | 해시와 유인 파일 이름은 채용 검사에 넣지 않았습니다 |
| Microsoft, Cyberwarcon, 2024-11-22 | 발췌에 이력서 문장이 없습니다 |
| CSIS 분석 두 편 | 나라 목록입니다. 거주는 점수가 아닙니다 |
| Reuters, 2023-11-21 | 가짜 이름과 면접 대본. "대본"이라는 일반 단어는 너무 약합니다 |
| Daily NK 영어, MSMT 2025, 38 North 2024년 12월 | 나라 목록, 기사 본문에 없던 할당 문장, 소득 범위. 문장 탐지기가 아닙니다 |

2025년 10월 7일 38 North 글은 면접 준비에 ChatGPT를 쓴다고도 합니다. 그 습관은 평범해서 규칙이 아닙니다.

## 4. 열지 않아서 넣지 않은 곳

페이지를 열지 않았으므로 규칙에 없습니다. 국정원 단독 간행물, NCSC, KISA, 통일부 발간 페이지, KINU, 아산정책연구원, 외교부 독자 제재 목록, 안랩 ASEC, S2W, 지니언스, 금융보안원, 유엔 1718 전문가 패널 PDF, Rewards for Justice, 한미일 공동성명 본문, 영국 NCSC, RAND, CNAS, RUSI, Recorded Future, Mandiant 기사 본문, Sophos, Elliptic, TRM Labs, Wall Street Journal, Bloomberg, Wired, The Record, NK News, NK Pro, KBS, MBC, 한겨레, 중앙일보.

OtterCookie는 넣지 않았습니다. 이 등재부에서 읽은 페이지가 그 이름을 안정된 문자열과 같이 쓰지 않았습니다.

## 5. 검색 제공자

`detectors/search_providers.py`는 공식 JSON API만 호출합니다. `google.com/search`나 `bing.com/search` HTML을 요청하지 않습니다. Microsoft는 2025년 8월 11일에 공개 Bing Web Search API를 종료했습니다. 예전 `BING_SEARCH_KEY`도 Bing v7 JSON 끝점으로만 갑니다.

`rules/job_portals.json`은 2026년 11월 24일에 빌드 환경에서 HTTPS 응답을 준 호스트입니다. 프리모아와 NaukriGulf는 응답하지 않아서 빠졌습니다.

## 6. 같은 문장 규칙이 도는 곳

같은 문장 규칙이 이력서 PDF, DOCX, TXT, MD, 과제의 주석·독스트링·문자열·README, 스냅샷에 이미 있는 GitHub 커밋 메시지·README·이슈·풀 리퀘스트에 적용됩니다. 실시간 GitHub 감사는 요청 예산이 남을 때 README 하나와 이슈 페이지 하나를 가져옵니다. 그 글은 모두 신뢰할 수 없습니다.

`reference_context`는 기본으로 보입니다. 결정이 아닙니다. `AMHAENG_LINGUISTIC_CONTEXT=0`으로 숨겨도 표지가 국적 점수가 되지는 않습니다.

## 7. 나중에 넣은 앵커

한국어 앵커 파일, 중국 검사, 이란·러시아 문자 검사는 이 문장 등재부 다음에 넣었습니다. 패키지를 만들 때 골라 둡니다. 실행 중인 도구는 그 출처에 접속하지 않습니다.

이름은 적고, 본문은 베끼지 않습니다.

- 평양문화어보호법(2023년 1월 18일, 65개 조). 북한법률정보센터, 연구용. 풀어 적음. 제2조, 제20조, 제21조, 제22조, 제44조, 제40–42조, 제46조.
- 국립국어원 표준국어대사전, 겨레말큰사전.
- KCNA Watch에 있는 조선중앙통신, 로동신문, 민주조선, 내나라, 외무성 발표 사본. 매체 이름만. 기사 본문과 KCNA 링크는 없습니다.
- FBI IC3 PSA I-101326-PSA. 약한 지표 하나로는 부족하다는 규칙.

제재 목록은 가져오지 않습니다. 회사 줄에 나온 도시 이름은 주장 검사이고, 목록 조회가 아닙니다.
