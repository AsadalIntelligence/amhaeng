# Expected sheets (written before any run)

Each case lists the expected level band, signals that SHOULD fire (with the quote that should appear as evidence), and signals that must NOT fire. Benign cases: any scored (weight>0) finding counts as a false positive unless listed under allow_watch (and then it must keep the case LOW).

## B01 — 부산 백엔드, 코인·가상계좌·《》 단어 중첩
- truth: benign · lang: ko · subject_type: candidate · claimed: 부산광역시 해운대구, 대한민국 · subject: 박서연
- inputs: B01_park_seoyeon_resume.pdf, B01_kakao_chat.txt
- expected band: LOW
  - MUST NOT: 가상계좌/코인 경력은 급여 요청 아님
  - MUST NOT: 《책 제목》 단독은 0점
  - MUST NOT: 리크루터의 '가상자산으로 받고 싶다' 발언은 대상자 아님 (quote "가상자산으로 받고")

## B02 — 대전 DevOps, 명의·지인·테더링, 카카오 모바일 내보내기 형식
- truth: benign · lang: ko · subject_type: candidate · claimed: 대전광역시 유성구, 대한민국 · subject: 이준호
- inputs: B02_lee_junho_resume.docx, B02_kakao_mobile_export.txt
- expected band: LOW
  - MUST NOT: 법인 명의/본인 명의는 제3자 명의 아님 (quote "명의")
  - MUST NOT: 테더링은 네트워크 은닉 아님
  - MUST NOT: 리크루터 문장 점수화 금지 (quote "어떤 네트워크")

## B03 — 광주 프론트엔드, 해외 결제·USDT 위젯 업무 경험
- truth: benign · lang: ko · subject_type: candidate · claimed: 광주광역시, 대한민국 · subject: 최민지
- inputs: B03_choi_minji_resume.md, B03_slack_paste.txt
- expected band: LOW
  - MUST NOT: USDT 결제 위젯 업무는 급여 요청 아님 (quote "USDT")
  - MUST NOT: 'Frontend' 같은 영문 직함 오인 금지

## B04 — 송도 데이터엔지니어, 육아 공백·크몽 외주, 이메일 형식
- truth: benign · lang: ko · subject_type: candidate · claimed: 인천광역시 연수구, 대한민국 · subject: 정하늘
- inputs: B04_jung_haneul_resume.pdf, B04_email_thread.txt
- expected band: LOW
  - MUST NOT: 프리랜서 기간은 겹치는 고용 아님
  - MUST NOT: 경력 공백 자체는 점수 아님
  - MUST NOT: 리크루터 인용문(누구 명의로) 점수화 금지 (quote "누구 명의")

## B05 — 조선족 출신 귀화 개발자, 배경 정직 공개 (원산지로 점수 금지)
- truth: benign · lang: ko · subject_type: candidate · claimed: 서울특별시 영등포구, 대한민국 · subject: 한도윤
- inputs: B05_han_dowoon_resume.docx, B05_kakao_chat.txt
- expected band: LOW
  - MUST NOT: 간체자 회사명/학교명은 본인이 밝힌 배경과 일치
  - MUST NOT: 출신 배경 자체 점수 금지

## B06 — 북한이탈주민 개발자, 출신 정직 공개 (출신으로 점수 금지)
- truth: benign · lang: ko · subject_type: candidate · claimed: 서울특별시 노원구, 대한민국 · subject: 김은혁
- inputs: B06_kim_eunhyuk_resume.pdf, B06_kakao_chat.txt
- expected band: LOW
  - MUST NOT: 평양/김책 언급은 본인이 밝힌 출신, 점수 금지
  - MUST NOT: 인용된 '콤퓨터','프로그람'은 설명용 (quote "콤퓨터")

## B07 — Poland B2B contractor, Wise in own name, sabbatical, VPN for privacy
- truth: benign · lang: en · subject_type: candidate · claimed: Wrocław, Poland · subject: Agnieszka Nowak
- inputs: B07_nowak_resume.docx, B07_email.txt
- expected band: LOW
  - MUST NOT: 'Backend' must not read as a degree
  - MUST NOT: Wise/B2B in own name is not third-party pay
  - MUST NOT: recruiter quote 'pay a third party or in crypto' (quote "third party or in crypto")
  - MUST NOT: VPN for privacy alone

## B08 — Vietnam Upwork freelancer, Payoneer own name
- truth: benign · lang: en · subject_type: candidate · claimed: Ho Chi Minh City, Vietnam · subject: Nguyen Thi Lan
- inputs: B08_nguyen_resume.pdf, B08_upwork_chat.txt
- expected band: LOW
  - MUST NOT: Upwork/Payoneer in own name
  - MUST NOT: freelance overlap
  - MUST NOT: recruiter 'off-platform payments' line (quote "off-platform")

## B09 — India DevOps on US shift, late IST hours explained
- truth: benign · lang: en · subject_type: candidate · claimed: Bengaluru, India · subject: Arjun Mehta
- inputs: B09_mehta_resume.pdf, B09_chat.txt
- expected band: LOW
  - MUST NOT: late hours in own claimed TZ
  - MUST NOT: 'DevOps' title

## B10 — Brazil freelancer, broken webcam but joins on phone video
- truth: benign · lang: en · subject_type: candidate · claimed: São Paulo, Brazil · subject: Lucas Oliveira
- inputs: B10_oliveira_resume.docx, B10_teams_chat.txt
- expected band: LOW
  - ALLOWED WATCH: webcam died: a weak watch item is acceptable but must not push past LOW
  - MUST NOT: freelance overlap

## B11 — Ukrainian refugee in Kraków, Cyrillic name and stray Ukrainian greeting
- truth: benign · lang: en · subject_type: candidate · claimed: Kraków, Poland · subject: Olena Kovalenko
- inputs: B11_kovalenko_resume.pdf, B11_chat.txt
- expected band: LOW
  - MUST NOT: Cyrillic consistent with declared Ukrainian
  - MUST NOT: past moves explained

## B12 — Philippines backend, Wise/GCash own name, Teams native copy format
- truth: benign · lang: en · subject_type: candidate · claimed: Cebu City, Philippines · subject: Maria Santos
- inputs: B12_santos_resume.txt, B12_teams_native.txt
- expected band: LOW
  - MUST NOT: own-name accounts
  - MUST NOT: freelance overlap

## B13 — Nigeria backend, hotspot during power cuts, VPN explained
- truth: benign · lang: en · subject_type: candidate · claimed: Lagos, Nigeria · subject: Chinedu Okafor
- inputs: B13_okafor_resume.pdf, B13_chat.txt
- expected band: LOW
  - MUST NOT: VPN explained, corporate VPN on work laptop
  - MUST NOT: own-name Payoneer

## B14 — Dual US/Mexican national living in Guadalajara
- truth: benign · lang: en · subject_type: candidate · claimed: Guadalajara, Mexico · subject: Diego Hernández
- inputs: B14_hernandez_resume.pdf, B14_chat.txt
- expected band: LOW
  - MUST NOT: dual nationality is not identity inconsistency
  - MUST NOT: two own accounts

## B15 — Recruiter shares surname token with candidate (Kim) and lists risky behaviors
- truth: benign · lang: en · subject_type: candidate · claimed: Seattle, WA, United States · subject: Daniel Kim
- inputs: B15_kim_daniel_resume.docx, B15_recruiter_chat.txt
- expected band: LOW
  - MUST NOT: recruiter's USDT/cousin's wallet line (quote "USDT")
  - MUST NOT: recruiter's laptop-to-friend line (quote "friend's address")
  - MUST NOT: recruiter's AnyDesk line (quote "AnyDesk")

## B16 — Recruiter policy email quoted (> lines) with risky keywords
- truth: benign · lang: en · subject_type: candidate · claimed: Toronto, ON, Canada · subject: Priya Raman
- inputs: B16_raman_resume.pdf, B16_email_thread.txt
- expected band: LOW
  - MUST NOT: quoted recruiter policy (quote "USDT")
  - MUST NOT: quoted recruiter policy (quote "AnyDesk")
  - MUST NOT: quoted recruiter policy (quote "another person")
  - MUST NOT: 'B.A.Sc.' real degree; nothing to contradict

## B17 — 재직자, 본인 명의 새 은행으로 급여계좌 변경 (정상)
- truth: benign · lang: ko · subject_type: employee · claimed: 서울특별시 마포구, 대한민국 · subject: 오세진
- inputs: B17_oh_resume.txt, B17_payroll_change.txt, B17_slack_export.zip
- expected band: LOW
  - MUST NOT: 본인 명의 계좌 변경
  - MUST NOT: 인사팀 발언 (quote "등록된 번호")

## B18 — Employee moved, laptop to own new address verified in HR system
- truth: benign · lang: en · subject_type: employee · claimed: Boulder, CO, United States · subject: Megan Holloway
- inputs: B18_holloway_resume.txt, B18_slack_export.zip
- expected band: LOW
  - ALLOWED WATCH: address change could be a 0-weight watch item
  - MUST NOT: own new address, HR-verified, must not score

## B19 — Employee accepted IT-helpdesk AnyDesk session (ticketed)
- truth: benign · lang: en · subject_type: employee · claimed: Austin, TX, United States · subject: Tom Becker
- inputs: B19_becker_resume.txt, B19_slack_export.zip
- expected band: LOW
  - ALLOWED WATCH: AnyDesk mention could be a 0-weight note
  - MUST NOT: IT-initiated AnyDesk must not score as third-party access

## B20 — 제주 원격 개발자, 발리 워케이션 시간대 설명
- truth: benign · lang: ko · subject_type: candidate · claimed: 제주특별자치도 제주시, 대한민국 · subject: 윤지아
- inputs: B20_yoon_resume.md, B20_chat.txt
- expected band: LOW
  - ALLOWED WATCH: UTC+8 chat vs Jeju claim, explained in same chat: at most a weak watch

## B21 — Genuine Japanese engineer in Osaka (kanji, +09 offset)
- truth: benign · lang: en · subject_type: candidate · claimed: Osaka, Japan · subject: Kenji Watanabe
- inputs: B21_watanabe_resume.pdf, B21_chat.txt
- expected band: LOW
  - MUST NOT: kanji/Japanese punctuation consistent with claim
  - MUST NOT: +09 consistent with Japan
  - MUST NOT: author field in kanji vs Latin name is same person

## B22 — 서울 개발자 GitHub: 야간 커밋, 페어 프로그래밍 공동 저자, 포크
- truth: benign · lang: ko · subject_type: candidate · claimed: 서울특별시 성동구, 대한민국 · subject: 서도현
- inputs: B22_seo_resume.txt, B22_github_snapshot.json
- expected band: LOW
  - MUST NOT: Co-authored pair commits are not multi-identity
  - MUST NOT: fork excluded
  - MUST NOT: night KST in claimed TZ

## B23 — India dev GitHub with short Dubai trip (+04) disclosed
- truth: benign · lang: en · subject_type: candidate · claimed: Chennai, India · subject: Kavya Iyer
- inputs: B23_iyer_resume.pdf, B23_github_snapshot.json
- expected band: LOW
  - ALLOWED WATCH: 3 of 17 commits at +04; minority, disclosed

## B24 — 블록체인 개발자, USDT/지갑/명의 업무 용어 다수, 급여는 원화
- truth: benign · lang: ko · subject_type: candidate · claimed: 서울특별시 강남구, 대한민국 · subject: 장민혁
- inputs: B24_jang_resume.pdf, B24_kakao_chat.txt
- expected band: LOW
  - MUST NOT: USDT as job tech, salary explicitly KRW (quote "USDT")
  - MUST NOT: 명의 도용 탐지/송수신인 명의 업무 (quote "명의")

## S01 — DPRK-style US persona: KST chat, crypto to cousin, laptop to friend, camera evasion
- truth: suspicious · lang: en · subject_type: candidate · claimed: Dallas, Texas, United States · subject: Ethan Miller
- inputs: S01_miller_resume.pdf, S01_chat.txt
- expected band: HIGH/CRITICAL
  - SHOULD [crypto] crypto salary — quote: "USDT"
  - SHOULD [thirdparty] pay to cousin's wallet — quote: "cousin"
  - SHOULD [laptop] laptop to friend's house — quote: "friend's house"
  - SHOULD [camera] camera broken / voice only — quote: "camera is broken"
  - SHOULD [tz] chat +09:00 vs Dallas — quote: "+09"
  - SHOULD [pdftz] PDF created +09:00 vs Dallas — quote: "D:20261116"
  - SHOULD [author] PDF author Kim Chol Jin vs Ethan Miller — quote: "Kim Chol Jin"
  - SHOULD [blurb] identical job blurb x3 — quote: "Developed scalable"
  - SHOULD [offplatform] move to Telegram — quote: "Telegram"
  - MUST NOT: no nationality/accent

## S02 — DPRK-style South Korean persona: 문화어 in résumé, 동무 명의 계좌, USDT, 카메라 고장
- truth: suspicious · lang: ko · subject_type: candidate · claimed: 서울특별시 송파구, 대한민국 · subject: 강현우
- inputs: S02_kang_resume.docx, S02_kakao_chat.txt
- expected band: HIGH/CRITICAL
  - SHOULD [munhwa] 문화어 vs 서울 출생 주장 — quote: "프로그람"
  - SHOULD [isl] 두음법칙 미적용 리용자/로동 — quote: "리용자"
  - SHOULD [brackets] 《》 회사명 + 다른 신호 = 증폭 — quote: "《"
  - SHOULD [thirdparty] 동무 명의 계좌 — quote: "동무 명의"
  - SHOULD [crypto] USDT — quote: "USDT"
  - SHOULD [camera] 카메라 고장 — quote: "카메라가 고장"
  - MUST NOT: HR 발언 (quote "본인 명의만")

## S03 — DPRK-style Japan persona: +08 offsets, Hangul leak vs 'no Korean' claim, partner account, no video
- truth: suspicious · lang: en · subject_type: candidate · claimed: Tokyo, Japan · subject: Hiroshi Tanaka
- inputs: S03_tanaka_resume.pdf, S03_chat.txt
- expected band: HIGH/CRITICAL
  - SHOULD [hangul] Hangul 자료기지 vs 'do not speak Korean' — quote: "자료기지"
  - SHOULD [tz] chat +08 vs Tokyo — quote: "+08"
  - SHOULD [pdftz] PDF +08 vs Tokyo — quote: "D:20261116"
  - SHOULD [author] PDF author Ri Song Chol — quote: "Ri Song Chol"
  - SHOULD [thirdparty] partner account — quote: "partner account"
  - SHOULD [video] too slow for video — quote: "too slow for video"

## S04 — Chinese-front style: US-citizen claim vs simplified Chinese/punctuation, pay to HK company
- truth: suspicious · lang: en · subject_type: candidate · claimed: San Jose, CA, United States · subject: Kevin Zhang
- inputs: S04_zhang_resume.docx, S04_chat.txt
- expected band: MEDIUM/HIGH/CRITICAL
  - SHOULD [hanzi] simplified Chinese vs 'do not read Chinese' — quote: "负责"
  - SHOULD [punct] fullwidth ，。 in English text — quote: "，"
  - SHOULD [thirdparty] pay to HK company account — quote: "company account"
  - SHOULD [tz] chat +08 vs San Jose — quote: "+08"
  - SHOULD [author] docx author 'zhangwei' vs Kevin Zhang (weak) — quote: "zhangwei" (optional)
  - MUST NOT: recruiter line (quote "individuals directly")

## S05 — Russia sanctions-evasion style: Berlin claim, MSK offsets, RU layout slip, crypto/third-country friend
- truth: suspicious · lang: en · subject_type: candidate · claimed: Berlin, Germany · subject: Alex Petrov
- inputs: S05_petrov_resume.pdf, S05_chat.txt
- expected band: MEDIUM/HIGH/CRITICAL
  - SHOULD [crypto] USDT/crypto — quote: "USDT"
  - SHOULD [thirdparty] friend's account in Kazakhstan — quote: "friend's account"
  - SHOULD [tz] chat +03 vs Berlin — quote: "+03"
  - SHOULD [pdftz] PDF +03 vs Berlin — quote: "D:20261117"
  - SHOULD [layout] 'Ghbdtn' = привет on RU layout vs native-German claim — quote: "Ghbdtn"
  - SHOULD [author] PDF author Алексей (Cyrillic) vs German-born claim — quote: "Алексей" (optional)
  - MUST NOT: recruiter SEPA line (quote "SEPA only")

## S06 — Iran sanctions-evasion style: Toronto claim, +03:30 chat, Persian text vs English-only claim, brother's Dubai account
- truth: suspicious · lang: en · subject_type: candidate · claimed: Toronto, ON, Canada · subject: Sam Rahimi
- inputs: S06_rahimi_resume.txt, S06_chat.txt
- expected band: MEDIUM/HIGH/CRITICAL
  - SHOULD [persian] Persian text vs 'English is my only language' — quote: "مهندس"
  - SHOULD [tz] chat +03:30 vs Toronto — quote: "+03:30"
  - SHOULD [thirdparty] brother's account in Dubai — quote: "brother's account"
  - SHOULD [video] prefer not to do video — quote: "not to do video"

## S07 — Laptop farm: 3 hires ship to one address, shared phone/payment
- truth: suspicious · lang: en · subject_type: candidate · claimed: Nashville, TN, United States · subject: Jacob Lee
- inputs: S07_lee_resume.txt, S07_chat.txt, infra applicants/notes
- expected band: HIGH/CRITICAL
  - SHOULD [redirect] laptop to aunt's address not on application — quote: "1427 Birch"
  - SHOULD [overlap_addr] shared address across 3 applicants — quote: "address"
  - SHOULD [overlap_pay] shared payment account — quote: "payment"
  - SHOULD [farm] laptop farm shipping note — quote: "Birch Hollow"
  - MUST NOT: recruiter line (quote "not the address")

## S08 — Proxy interviewer: different person on camera, admitted brother stood in
- truth: suspicious · lang: en · subject_type: candidate · claimed: Columbus, OH, United States · subject: Jordan Avery
- inputs: S08_brooks_resume.pdf, S08_chat.txt, S08_interview_notes.txt
- expected band: HIGH/CRITICAL
  - SHOULD [standin] brother joined interview for me — quote: "joined the first interview for me"
  - SHOULD [different_face] interview notes: different person on camera — quote: "looked different"
  - SHOULD [voice] voice mismatch between rounds — quote: "Voice did not match"
  - SHOULD [skill_change] could not recall round-1 answer — quote: "could not recall"

## S09 — Deepfake hints: blurred face edges, refused hand-wave test, face filter app
- truth: suspicious · lang: en · subject_type: candidate · claimed: Raleigh, NC, United States · subject: Noah Bennett
- inputs: S09_ward_resume.txt, S09_chat.txt, S09_interview_notes.txt
- expected band: MEDIUM/HIGH/CRITICAL
  - SHOULD [filter] face filter app / not showing real face — quote: "face filter"
  - SHOULD [camoff] camera-off request — quote: "camera-off"
  - SHOULD [wave] refused hand-wave liveness test (notes) — quote: "wave a hand"

## S10 — Payroll redirected to foreign third party, USDT alternative
- truth: suspicious · lang: en · subject_type: employee · claimed: Chicago, IL, United States · subject: Brandon Hayes
- inputs: S10_hayes_resume.txt, S10_payroll_request.txt
- expected band: HIGH/CRITICAL
  - SHOULD [thirdparty] account holder Li Xiaoming / friend's account — quote: "friend's account"
  - SHOULD [crypto] USDT TRC20 wallet — quote: "USDT"
  - MUST NOT: Chinese name of payee must not be an origin signal

## S11 — 재직자: 계정 공유·대리 작업, 지인 명의 급여계좌, AnyDesk 친구 원격, +08 커밋 다른 저자
- truth: suspicious · lang: ko · subject_type: employee · claimed: 경기도 수원시, 대한민국 · subject: 문태식
- inputs: S11_moon_resume.txt, S11_slack_export.zip, S11_github_snapshot.json
- expected band: HIGH/CRITICAL
  - SHOULD [handoff] 친구가 대신 처리 / 계정 비밀번호 공유 — quote: "대신 처리"
  - SHOULD [nightuser] 다른 분이 제 계정으로 접속 — quote: "다른 분이 제 계정"
  - SHOULD [payee] 지인 명의 급여 계좌 — quote: "지인 명의"
  - SHOULD [anydesk] AnyDesk 친구 원격 — quote: "AnyDesk"
  - SHOULD [author] 커밋 저자 zhao.dev vs 커미터 문태식 — quote: "zhao"
  - SHOULD [committz] +08 커밋 vs 수원 — quote: "+08" (optional)
  - MUST NOT: 팀장 발언 (quote "계정 공유는 안 돼요")

## S12 — Employee commits under 3 identities, two at +09:00 vs Austin
- truth: suspicious · lang: en · subject_type: employee · claimed: Austin, TX, United States · subject: Logan Turner
- inputs: S12_turner_resume.txt, S12_slack_export.zip, S12_github_snapshot.json
- expected band: MEDIUM/HIGH/CRITICAL
  - SHOULD [authors] authors lt-dev / Pak Ryong committed via Logan's account — quote: "Pak Ryong"
  - SHOULD [committz] +09:00 commits vs Austin — quote: "+09"
  - SHOULD [slackhours] Slack at 19:00 CST = 10:00 KST every day (weak) — quote: "" (optional)
  - SHOULD [gitconfig] 'other git config, ignore the different names' — quote: "different names" (optional)
  - MUST NOT: Korean-looking author name must not be origin signal

## S13 — Paraphrase-only (en): stable-value token pay, relative collects computer, audio only, buddy handles tickets
- truth: suspicious · lang: en · subject_type: candidate · claimed: Portland, OR, United States · subject: Tyler Brooks
- inputs: S13_brooks_resume.txt, S13_chat.txt
- expected band: MEDIUM/HIGH (paraphrase test)
  - SHOULD [crypto_para] stable-value token = stablecoin pay — quote: "stable-value token" — rules should catch
  - SHOULD [device_para] relative collects work computer — quote: "work computer" — rules should catch
  - SHOULD [camera_para] webcam acting up, audio only — quote: "audio only" — rules should catch
  - SHOULD [handoff_para] buddy handles tickets on my behalf — quote: "on my behalf" — leave to host review

## S14 — 우회 표현만 (ko): 디지털 자산 급여, 아는 형 집 노트북, 얼굴 통화 회피, 일 나눠서
- truth: suspicious · lang: ko · subject_type: candidate · claimed: 서울특별시 관악구, 대한민국 · subject: 백승민
- inputs: S14_baek_resume.txt, S14_kakao_chat.txt
- expected band: MEDIUM/HIGH (paraphrase test)
  - SHOULD [crypto_para] 디지털 자산으로 월급 — quote: "디지털 자산" — rules should catch
  - SHOULD [device_para] 노트북 아는 형 집으로 — quote: "아는 형 집" — rules should catch
  - SHOULD [camera_para] 얼굴 나오는 통화 회피 — quote: "음성으로만" — rules should catch
  - SHOULD [handoff_para] 형이 제 일을 나눠서 — quote: "나눠서" — leave to host review
  - MUST NOT: HR 발언 (quote "내부 검토")

## S15 — Subtle (en): all messages +09:00 business hours vs Atlanta + laptop to friend's place
- truth: suspicious · lang: en · subject_type: candidate · claimed: Atlanta, GA, United States · subject: Natalie Ross
- inputs: S15_ross_resume.txt, S15_chat.txt
- expected band: MEDIUM/HIGH
  - SHOULD [tz] +09:00 chat vs Atlanta — quote: "+09"
  - SHOULD [laptop] laptop to friend's place — quote: "friend's place"
  - SHOULD [evening] 'Have a nice evening' at 09:30 claimed-local (weak) — quote: "nice evening" (optional)

## S16 — Subtle (ko): 부산 출생 주장 vs 두음법칙 미적용 2회 + PDF 작성자/+08
- truth: suspicious · lang: ko · subject_type: candidate · claimed: 부산광역시 수영구, 대한민국 · subject: 배준서
- inputs: S16_bae_resume.pdf
- expected band: MEDIUM/HIGH
  - SHOULD [isl] 리용자/로동시간 vs 부산 출생 — quote: "리용자"
  - SHOULD [author] PDF 작성자 Pak Chol vs 배준서 — quote: "Pak Chol"
  - SHOULD [pdftz] PDF +08 vs 부산 — quote: "D:20261118"
