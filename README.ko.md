# amhaeng

**말투가 아니라, 그 사람이 한 말을 확인하세요.**

어떤 AI 도우미에서든 쓸 수 있는 오픈소스 MCP 서버예요. 채용 과정에서 위장한 국가 배후 IT 인력(북한, 이란, 러시아, 중국) 쪽 단서를 찾아 줘요. 그 사람이 한 말을 이력서, 대화, GitHub, 과제, 대금 요청과 맞춰 보고, 쉬운 말로 브리핑을 써 줘요.

채용 팀, 리크루터, 보안 팀이 원격 지원자 이야기를 한 번 더 볼 때 써요. 이미 들어온 사람을 한 번 살펴볼 때도 같아요. 회사가 가진 기록만 넣으면 되고, 계속 지켜보지는 않아요. 아사달 인텔리전스가 만들었어요. 이력서, 채팅, GitHub 계정, 과제, 받아 둔 문서처럼 이미 있는 자료를 넣으면 돼요. 결과는 사람이 이어서 볼 단서예요. 판정도 아니고, 출신지를 맞히는 일도 아니에요.

## 받는 결과

이유가 붙은 위험 점수와, 쉬운 말로 쓴 브리핑이에요. 화면에서 읽거나 인쇄해서 보면 돼요.

자료를 많이 넣을수록 근거가 탄탄해져요. 그만큼 결과도 더 확실해지고요. 이력서, 대화, GitHub 소스, 과제 결과, 문서와 메타데이터까지 넣을 수 있어요.

문맥을 보려면 연결된 AI가 충분히 똑똑해야 해요. 그렇지 않으면 고정된 규칙만 돌고, 말을 바꾼 문장은 놓쳐요. 0점은 통과가 아니에요.

## 어떤 AI를 연결하나

각 회사의 제일 윗급 모델을 쓰고, 추론이나 생각 기능을 켜 두세요. 작고 빠른 모델, mini, flash, lite 등급은 부족해요. 잘못된 단서 하나가 누군가의 일자리를 앗아갈 수 있어요.

아래 이름은 2026년 12월 기준이에요. 이름은 바뀌어요. 진짜 기준은 `amhaeng_calibrate`예요.

- Anthropic: Claude Opus 5.5 이상. Fable 5.2를 권해요.
- OpenAI: GPT-6.2 Astra.
- Google: Gemini 4 Neon 이상. Gemini 4 Carbon을 권해요.
- xAI: Grok 4.7, 추론 강도는 높게.
- 공개 모델: `amhaeng_calibrate`를 통과한 것만.

사례 파일은 `AMHAENG_ALLOWED_DIRS` 안에 두세요. 그 밖의 파일은 열지 않아요. 결과가 그 경로가 허용 폴더 밖이라고 알려 줘요.

## 브리핑 예시

영어 브리핑이 어떻게 생겼는지 보여주는 예시예요. 사람은 지어낸 거예요.

```text
Verification briefing
ASADAL · Verify the claim, not the accent

Case AMH-sample
Verification priority P2

36/100

1 inconsistency · P2 verification required

What turned up
Asked to be paid salary through PayPal.
The person said they live in Austin and asked for the salary on PayPal.

How much was supplied
Résumé, chat, and a GitHub login. Three sources were opened.

Items of note
1 item of note. Not a score.

Next actions
Ask whether ordinary payroll in their own name is acceptable.

This file stays on this computer. It does not send mail.
A score is a lead for a person to review. It is not a verdict.
```

## 어떻게 이어지나

```mermaid
flowchart LR
  materials[이력서, 대화, GitHub, 과제, 문서]
  check[amhaeng이 주장을 맞춰 봄]
  brief[이유가 붙은 점수와 쉬운 브리핑]
  materials --> check --> brief
```

## 시작하기

Python 3.11 이상이 필요해요.

1. `uvx amhaeng`으로 서버를 켜요. 표준 입력으로 이야기해요. 포트는 열지 않아요. 메일도 보내지 않아요.
2. MCP 클라이언트에 넣어요. Claude Desktop과 다른 MCP 클라이언트도 같은 형식이에요. `AMHAENG_ALLOWED_DIRS`에는 사례 폴더의 절대 경로를 적어요.

```json
{
  "mcpServers": {
    "amhaeng": {
      "command": "uvx",
      "args": ["amhaeng"],
      "env": {
        "AMHAENG_ALLOWED_DIRS": "/absolute/path/to/cases",
        "GITHUB_TOKEN": ""
      }
    }
  }
}
```

GitHub 계정을 한 시간에 두 건보다 많이 보려면 `GITHUB_TOKEN`을 넣으세요. 없으면 공개 한도가 금방 끝나고 조회가 중간에 끊겨요. 토큰은 이 컴퓨터에만 있어요.

이 호출에서 켜지 않으면 아무것도 나가지 않아요. GitHub 로그인 조회를 요청할 때만 그 아이디가 나가요. 검색은 `allow_search`를 켜고 키가 있을 때, 직접 적은 공개 핸들이나 URL만 나가요. 고용주 이름이나 도메인은 `allow_external_lookups`를 켠 호출에서만 공식 등록부로 나가요. 이메일, 전화, 사람 이름, 이력서와 대화 본문은 나가지 않아요. `AMHAENG_ALLOWED_DIRS`가 없으면 파일을 열지 않아요. 브리핑은 HTML이고, 이미 있는 파일은 덮지 않아요. 넣은 글이 그대로 들어 있으니 커밋하지 마세요.

3. 도우미에게 이 지원자를 봐 달라고 하세요. 이력서, 대화, GitHub 계정, 과제, 문서를 같이 주세요. 그다음 브리핑을 부탁하면 돼요. 우리 직원에게 온 가짜 채용 메일은 채용 미끼 점검 목록을 달라고 하세요. 그 목록은 지원자 점수가 아니에요.

저장소를 받아서 로컬에서 돌릴 때는 `pip install -e ".[dev]"` 한 뒤 `pytest`를 실행해요. `mcp`는 1.x(`>=1.30,<2`)이고 `pypdf`는 `>=6.21.4`예요.

## 원격 모드

직접 서버를 올릴 때만 켜요. `SLACK_SIGNING_SECRET`을 넣고 `amhaeng --remote`로 실행해요. `127.0.0.1:8000`의 `/mcp`에서 기다리고, Slack identity 서명을 확인해요. 앞에 HTTPS는 직접 두세요. Slackbot은 HTTPS 위의 Streamable HTTP가 필요해요. 공개 호스트 이름은 `--allowed-host`로 넘겨요. 비밀 값이 없으면 원격 모드는 켜지지 않아요.

## 라이선스와 연락

MIT. Copyright 2026 Asadal Intelligence.

질문이나 정정은 asadalintelligence@gmail.com 으로 보내 주세요. 메일은 직접 보내야 해요. 이 서버는 메일을 직접 보내지 않아요.
