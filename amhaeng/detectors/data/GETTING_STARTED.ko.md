# 시작하기

**말투가 아니라, 그 사람이 한 말을 확인하세요.**

amhaeng은 채용에서 받은 주장을 검토할 때 씁니다. 범위는 북한, 이란, 러시아, 중국(PRC)과 연결된 위장 IT 업무입니다. 출신지를 정하지 않습니다. 협박이나 강제 노동을 말하는 사람, 한국에 정착한 사람을 보호하는 데도 쓰입니다.

연 파일이 많을수록 근거가 좋아져요. 이력서 하나만 있으면 확신은 낮게 나와요. 그 이유로 숫자를 지우지는 않아요. 그래도 판정은 아니에요.

두 가지로 써요. 채용 검증은 지원자를 봐요. 보안 조사는 이미 들어온 사람을 한 번만 봐요. 회사가 가진 GitHub 기록, Slack이나 Teams 내보내기, 급여 수취인 변경 메일, 장비 배송 기록, 접속 기록을 넣으면 돼요. 예약을 걸어 두지 않고, 기기를 직접 읽지도 않아요.

도구마다 `language`에 `ko` 또는 `en`을 넘기세요. 비울 때는 사용자 언어를 `request_language`로 넘기세요. 예를 들면 `ko-KR`이에요. 그 밖의 코드는 영어로 답하고, 그렇다고 적어요. `language`를 비우면 브리핑은 파일을 쓰기 전에 물어봐요.

아래 질문은 면접용이에요. 점수에는 넣지 않아요.

- 가족은 누구고, 어디에 사나요?
- 어느 동네에서 자랐나요?
- 지금 어디에 사나요? 가까운 역, 자주 가는 가게, 가는 길을 말해 주세요.
- 화면으로 기기 시계와 시간대를 보여 주세요.

## 설치

Python 3.11 이상이 필요합니다.

```bash
pip install amhaeng
amhaeng
```

저장소에서 쓸 때는 `pip install -e ".[dev]"` 다음에 `python server.py`를 실행합니다. 표준 입력으로 대화하고, 포트는 열지 않습니다.

원격 모드는 선택이에요. `SLACK_SIGNING_SECRET`을 넣고 `amhaeng --remote`로 켜요. `127.0.0.1`에서 `/mcp`로 Streamable HTTP를 열어요. Slackbot에 붙이려면 HTTPS는 직접 앞에 두고, 인증은 Slack identity auth를 고르세요. 자세한 내용은 `docs/OPERATOR_GUIDE.ko.md`에 있어요.

## 클라이언트에 붙이기

Claude Desktop과 다른 MCP 클라이언트도 같은 형식입니다. `examples/claude_desktop_config.json`을 복사하고 경로를 바꾸세요. 검색 키는 제공자를 고르기 전에는 비워 두세요.

```json
{
  "mcpServers": {
    "amhaeng": {
      "command": "uvx",
      "args": ["amhaeng"],
      "env": {
        "AMHAENG_ALLOWED_DIRS": "/absolute/path/to/cases",
        "AMHAENG_LINGUISTIC_CONTEXT": "1",
        "AMHAENG_SEARCH_MAX_QUERIES": "8",
        "GITHUB_TOKEN": ""
      }
    }
  }
}
```

`GITHUB_TOKEN`은 없어도 돼요. 없으면 공개 GitHub 조회가 한 시간에 두 건쯤에서 한도에 걸려요. 조회가 중간에 끊기고, 그때 점수 0은 통과가 아니에요. 토큰은 클라이언트 환경에만 있고 결과에는 적히지 않아요.

호스트는 프롬프트 `amhaeng_getting_started`나 리소스 `amhaeng://getting-started`로도 이 안내를 읽을 수 있어요. 우리 직원에게 온 가짜 채용 제안은 `amhaeng_recruiter_lure`로 보세요. 그 목록은 지원자 점수가 아니에요.

`AMHAENG_ALLOWED_DIRS`는 이 서버가 열 수 있는 폴더 목록이에요. 폴더는 시스템 경로 구분자로 나눠요. 그 밖의 파일은 읽지 않아요. 결과는 `not_scanned`와 짧은 메모로 알려 줘요. 그건 0점이 아니에요.

## 어떤 AI를 연결하나

각 회사의 제일 윗급 모델을 쓰고, 추론이나 생각 기능을 켜 두세요. 작고 빠른 모델, mini, flash, lite 등급은 부족해요. 잘못된 단서 하나가 누군가의 일자리를 앗아갈 수 있어요.

아래 이름은 2026년 12월 기준이에요. 이름은 바뀌어요. 진짜 기준은 `amhaeng_calibrate`예요.

- Anthropic: Claude Opus 5.5 이상. Fable 5.2를 권해요.
- OpenAI: GPT-6.2 Astra.
- Google: Gemini 4 Neon 이상. Gemini 4 Carbon을 권해요.
- xAI: Grok 4.7, 추론 강도는 높게.
- 공개 모델: `amhaeng_calibrate`를 통과한 것만.

문맥을 보려면 연결된 AI가 충분히 똑똑해야 해요. 그렇지 않으면 고정된 규칙만 돌고, 말을 바꾼 문장은 놓쳐요. 0점은 통과가 아니에요.

세션마다 `amhaeng_calibrate`로 연습 문항을 받고, 답을 보낸 다음, 의미 검토를 하고 `calibration_token`을 호스트 메모와 함께 넘기세요. 호스트 메모는 유효한 토큰이 있을 때만 점수에 들어감. 토큰이 없으면 메모는 표시만 하고 점수 없음. 고정 규칙은 그대로 점수를 매겨요.

`evidence_coverage`는 연 자료 수를 그대로 적어요. 고정 규칙만 돌았으면 확신은 낮아요. 보정된 호스트가 사례를 봤으면, 출처 하나는 `low`, 둘은 `moderate`, 셋 이상은 `higher`예요. higher여도 단서지 판정이 아니에요.

## 면접에서 물어볼 말

이 질문은 면접관이 직접 하는 말이에요. 점수에는 들어가지 않아요.

- 가족은 어디에 사는지 물어보세요.
- 자란 동네와, 거기에서 가던 곳을 물어보세요.
- 지난 주말에 말한 도시에서 무엇을 했는지 물어보세요.
- 집 근처 가게나 역, 가는 길을 물어보세요.

## 첫 사례

1. 이력서, LinkedIn Save-to-PDF, 대화 내보내기, 이미 저장해 둔 등기 페이지를 `AMHAENG_ALLOWED_DIRS` 안에 두세요.
2. `amhaeng_full_vetting_report`에 이력서 경로, GitHub 사용자 이름, 본인이 말한 도시를 넣으세요. 대화와 LinkedIn PDF가 있으면 같이 넣으세요. `amhaeng_indicator_guide`를 읽고 `host_assessments_json`을 넘기세요. 인용은 입력 안에 실제로 있는 문장이어야 합니다. 없는 문장은 점수가 되지 않습니다. 자료를 더 넣을수록 단서가 좋아집니다.
3. `evidence_coverage`를 보세요. 보정된 호스트가 봤으면 출처 하나는 `low`, 둘은 `moderate`, 셋 이상은 `higher`예요. 고정 규칙만 돌았으면 확신은 `low`로 남아요. higher여도 단서지, 판정이 아니에요.
4. `amhaeng_generate_briefing`에 결과와 허용 폴더 안의 경로를 넣으세요. `language`를 비우면 쓰기 전에 물어봅니다. `ko` 또는 `en`으로 답하세요. 물어보지 못하는 클라이언트는 `language_confirmation_needed`를 돌려주고 파일을 만들지 않습니다. HTML은 브라우저에서 인쇄하세요. 도구는 메일을 보내지 않습니다.
5. `victim_circumstance.present`가 참이면 보호 안내를 따르세요. 그 사람을 그냥 넘길 사건으로 보지 마세요.

이력서와 대화를 둘 다 연 뒤의 예: `{"sources_supplied": ["resume", "github", "conversation"], "source_count": 3, "confidence": "higher"}`. GitHub는 조회가 됐을 때 셉니다.

화면에는 점수와 수준, 근거가 나와요. 항목마다 점수를 적지는 않아요. 출처가 하나면 CRITICAL이 되지 않아요. 점수가 낮아도 통과는 아니에요. 자료가 얇으면 빠진 항목과, 그 자료로 무엇을 보는지 적어요.

`allow_term_lookup`은 꺼져 있습니다. 사용자가 원할 때만 켜세요. 그러면 호스트가 자기 검색으로 의심스러운 단어 하나만 찾을 수 있습니다. 지원자 글이나 개인 정보는 보내지 마세요. 결과도 같은 인용 확인과 상한을 탑니다. 서버가 그 검색을 대신 실행하지는 않습니다.

## 검색이 막히면

자동 조회는 공식 API만 씁니다. Google Programmable Search(`GOOGLE_CSE_KEY`와 `GOOGLE_CSE_CX`), Brave(`BRAVE_SEARCH_KEY`), Tavily(`TAVILY_API_KEY`), Exa(`EXA_API_KEY`), SerpAPI(`SERPAPI_KEY`). 키는 HTTP 헤더로 갑니다. 호출 상한은 `AMHAENG_SEARCH_MAX_QUERIES`이고, 1에서 32, 기본 8입니다. 회사 기록은 키가 있을 때 Companies House(`COMPANIES_HOUSE_API_KEY`), OpenCorporates(`OPENCORPORATES_API_TOKEN`), OpenDART(`OPENDART_API_KEY`)를 봅니다. SEC EDGAR, RDAP, Wayback CDX API는 키가 필요 없습니다.

호스트에 웹 검색이 있으면 `host_queries` 문자열을 호스트가 실행하면 됩니다. 없으면 위 API 중 하나를 연결하세요. 수동 패킷에는 OpenCorporates, SEC EDGAR, Companies House, DART, RDAP, Wayback 주소가 있습니다. 페이지를 저장해서 다시 넣으세요. 실제로 연 페이지가 `evidence_coverage`를 올립니다.

LinkedIn과 Facebook은 약관에서 스크레이프를 금지하고 크롤러를 막습니다. 이 서버도 스크레이프를 금지합니다. 사용자 에이전트나 프록시를 돌리지 않고, 헤드리스 브라우저를 쓰지 않으며, CAPTCHA를 풀지 않습니다. 한 줄로 적으면 헤드리스 브라우저를 쓰지 않음이 원칙입니다. LinkedIn 자료는 지원자가 저장한 PDF나, 당신이 저장한 페이지에서 옵니다. 검색 엔진이 LinkedIn 주소를 돌려줄 수는 있습니다. 그 주소를 여는 것은 당신 브라우저이지, 이 서버가 아닙니다.

출처가 비었거나 오류면 결과가 `blocked_path` 또는 `blocked_paths`에 그 이름을 적습니다. 그 문장이 안내입니다. 조용히 빈 목록으로 넘어가지 않습니다.

## 피드백

asadalintelligence@gmail.com 으로 보내 주세요. 보내는 사람은 당신입니다. 이 서버는 그 메일을 보내지 않습니다.
