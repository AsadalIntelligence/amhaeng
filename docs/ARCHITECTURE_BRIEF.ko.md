# 구조

**말투가 아니라, 그 사람이 한 말을 확인하세요.**

amhaeng은 읽기 전용 MCP 서버입니다. 주장의 모순과 문서 변조를 점수로 내고, 언어와 문자는 명시적 주장과 어긋날 때만 점수가 됩니다. 검토자가 말투나 문자를 신원으로 볼 가능성을 줄입니다. 사람 결정을 대신하지 않습니다.

범위는 북한, 이란, 러시아, 중국(PRC)입니다.

## 점수를 줄 만한 것

쓸모 있는 신호는 구조입니다. 2024년에 만든 GitHub 계정인데 작성 시각이 2016년이거나, 이력서는 오스틴인데 노트북을 제3자에게 보내거나, `postinstall`이 원격 코드를 실행하는 경우는 글꼴이나 철자보다 해명하기 어렵습니다.

언어를 출신 점수로 쓰면 여러 채용 법에 걸리고, 다시 쓰면 쉽게 사라집니다. 감지기는 관찰을 `reference_context`에 남깁니다. 표지 가중치는 0입니다. 명시적 주장과 반복된 표지가 같이 있을 때만 중간 크기의 주장 검사가 하나 뜹니다. `linguistic_context_shown`은 기본이 참입니다. `linguistic_context_weighted`와 `nationality_inferred`는 거짓입니다.

UTC+9는 점수가 아닙니다. 서울과 평양이 같이 씁니다. UTC+8은 여러 곳이 같이 쓰고, 그 시간을 쓰지 않는 주장에만 점수가 됩니다.

## 조각

```mermaid
flowchart LR
  reviewer[MCP 클라이언트의 검토자]
  server[server.py 읽기 전용]
  resume[이력서 검사]
  github[GitHub 검사]
  ling[언어와 문자 검사]
  deps[과제 검사]
  report[보고서 정리]
  reviewer --> server
  server --> resume
  server --> github
  server --> ling
  server --> deps
  resume --> report
  github --> report
  ling --> report
  deps --> report
  report --> reviewer
```

`detectors/path_guard.py`는 심볼릭 링크를 풀고 `AMHAENG_ALLOWED_DIRS` 밖 경로를 거절합니다. `detectors/report.py`는 가중치 0 맥락을 점수에서 빼고, 확신과 정상 해명을 붙이고, 보호 속성에 대한 결론처럼 읽히는 말을 지웁니다.

중국 검사는 `detectors/china_markers.py`에 있습니다. 이란과 러시아 문자 검사는 `detectors/script_variants.py`에 있습니다. 한국어 앵커는 `rules/korean_markers.json`과 `detectors/korean_markers.py`에 있습니다. 호스트는 지표 이름을 붙이기 전에 `detectors/indicator_guide.py`를 읽고, 넣은 글을 그대로 인용해야 합니다.

## 종류

| 종류 | 내용 | 가중치 | 지우기 |
| --- | --- | --- | --- |
| 주장 모순 | 맞지 않는 날짜, 겹치는 직장, 다른 사람에게 보낸 노트북, 주장과 싸우는 급여 | 점수 | 문장을 빼면 사라질 수 있음 |
| 문서 무결성 | 라틴 단어 안의 닮은 글자, 엉뚱한 제로폭 문자, 숨은 지시문 | 점수 | 다시 쓰면 지시문이 빠지는 경우가 많음 |
| 과제 함정 | 설치 훅, 원격 받기와 실행, 읽기 어렵게 묶인 로더 | 점수 | 적대적 저장소에 훅이 남아 있어야 함 |
| 계정 구조 | 계정 생성보다 앞선 작성 시각, 복사한 이력, 한 단계 링 개수 | 점수 | 이력 가져오기는 지표가 정상 해명으로 적음 |
| 시계 | 문서나 커밋 오프셋과 말한 거주지 | 낮고, 상한이 있음 | 위조 가능. 같이 쓰는 오프셋은 신원이 아님 |
| 언어와 문자 | `AMHAENG_LINGUISTIC_CONTEXT=0`이 아니면 보임 | 주장과 어긋나지 않으면 0 | 다시 쓰면 사라짐. 신원으로 쓰지 않음 |

## 검토자에게 달라지는 것

브리핑 하나(`amhaeng_full_vetting_report`)가 P1, P2, P3와, 주장을 맞춰 보라는 질문을 돌려줍니다. 시간은 말투와 철자에서, 그 사람이 보여줄 수 있는 기록으로 이동합니다. 시계, 다시 친 글, 배송지, 본인이 쓴 커밋. 연 입력이 늘면 확신이 올라갑니다. 점수가 판정이 되지는 않습니다.

서버는 결정을 제출하지 않습니다. `USE_POLICY.md`는 점수만으로 행동하는 것을 금지합니다.

## 한계

1. 가중치는 보정되지 않았습니다. `docs/METHODOLOGY.md`를 보세요.
2. GitHub는 공개 REST만, 토큰이 없으면 최대 30회, 한 단계, 제3자 식별자는 저장하지 않습니다.
3. PDF와 DOCX 파서는 숨은 층을 놓칩니다. 안정적으로 보는 것은 메타데이터와 짧은 문장 목록입니다.
4. 확인할 주장을 하지 않으면 점수가 낮습니다. 증거가 없다는 것은 통과가 아닙니다.

이 글은 소프트웨어를 설명합니다. 법률 의견이 아닙니다.

## 확신

구조와, 철자를 가중치 0으로 두는 결정에 대한 확신은 중간입니다. 라벨이 붙은 모음이 생기기 전 숫자 기준에 대한 확신은 낮습니다. 출처는 FBI PSA, Microsoft Jasper Sleet, SEAL 프레임워크, Unit 42, IANA 시간대, 공개 gh-fake-analyzer 목록(https://github.com/sharsil/gh-fake-analyzer)입니다.
