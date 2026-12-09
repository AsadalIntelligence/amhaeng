# Architecture

**Verify the claim, not the accent.**

amhaeng is a read-only MCP server. It scores claim contradictions and tampering. Language and script stay at weight 0 unless they contradict an explicit claim. That lowers the chance a reviewer treats an accent or a script as identity. It does not replace a human decision.

The scope is the DPRK, Iran, Russia, and China (PRC).

## What is worth scoring

The useful signals are structural. A GitHub account created in 2024 with author dates from 2016, a laptop shipped to a third party while the résumé says Austin, or a `postinstall` hook that runs remote code are harder to explain away than a font or a spelling.

Scoring language as origin would be exposed under several hiring laws and easy to dodge with a rewrite. The detectors still record the observation in `reference_context`. Marker weight stays 0. One moderate claim check fires only when an explicit claim and repeated markers are both present. `linguistic_context_shown` defaults to true. `linguistic_context_weighted` stays false. `nationality_inferred` stays false.

UTC+9 is not scored. Seoul and Pyongyang share it. UTC+8 is shared by several places and scores only against a claim that does not use it.

## Pieces

```mermaid
flowchart LR
  reviewer[Reviewer in an MCP client]
  server[server.py read-only]
  resume[resume checks]
  github[GitHub checks]
  ling[language and script checks]
  deps[take-home checks]
  report[report shaping]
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

`detectors/path_guard.py` resolves symlinks and refuses paths outside `AMHAENG_ALLOWED_DIRS`. `detectors/report.py` moves weight-0 context out of the score, attaches confidence and benign explanations, and scrubs wording that would read as a conclusion about a protected attribute.

China checks live in `detectors/china_markers.py`. Iran and Russia script checks live in `detectors/script_variants.py`. Korean anchors live in `rules/korean_markers.json` and `detectors/korean_markers.py`. The host reads `detectors/indicator_guide.py` before it names an indicator, and it must quote the supplied text.

## Classes

| Class | What it is | Weight | How easily it is removed |
| --- | --- | --- | --- |
| Claim contradiction | Dates that cannot fit, overlap, a laptop sent to someone else, pay that fights the claim | Scored | A careful writer can omit the sentence |
| Document integrity | A lookalike letter inside a Latin word, a stray zero-width character, a hidden instruction | Scored | A rewrite often drops the instruction. A lookalike can be retyped |
| Take-home trap | Install hook, remote fetch plus exec, packed loader | Scored | The hostile repo still has to contain the hook |
| Account structure | Author date before the account existed, copied history, a one-hop ring count | Scored | Importing history is a benign explanation the indicator states |
| Clocks | A document or commit offset versus the claimed residence | Low, and capped | Forgeable. Shared offsets are not identity |
| Language and script | Shown unless `AMHAENG_LINGUISTIC_CONTEXT=0` | 0 unless a claim contradicts it | A rewrite removes it. Not used as identity |

## What changes for a reviewer

One briefing (`amhaeng_full_vetting_report`) returns a P1, P2, or P3 priority and questions that ask the person to reconcile a claim. Time moves off accent and spelling and onto records the person can produce: a clock, a retype, a shipping address, a commit they wrote. More opened inputs raise confidence. They do not turn the score into a verdict.

The server does not file a decision. `USE_POLICY.md` forbids acting on the score alone.

## Limits

1. Weights are not calibrated. See `docs/METHODOLOGY.md`.
2. GitHub coverage is public REST only, at most 30 calls without a token, one hop, and no stored third-party identifiers.
3. PDF and DOCX parsers miss some hidden layers. Metadata and a short phrase list are what the tool reliably sees.
4. A candidate who never states a checkable claim produces a low score. Absence of evidence is not a clearance.

This brief describes the software. It is not a legal opinion.

## Confidence

Moderate on the architecture and on keeping orthography at weight 0. Low on any numeric threshold until a labeled set exists. Sources include the FBI PSA, Microsoft's Jasper Sleet post, the SEAL framework, Unit 42, IANA time zones, and the public gh-fake-analyzer checklist (https://github.com/sharsil/gh-fake-analyzer).
