# Operator guide

**Verify the claim, not the accent.**

A lead is only as strong as the inputs behind it. One résumé, with nothing else, is low confidence on purpose. The score is not a verdict, and it is not a guess about nationality. The scope is the DPRK, Iran, Russia, and China (PRC).

Send everything you have in one `amhaeng_full_vetting_report` call. The more that actually opens, the stronger the evidence and the higher the confidence.

## What to supply

1. The résumé file.
2. The pasted chat (Slack, email, Telegram, Upwork, or LinkedIn), with timestamps when the client shows them.
3. The LinkedIn Save-to-PDF export.
4. The GitHub username and the city the person claimed.
5. The take-home repository, read before it is run.
6. Interview notes, pasted into the chat field if there is no separate tool.
7. Documents and their metadata: body, fonts, encodings, comments, filenames, and commit messages.

`evidence_coverage.source_count` is how many of those sources actually opened. `confidence` is `low` at one source, `moderate` at two, and `higher` after that. A low-confidence score is still a number. Do not treat it as high confidence, and do not throw it away only because it is a single source.

## What the checks are for

Pay-rail text scores when the writer asks for crypto, PayPal, Payoneer, Wise, WeChat Pay, Alipay, or UnionPay in a way that fights the claimed residence or payroll, refuses payroll in their own name, or asks that a different person be paid. A description of unpaid wages is a watch item. A request that appears only inside quotation marks is not a score. Mentioning a rail, or a blockchain sentence that is not a pay request, is not a score.

Message hours need at least 10 timestamps. Sustained activity in the claimed local night, or a cluster on an offset at least three hours from the claim, is a lead. UTC+9 is not a lead by itself. Seoul and Pyongyang share it. UTC+8 is shared by several places and scores only against a place that does not use it. A night shift, daylight-saving time, and travel are benign explanations.

Place checks use a small offline list. They do not call a geocoder. Ask the person to name the intersection without reading the line back.

The LinkedIn parser reads Contact, Top Skills, Experience, and Education. Overlapping full-time roles, a long gap, a senior title after a very short tenure, a job that starts before school, a copied job description, and an employer the text calls closed are leads. A recommendations count of zero, and the profile photo, are notes for you. They are not scores. Compare the photo on camera.

Language and script stay at weight 0 unless they contradict an explicit claim. A northern Korean note next to "I am Korean" or "I live in South Korea" can show a non-scoring defector notice. Do not treat that notice as suspicion.

## The briefing file

`amhaeng_generate_briefing` writes one HTML file on the machine that runs the tool. The page has its own CSS and does not load a network resource. Print it to PDF from the browser. Names and employers are shown as supplied. When the score is high and the person is not flagged as a possible victim, the page offers a mailto link to asadalintelligence@gmail.com. You are the sender. The tool does not send the message. When `victim_circumstance` is set, that appeal is replaced by a protective notice. Do not forward that briefing casually.

## Optional remote mode

Default `amhaeng` stays on stdin and opens no port. Remote mode is opt-in. You host it. This project does not host it for you.

Set the Slack app signing secret, then start Streamable HTTP:

```bash
export SLACK_SIGNING_SECRET=your-slack-app-signing-secret
amhaeng --remote --allowed-host mcp.example.com
```

The listener binds to `127.0.0.1:8000` and serves `/mcp`. Put your own HTTPS reverse proxy or tunnel in front. Slackbot accepts Streamable HTTP over HTTPS. Standalone HTTP+SSE and stdio are not accepted.

In the Slack app, set the MCP URL to that HTTPS `/mcp` address and choose Slack identity auth. Slack signs each request. The server checks `X-Slack-Signature` with `SLACK_SIGNING_SECRET`. Remote mode refuses to start without that secret, and it rejects a request with a missing or bad signature.

`--host` changes the bind address only when you set it. Keep `127.0.0.1` unless you mean to listen on another interface. `--allowed-host` is the public Host header your HTTPS endpoint forwards. Repeat the flag if you have more than one name.

A Slackbot tool call has to finish within 60 seconds. File paths in a tool argument are paths on the machine that runs amhaeng. Results of a Slackbot call go back to Slack. The server still does not send mail, and it still does not call a model.

## What not to do

Do not ingest a sanctions list. Do not treat language, an accent, or a shared timezone as origin. Every scored indicator carries a source, a benign explanation, and a question. A score of 0 is not a clearance.
