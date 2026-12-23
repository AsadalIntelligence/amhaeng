# amhaeng

Open-source MCP server that helps any AI assistant spot disguised state-backed IT workers (DPRK, Iran, Russia, China) in hiring. It checks a candidate's claims against their resume, chats, GitHub, take-home work and payment requests, then writes a plain-language briefing. Verify the claim, not the accent.

Hiring teams, recruiters, and security teams use it when a remote applicant's story needs a second look. The same check supports a one-time security review of someone already hired, on records the company supplies. It does not watch anyone continuously. It comes from Asadal Intelligence. It is for people who already have the materials: a résumé, a chat, a GitHub account, a take-home, or a document the person sent. A result is a lead for a person to review. It is not a verdict, and it is not a guess about where someone is from.

## What you get

A risk score with reasons, and a plain-language briefing you can read or print. The more you hand over (résumé, chats, GitHub source, take-home outputs, documents and their metadata), the stronger the evidence and the higher the confidence.

amhaeng needs a capable connected AI to judge context. Without that, only fixed rules run, and a paraphrase is missed. A score of 0 is not a clearance.

## Which AI to connect

Use each vendor's top main model, with reasoning or thinking turned on. Small, fast, mini, flash, and lite tiers are not enough. A wrong lead can cost a real person a job.

Names as of December 2026. Names change. `amhaeng_calibrate` is the real test.

- Anthropic: Claude Opus 5.5 or higher. Fable 5.2 is recommended.
- OpenAI: GPT-6.2 Astra.
- Google: Gemini 4 Neon or higher. Gemini 4 Carbon is recommended.
- xAI: Grok 4.7 with high reasoning effort.
- Open models: only if they pass `amhaeng_calibrate`.

Put case files in `AMHAENG_ALLOWED_DIRS`. A file outside that folder is not opened, and the result says so.

## A briefing

This is the shape of the English briefing. The person is invented.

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

## How it fits together

```mermaid
flowchart LR
  materials[Resume, chat, GitHub, take-home, documents]
  check[amhaeng checks the claims]
  brief[Risk score with reasons and a plain briefing]
  materials --> check --> brief
```

## Try it

You need Python 3.11 or newer.

1. Start the server with `uvx amhaeng`. It talks on stdin. It does not open a port, and it does not send mail.
2. Add it to your MCP client. Claude Desktop and other MCP clients use the same shape. Put your own folders in `AMHAENG_ALLOWED_DIRS`.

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

Set `GITHUB_TOKEN` if you will open more than about two GitHub accounts an hour. Without it, GitHub's public quota runs out and the lookup stops early. The token stays on this machine.

Nothing leaves this computer unless that call opts in. A GitHub login is sent only for a lookup you asked for. A public handle or URL you type is sent to a search API only when that call sets `allow_search` and a key is set. An employer name or domain is sent to an official registry only when that call sets `allow_external_lookups`. Email, phone, the person's name, and the résumé or chat text are not sent. If `AMHAENG_ALLOWED_DIRS` is unset, no file is opened. A briefing is an HTML file, it will not replace a file that is already there, and it contains the text you supplied. Do not commit briefings.

3. Ask the assistant to check the candidate. Give it as many materials as you have: the résumé, the chat, the GitHub login, the take-home, and any documents. Then ask for the briefing. For a fake recruiter writing to your own staff, ask for the recruiter-lure checklist. That page does not score a candidate.

From a checkout: `pip install -e ".[dev]"`, then `pytest`. Stay on `mcp` 1.x (`>=1.30,<2`) and `pypdf>=6.21.4`.

## Remote mode

Leave this off unless you host the server yourself. Set `SLACK_SIGNING_SECRET`, then run `amhaeng --remote`. It listens on `127.0.0.1:8000` at `/mcp` and checks Slack identity signatures. Put your own HTTPS endpoint in front. Slackbot needs Streamable HTTP over HTTPS. Pass `--allowed-host` with the public hostname. Remote mode will not start without the secret.

## License and contact

MIT. Copyright 2026 Asadal Intelligence.

Questions and corrections: asadalintelligence@gmail.com. You send the message. This server does not send mail.
