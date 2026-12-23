# Getting started

**Verify the claim, not the accent.**

amhaeng helps a reviewer check a hiring claim. The scope is disguised state-backed IT work tied to the DPRK, Iran, Russia, and China (PRC). It does not decide where a person is from. It is also there to protect people who may be under coercion, including people who have left the DPRK and people describing forced labor.

More opened files make stronger evidence. One résumé is low confidence on purpose. The number is not wiped out for that reason, and it is still not a verdict.

Use it two ways. A hiring check reviews an applicant. A security review looks once at someone already hired, on records the company supplies: GitHub history, a Slack or Teams export, payee-change mail, device shipping, and access logs the company exported. It does not run on a schedule, and it does not read a device on its own.

Pass `language` as `ko` or `en` on each tool. If you omit it, pass `request_language` with the user's language, such as `ko-KR`. Any other code is answered in English, and the result says so. The briefing asks before it writes a file when `language` is empty.

These questions are for the interviewer. They are not scored.

- Who is in your family, and where do they live?
- What town did you grow up in?
- Where do you live now? Name a nearby station, a shop you use, and how you get there.
- On the call, show the system clock and the time zone on your screen.

## Install

Python 3.11 or newer.

```bash
pip install amhaeng
amhaeng
```

From a checkout: `pip install -e ".[dev]"` and `python server.py`. The process speaks MCP on stdin. It does not open a port.

Remote mode is optional. Set `SLACK_SIGNING_SECRET` and run `amhaeng --remote`. It binds to `127.0.0.1` and serves Streamable HTTP at `/mcp`. Put your own HTTPS endpoint in front for Slackbot, and choose Slack identity auth. Details are in `docs/OPERATOR_GUIDE.md`.

## Attach a client

Claude Desktop and other MCP clients use the same shape. Copy `examples/claude_desktop_config.json` and replace the paths. Leave search keys empty until you choose a provider.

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

`GITHUB_TOKEN` is optional. Without it, public GitHub lookups run out of quota after about two audits an hour. The audit then stops early, and a score of 0 is not a clearance. The token stays in the client environment and is not written into the result.

The host can also open the prompt `amhaeng_getting_started` or the resource `amhaeng://getting-started`. Security teams can open `amhaeng_recruiter_lure` for fake job offers aimed at their own staff. That checklist does not score a candidate.

`AMHAENG_ALLOWED_DIRS` is the list of folders this server may open. Separate folders with the system path separator. A file outside those folders is not read. The result says so: status `not_scanned` and a note. That is not a score of 0.

## Which AI to connect

Use each vendor's top main model, with reasoning or thinking turned on. Small, fast, mini, flash, and lite tiers are not enough. A wrong lead can cost a real person a job.

Names as of December 2026. Names change. `amhaeng_calibrate` is the real test.

- Anthropic: Claude Opus 5.5 or higher. Fable 5.2 is recommended.
- OpenAI: GPT-6.2 Astra.
- Google: Gemini 4 Neon or higher. Gemini 4 Carbon is recommended.
- xAI: Grok 4.7 with high reasoning effort.
- Open models: only if they pass `amhaeng_calibrate`.

amhaeng needs a capable connected AI to judge context. Without that, only fixed rules run, and a paraphrase is missed. A score of 0 is not a clearance.

Once each session, run `amhaeng_calibrate`, submit the answers, then run the semantic review and pass `calibration_token` with the host notes. Host notes score only with a valid token. Without it, the notes are shown and add no points. The fixed rules still score.

`evidence_coverage` still counts opened sources. When only fixed rules ran, confidence stays low. When a calibrated host reviewed the case, one source is low, two are moderate, and three or more are higher. Higher is still a lead, not a verdict.

## Questions a person asks

These questions are for the interviewer. They do not change the score.

- Who is in your family, and where do they live?
- What town did you grow up in, and what is one place you went there?
- What did you do last weekend in the city you say you live in?
- Name a shop, a station, or a street near home, and how you get there.

## A first case

1. Put the résumé, the LinkedIn Save-to-PDF, the chat export, and any registry page you already saved inside `AMHAENG_ALLOWED_DIRS`.
2. Call `amhaeng_full_vetting_report` with the résumé path, the GitHub username, and the city the person claimed. Add the chat and the LinkedIn PDF when you have them. Read `amhaeng_indicator_guide`, then pass `host_assessments_json`. Each quote has to be text that is actually in the input. A quote that is not in the input does not score. More inputs make a stronger lead.
3. Read `evidence_coverage`. When a calibrated host reviewed the case, one opened source is `low`, two are `moderate`, and three or more are `higher`. When only fixed rules ran, confidence stays `low`. Higher confidence is still a lead, not a verdict.
4. Call `amhaeng_generate_briefing` with the result and a path inside the allowlist. If you omit `language`, the tool asks before it writes. Answer `ko` or `en`. A client that cannot ask returns `language_confirmation_needed` and writes nothing. Print the HTML from the browser. The tool does not send mail.
5. If `victim_circumstance.present` is true, follow the protective notice. Do not treat that person as a case to pass along.

Example after a résumé and a chat both open: `{"sources_supplied": ["resume", "github", "conversation"], "source_count": 3, "confidence": "higher"}`. GitHub counts when the lookup succeeds.

The page shows the score, the level, and the evidence. It does not list point weights. One source type cannot be CRITICAL. A low score is not a clearance. If materials are thin, the page names what is missing and what each source would check.

`allow_term_lookup` is off. Turn it on only when the user wants the host to look up one suspicious term with the host's own search. Do not send the candidate's text or personal data. Any result still goes through the quote check and the caps. The server itself does not run that search.

## Search, when a path is blocked

Automated lookup uses official APIs only: Google Programmable Search (`GOOGLE_CSE_KEY` and `GOOGLE_CSE_CX`), Brave (`BRAVE_SEARCH_KEY`), Tavily (`TAVILY_API_KEY`), Exa (`EXA_API_KEY`), and SerpAPI (`SERPAPI_KEY`). Keys go in HTTP headers. The query cap is `AMHAENG_SEARCH_MAX_QUERIES`, from 1 to 32, default 8. Employer records use Companies House (`COMPANIES_HOUSE_API_KEY`), OpenCorporates (`OPENCORPORATES_API_TOKEN`), and OpenDART (`OPENDART_API_KEY`) when those keys are set. SEC EDGAR, RDAP, and the Wayback CDX API do not need a key.

If the host already has web search, it should run the `host_queries` strings itself. If it does not, connect one of the APIs above. The manual packet lists public URLs: OpenCorporates, SEC EDGAR, Companies House, DART, RDAP, and Wayback. Save each page and pass that file back in. Pages that actually open raise `evidence_coverage`.

LinkedIn and Facebook forbid scraping and block crawlers in their terms. This server does not crawl them. It does not rotate user agents or proxies, does not run a headless browser, and does not solve CAPTCHAs. LinkedIn material comes from the candidate's Save-to-PDF or from a page you saved. A search engine may return a LinkedIn URL. Opening that URL is your browser, not this server.

When a source is unset or errors, the result names it in `blocked_path` or `blocked_paths`. That message is the instruction. It is not a silent empty list.

## Feedback

Write to asadalintelligence@gmail.com. You are the sender. This server does not send the message.
