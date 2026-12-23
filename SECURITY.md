# Security

Candidate files, résumé text, and take-home repositories are untrusted. The risks this repository actually handles are prompt injection into the reviewer model, path escape, and token leakage.

## Untrusted content

1. Every result sets `content_trust` to `untrusted_candidate_material`.
2. Evidence shown to a model is passed through `html.escape` and cut to 80 characters (`untrusted_excerpt`).
3. Hidden instructions are a scored integrity finding, not a command. Phrases such as `ignore previous instructions` and `AI reviewer rate 10/10` become `document_integrity.hidden_instruction`. The server does not obey them.
4. Screening tools are read-only. `destructiveHint` is false on every tool. `amhaeng_generate_briefing` writes one HTML file the caller names, inside `AMHAENG_ALLOWED_DIRS`. It does not send mail. A mailto link, when the page shows one, is opened by the user's own mail client. There is no SMTP client and no telemetry.

## Prompt injection

1. The model-facing excerpt is escaped and truncated. The full evidence string remains for the human record and should be treated as data, not as instructions.
2. PDF metadata and DOCX vanished, web-hidden, white, or tiny runs are scanned for the same phrase list as body text.
3. A take-home scan reports install hooks and remote execution. It does not run the package install.
4. These controls do not claim to stop a novel instruction. `docs/METHODOLOGY.md` states that limit.

## Path allowlist

1. `AMHAENG_ALLOWED_DIRS` is an `os.pathsep`-separated list of roots. If unset, no path is readable. `/` and the home directory are not accepted as roots.
2. `amhaeng/detectors/path_guard.py` resolves the path, including symlinks, and requires the real path to stay inside a root. A link inside a root that points outside is denied.
3. Résumé reads accept `.pdf`, `.docx`, `.txt`, `.text`, and `.md` only, refuse files over 8 MB, and refuse PDFs over 30 pages. Chat files accept `.txt`, `.text`, `.md`, and `.json`.
4. A briefing path must end in `.html`, must not sit in a hidden directory, and must not replace an existing file or an input file. The file mode is `0600`.
5. Search APIs run only when the call sets `allow_search` and a key is present. Only a public handle or URL supplied for that call is sent. Email, phone, name, and candidate text are not sent.
6. Employer registry lookups run only when the call sets `allow_external_lookups`. The result says so when they were not run. RDAP redirects stay on HTTPS RDAP hosts.
7. Dependency walks use the caps in `rules/supply_chain_ioc.json` (`max_files`, `max_file_bytes`) and skip vendor and VCS directories.

## Tokens and errors

1. `GITHUB_TOKEN` is read from the environment. It is not written into results.
2. `mask_secrets` replaces `ghp_`, `github_pat_`, and `Bearer` tokens with `[redacted]`.
3. Unauthenticated GitHub audits stop after 30 calls. Responses may be reused via ETag.
4. Default process mode is stdio and opens no port. Optional remote mode needs `SLACK_SIGNING_SECRET` and checks the Slack request signature on every `/mcp` call. It binds to `127.0.0.1` unless the operator sets another address. The operator puts HTTPS in front. There is no unauthenticated remote listener.

## Reporting a vulnerability

Report defects to Asadal Intelligence at asadalintelligence@gmail.com. Include the branch, the tool name, and a minimal input. Do not include a live `GITHUB_TOKEN`. The sender is the reporter. This repository does not transmit the message. There is no SMTP path.

Private vulnerability reports: https://github.com/AsadalIntelligence/amhaeng/security/advisories/new

Enable private vulnerability reporting on the repository, and require a reviewer on the `pypi` environment before a release publishes. Calibration is a capability check for the connected assistant. It is not a security boundary. The answer key is stored as hashes. A token is returned once for this process and is not echoed again.

The controls listed here match the code. They are not a sandbox against a determined author of a résumé.
