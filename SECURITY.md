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

1. `AMHAENG_ALLOWED_DIRS` is an `os.pathsep`-separated list of roots. If unset, only the current working directory is allowed.
2. `detectors/path_guard.py` resolves the path, including symlinks, and requires the real path to stay inside a root. A link inside a root that points outside is denied.
3. Résumé reads accept `.pdf`, `.docx`, `.txt`, and `.text` only, refuse files over 8 MB, and refuse PDFs over 30 pages.
4. Dependency walks use the caps in `rules/supply_chain_ioc.json` (`max_files`, `max_file_bytes`) and skip vendor and VCS directories.

## Tokens and errors

1. `GITHUB_TOKEN` is read from the environment. It is not written into results.
2. `mask_secrets` redacts `ghp_`, `github_pat_`, and `Bearer` tokens in error text before that text is stored on a result.
3. Unauthenticated GitHub audits stop after 30 calls. Responses may be reused via ETag.

## Reporting a vulnerability

Report defects to Asadal Intelligence at asadalintelligence@gmail.com. Include the branch, the tool name, and a minimal input. Do not include a live `GITHUB_TOKEN`. The sender is the reporter. This repository does not transmit the message. There is no SMTP path.

The controls listed here match the code. They are not a sandbox against a determined author of a résumé.
