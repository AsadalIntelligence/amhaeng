# Contributing

amhaeng is MIT-licensed. Anyone can help.

## Issues

Open a GitHub Issue if something breaks, if a check looks wrong, or if you want a change. Use the templates when they fit. Maintainers read the issues and decide what happens next.

## Pull requests

Fork the repository, make your change on a branch, and open a pull request. Maintainers review it and decide what merges.

Before you ask for review, run the checks:

```bash
pip install -e ".[dev]" ruff mypy
ruff check server.py detectors rules tests scripts
mypy server.py detectors rules
pytest
```

Tests must pass. A new check needs a test. Do not push to `main`, and do not tag a release from a contribution branch. The release workflow publishes to PyPI when a maintainer pushes a `v*` tag.

## Tone of the docs

Write the way you would talk to a teammate. English docs should be plain. Korean docs should be Korean written for Korean readers, in 해요 or 합니다, not a line-by-line translation of the English.

The short README says what the tool is for and how to start. It does not list the checks. Put design notes in `docs/`.
