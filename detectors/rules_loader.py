"""Load rule files shipped inside the package.

``importlib.resources`` reads ``rules/*.json`` from the installed distribution.
A source checkout works the same way once ``rules`` is a package on ``sys.path``.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files
from typing import Any


def _read_text(filename: str) -> str:
    if "/" in filename or "\\" in filename or filename.startswith("."):
        raise ValueError(f"invalid rules filename: {filename}")
    return (files("rules") / filename).read_text(encoding="utf-8")


def _parse(filename: str) -> dict[str, Any]:
    data = json.loads(_read_text(filename))
    if not isinstance(data, dict):
        raise ValueError(f"{filename} must contain a JSON object")
    return data


@lru_cache(maxsize=1)
def load_rules() -> dict[str, Any]:
    """Linguistic engine rules, scoring, and shared timezone profiles."""
    return _parse("threat_signatures.json")


@lru_cache(maxsize=8)
def load_engine_rules(filename: str) -> dict[str, Any]:
    """Load one engine file from rules/. Filename is the basename only."""
    return _parse(filename)


def rules_path() -> str:
    """Return the package resource name of the linguistic rule file."""
    return "rules/threat_signatures.json"
