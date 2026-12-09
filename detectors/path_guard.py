"""Path allowlist for résumé and project reads.

AMHAENG_ALLOWED_DIRS is an os.pathsep-separated list of roots. Every opened
path is resolved, including symlinks, and must stay inside one root. Missing
configuration allows only the current working directory.
"""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path

_TOKEN = re.compile(r"(?i)(ghp_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|Bearer\s+\S+)")
MAX_RESUME_BYTES = 8_000_000
MAX_RESUME_PAGES = 30
RESUME_EXTENSIONS = {".pdf", ".docx", ".txt", ".text", ".md"}
PARSE_TIMEOUT_SECONDS = 8.0


def allowed_roots() -> list[Path]:
    raw = os.environ.get("AMHAENG_ALLOWED_DIRS", "").strip()
    parts = [item for item in raw.split(os.pathsep) if item.strip()] if raw else []
    if not parts:
        parts = [str(Path.cwd())]
    roots = []
    for part in parts:
        try:
            roots.append(Path(part).expanduser().resolve())
        except OSError:
            continue
    return roots


def resolve_allowed(path: str) -> Path:
    """Resolve ``path`` and reject anything outside the allowlist."""
    if not isinstance(path, str) or path.strip() == "":
        raise PermissionError("path is empty")
    if any(unicodedata.category(char)[0] == "C" for char in path):
        raise PermissionError("path contains a control character")
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    try:
        real = candidate.resolve()
    except OSError as exc:
        raise PermissionError("path could not be resolved") from exc
    for root in allowed_roots():
        try:
            real.relative_to(root)
        except ValueError:
            continue
        return real
    raise PermissionError("path is outside AMHAENG_ALLOWED_DIRS")


def mask_secrets(text: str) -> str:
    return _TOKEN.sub(lambda match: match.group(1).split("_")[0] + "_[redacted]", text)
