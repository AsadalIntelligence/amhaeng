"""Dependency typosquat, obfuscation, and dead-drop engine.

``scan_dependencies(project_dir)`` reads npm and PyPI manifests, then walks
source files outside vendor and VCS directories. A score is a lead for a
human reviewer. It is not an attribution and not a determination of
nationality.

Illustrative names in the rules file are fixtures. They are labeled
ILLUSTRATIVE in every indicator and are not claimed incidents. Package names
tied to a public DPRK report carry that report's citation. This rules file
does not invent an Iran-attributed registry package; Persian, Cyrillic, and
Munhwaeo text is scored only when it appears in comments, via the linguistic
engine. UTC+9 is Seoul and Pyongyang and is never scored.
"""

from __future__ import annotations

import json
import math
import os
import re
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.published_tradecraft import SCORED_TEXT_CATEGORIES
from amhaeng.detectors.path_guard import mask_secrets, resolve_allowed
from amhaeng.detectors.report import finalize_report
from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.schema import empty_result, not_scanned_result, script_summary_shell

_ENGINE = "supply_chain_ioc"
_RULES_FILE = "supply_chain_ioc.json"
_BLOB_RULES = frozenset({"long-base64", "hex-escape-run", "long-hex"})
_NPM_SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
_LIFECYCLE_FALLBACK = (
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "prepare",
    "preprepare",
    "prepublishOnly",
    "prepack",
    "postpack",
    "postprepare",
)
_PLAIN_NAME = re.compile(r"^(?!@)[^\s/]+$")
_SCOPED_NAME = re.compile(r"^@[^\s/@]+/[^\s/@]+$")
_NAME_CHAR = re.compile(r"[0-9A-Za-z\u00c0-\U0010ffff]")
_STRING_RE = re.compile(r"""(?P<q>['"`])(?P<body>(?:\\.|(?!(?P=q)).){48,})(?P=q)""", re.S)


_CORPUS_CAP = 200_000
_PAYLOAD_EXTENSIONS = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".scr",
    ".msi",
    ".app",
    ".zip",
    ".7z",
    ".rar",
    ".gz",
    ".tgz",
    ".docm",
    ".xlsm",
    ".pptm",
    ".lnk",
    ".url",
    ".scpt",
    ".hta",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".jse",
}
_BLOCKCHAIN = re.compile(
    r"(?i)(?:\bweb3\b|\bethers\b|private[_\s-]?key|\bwallet[_\s-]?private\b|"
    r"\beth_send|\binfura\b|\balchemy\b|https?://[^\s]+:8545)"
)


def scan_dependencies(
    project_dir: str,
    host_assessments: list[dict[str, Any]] | None = None,
    *,
    keep_corpus: bool = False,
    calibration_token: str = "",
) -> dict[str, Any]:
    """Scan ``project_dir`` and return the standard amhaeng result object."""
    if not isinstance(project_dir, str):
        raise TypeError("project_dir must be a str")

    rules = load_engine_rules(_RULES_FILE)
    result = empty_result(_ENGINE, rules_version=rules["meta"]["version"])
    summary = result["timezone_and_metadata_summary"]
    summary["metadata_notes"] = list(rules["meta"].get("standing_notes", []))
    summary["project_dir"] = project_dir
    summary["files_scanned"] = 0
    summary["files_skipped_large"] = 0
    summary["files_skipped_binary"] = 0
    summary["directories_skipped"] = []
    summary["manifests_parsed"] = []
    summary["dependency_counts"] = {"npm": 0, "pypi": 0, "unique_names": 0}
    summary["dependencies_seen"] = []
    summary["install_scripts"] = []
    summary["indicator_counts"] = {}
    limits = rules["scan"]
    summary["scan_limits"] = {
        "max_file_bytes": int(limits["max_file_bytes"]),
        "max_files": int(limits["max_files"]),
        "dead_drop_exec_proximity_lines": int(limits["dead_drop_exec_proximity_lines"]),
        "lifecycle_scripts": list(limits.get("lifecycle_scripts") or _LIFECYCLE_FALLBACK),
    }
    iran_note = rules.get("iran_linked_note")
    if iran_note:
        summary["metadata_notes"].append(iran_note)

    try:
        root = resolve_allowed(project_dir)
    except PermissionError as exc:
        denied = not_scanned_result(
            _ENGINE,
            mask_secrets(str(exc)),
            rules_version=rules["meta"]["version"],
            path=project_dir,
        )
        return finalize_report(denied)
    if not root.exists() or not root.is_dir():
        missing = not_scanned_result(
            _ENGINE,
            "directory does not exist",
            rules_version=rules["meta"]["version"],
            path=project_dir,
        )
        return finalize_report(missing)

    indexes = _build_indexes(rules)
    compiled = _compile_rules(rules, summary["metadata_notes"])
    files, skipped_dirs, truncated = _collect_files(root, limits)
    summary["directories_skipped"] = sorted(skipped_dirs)
    if truncated:
        summary["metadata_notes"].append(
            f"File walk stopped at the configured cap of {limits['max_files']} files."
        )

    dependencies: list[dict[str, Any]] = []
    comments: list[tuple[str, int, str]] = []
    text_spans: list[tuple[str, str]] = []
    indicators: list[dict[str, Any]] = []
    comment_text_parts: list[str] = []
    corpus_parts: list[str] = []
    corpus_used = 0
    max_bytes = int(limits["max_file_bytes"])
    seen_cap = int(limits.get("dependencies_seen_cap", 200))

    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            size = path.stat().st_size
        except OSError as exc:
            summary["metadata_notes"].append(f"Could not stat {rel}: {exc.__class__.__name__}.")
            continue
        if size > max_bytes:
            summary["files_skipped_large"] += 1
            summary["metadata_notes"].append(
                f"Skipped {rel} because it is {size} bytes, over the {max_bytes}-byte cap."
            )
            continue
        try:
            raw = path.read_bytes()
        except OSError as exc:
            summary["metadata_notes"].append(f"Could not read {rel}: {exc.__class__.__name__}.")
            continue
        role = _file_role(path)
        if role == "payload" or _payload_extension(path):
            indicators.extend(_payload_hits(path, raw, rel))
        if role == "payload":
            summary["files_scanned"] += 1
            continue
        if b"\0" in raw[:1024]:
            summary["files_skipped_binary"] += 1
            continue
        text = raw.decode("utf-8", errors="replace")
        summary["files_scanned"] += 1
        if corpus_used < _CORPUS_CAP:
            piece = text[: _CORPUS_CAP - corpus_used]
            corpus_parts.append(piece)
            corpus_used += len(piece)
        if raw.startswith(b"MZ"):
            indicators.extend(_payload_row(rel, "executable magic"))
        if role == "package_json":
            dependencies.extend(_parse_package_json(text, rel, summary))
            indicators.extend(_scan_code(text, rel, "none", rules, compiled, limits))
        elif role == "package_lock":
            dependencies.extend(_parse_package_lock(text, rel, summary))
        elif role == "requirements":
            dependencies.extend(_parse_requirements(text, rel, summary))
            _take_comments(text, rel, "hash", comments, comment_text_parts)
        elif role == "pyproject":
            dependencies.extend(_parse_pyproject(text, rel, summary))
            _take_comments(text, rel, "hash", comments, comment_text_parts)
        elif role == "setup_py":
            dependencies.extend(_parse_setup_py(text, rel, summary))
            indicators.extend(_scan_code(text, rel, "python", rules, compiled, limits))
            _take_comments(text, rel, "python", comments, comment_text_parts)
        elif role == "readme":
            text_spans.append(("readme", text[:20000]))
        elif role == "source":
            kind = _source_kind(path)
            indicators.extend(_scan_code(text, rel, kind, rules, compiled, limits))
            _take_comments(text, rel, kind, comments, comment_text_parts)
            text_spans.extend(_literal_spans(text, kind))

    indicators.extend(_assess_dependencies(dependencies, rules, indexes))
    indicators.extend(_foreign_script_indicators(comments, rules))
    for rel, _line, fragment in comments:
        text_spans.append(("code_comment", fragment))
    if text_spans:
        places = [{"kind": kind} for kind, _body in text_spans]
        joined = "\n".join(body for _kind, body in text_spans)[:50000]
        linguistic = scan_linguistic(joined, include_context=True, places=places)
        result["reference_context"] = linguistic.get("reference_context")
        for item in linguistic.get("matched_indicators") or []:
            if item.get("category") in SCORED_TEXT_CATEGORIES:
                indicators.append(dict(item))
    _mark_install_scripts(summary, indicators)
    _fill_script_summary(summary, comment_text_parts)

    unique_names = {(item["ecosystem"], _identity(item["name"], item["ecosystem"])) for item in dependencies}
    summary["dependency_counts"] = {
        "npm": sum(1 for item in dependencies if item["ecosystem"] == "npm"),
        "pypi": sum(1 for item in dependencies if item["ecosystem"] == "pypi"),
        "unique_names": len(unique_names),
    }
    summary["dependencies_seen"] = [
        {
            "name": item["name"],
            "ecosystem": item["ecosystem"],
            "source": item["source"],
            "line": item["line"],
            "section": item["section"],
        }
        for item in dependencies[:seen_cap]
    ]
    if len(dependencies) > seen_cap:
        summary["metadata_notes"].append(
            f"Recorded the first {seen_cap} dependency locations of {len(dependencies)}."
        )

    finalized, score = _finalize_score(indicators, rules["scoring"])
    result["matched_indicators"] = finalized
    result["risk_score"] = score
    result["severity"] = _severity_for(score, rules["scoring"]["severity_thresholds"])
    counts: dict[str, int] = defaultdict(int)
    for item in finalized:
        counts[item["category"]] += 1
    summary["indicator_counts"] = dict(sorted(counts.items()))
    summary["metadata_notes"].append(
        f"Scanned {summary['files_scanned']} files under {project_dir}. "
        f"Parsed {summary['dependency_counts']['unique_names']} unique dependency names "
        f"({summary['dependency_counts']['npm']} npm locations, "
        f"{summary['dependency_counts']['pypi']} PyPI locations) "
        f"from {len(summary['manifests_parsed'])} manifests."
    )
    joined_text = "\n".join(corpus_parts)
    if _BLOCKCHAIN.search(joined_text):
        finalized.append(
            {
                "category": "blockchain_wallet_watch",
                "evidence": "wallet or chain reference",
                "weight": 0,
                "description": (
                    "The take-home mentions a wallet, a chain client, or an RPC endpoint. "
                    "This is a watch item and adds no points. A real blockchain assignment the employer asked for "
                    "is a benign explanation."
                ),
            }
        )
        result["matched_indicators"] = finalized
    result["recommended_verification_actions"] = _select_actions(
        rules,
        [item for item in finalized if int(item.get("weight") or 0) > 0],
        result["severity"],
    )
    from amhaeng.detectors.host_assessments import finalize_with_host

    corpus = joined_text[:_CORPUS_CAP]
    out = finalize_with_host(
        result, host_assessments, {"dependencies": corpus}, calibration_token=calibration_token
    )
    if keep_corpus:
        out["_scanned_text"] = corpus
    return out


def _build_indexes(rules: dict[str, Any]) -> dict[str, Any]:
    npm_pairs = [(name.casefold(), name) for name in rules["popular_npm"]]
    pypi_pairs = [(_pypi_norm(name), name) for name in rules["popular_pypi"]]
    return {
        "npm_popular": {pair[0] for pair in npm_pairs},
        "pypi_popular": {pair[0] for pair in pypi_pairs},
        "npm_pairs": npm_pairs,
        "pypi_pairs": pypi_pairs,
    }


def _compile_rules(rules: dict[str, Any], notes: list[str]) -> dict[str, Any]:
    compiled: dict[str, Any] = {"obfuscation": [], "dead_drop": [], "sinks": []}
    for key, bucket in (
        ("obfuscation_regexes", "obfuscation"),
        ("dead_drop_regexes", "dead_drop"),
        ("execution_sinks", "sinks"),
    ):
        for entry in rules.get(key, []):
            try:
                pattern = re.compile(entry["regex"])
            except re.error as exc:
                notes.append(f"Skipped rule {entry.get('id', key)}: invalid regex ({exc}).")
                continue
            compiled[bucket].append((entry, pattern))
    return compiled


def _collect_files(root: Path, limits: dict[str, Any]) -> tuple[list[Path], set[str], bool]:
    skip = {name.casefold() for name in limits["skip_dir_names"]}
    max_files = int(limits["max_files"])
    found: list[Path] = []
    skipped: set[str] = set()
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for name in dirnames:
            if name.casefold() in skip or name.endswith(".egg-info"):
                skipped.add(name.casefold())
            else:
                kept.append(name)
        dirnames[:] = kept
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            if not _wanted(path):
                continue
            found.append(path)
            if len(found) >= max_files:
                truncated = True
                return found, skipped, truncated
    return found, skipped, truncated


def _wanted(path: Path) -> bool:
    return _file_role(path) != "ignore"


def _file_role(path: Path) -> str:
    name = path.name.casefold()
    if name == "package.json":
        return "package_json"
    if name == "package-lock.json":
        return "package_lock"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "setup.py":
        return "setup_py"
    if name.endswith(".txt") and (name.startswith("requirements") or name.startswith("constraints")):
        return "requirements"
    if name.startswith("readme") and path.suffix.casefold() in {".md", ".txt", ".rst", ""}:
        return "readme"
    if path.suffix.casefold() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".ps1", ".psm1"}:
        return "source"
    if _payload_extension(path):
        return "payload"
    return "ignore"


def _payload_extension(path: Path) -> bool:
    name = path.name.casefold()
    if name.endswith(".tar.gz") or name.endswith(".tgz"):
        return True
    return path.suffix.casefold() in _PAYLOAD_EXTENSIONS


_PAYLOAD_KIND = {
    ".exe": "executable",
    ".dll": "executable",
    ".so": "executable",
    ".dylib": "executable",
    ".bin": "executable",
    ".scr": "executable",
    ".msi": "executable",
    ".app": "executable",
    ".zip": "archive",
    ".7z": "archive",
    ".rar": "archive",
    ".gz": "archive",
    ".tgz": "archive",
    ".docm": "macro document",
    ".xlsm": "macro document",
    ".pptm": "macro document",
    ".lnk": "launcher",
    ".url": "launcher",
    ".scpt": "launcher",
    ".hta": "launcher",
    ".bat": "launcher",
    ".cmd": "launcher",
    ".ps1": "launcher",
    ".vbs": "launcher",
    ".jse": "launcher",
}


def _payload_hits(path: Path, raw: bytes, rel: str) -> list[dict[str, Any]]:
    reasons: list[str] = []
    kind = _payload_kind(path, raw)
    if kind:
        reasons.append(kind)
    reasons.extend(_nested_payloads(path, raw))
    if not reasons:
        return []
    return [_payload_row(rel, "; ".join(dict.fromkeys(reasons)))]


def _payload_row(rel: str, reason: str) -> dict[str, Any]:
    return _indicator(
        "suspicious_payload",
        f"{rel} {reason}",
        16,
        (
            "The take-home contains an executable, an archive, a macro document, or a script launcher. "
            "Magic bytes are checked when the file can be read. "
            "A build the employer asked for is a benign explanation. Do not run the file."
        ),
    )


def _payload_kind(path: Path, raw: bytes) -> str:
    name = path.name.casefold()
    if raw.startswith(b"MZ"):
        return "executable magic"
    if raw.startswith(b"7z\xbc\xaf'\x1c") or name.endswith(".7z"):
        return "archive"
    if raw.startswith(b"Rar!\x1a\x07") or name.endswith(".rar"):
        return "archive"
    if raw.startswith(b"\xd0\xcf\x11\xe0") and (b"VBA" in raw or b"_VBA_PROJECT" in raw):
        return "ole macro"
    if name.endswith(".tar.gz") or name.endswith(".tgz"):
        return "archive"
    suffix = ".gz" if name.endswith(".gz") else path.suffix.casefold()
    return _PAYLOAD_KIND.get(suffix, "")


def _nested_payloads(path: Path, raw: bytes) -> list[str]:
    name = path.name.casefold()
    found: list[str] = []
    if raw.startswith(b"PK\x03\x04") or name.endswith((".zip", ".docm", ".xlsm", ".pptm")):
        found.extend(_zip_entries(raw))
    if name.endswith((".tar.gz", ".tgz")) or (raw.startswith(b"\x1f\x8b") and name.endswith(".gz")):
        found.extend(_tar_entries(raw))
    return found


def _zip_entries(raw: bytes) -> list[str]:
    import io
    import zipfile

    found: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for info in archive.infolist()[:200]:
                inner = info.filename.casefold()
                if inner.endswith("vbaproject.bin") or inner.endswith((".docm", ".xlsm", ".pptm")):
                    found.append(f"macro inside {info.filename}")
                elif any(inner.endswith(ext) for ext in _PAYLOAD_EXTENSIONS) or inner.endswith(".tar.gz"):
                    found.append(f"nested {info.filename}")
                if inner.endswith(".zip") and info.file_size <= 1_000_000:
                    try:
                        nested = archive.read(info)
                    except Exception:
                        continue
                    for item in _zip_entries(nested)[:8]:
                        found.append(item)
    except zipfile.BadZipFile:
        return found
    return found[:12]


def _tar_entries(raw: bytes) -> list[str]:
    import io
    import tarfile

    found: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
            for member in archive.getmembers()[:200]:
                inner = member.name.casefold()
                if any(inner.endswith(ext) for ext in _PAYLOAD_EXTENSIONS) or inner.endswith(".tar.gz"):
                    found.append(f"nested {member.name}")
    except (tarfile.TarError, OSError):
        return found
    return found[:12]


def _source_kind(path: Path) -> str:
    ext = path.suffix.casefold()
    if ext == ".py":
        return "python"
    if ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        return "javascript"
    if ext in {".sh", ".ps1", ".psm1"}:
        return "hash"
    return "none"


def _parse_error(summary: dict[str, Any], rel: str, exc: Exception) -> None:
    summary["metadata_notes"].append(f"Could not parse {rel}: {exc.__class__.__name__}.")


def _mark_manifest(summary: dict[str, Any], rel: str) -> None:
    if rel not in summary["manifests_parsed"]:
        summary["manifests_parsed"].append(rel)


def _dep(
    name: str,
    ecosystem: str,
    source: str,
    line: int,
    version: str | None,
    section: str,
) -> dict[str, Any] | None:
    cleaned = name.strip()
    if not cleaned or cleaned.casefold() == "python":
        return None
    if not (_PLAIN_NAME.match(cleaned) or _SCOPED_NAME.match(cleaned)):
        return None
    if _NAME_CHAR.search(cleaned) is None:
        return None
    return {
        "name": cleaned,
        "ecosystem": ecosystem,
        "source": source,
        "line": line,
        "version": version,
        "section": section,
    }


def _line_of(text: str, needle: str, start: int = 0) -> int:
    index = text.find(needle, start)
    if index < 0:
        return 1
    return text.count("\n", 0, index) + 1


def _parse_package_json(text: str, rel: str, summary: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        _parse_error(summary, rel, exc)
        return []
    if not isinstance(data, dict):
        summary["metadata_notes"].append(f"Could not parse {rel}: JSON root was not an object.")
        return []
    _mark_manifest(summary, rel)
    found: list[dict[str, Any]] = []
    project_name = data.get("name")
    if isinstance(project_name, str):
        item = _dep(project_name, "npm", rel, _line_of(text, f'"{project_name}"'), None, "project_name")
        if item:
            found.append(item)
    for section in _NPM_SECTIONS:
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for key, spec in block.items():
            if not isinstance(key, str):
                continue
            name, version = _npm_target(key, spec)
            item = _dep(name, "npm", rel, _line_of(text, f'"{key}"'), version, section)
            if item:
                found.append(item)
    scripts = data.get("scripts")
    lifecycle = _lifecycle_names(summary)
    if isinstance(scripts, dict):
        for script_name, body in scripts.items():
            if script_name not in lifecycle or not isinstance(body, str):
                continue
            line = _line_of(text, f'"{script_name}"')
            summary["install_scripts"].append(
                {
                    "file": rel,
                    "name": script_name,
                    "line": line,
                    "suspicious": False,
                    "body_preview": body[:160],
                }
            )
    return found


def _lifecycle_names(summary: dict[str, Any]) -> set[str]:
    # The scan limits live on the result only after assignment. Fall back to the
    # standard npm lifecycle names when the caller has not threaded rules here.
    extra = summary.get("scan_limits", {}).get("lifecycle_scripts")
    if isinstance(extra, list) and extra:
        return set(extra)
    return set(_LIFECYCLE_FALLBACK)


def _npm_target(key: str, spec: Any) -> tuple[str, str | None]:
    if isinstance(spec, str) and spec.startswith("npm:"):
        body = spec[4:]
        if body.startswith("@"):
            rest = body[1:]
            name_part, separator, version = rest.partition("@")
            return "@" + name_part, version or None if separator else None
        name, separator, version = body.partition("@")
        return name, version or None if separator else None
    if isinstance(spec, dict):
        version = spec.get("version")
        return key, version if isinstance(version, str) else None
    if isinstance(spec, str):
        return key, spec
    return key, None


def _parse_package_lock(text: str, rel: str, summary: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        _parse_error(summary, rel, exc)
        return []
    if not isinstance(data, dict):
        summary["metadata_notes"].append(f"Could not parse {rel}: JSON root was not an object.")
        return []
    _mark_manifest(summary, rel)
    found: list[dict[str, Any]] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, meta in packages.items():
            if not isinstance(path, str) or "node_modules/" not in path:
                continue
            name = path.split("node_modules/")[-1]
            version = meta.get("version") if isinstance(meta, dict) else None
            item = _dep(
                name,
                "npm",
                rel,
                _line_of(text, path),
                version if isinstance(version, str) else None,
                "lock",
            )
            if item:
                found.append(item)
    else:
        found.extend(_lock_v1(data.get("dependencies"), text, rel))
    return found


def _lock_v1(block: Any, text: str, rel: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if not isinstance(block, dict):
        return found
    for name, meta in block.items():
        if not isinstance(name, str):
            continue
        version = meta.get("version") if isinstance(meta, dict) else None
        item = _dep(
            name,
            "npm",
            rel,
            _line_of(text, f'"{name}"'),
            version if isinstance(version, str) else None,
            "lock",
        )
        if item:
            found.append(item)
        if isinstance(meta, dict):
            found.extend(_lock_v1(meta.get("dependencies"), text, rel))
    return found


def _parse_requirements(text: str, rel: str, summary: dict[str, Any]) -> list[dict[str, Any]]:
    _mark_manifest(summary, rel)
    found: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        name = _requirement_name(raw_line)
        if not name:
            continue
        item = _dep(name, "pypi", rel, line_number, raw_line.strip(), "requirement")
        if item:
            found.append(item)
    return found


def _requirement_name(raw_line: str) -> str | None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith(("--", "-r", "-c", "-f", "-i", "-e")):
        egg = re.search(r"(?i)(?:#|&)egg=([A-Za-z0-9._-]+)", stripped)
        return egg.group(1) if egg else None
    stripped = stripped.split(";", 1)[0].strip()
    if " @ " in stripped:
        stripped = stripped.split(" @ ", 1)[0].strip()
    stripped = re.sub(r"\[.*\]", "", stripped).strip()
    match = re.match(r"([^\s<>=!~;\[#]+)", stripped)
    if not match:
        return None
    return match.group(1)


def _parse_pyproject(text: str, rel: str, summary: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        _parse_error(summary, rel, exc)
        return []
    _mark_manifest(summary, rel)
    found: list[dict[str, Any]] = []
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    project_name = project.get("name") if isinstance(project, dict) else None
    if isinstance(project_name, str):
        item = _dep(project_name, "pypi", rel, _line_of(text, project_name), None, "project_name")
        if item:
            found.append(item)
    for requirement in project.get("dependencies") or []:
        if isinstance(requirement, str):
            _append_requirement(found, requirement, rel, text, "project.dependencies")
    extras = project.get("optional-dependencies") or {}
    if isinstance(extras, dict):
        for group, requirements in extras.items():
            if not isinstance(requirements, list):
                continue
            for requirement in requirements:
                if isinstance(requirement, str):
                    _append_requirement(found, requirement, rel, text, f"optional-dependencies.{group}")
    poetry = {}
    tool = data.get("tool")
    if isinstance(tool, dict) and isinstance(tool.get("poetry"), dict):
        poetry = tool["poetry"]
    _append_poetry_table(found, poetry.get("dependencies"), rel, text, "poetry.dependencies")
    _append_poetry_table(found, poetry.get("dev-dependencies"), rel, text, "poetry.dev-dependencies")
    groups = poetry.get("group")
    if isinstance(groups, dict):
        for group_name, group in groups.items():
            if isinstance(group, dict):
                _append_poetry_table(
                    found,
                    group.get("dependencies"),
                    rel,
                    text,
                    f"poetry.group.{group_name}",
                )
    return found


def _append_requirement(
    found: list[dict[str, Any]],
    requirement: str,
    rel: str,
    text: str,
    section: str,
) -> None:
    name = _requirement_name(requirement)
    if not name:
        return
    item = _dep(name, "pypi", rel, _line_of(text, name), requirement.strip(), section)
    if item:
        found.append(item)


def _append_poetry_table(
    found: list[dict[str, Any]],
    table: Any,
    rel: str,
    text: str,
    section: str,
) -> None:
    if not isinstance(table, dict):
        return
    for name, spec in table.items():
        if not isinstance(name, str) or name == "python":
            continue
        version = spec if isinstance(spec, str) else None
        if isinstance(spec, dict):
            raw_version = spec.get("version")
            version = raw_version if isinstance(raw_version, str) else None
        item = _dep(name, "pypi", rel, _line_of(text, name), version, section)
        if item:
            found.append(item)


def _parse_setup_py(text: str, rel: str, summary: dict[str, Any]) -> list[dict[str, Any]]:
    _mark_manifest(summary, rel)
    found: list[dict[str, Any]] = []
    name_match = re.search(r"""name\s*=\s*['"]([^'"]+)['"]""", text)
    if name_match:
        item = _dep(
            name_match.group(1),
            "pypi",
            rel,
            text.count("\n", 0, name_match.start()) + 1,
            None,
            "project_name",
        )
        if item:
            found.append(item)
    for match in re.finditer(
        r"(install_requires|setup_requires|tests_require)\s*=\s*\[(.*?)\]",
        text,
        re.S,
    ):
        section = match.group(1)
        body = match.group(2)
        body_start = match.start(2)
        for string in re.finditer(r"""['"]([^'"]+)['"]""", body):
            requirement = string.group(1)
            name = _requirement_name(requirement)
            if not name:
                continue
            absolute = body_start + string.start()
            item = _dep(name, "pypi", rel, text.count("\n", 0, absolute) + 1, requirement, section)
            if item:
                found.append(item)
    for match in re.finditer(r"extras_require\s*=\s*\{(.*?)\}", text, re.S):
        body = match.group(1)
        body_start = match.start(1)
        for string in re.finditer(r"""['"]([^'"]+)['"]""", body):
            requirement = string.group(1)
            name = _requirement_name(requirement)
            if not name or name == requirement:
                # Keys of the extras dict are extra names, not distributions,
                # when the quoted text has no version operator and sits before a colon.
                prefix = body[: string.start()]
                if prefix.rstrip().endswith("{") or prefix.rstrip().endswith(","):
                    tail = body[string.end(): string.end() + 8]
                    if ":" in tail and not re.search(r"[<>=~!]", requirement):
                        continue
            if not name:
                continue
            absolute = body_start + string.start()
            item = _dep(name, "pypi", rel, text.count("\n", 0, absolute) + 1, requirement, "extras_require")
            if item:
                found.append(item)
    return found


def _assess_dependencies(
    dependencies: list[dict[str, Any]],
    rules: dict[str, Any],
    indexes: dict[str, Any],
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for dep in dependencies:
        role = "project" if dep["section"] == "project_name" else "dependency"
        groups[(dep["ecosystem"], role, _identity(dep["name"], dep["ecosystem"]))].append(dep)
    indicators = []
    for group in groups.values():
        primary = _prefer_manifest(group)
        exact_only = primary["section"] == "project_name"
        assessed = _assess(primary, group, rules, indexes, heuristics=not exact_only)
        if assessed is None:
            continue
        locations = [f"{item['source']}:{item['line']}" for item in _ordered(group)]
        extra = ""
        if len(locations) > 1:
            extra = " (also " + ", ".join(locations[1:3]) + ")"
        assessed["evidence"] = f"{locations[0]} {primary['name']}{extra}"
        indicators.append(assessed)
    return indicators


def _ordered(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(group, key=_manifest_rank)


def _prefer_manifest(group: list[dict[str, Any]]) -> dict[str, Any]:
    return _ordered(group)[0]


def _manifest_rank(dep: dict[str, Any]) -> tuple[int, int]:
    source = dep["source"]
    if source.endswith("package.json"):
        rank = 0
    elif "requirements" in source or "constraints" in source:
        rank = 1
    elif source.endswith("pyproject.toml"):
        rank = 2
    elif source.endswith("setup.py"):
        rank = 3
    elif source.endswith("package-lock.json"):
        rank = 4
    else:
        rank = 5
    return rank, int(dep["line"])


def _identity(name: str, ecosystem: str) -> str:
    if ecosystem == "pypi":
        return _pypi_norm(name)
    return name.casefold()


def _pypi_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().casefold())


def _unscoped(name: str) -> str:
    if name.startswith("@") and "/" in name:
        return name.split("/", 1)[1]
    return name


def _scope(name: str) -> str | None:
    if name.startswith("@") and "/" in name:
        return name[1:].split("/", 1)[0]
    return None


def _lookup_names(name: str) -> list[str]:
    names = [name]
    leaf = _unscoped(name)
    if leaf != name:
        names.append(leaf)
    return names


def _find_listed(name: str, entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    for candidate in _lookup_names(name):
        folded = candidate.casefold()
        normalized = _pypi_norm(candidate)
        for entry in entries:
            listed = str(entry["name"])
            if listed.casefold() == folded or _pypi_norm(listed) == normalized:
                return entry
    return None


def _assess(
    primary: dict[str, Any],
    group: list[dict[str, Any]],
    rules: dict[str, Any],
    indexes: dict[str, Any],
    *,
    heuristics: bool,
) -> dict[str, Any] | None:
    name = primary["name"]
    ecosystem = primary["ecosystem"]
    weights = rules["scoring"]["weights"]
    campaign = _find_listed(name, rules.get("campaign_packages", []))
    if campaign:
        return _campaign_indicator(name, ecosystem, campaign, int(weights["campaign_package"]))
    known = _find_listed(name, rules.get("known_malicious", []))
    if known:
        return _known_indicator(name, ecosystem, known, group, weights)
    illustrative = _find_listed(name, rules.get("illustrative_typosquats", []))
    if illustrative:
        return _illustrative_indicator(name, ecosystem, illustrative, int(weights["illustrative_typosquat"]))
    application = _find_listed(name, rules.get("tradertraitor_applications", []))
    if application:
        return _application_indicator(name, application, int(weights["tradertraitor_application"]))
    if not heuristics:
        return None
    if _is_popular(name, ecosystem, indexes) and _scope(name) is None:
        return None
    leaf = _unscoped(name)
    homoglyph = _homoglyph_hit(name, ecosystem, indexes, rules)
    if homoglyph:
        target, where = homoglyph
        return _indicator(
            "typosquat_heuristic",
            "",
            int(weights["typosquat_homoglyph"]),
            (
                f"Heuristic homoglyph of popular {ecosystem} package {target} ({where}). "
                "This is not a documented incident. Confirm the registry name before install."
            ),
        )
    scope_target = _scope_confusion(name, ecosystem, indexes, rules)
    if scope_target:
        return _indicator(
            "typosquat_scope",
            "",
            int(weights["typosquat_scope"]),
            (
                f"Scope confusion around popular {ecosystem} package {scope_target}. "
                f"{name} is not the unscoped package. This is not a documented incident."
            ),
        )
    if _scope(name) and _is_popular(leaf, ecosystem, indexes):
        return None
    separator = _separator_hit(leaf, ecosystem, indexes, rules)
    if separator:
        return _indicator(
            "typosquat_heuristic",
            "",
            int(weights["typosquat_separator"]),
            (
                f"Heuristic separator trick toward popular {ecosystem} package {separator}. "
                "Hyphen, underscore, or dot placement differs. This is not a documented incident."
            ),
        )
    edit = _edit_hit(leaf, ecosystem, indexes, rules)
    rn_hit = _rn_hit(leaf, ecosystem, indexes, rules)
    if edit is not None:
        distance, kind, target = edit
        weight_key = "typosquat_transposition" if kind == "transposition" else "typosquat_edit"
        return _indicator(
            "typosquat_heuristic",
            "",
            int(weights[weight_key]),
            (
                f"Heuristic {kind} (Damerau-Levenshtein {distance}) of popular {ecosystem} "
                f"package {target}. This is not a documented incident."
            ),
        )
    if rn_hit:
        return _indicator(
            "typosquat_heuristic",
            "",
            int(weights["typosquat_rn_m"]),
            (
                f"Heuristic rn/m lookalike of popular {ecosystem} package {rn_hit}. "
                "This is not a documented incident."
            ),
        )
    return None


def _is_popular(name: str, ecosystem: str, indexes: dict[str, Any]) -> bool:
    leaf = _unscoped(name)
    if ecosystem == "pypi":
        return _pypi_norm(leaf) in indexes["pypi_popular"]
    return leaf.casefold() in indexes["npm_popular"]


def _pairs_for(ecosystem: str, indexes: dict[str, Any]) -> list[tuple[str, str]]:
    if ecosystem == "pypi":
        return indexes["pypi_pairs"]
    return indexes["npm_pairs"]


def _compare_form(name: str, ecosystem: str) -> str:
    if ecosystem == "pypi":
        return _pypi_norm(name)
    return name.casefold()


def _homoglyph_hit(
    name: str,
    ecosystem: str,
    indexes: dict[str, Any],
    rules: dict[str, Any],
) -> tuple[str, str] | None:
    table = {item["from"].casefold(): item["to"] for item in rules["scan"]["homoglyphs"]}
    pairs = _pairs_for(ecosystem, indexes)
    popular = {form for form, _display in pairs}
    display = {form: label for form, label in pairs}
    pieces = [("name", _unscoped(name))]
    scope = _scope(name)
    if scope:
        pieces.append(("scope", scope))
    for where, piece in pieces:
        original = _compare_form(piece, ecosystem)
        for digit_one in ("l", "i"):
            folded = _compare_form(_fold(piece, table, digit_one), ecosystem)
            if folded == original or folded not in popular:
                continue
            if len(folded) < int(rules["scan"]["homoglyph_min_length"]):
                continue
            return display[folded], where
    return None


def _fold(name: str, table: dict[str, str], digit_one: str) -> str:
    mapped = dict(table)
    mapped["1"] = digit_one
    out = []
    for char in name:
        folded = char.casefold()
        if folded in mapped:
            out.append(mapped[folded])
            continue
        code = ord(char)
        if 0xFF21 <= code <= 0xFF3A or 0xFF41 <= code <= 0xFF5A or 0xFF10 <= code <= 0xFF19:
            ascii_char = chr(code - 0xFEE0).casefold()
            out.append(mapped.get(ascii_char, ascii_char))
            continue
        out.append(folded)
    return "".join(out)


def _scope_confusion(
    name: str,
    ecosystem: str,
    indexes: dict[str, Any],
    rules: dict[str, Any],
) -> str | None:
    scope = _scope(name)
    if not scope:
        return None
    leaf = _unscoped(name)
    if not _is_popular(leaf, ecosystem, indexes):
        return None
    scope_form = _compare_form(scope, ecosystem)
    leaf_form = _compare_form(leaf, ecosystem)
    if scope_form == leaf_form:
        return leaf
    if abs(len(scope_form) - len(leaf_form)) <= 1 and _damerau(scope_form, leaf_form) <= 1:
        return leaf
    return None


def _separator_hit(
    leaf: str,
    ecosystem: str,
    indexes: dict[str, Any],
    rules: dict[str, Any],
) -> str | None:
    minimum = int(rules["scan"]["separator_min_length"])
    candidate = re.sub(r"[^a-z0-9]", "", _compare_form(leaf, ecosystem))
    if len(candidate) < minimum:
        return None
    own = _compare_form(leaf, ecosystem)
    for form, display in _pairs_for(ecosystem, indexes):
        if form == own:
            continue
        if re.sub(r"[^a-z0-9]", "", form) == candidate and form != own:
            return display
    return None


def _edit_hit(
    leaf: str,
    ecosystem: str,
    indexes: dict[str, Any],
    rules: dict[str, Any],
) -> tuple[int, str, str] | None:
    scan = rules["scan"]
    candidate = _compare_form(leaf, ecosystem)
    if len(candidate) < int(scan["transposition_min_length"]):
        return None
    best: tuple[int, str, str] | None = None
    for form, display in _pairs_for(ecosystem, indexes):
        if form == candidate or abs(len(form) - len(candidate)) > 1:
            continue
        if len(form) < int(scan["transposition_min_length"]):
            continue
        distance = _damerau(candidate, form)
        if distance != 1:
            continue
        kind = _edit_kind(candidate, form)
        if kind != "transposition" and (
            len(candidate) < int(scan["edit_min_length"]) or len(form) < int(scan["edit_min_length"])
        ):
            continue
        if best is None or (distance, len(display), display) < (best[0], len(best[2]), best[2]):
            best = (distance, kind, display)
    return best


def _edit_kind(left: str, right: str) -> str:
    if len(left) != len(right):
        return "insertion"
    diffs = [index for index, (a, b) in enumerate(zip(left, right)) if a != b]
    if (
        len(diffs) == 2
        and diffs[1] == diffs[0] + 1
        and left[diffs[0]] == right[diffs[1]]
        and left[diffs[1]] == right[diffs[0]]
    ):
        return "transposition"
    return "substitution"


def _rn_hit(leaf: str, ecosystem: str, indexes: dict[str, Any], rules: dict[str, Any]) -> str | None:
    minimum = int(rules["scan"]["rn_min_length"])
    candidate = _compare_form(leaf, ecosystem)
    if len(re.sub(r"[^a-z0-9]", "", candidate)) < minimum:
        return None
    popular = {form: display for form, display in _pairs_for(ecosystem, indexes)}
    for variant in _rn_variants(candidate):
        form = _compare_form(variant, ecosystem)
        if form in popular and form != candidate:
            return popular[form]
    return None


def _rn_variants(name: str) -> set[str]:
    variants = set()
    for index, char in enumerate(name):
        if char == "m":
            variants.add(name[:index] + "rn" + name[index + 1 :])
    start = 0
    while True:
        found = name.find("rn", start)
        if found < 0:
            break
        variants.add(name[:found] + "m" + name[found + 2 :])
        start = found + 1
    return variants


def _damerau(left: str, right: str) -> int:
    if left == right:
        return 0
    if abs(len(left) - len(right)) > 1:
        return 2
    cols = len(right) + 1
    previous_previous = list(range(cols))
    previous = list(range(cols))
    for i, left_char in enumerate(left, 1):
        current = [i] + [0] * (len(right))
        row_min = current[0]
        for j, right_char in enumerate(right, 1):
            cost = 0 if left_char == right_char else 1
            current[j] = min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and left_char == right[j - 2]
                and left[i - 2] == right_char
            ):
                current[j] = min(current[j], previous_previous[j - 2] + 1)
            row_min = min(row_min, current[j])
        if row_min > 1:
            return 2
        previous_previous, previous = previous, current
    return previous[-1]


def _versions_of(group: list[dict[str, Any]]) -> list[str]:
    versions = []
    for item in group:
        version = item.get("version")
        if isinstance(version, str) and version not in versions:
            versions.append(version)
    return versions


def _spec_has_version(specs: list[str], versions: list[str]) -> bool:
    for spec in specs:
        for version in versions:
            if re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])", spec):
                return True
    return False


def _campaign_indicator(
    name: str,
    ecosystem: str,
    entry: dict[str, Any],
    weight: int,
) -> dict[str, Any]:
    imitates = entry.get("imitates")
    imitates_text = f" It imitates {imitates}." if imitates else ""
    listed = entry.get("ecosystem", ecosystem)
    return _indicator(
        "campaign_package",
        "",
        weight,
        (
            f"Public report {entry.get('source')} ({entry.get('url')}) names {entry['name']} "
            f"as a malicious {listed} package tied to {entry.get('actor_group')} / "
            f"{entry.get('campaign')}.{imitates_text} {entry.get('note', '')} "
            "A name match is a lead, not an attribution of this repository's author."
        ),
    )


def _known_indicator(
    name: str,
    ecosystem: str,
    entry: dict[str, Any],
    group: list[dict[str, Any]],
    weights: dict[str, Any],
) -> dict[str, Any]:
    kind = str(entry.get("kind", ""))
    bad_versions = [str(version) for version in entry.get("versions") or []]
    matched_version = _spec_has_version(_versions_of(group), bad_versions)
    if kind == "documented_typosquat":
        weight = int(weights["documented_typosquat"])
        category = "documented_malicious_package"
    elif kind == "documented_malicious_dependency":
        weight = int(weights["documented_malicious_dependency"])
        category = "documented_malicious_package"
    elif kind == "documented_malicious_upload":
        weight = int(weights["documented_malicious_upload"])
        category = "documented_malicious_package"
    elif matched_version:
        weight = int(weights["documented_compromise_bad_version"])
        category = "documented_malicious_package"
    else:
        weight = int(weights["documented_compromise_name_only"])
        category = "compromised_legitimate_name"
    version_text = ""
    if bad_versions:
        version_text = " Reported versions: " + ", ".join(bad_versions) + "."
        if matched_version:
            version_text += " A specifier in this tree includes one of those versions."
        else:
            version_text += " No specifier here includes one of those versions, so the name alone stays a weak lead."
    return _indicator(
        category,
        "",
        weight,
        (
            f"{entry.get('note', '')} Source: {entry.get('source')}.{version_text} "
            "This is a documented package event, not a synthetic fixture, and it is not a nationality finding."
        ),
    )


def _illustrative_indicator(
    name: str,
    ecosystem: str,
    entry: dict[str, Any],
    weight: int,
) -> dict[str, Any]:
    return _indicator(
        "typosquat_illustrative",
        "",
        weight,
        (
            f"{entry.get('note', 'ILLUSTRATIVE.')} "
            f"The fixture is shaped like {entry.get('imitates')} on {entry.get('ecosystem', ecosystem)}. "
            "Do not report this name as a published incident."
        ),
    )


def _application_indicator(name: str, entry: dict[str, Any], weight: int) -> dict[str, Any]:
    return _indicator(
        "trojanized_application_name",
        "",
        weight,
        (
            f"{entry.get('note', '')} Source: {entry.get('source')} ({entry.get('url')}). "
            "This is a trojanized application name from a public advisory, not an npm or PyPI package IOC. "
            "A name collision is a lead for review, not proof the advisory sample is in this tree."
        ),
    )


def _mark_install_scripts(summary: dict[str, Any], indicators: list[dict[str, Any]]) -> None:
    hooked = [
        item["evidence"]
        for item in indicators
        if item["category"] == "install_hook"
    ]
    for script in summary["install_scripts"]:
        marker = f"{script['file']}:{script['line']} {script['name']}"
        script["suspicious"] = any(evidence.startswith(marker) for evidence in hooked)


def _scan_code(
    text: str,
    rel: str,
    kind: str,
    rules: dict[str, Any],
    compiled: dict[str, Any],
    limits: dict[str, Any],
) -> list[dict[str, Any]]:
    masked, _comments = _mask_and_comments(text, kind)
    indicators: list[dict[str, Any]] = []
    indicators.extend(_regex_hits(text, masked, rel, compiled["obfuscation"], blob_on_raw=True))
    indicators.extend(_regex_hits(text, masked, rel, compiled["dead_drop"], blob_on_raw=False))
    indicators.extend(_entropy_hits(masked, rel, text, limits))
    indicators.extend(_dead_drop_execution(text, masked, rel, compiled, limits))
    indicators.extend(_install_hook_hits(text, rel, rules, compiled))
    return indicators


def _regex_hits(
    raw: str,
    masked: str,
    rel: str,
    rules: list[tuple[dict[str, Any], re.Pattern[str]]],
    *,
    blob_on_raw: bool,
) -> list[dict[str, Any]]:
    indicators = []
    for entry, pattern in rules:
        rule_id = str(entry.get("id", ""))
        category = entry.get("category")
        if not category:
            category = "encoded_blob" if rule_id in _BLOB_RULES else "obfuscated_loader"
        haystack = raw if blob_on_raw and (rule_id in _BLOB_RULES or category == "encoded_blob") else masked
        matches = list(pattern.finditer(haystack))
        if rule_id == "zero-width-run":
            matches = [match for match in matches if not _line_has_arabic(raw, match.start())]
        if not matches:
            continue
        first = matches[0]
        line = raw.count("\n", 0, first.start()) + 1
        snippet = _snippet_around(haystack, first.start(), first.end())
        count = f" ×{len(matches)}" if len(matches) > 1 else ""
        indicators.append(
            _indicator(
                str(category),
                f"{rel}:{line} {snippet}{count}",
                int(entry.get("weight", 1)),
                f"{entry.get('description') or entry.get('note') or rule_id} Rule: {rule_id}.",
            )
        )
    return indicators


def _line_has_arabic(text: str, index: int) -> bool:
    line_start = text.rfind("\n", 0, index) + 1
    line_end = text.find("\n", index)
    if line_end < 0:
        line_end = len(text)
    for char in text[line_start:line_end]:
        code = ord(char)
        if (
            0x0600 <= code <= 0x06FF
            or 0x0750 <= code <= 0x077F
            or 0x08A0 <= code <= 0x08FF
            or 0xFB50 <= code <= 0xFDFF
            or 0xFE70 <= code <= 0xFEFF
        ):
            return True
    return False


def _snippet_around(text: str, start: int, end: int, limit: int = 140) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    line = " ".join(text[line_start:line_end].split())
    if len(line) <= limit:
        return line
    local = max(0, start - line_start)
    begin = max(0, local - 50)
    window = line[begin : begin + limit]
    return window


def _entropy_hits(masked: str, rel: str, raw: str, limits: dict[str, Any]) -> list[dict[str, Any]]:
    minimum = int(limits["entropy_min_length"])
    threshold = float(limits["entropy_threshold"])
    max_space = float(limits["entropy_max_space_ratio"])
    best: tuple[float, int, str] | None = None
    for match in _STRING_RE.finditer(masked):
        body = match.group("body")
        if len(body) < minimum:
            continue
        if "http://" in body or "https://" in body:
            continue
        spaces = body.count(" ") / len(body)
        if spaces > max_space:
            continue
        entropy = _shannon(body)
        if entropy < threshold:
            continue
        if best is None or entropy > best[0]:
            best = (entropy, match.start(), body[:40])
    if best is None:
        return []
    entropy, start, preview = best
    line = raw.count("\n", 0, start) + 1
    return [
        _indicator(
            "high_entropy_string",
            f"{rel}:{line} shannon={entropy:.2f} {preview}",
            int(limits["entropy_weight"]),
            (
                "High-Shannon string literal. Packed base64 and encrypted blobs score here. "
                "Minified code and embedded assets can match too, so the weight stays low."
            ),
        )
    ]


def _shannon(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _dead_drop_execution(
    raw: str,
    masked: str,
    rel: str,
    compiled: dict[str, Any],
    limits: dict[str, Any],
) -> list[dict[str, Any]]:
    url_lines: list[tuple[int, str]] = []
    for _entry, pattern in compiled["dead_drop"]:
        for match in pattern.finditer(masked):
            line = raw.count("\n", 0, match.start()) + 1
            url_lines.append((line, match.group(0)[:120]))
    if not url_lines:
        return []
    sink_lines: list[tuple[int, str]] = []
    for entry, pattern in compiled["sinks"]:
        for match in pattern.finditer(masked):
            line = raw.count("\n", 0, match.start()) + 1
            sink_lines.append((line, str(entry.get("id", "sink"))))
    if not sink_lines:
        return []
    proximity = int(limits["dead_drop_exec_proximity_lines"])
    best: tuple[int, tuple[int, str], tuple[int, str]] | None = None
    for url in url_lines:
        for sink in sink_lines:
            gap = abs(url[0] - sink[0])
            if gap > proximity:
                continue
            if best is None or gap < best[0]:
                best = (gap, url, sink)
    if best is None:
        return []
    gap, url, sink = best
    return [
        _indicator(
            "dead_drop_execution",
            f"{rel}:{url[0]} {url[1]} sink {sink[1]} at line {sink[0]} ({gap} lines apart)",
            int(limits["dead_drop_execution_weight"]),
            (
                "A dead-drop URL and an execution sink sit in the same file, close enough to be one loader. "
                "The URL class alone is common in legitimate code. Executing the fetched body is the lead. "
                "This does not attribute the URL to a named actor."
            ),
        )
    ]


def _install_hook_hits(
    text: str,
    rel: str,
    rules: dict[str, Any],
    compiled: dict[str, Any],
) -> list[dict[str, Any]]:
    if not rel.endswith("package.json"):
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    lifecycle = set(rules["scan"].get("lifecycle_scripts") or _LIFECYCLE_FALLBACK)
    patterns = [pattern for _entry, pattern in compiled["obfuscation"] + compiled["dead_drop"] + compiled["sinks"]]
    remote_exec = _lifecycle_remote_patterns(rules)
    indicators = []
    for script_name, body in scripts.items():
        if script_name not in lifecycle or not isinstance(body, str):
            continue
        classic = any(pattern.search(body) for pattern in patterns)
        remote_weight = 0
        for entry, pattern in remote_exec:
            if pattern.search(body):
                remote_weight = max(remote_weight, int(entry.get("weight") or 12))
        if not classic and remote_weight <= 0:
            continue
        line = _line_of(text, f'"{script_name}"')
        if classic:
            weight = int(rules["scoring"]["weights"]["install_hook"])
            detail = (
                f"npm lifecycle script {script_name} contains an obfuscation pattern, a dead-drop URL, "
                "or an execution sink. Install hooks run before the application starts. "
                "A plain postinstall that only prints text is not scored."
            )
        else:
            weight = remote_weight
            detail = (
                f"npm lifecycle script {script_name} downloads code and hands it to a shell or an interpreter. "
                "The weight stays moderate because a prepare script sometimes does this for a real tool. "
                "Read the script before anyone runs install."
            )
        indicators.append(_indicator("install_hook", f"{rel}:{line} {script_name}", weight, detail))
    return indicators


def _lifecycle_remote_patterns(rules: dict[str, Any]) -> list[tuple[dict[str, Any], re.Pattern[str]]]:
    compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
    for entry in rules.get("lifecycle_remote_exec") or []:
        try:
            compiled.append((entry, re.compile(str(entry.get("regex") or ""))))
        except re.error:
            continue
    return compiled


def _take_comments(
    text: str,
    rel: str,
    kind: str,
    comments: list[tuple[str, int, str]],
    parts: list[str],
) -> None:
    _masked, found = _mask_and_comments(text, kind)
    for line, fragment in found:
        comments.append((rel, line, fragment))
        parts.append(fragment)


def _mask_and_comments(text: str, kind: str) -> tuple[str, list[tuple[int, str]]]:
    if kind not in {"python", "javascript", "hash"}:
        return text, []
    chars = list(text)
    comments: list[tuple[int, str]] = []
    index = 0
    length = len(text)
    line = 1

    def advance(step: int = 1) -> None:
        nonlocal index, line
        for _ in range(step):
            if index < length and text[index] == "\n":
                line += 1
            index += 1

    while index < length:
        if kind in {"python", "hash"} and text[index] == "#":
            start_line = line
            start = index
            while index < length and text[index] != "\n":
                chars[index] = " "
                index += 1
            fragment = text[start + 1 : index].strip()
            if fragment:
                comments.append((start_line, fragment))
            continue
        if kind == "javascript" and text.startswith("//", index):
            start_line = line
            start = index
            while index < length and text[index] != "\n":
                chars[index] = " "
                index += 1
            fragment = text[start + 2 : index].strip()
            if fragment:
                comments.append((start_line, fragment))
            continue
        if kind == "javascript" and text.startswith("/*", index):
            start_line = line
            chars[index] = " "
            chars[index + 1] = " "
            index += 2
            if text[index - 1] == "\n":
                line += 1
            body_start = index
            while index < length and not text.startswith("*/", index):
                if text[index] == "\n":
                    line += 1
                else:
                    chars[index] = " "
                index += 1
            body = text[body_start:index].strip()
            if index + 1 < length:
                chars[index] = " "
                chars[index + 1] = " "
                index += 2
            if body:
                comments.append((start_line, body))
            continue
        if kind == "python" and text.startswith(('"""', "'''"), index):
            quote = text[index : index + 3]
            start_line = line
            advance(3)
            body_start = index
            while index < length and not text.startswith(quote, index):
                advance(1)
            body = text[body_start:index].strip()
            if body:
                comments.append((start_line, body))
            if index < length:
                advance(3)
            continue
        quote_chars = {"'", '"'}
        if kind == "javascript":
            quote_chars.add("`")
        if text[index] in quote_chars:
            quote = text[index]
            advance(1)
            while index < length and text[index] != quote:
                if text[index] == "\\":
                    advance(1)
                    if index < length:
                        advance(1)
                    continue
                if text[index] == "\n" and quote != "`":
                    break
                advance(1)
            if index < length and text[index] == quote:
                advance(1)
            continue
        advance(1)
    return "".join(chars), comments


def _literal_spans(text: str, kind: str) -> list[tuple[str, str]]:
    """Docstrings and string literals. Comments are collected separately."""
    spans: list[tuple[str, str]] = []
    if kind == "python":
        for match in re.finditer(r'"""(.*?)"""|\'\'\'(.*?)\'\'\'', text, flags=re.DOTALL):
            body = match.group(1) if match.group(1) is not None else match.group(2) or ""
            if body.strip():
                spans.append(("docstring", body[:4000]))
        for match in re.finditer(r'(?<!\\)"([^"\n]{1,400})"', text):
            if match.group(1).strip():
                spans.append(("string_literal", match.group(1)))
    elif kind == "javascript":
        for match in re.finditer(r"`([^`]{1,400})`|\"([^\"\n]{1,400})\"|'([^'\n]{1,400})'", text):
            body = next(group for group in match.groups() if group is not None)
            if body.strip():
                spans.append(("string_literal", body))
    return spans


def _foreign_script_indicators(
    comments: list[tuple[str, int, str]],
    rules: dict[str, Any],
) -> list[dict[str, Any]]:
    weights = rules["scoring"]["weights"]["foreign_script"]
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    cyrillic_plain: dict[str, tuple[int, str]] = {}
    indicators: list[dict[str, Any]] = []
    for rel, line, fragment in comments:
        if not _needs_linguistic(fragment):
            continue
        linguistic = scan_linguistic(fragment, include_context=True)
        observed = list(linguistic["matched_indicators"]) + list(linguistic.get("context_observations") or [])
        present = {item["category"] for item in observed}
        has_persian = "persian_codepoints" in present
        for item in observed:
            category = item["category"]
            if category == "document_integrity":
                indicators.append(
                    _indicator(
                        "document_integrity",
                        f"{rel}:{line} {item['evidence']}",
                        int(item["weight"]),
                        "Script mixing observed inside a Latin word in a comment. This is a document-integrity lead.",
                    )
                )
                continue
            if category == "zwnj_frequency" and not has_persian:
                continue
            if category not in weights:
                continue
            key = (rel, category)
            slot = merged.get(key)
            if slot is None:
                merged[key] = {
                    "line": line,
                    "evidence": item["evidence"],
                    "count": 1,
                    "weight": int(weights[category]),
                    "category": category,
                }
            else:
                slot["count"] += 1
        cyrillic_chars = sum(1 for char in fragment if "\u0400" <= char <= "\u052f")
        if cyrillic_chars >= 4 and not present.intersection({"cyrillic_homoglyph", "russian_keyboard_layout"}):
            cyrillic_plain.setdefault(rel, (line, fragment[:80]))
    for (rel, category), slot in merged.items():
        count = f" ×{slot['count']}" if slot["count"] > 1 else ""
        indicators.append(
            _indicator(
                "foreign_script_comment",
                f"{rel}:{slot['line']} {slot['evidence']}{count}",
                slot["weight"],
                (
                    f"Comment script lead from the linguistic engine ({category}). "
                    "A foreign script in a comment is not a nationality finding and is not an attribution. "
                    "UTC+9 is not scored."
                ),
            )
        )
    plain_weight = int(weights.get("cyrillic_text", 0))
    if plain_weight:
        for rel, (line, preview) in cyrillic_plain.items():
            if (rel, "cyrillic_homoglyph") in merged or (rel, "russian_keyboard_layout") in merged:
                continue
            indicators.append(
                _indicator(
                    "foreign_script_comment",
                    f"{rel}:{line} {preview}",
                    plain_weight,
                    (
                        "Cyrillic letters in a comment. The linguistic engine did not call this a homoglyph "
                        "or a keyboard-layout word. It is not a nationality finding."
                    ),
                )
            )
    return indicators


def _needs_linguistic(text: str) -> bool:
    for char in text:
        code = ord(char)
        if 0xAC00 <= code <= 0xD7A3 or 0x0400 <= code <= 0x052F or code in {0x200C, 0x200D}:
            return True
        if (
            0x0600 <= code <= 0x06FF
            or 0x0750 <= code <= 0x077F
            or 0x08A0 <= code <= 0x08FF
            or 0xFB50 <= code <= 0xFDFF
            or 0xFE70 <= code <= 0xFEFF
        ):
            return True
    return False


def _fill_script_summary(summary: dict[str, Any], parts: list[str]) -> None:
    if not parts:
        summary["script_summary"] = script_summary_shell()
        return
    linguistic = scan_linguistic("\n".join(parts)[:50000])
    linguistic_summary = linguistic["timezone_and_metadata_summary"]
    summary["script_summary"] = linguistic_summary.get("script_summary") or script_summary_shell()
    summary["timezones_mentioned"] = linguistic_summary.get("timezones_mentioned", [])
    summary["profiles_matched"] = linguistic_summary.get("profiles_matched", [])
    summary["contradictions"] = linguistic_summary.get("contradictions", [])
    summary["metadata_notes"].append(
        "Timezone fields above, if any, come from comments only and are not added to risk_score. "
        "UTC+9 is both Seoul and Pyongyang and is not a North Korean indicator."
    )


def _finalize_score(
    indicators: list[dict[str, Any]],
    scoring: dict[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    caps = scoring["category_caps"]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for indicator in indicators:
        if indicator["weight"] > 0:
            grouped[indicator["category"]].append(indicator)
    kept: list[dict[str, Any]] = []
    for category, items in grouped.items():
        cap = int(caps.get(category, 40))
        _scale_weights(items, cap)
        kept.extend(item for item in items if item["weight"] > 0)
    maximum = int(scoring.get("maximum", 100))
    _scale_weights(kept, maximum)
    kept = [item for item in kept if item["weight"] > 0]
    kept.sort(key=lambda item: (-item["weight"], item["category"], item["evidence"]))
    score = sum(item["weight"] for item in kept)
    return kept, min(maximum, score)


def _scale_weights(items: list[dict[str, Any]], cap: int) -> None:
    raw = sum(item["weight"] for item in items)
    if raw <= cap or raw == 0:
        return
    exacts = [(item, item["weight"] * cap / raw) for item in items]
    for item, exact in exacts:
        item["weight"] = int(exact)
    used = sum(item["weight"] for item in items)
    leftover = cap - used
    remainder_order = sorted(exacts, key=lambda pair: pair[1] - int(pair[1]), reverse=True)
    for item, _exact in remainder_order:
        if leftover <= 0:
            break
        item["weight"] += 1
        leftover -= 1


def _severity_for(score: int, thresholds: dict[str, int]) -> str:
    if score >= int(thresholds["critical"]):
        return "CRITICAL"
    if score >= int(thresholds["high"]):
        return "HIGH"
    if score >= int(thresholds["medium"]):
        return "MEDIUM"
    return "LOW"


def _select_actions(
    rules: dict[str, Any],
    indicators: list[dict[str, Any]],
    severity: str,
) -> list[dict[str, Any]]:
    categories = {item["category"] for item in indicators}
    chosen = []
    for action in rules.get("verification_actions", []):
        when = action.get("when")
        action_categories = set(action.get("categories") or [])
        include = False
        if when == "clean" and not indicators:
            include = True
        elif when == "high_or_critical" and severity in {"HIGH", "CRITICAL"}:
            include = True
        elif when == "fired" and action_categories & categories:
            include = True
        if not include:
            continue
        overlap = sorted(action_categories & categories)
        if when == "high_or_critical":
            triggered = overlap or ["elevated_score"]
        elif overlap:
            triggered = overlap
        else:
            triggered = ["routine"]
        chosen.append(
            {
                "id": action["id"],
                "ko": action["ko"],
                "en": action["en"],
                "triggered_by": triggered,
            }
        )
        if len(chosen) >= 6:
            break
    return chosen


def _indicator(category: str, evidence: str, weight: int, description: str) -> dict[str, Any]:
    return {
        "category": category,
        "evidence": evidence,
        "weight": int(weight),
        "description": " ".join(description.split()),
    }
