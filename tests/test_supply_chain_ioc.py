"""Supply-chain engine: manifests, typosquats, loaders, dead drops, comments.

Fixture package names such as reqeusts and axois are ILLUSTRATIVE. The gist
URL under iran_suspect is a synthetic dead-drop class example, not a live IOC.
"""

import json
import shutil
import tempfile
from pathlib import Path

import pytest

from amhaeng.detectors.rules_loader import load_engine_rules
from amhaeng.detectors.schema import INDICATOR_KEYS, REQUIRED_RESULT_KEYS
from amhaeng.detectors.supply_chain_ioc import scan_dependencies
from tests.samples import ENGLISH_WITH_CYRILLIC_HOMOGLYPHS, FARSI_YEH, KEHEH, ZWNJ

FIXTURES = Path(__file__).parent / "fixtures" / "supply_chain"
CLEAN = FIXTURES / "clean_project"
IRAN = FIXTURES / "iran_suspect"


def test_clean_project_stays_low_and_skips_vendor_trees(tmp_path: Path):
    # A nested .git directory cannot be committed. Recreate that skip target
    # in a copy so the vendor-tree assertion does not depend on the checkout.
    project = tmp_path / "clean"
    shutil.copytree(
        CLEAN,
        project,
        ignore=lambda _directory, names: {".git"} if ".git" in names else set(),
    )
    hook = project / ".git" / "hooks"
    hook.mkdir(parents=True)
    (hook / "evil.js").write_text("eval(atob('AAAA'))\n", encoding="utf-8")
    result = scan_dependencies(str(project))

    _assert_schema(result)
    assert result["status"] == "ok"
    assert result["rules_version"] == "1.0.0"
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    assert result["matched_indicators"] == []
    summary = result["timezone_and_metadata_summary"]
    assert summary["files_scanned"] == 7
    assert {"node_modules", ".git", "venv"} <= set(summary["directories_skipped"])
    manifests = {Path(item).name for item in summary["manifests_parsed"]}
    assert manifests == {
        "package.json",
        "package-lock.json",
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
    }
    names = {item["name"] for item in summary["dependencies_seen"]}
    assert {"axios", "express", "eslint", "@types/react", "requests", "flask", "httpx", "pytest"} <= names
    assert "axois" not in names
    assert "reqeusts" not in names
    postinstall = [item for item in summary["install_scripts"] if item["name"] == "postinstall"]
    assert len(postinstall) == 1
    assert postinstall[0]["suspicious"] is False
    blob = json.dumps(result)
    assert "pastebin" not in blob
    assert "gist.githubusercontent" not in blob
    assert "axois" not in blob
    assert "child_process" not in blob
    for action in result["recommended_verification_actions"]:
        assert _has_hangul(action["ko"])
        assert _has_ascii_word(action["en"])
    assert any(action["id"] == "supply_clean" for action in result["recommended_verification_actions"])


def test_iran_suspect_project_is_critical():
    notes = (IRAN / "src" / "notes.py").read_text(encoding="utf-8")
    assert FARSI_YEH in notes and KEHEH in notes and ZWNJ in notes
    assert "\u064a" not in notes and "\u0643" not in notes

    result = scan_dependencies(str(IRAN))

    _assert_schema(result)
    assert result["severity"] == "CRITICAL"
    assert result["risk_score"] >= 75
    assert sum(item["weight"] for item in result["matched_indicators"]) == result["risk_score"]
    joined = " ".join(
        item["evidence"] + " " + item["description"] for item in result["matched_indicators"]
    )
    categories = {item["category"] for item in result["matched_indicators"]}
    assert "typosquat_illustrative" in categories
    assert "foreign_script_comment" not in categories
    assert "foreign_script_comment" in {item["category"] for item in result["context_observations"]}
    assert "install_hook" in categories
    assert "obfuscated_loader" in categories
    assert "dead_drop_execution" in categories
    assert "dead_drop_url" in categories
    assert "axois" in joined
    assert "reqeusts" in joined
    assert "ILLUSTRATIVE" in joined
    assert "Not a claim" in joined
    assert "gist.githubusercontent.com" in joined
    assert "postinstall" in joined
    assert "base64" in joined.lower()
    assert "child_process" in joined or "eval" in joined
    context_joined = " ".join(
        item["evidence"] + " " + item["description"] for item in result["context_observations"]
    )
    assert "U+06CC" in context_joined
    assert "src/notes.py:" in context_joined or "src/notes.py:" in joined
    assert "package.json:" in joined
    for item in result["matched_indicators"]:
        assert _has_file_line(item["evidence"])
    summary = result["timezone_and_metadata_summary"]
    assert summary["files_scanned"] == 4
    assert summary["script_summary"]["arabic_script_chars"] > 0
    assert summary["script_summary"]["zwnj_count"] >= 3
    scripts = [item for item in summary["install_scripts"] if item["name"] == "postinstall"]
    assert scripts and scripts[0]["suspicious"] is True
    actions = result["recommended_verification_actions"]
    assert actions
    assert any("격리" in action["ko"] for action in actions)
    assert any("solate" in action["en"] for action in actions)
    assert all(_has_hangul(action["ko"]) and _has_ascii_word(action["en"]) for action in actions)
    assert result["protected_attribute_guard"]["nationality_inferred"] is False
    assert all(item["weight"] == 0 for item in result["context_observations"])


def test_campaign_names_are_cited_and_iran_packages_are_not_invented():
    rules = load_engine_rules("supply_chain_ioc.json")
    assert rules["campaign_packages"]
    assert rules["iran_linked_packages"] == []
    assert "do not name an npm or PyPI package" in rules["iran_linked_note"]
    seen = set()
    for item in rules["campaign_packages"]:
        assert item["name"].casefold() not in seen
        seen.add(item["name"].casefold())
        assert item["actor_group"] == "DPRK"
        assert item["url"].startswith("https://")
        assert item["source"]
        assert item["kind"].startswith("documented")
        assert not str(item["note"]).startswith("ILLUSTRATIVE")
    for item in rules["tradertraitor_applications"]:
        assert item["url"].startswith("https://www.cisa.gov/")
        assert "not an npm or PyPI package name" in item["note"]


def test_documented_campaign_package_cites_the_report():
    project = _project(
        {
            "package.json": {
                "name": "demo",
                "dependencies": {"passports-js": "1.0.0"},
            }
        }
    )
    result = scan_dependencies(str(project))
    assert result["severity"] == "HIGH"
    assert result["risk_score"] == 55
    blob = _blob(result)
    assert "typosquat_illustrative" not in {item["category"] for item in result["matched_indicators"]}
    assert "BeaverTail" in blob or "Contagious Interview" in blob
    assert "securitylabs.datadoghq.com" in blob
    assert "ILLUSTRATIVE" not in blob
    assert "passport" in blob


def test_documented_typosquat_is_not_labeled_illustrative():
    project = _project({"requirements.txt": "colourama==0.1.0\n"})
    result = scan_dependencies(str(project))
    assert result["severity"] == "HIGH"
    assert result["risk_score"] == 50
    blob = _blob(result)
    assert "colorama" in blob
    assert "pypi-colourama" in blob
    assert "ILLUSTRATIVE" not in blob


def test_legitimate_package_compromise_depends_on_the_version():
    plain = _project({"package.json": {"name": "demo", "dependencies": {"ua-parser-js": "^1.0.2"}}})
    pinned = _project({"package.json": {"name": "demo", "dependencies": {"ua-parser-js": "0.7.29"}}})
    weak = scan_dependencies(str(plain))
    bad = scan_dependencies(str(pinned))

    assert weak["severity"] == "LOW"
    assert weak["risk_score"] < 25
    assert any(item["category"] == "compromised_legitimate_name" for item in weak["matched_indicators"])
    assert "legitimate" in _blob(weak).lower() or "name alone" in _blob(weak)

    assert bad["severity"] == "MEDIUM"
    assert bad["risk_score"] >= 40
    assert any(item["category"] == "documented_malicious_package" for item in bad["matched_indicators"])
    assert "0.7.29" in _blob(bad)


def test_heuristic_typosquat_families():
    homoglyph = _project({"requirements.txt": "r\u0435quests==1.0.0\n"})
    separator = _project({"package.json": {"name": "demo", "dependencies": {"reactdom": "1.0.0"}}})
    scope = _project({"package.json": {"name": "demo", "dependencies": {"@axios/axios": "1.0.0"}}})
    rn_swap = _project({"package.json": {"name": "demo", "dependencies": {"react-dorn": "1.0.0"}}})
    alias = _project(
        {"package.json": {"name": "demo", "dependencies": {"http-client": "npm:axois@1.2.3"}}}
    )
    transposition = _project({"package.json": {"name": "demo", "dependencies": {"mocah": "1.0.0"}}})
    deletion = _project({"requirements.txt": "requsts==2.0.0\n"})
    benign_scope = _project(
        {"package.json": {"name": "demo", "dependencies": {"@remix-run/react": "2.0.0"}}}
    )

    homo = scan_dependencies(str(homoglyph))
    assert homo["severity"] == "MEDIUM"
    assert "homoglyph" in _blob(homo)
    assert "requests" in _blob(homo)
    assert "ILLUSTRATIVE" not in _blob(homo)
    assert "documented incident" in _blob(homo)

    sep = scan_dependencies(str(separator))
    assert sep["severity"] == "LOW"
    assert "separator" in _blob(sep)
    assert "react-dom" in _blob(sep)
    assert "not a documented incident" in _blob(sep)

    scoped = scan_dependencies(str(scope))
    assert any(item["category"] == "typosquat_scope" for item in scoped["matched_indicators"])
    assert scoped["risk_score"] < 25
    assert "@axios/axios" in _blob(scoped) or "axios" in _blob(scoped)

    swapped = scan_dependencies(str(rn_swap))
    assert "rn/m" in _blob(swapped)
    assert "react-dom" in _blob(swapped)
    assert swapped["severity"] == "LOW"

    aliased = scan_dependencies(str(alias))
    assert "axois" in _blob(aliased)
    assert "ILLUSTRATIVE" in _blob(aliased)
    assert "http-client" not in {
        item["name"] for item in aliased["timezone_and_metadata_summary"]["dependencies_seen"]
    }

    swapped_letters = scan_dependencies(str(transposition))
    assert "transposition" in _blob(swapped_letters)
    assert "mocha" in _blob(swapped_letters)
    assert "Damerau-Levenshtein 1" in _blob(swapped_letters)

    missing_letter = scan_dependencies(str(deletion))
    assert "Damerau-Levenshtein 1" in _blob(missing_letter)
    assert "requests" in _blob(missing_letter)
    assert missing_letter["severity"] == "LOW"

    remix = scan_dependencies(str(benign_scope))
    assert remix["risk_score"] == 0
    assert remix["matched_indicators"] == []


def test_tradertraitor_application_name_is_not_a_registry_package():
    project = _project({"package.json": {"name": "esilet", "dependencies": {"express": "^4.0.0"}}})
    result = scan_dependencies(str(project))
    assert result["severity"] == "LOW"
    blob = _blob(result)
    assert "trojanized_application_name" in {item["category"] for item in result["matched_indicators"]}
    assert "AA22-108A" in blob or "cisa.gov" in blob
    assert "not an npm or PyPI package" in blob


def test_dead_drop_without_nearby_execution_stays_low():
    url_only = _project(
        {"src/link.js": "const url = 'https://pastebin.com/raw/abc123';\nconsole.log(url);\n"}
    )
    lines = ["const url = 'https://pastebin.com/raw/abc123';", "console.log(url);"]
    lines.extend(["const padding = 0;"] * 80)
    lines.append("const { exec } = require('child_process');")
    lines.append("exec('id');")
    far = _project({"src/far.js": "\n".join(lines) + "\n"})

    alone = scan_dependencies(str(url_only))
    assert {item["category"] for item in alone["matched_indicators"]} == {"dead_drop_url"}
    assert alone["severity"] == "LOW"
    assert alone["risk_score"] < 25

    result = scan_dependencies(str(far))
    categories = {item["category"] for item in result["matched_indicators"]}
    assert "dead_drop_url" in categories
    assert "dead_drop_execution" not in categories
    assert "obfuscated_loader" in categories


def test_comments_carry_munhwaeo_and_cyrillic_leads():
    munhwaeo = _project({"src/note.py": "# 리력서를 보냅니다.\nvalue = 1\n"})
    cyrillic = _project(
        {"src/note.py": "# " + ENGLISH_WITH_CYRILLIC_HOMOGLYPHS + "\nvalue = 1\n"}
    )
    russian = _project({"src/note.py": "# Это комментарий разработчика для сборки.\nvalue = 1\n"})

    northern = scan_dependencies(str(munhwaeo))
    assert northern["severity"] == "LOW"
    assert northern["risk_score"] == 0
    assert "foreign_script_comment" not in {item["category"] for item in northern["matched_indicators"]}
    context_blob = " ".join(item["evidence"] for item in northern["context_observations"])
    assert "리력서" in context_blob or northern["context_observations_suppressed"] >= 0

    hidden = scan_dependencies(str(cyrillic))
    assert "U+0435" in _blob(hidden) or "document_integrity" in _blob(hidden)
    assert hidden["risk_score"] < 50

    plain = scan_dependencies(str(russian))
    assert plain["severity"] == "LOW"
    assert plain["risk_score"] == 0
    assert any(item["category"] == "foreign_script_comment" for item in plain["context_observations"])


def test_requirement_operators_and_poetry_do_not_invent_names(tmp_path: Path):
    project = tmp_path / "pkg"
    project.mkdir()
    (project / "requirements.txt").write_text(
        "requests[security]>=2.32 ; python_version >= \"3.11\"\n"
        "-e git+https://example.com/repo.git#egg=flask\n",
        encoding="utf-8",
    )
    (project / "pyproject.toml").write_text(
        "[tool.poetry.dependencies]\npython = \"^3.11\"\nhttpx = \"^0.27\"\n",
        encoding="utf-8",
    )
    result = scan_dependencies(str(project))
    names = {item["name"] for item in result["timezone_and_metadata_summary"]["dependencies_seen"]}
    assert {"requests", "flask", "httpx"} <= names
    assert "python" not in names
    assert result["risk_score"] == 0


def test_large_binary_and_broken_manifests_do_not_crash(tmp_path: Path):
    project = tmp_path / "pkg"
    source = project / "src"
    source.mkdir(parents=True)
    (project / "package.json").write_text("{", encoding="utf-8")
    (project / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (project / "pyproject.toml").write_text("this = [\n", encoding="utf-8")
    blob = source / "huge.js"
    blob.write_bytes(b"eval(atob('AAAA'))\n" + b"A" * (1048576 + 8))
    binary = source / "binary.js"
    binary.write_bytes(b"eval(atob('AAAA'))\n\0more")
    result = scan_dependencies(str(project))
    _assert_schema(result)
    assert result["status"] == "ok"
    assert result["severity"] == "LOW"
    assert result["risk_score"] == 0
    notes = " ".join(result["timezone_and_metadata_summary"]["metadata_notes"])
    assert "package.json" in notes
    assert "pyproject.toml" in notes
    assert result["timezone_and_metadata_summary"]["files_skipped_large"] == 1
    assert result["timezone_and_metadata_summary"]["files_skipped_binary"] == 1
    assert "eval" not in _blob(result)

    missing = scan_dependencies(str(tmp_path / "does-not-exist"))
    assert missing["status"] == "not_scanned"
    assert missing["risk_score"] is None
    assert missing["severity"] == "UNKNOWN"
    assert missing["verification_priority"] is None
    assert "todo" not in missing
    missing_notes = " ".join(missing["timezone_and_metadata_summary"]["metadata_notes"]).lower()
    assert "not a clearance" in missing_notes
    assert "does-not-exist" in missing_notes

    with pytest.raises(TypeError):
        scan_dependencies(None)  # type: ignore[arg-type]


def test_v1_lockfile_names_are_read():
    project = _project(
        {
            "package-lock.json": {
                "name": "demo",
                "dependencies": {
                    "express": {
                        "version": "4.19.2",
                        "dependencies": {"axios": {"version": "1.7.7"}},
                    }
                },
            }
        }
    )
    result = scan_dependencies(str(project))
    names = {item["name"] for item in result["timezone_and_metadata_summary"]["dependencies_seen"]}
    assert {"express", "axios"} <= names
    assert result["risk_score"] == 0


def _project(files: dict[str, object]) -> Path:
    root = Path(tempfile.mkdtemp(prefix="amhaeng-sc-"))
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, (dict, list)):
            path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        else:
            path.write_text(str(content), encoding="utf-8")
    return root


def _blob(result: dict) -> str:
    return " ".join(
        item["category"] + " " + item["evidence"] + " " + item["description"]
        for item in result["matched_indicators"]
    )


def _assert_schema(result: dict) -> None:
    for key in REQUIRED_RESULT_KEYS:
        assert key in result
    assert result["engine"] == "supply_chain_ioc"
    assert isinstance(result["risk_score"], int)
    assert 0 <= result["risk_score"] <= 100
    assert result["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert sum(item["weight"] for item in result["matched_indicators"]) == result["risk_score"]
    for item in result["matched_indicators"]:
        assert set(item) == set(INDICATOR_KEYS)
        assert isinstance(item["weight"], int)
        assert item["weight"] > 0


def _has_file_line(evidence: str) -> bool:
    head = evidence.split(" ", 1)[0]
    return ":" in head and head.rsplit(":", 1)[1].isdigit()


def _has_hangul(text: str) -> bool:
    return any("\uac00" <= char <= "\ud7a3" for char in text)


def _has_ascii_word(text: str) -> bool:
    return any(char.isascii() and char.isalpha() for char in text)
