"""The public contact address is documented and is not a send path."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADDRESS = "asadalintelligence@gmail.com"


def test_public_text_names_china_in_the_scope():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    readme_ko = (ROOT / "README.ko.md").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "China" in readme and "DPRK" in readme and "Iran" in readme and "Russia" in readme
    assert "중국" in readme_ko and "이란" in readme_ko and "러시아" in readme_ko
    assert "china" in project


def test_readme_and_security_name_the_feedback_address():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    readme_ko = (ROOT / "README.ko.md").read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert ADDRESS in readme
    assert ADDRESS in readme_ko
    assert ADDRESS in security
    assert "does not send mail" in readme
    assert "이 서버는 메일을 직접 보내지 않아요." in readme_ko
    assert "no SMTP" in security
