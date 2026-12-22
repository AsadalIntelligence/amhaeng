"""Allow résumé and project fixtures under the repo and the temp directory."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

os.environ["AMHAENG_ALLOWED_DIRS"] = os.pathsep.join(
    [str(Path.cwd().resolve()), tempfile.gettempdir()]
)
for _key in (
    "GOOGLE_CSE_KEY",
    "GOOGLE_CSE_CX",
    "BRAVE_SEARCH_KEY",
    "BING_SEARCH_KEY",
    "SERPAPI_KEY",
    "FIRECRAWL_API_KEY",
    "TAVILY_API_KEY",
    "EXA_API_KEY",
    "OPENCORPORATES_API_TOKEN",
    "COMPANIES_HOUSE_API_KEY",
    "OPENDART_API_KEY",
    "AMHAENG_SEARCH_PROVIDER",
):
    os.environ.pop(_key, None)


@pytest.fixture(autouse=True)
def _reset_calibration_session():
    from amhaeng.detectors.calibration import reset_calibration

    reset_calibration()
    yield
    reset_calibration()


def calibration_token() -> str:
    from amhaeng.detectors.calibration import issue_token

    return issue_token(mark_passed=True)
