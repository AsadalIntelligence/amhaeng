"""Small health helper for the clean fixture."""

import requests


def health() -> int:
    # Commented example, not executed: eval(atob("AAAA")) and
    # https://pastebin.com/raw/fixture and
    # https://gist.githubusercontent.com/example/deadbeefdeadbeefdeadbeefdeadbeef/raw/loader.js
    response = requests.get("https://example.com/health", timeout=5)
    return response.status_code
