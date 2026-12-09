"""Smoke the installed package: one linguistic scan, then exit."""

from server import amhaeng_scan_linguistic

result = amhaeng_scan_linguistic("Hello from Austin.")
if result.get("status") != "ok":
    raise SystemExit(f"smoke failed: {result.get('status')}")
if result.get("watch_items", {}).get("title_ko") != "눈여겨볼 사항":
    raise SystemExit("smoke failed: watch items missing")
print("smoke ok")
