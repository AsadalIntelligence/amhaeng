"""Default stdio stays in place. Remote mode is opt-in and authenticated."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator

import httpx
import pytest
import uvicorn

from amhaeng.remote import DEFAULT_REMOTE_HOST, build_remote_app, parse_args

SECRET = "test-signing-secret"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _sign(secret: str, body: bytes, timestamp: str | None = None) -> dict[str, str]:
    stamp = timestamp or str(int(time.time()))
    digest = hmac.new(
        secret.encode("utf-8"),
        b"v0:" + stamp.encode("utf-8") + b":" + body,
        hashlib.sha256,
    ).hexdigest()
    return {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "X-Slack-Request-Timestamp": stamp,
        "X-Slack-Signature": f"v0={digest}",
    }


def _wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise AssertionError(f"remote server did not bind 127.0.0.1:{port}")


@pytest.fixture
def remote_server() -> Iterator[str]:
    port = _free_port()
    app = build_remote_app(SECRET, "127.0.0.1", port, [])
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_port(port)
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        from amhaeng.server import mcp

        mcp._session_manager = None


def test_default_cli_stays_on_stdio():
    args = parse_args([])
    assert args.remote is False
    assert args.host == DEFAULT_REMOTE_HOST

    proc = subprocess.Popen(
        [sys.executable, "-m", "amhaeng"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "SLACK_SIGNING_SECRET": SECRET},
    )
    try:
        time.sleep(0.6)
        assert proc.poll() is None
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            assert sock.connect_ex(("127.0.0.1", 8000)) != 0
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_remote_mode_refuses_to_start_without_secret():
    env = {key: value for key, value in os.environ.items() if key != "SLACK_SIGNING_SECRET"}
    result = subprocess.run(
        [sys.executable, "-m", "amhaeng", "--remote"],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
        check=False,
    )
    assert result.returncode == 2
    assert "SLACK_SIGNING_SECRET" in result.stderr
    assert "unauthenticated" in result.stderr


def test_remote_requests_without_valid_auth_are_rejected(remote_server: str):
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"},
        },
    }
    body = json.dumps(payload).encode("utf-8")
    unsigned = httpx.post(
        remote_server,
        content=body,
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        timeout=5,
    )
    assert unsigned.status_code == 401

    bad = httpx.post(
        remote_server,
        content=body,
        headers=_sign("wrong-secret", body),
        timeout=5,
    )
    assert bad.status_code == 401


def test_authenticated_remote_mcp_call_works(remote_server: str):
    initialize = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"},
        },
    }
    init_body = json.dumps(initialize).encode("utf-8")
    init_response = httpx.post(remote_server, content=init_body, headers=_sign(SECRET, init_body), timeout=10)
    assert init_response.status_code == 200
    init_payload = init_response.json()
    assert init_payload["result"]["serverInfo"]["name"] == "amhaeng"

    listed = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {},
    }
    list_body = json.dumps(listed).encode("utf-8")
    list_response = httpx.post(remote_server, content=list_body, headers=_sign(SECRET, list_body), timeout=10)
    assert list_response.status_code == 200
    names = {tool["name"] for tool in list_response.json()["result"]["tools"]}
    assert "amhaeng_calibrate" in names
