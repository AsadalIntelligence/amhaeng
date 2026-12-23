"""Optional Streamable HTTP transport for an operator-hosted remote server.

Default process mode stays stdio. Remote mode binds to 127.0.0.1 unless the
operator chooses another address, and it refuses to start without a Slack
signing secret. Every remote request must carry a valid Slack signature.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import sys
import time
from collections.abc import Sequence

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

DEFAULT_REMOTE_HOST = "127.0.0.1"
DEFAULT_REMOTE_PORT = 8000
REMOTE_PATH = "/mcp"
SIGNING_SECRET_ENV = "SLACK_SIGNING_SECRET"
MAX_TIMESTAMP_SKEW_SECONDS = 60 * 5
_LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="amhaeng",
        description="Run the amhaeng MCP server. Default transport is stdio.",
    )
    parser.add_argument(
        "--remote",
        action="store_true",
        help="Serve Streamable HTTP on /mcp. Requires SLACK_SIGNING_SECRET.",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_REMOTE_HOST,
        help=f"Bind address for --remote. Default {DEFAULT_REMOTE_HOST}.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_REMOTE_PORT,
        help=f"Bind port for --remote. Default {DEFAULT_REMOTE_PORT}.",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        dest="allowed_hosts",
        help="Public Host header the HTTPS proxy forwards. Repeat as needed.",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def signing_secret_from_env() -> str:
    return os.environ.get(SIGNING_SECRET_ENV, "").strip()


def slack_signature(secret: str, timestamp: str, body: bytes) -> str:
    """Return the v0 HMAC Slack puts on X-Slack-Signature."""
    basestring = b"v0:" + timestamp.encode("utf-8") + b":" + body
    digest = hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    return f"v0={digest}"


def slack_request_is_valid(
    secret: str,
    body: bytes,
    timestamp: str | None,
    signature: str | None,
    *,
    now: float | None = None,
) -> bool:
    if not secret or not timestamp or not signature:
        return False
    try:
        request_time = int(timestamp)
    except ValueError:
        return False
    current = time.time() if now is None else now
    if abs(current - request_time) > MAX_TIMESTAMP_SKEW_SECONDS:
        return False
    expected = slack_signature(secret, timestamp, body)
    return hmac.compare_digest(expected, signature)


def _header(headers: dict[str, str], name: str) -> str | None:
    target = name.casefold()
    for key, value in headers.items():
        if key.casefold() == target:
            return value
    return None


class SlackSignatureMiddleware:
    """Reject remote MCP requests that are not signed with the operator secret."""

    def __init__(self, app: ASGIApp, signing_secret: str) -> None:
        self.app = app
        self.signing_secret = signing_secret

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive)
        body = await request.body()
        headers = {key: value for key, value in request.headers.items()}
        timestamp = _header(headers, "x-slack-request-timestamp")
        signature = _header(headers, "x-slack-signature")
        if not slack_request_is_valid(self.signing_secret, body, timestamp, signature):
            response = JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32600, "message": "Invalid request"},
                    "id": None,
                },
                status_code=401,
            )
            await response(scope, receive, send)
            return

        replayed = False

        async def replay_receive() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


def allowed_hosts_for(bind_host: str, extra_hosts: Sequence[str]) -> list[str]:
    hosts: list[str] = []
    for host in (*_LOCAL_HOSTS, bind_host, *extra_hosts):
        cleaned = host.strip()
        if not cleaned or cleaned in hosts:
            continue
        hosts.append(cleaned)
        wildcard = f"{cleaned}:*"
        if wildcard not in hosts:
            hosts.append(wildcard)
        if cleaned == "::1":
            hosts.append("[::1]")
            hosts.append("[::1]:*")
    return hosts


def allowed_origins_for(hosts: Sequence[str]) -> list[str]:
    origins: list[str] = []
    for host in hosts:
        if host.endswith(":*"):
            base = host[:-2]
            origins.append(f"http://{base}:*")
            origins.append(f"https://{base}:*")
            continue
        origins.append(f"http://{host}")
        origins.append(f"https://{host}")
    return origins


def configure_remote_mcp(host: str, port: int, extra_hosts: Sequence[str]) -> None:
    from mcp.server.transport_security import TransportSecuritySettings

    from amhaeng.server import mcp

    allowed_hosts = allowed_hosts_for(host, extra_hosts)
    mcp.settings.host = host
    mcp.settings.port = port
    mcp.settings.streamable_http_path = REMOTE_PATH
    mcp.settings.json_response = True
    mcp.settings.stateless_http = True
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins_for(allowed_hosts),
    )
    mcp._session_manager = None


def build_remote_app(signing_secret: str, host: str, port: int, extra_hosts: Sequence[str]) -> ASGIApp:
    if not signing_secret.strip():
        raise ValueError("remote mode requires SLACK_SIGNING_SECRET")

    from amhaeng.server import mcp

    configure_remote_mcp(host, port, extra_hosts)
    inner = mcp.streamable_http_app()
    return SlackSignatureMiddleware(inner, signing_secret.strip())


def run_remote(host: str, port: int, extra_hosts: Sequence[str], signing_secret: str) -> None:
    import uvicorn

    app = build_remote_app(signing_secret, host, port, extra_hosts)
    uvicorn.run(app, host=host, port=port, log_level="info")


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    if not args.remote:
        if args.host != DEFAULT_REMOTE_HOST or args.port != DEFAULT_REMOTE_PORT or args.allowed_hosts:
            print("amhaeng: --host, --port, and --allowed-host need --remote.", file=sys.stderr)
            raise SystemExit(2)
        from amhaeng.server import mcp

        mcp.run()
        return

    secret = signing_secret_from_env()
    if not secret:
        print(
            "amhaeng: remote mode needs SLACK_SIGNING_SECRET. Refusing to start an unauthenticated listener.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    run_remote(args.host, args.port, args.allowed_hosts, secret)
