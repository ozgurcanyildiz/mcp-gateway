"""Serving the gateway over Streamable HTTP, behind a bearer token."""

from __future__ import annotations

import hmac
import ipaddress
import json
from typing import Any

from mcp.server.lowlevel import Server

TOKEN_ENV = "MCP_GATEWAY_TOKEN"


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class BearerGuard:
    """ASGI middleware: every request must carry ``Authorization: Bearer <token>``.

    Compared in constant time. ``/healthz`` stays open for container health checks and
    reveals nothing but "ok".
    """

    def __init__(self, app: Any, token: str):
        if len(token) < 16:
            raise ValueError(f"{TOKEN_ENV} must be at least 16 characters")
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope.get("path") == "/healthz":
            await _respond(send, 200, {"status": "ok"})
            return
        if scope["type"] == "http":
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, self.expected):
                await _respond(
                    send,
                    401,
                    {"error": "missing or wrong bearer token"},
                    [(b"www-authenticate", b'Bearer realm="mcp-gateway"')],
                )
                return
        await self.app(scope, receive, send)


async def _respond(send: Any, status: int, body: dict, extra: list | None = None) -> None:
    payload = json.dumps(body).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": headers + (extra or [])})
    await send({"type": "http.response.body", "body": payload})


def build_app(server: Server, host: str, token: str | None) -> Any:
    app = server.streamable_http_app(host=host)
    return BearerGuard(app, token) if token else app
