from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Awaitable, Callable

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from nginx_proxy_manager_mcp.npm_client import NPMAPIError, NPMClient, NPMConnectionError

_LOGGER = logging.getLogger(__name__)
_LOOPBACK_AUTHORITY = re.compile(rb"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?")

ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class HTTPAllowlistMiddleware:
    """Validate the request authority and any browser Origin before routing."""

    def __init__(self, app: ASGIApp, hosts: set[bytes], origins: set[bytes]) -> None:
        self.app = app
        self.hosts = hosts
        self.origins = origins

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = scope.get("headers", [])
            hosts = [value.lower() for key, value in headers if key.lower() == b"host"]
            origins = [value.lower() for key, value in headers if key.lower() == b"origin"]
            host_allowed = len(hosts) == 1 and (
                hosts[0] in self.hosts or _LOOPBACK_AUTHORITY.fullmatch(hosts[0])
            )
            if not host_allowed:
                _LOGGER.debug("Rejected MCP Host %r", hosts)
            if not host_allowed or (
                origins and (len(origins) != 1 or origins[0] not in self.origins)
            ):
                await JSONResponse({"error": "forbidden"}, status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


class HealthCheckMiddleware:
    """Serve an unauthenticated liveness endpoint for HTTP transports."""

    def __init__(self, app: ASGIApp, path: str = "/healthz") -> None:
        self.app = app
        self.path = path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path") == self.path:
            response = JSONResponse({"ok": True, "service": "nginx-proxy-manager-mcp"})
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


class BearerTokenAuthMiddleware:
    """Require a static bearer token for HTTP/SSE MCP transports."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.expected = f"Bearer {token}".encode("ascii")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        provided = [
            value for key, value in scope.get("headers", []) if key.lower() == b"authorization"
        ]
        if len(provided) != 1 or not secrets.compare_digest(provided[0], self.expected):
            response = JSONResponse(
                {"error": "unauthorized", "detail": "Missing or invalid bearer token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


class ReadinessMiddleware:
    """Check authenticated NPM API access on demand."""

    def __init__(self, app: ASGIApp, client: NPMClient) -> None:
        self.app = app
        self.client = client

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") != "/readyz":
            await self.app(scope, receive, send)
            return
        try:
            response = await run_in_threadpool(self.client.get, "/nginx/proxy-hosts", timeout=5)
            ready = isinstance(response, list)
        except (NPMAPIError, NPMConnectionError):
            ready = False
        await JSONResponse({"ok": ready}, status_code=200 if ready else 503)(scope, receive, send)
