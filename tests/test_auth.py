import anyio
import pytest
from starlette.middleware.exceptions import ExceptionMiddleware
from starlette.responses import JSONResponse

from nginx_proxy_manager_mcp.auth import BearerTokenAuthMiddleware, HealthCheckMiddleware
from nginx_proxy_manager_mcp.server import get_http_middleware, get_sse_middleware


async def ok_app(scope, receive, send):
    response = JSONResponse({"ok": True})
    await response(scope, receive, send)


def apply_middleware(app, middleware):
    app = ExceptionMiddleware(app)
    for item in reversed(middleware):
        app = item.cls(app, **item.kwargs)
    return app


async def collect_response(app, headers=None, path="/sse"):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    await app(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": headers or [],
        },
        receive,
        send,
    )
    return messages


def response_status(messages):
    return next(message["status"] for message in messages if message["type"] == "http.response.start")


def test_health_check_returns_ok():
    app = HealthCheckMiddleware(ok_app)
    messages = anyio.run(collect_response, app, None, "/healthz")
    assert response_status(messages) == 200


def test_bearer_auth_rejects_missing_header():
    app = BearerTokenAuthMiddleware(ok_app, token="secret")
    messages = anyio.run(collect_response, app)
    assert response_status(messages) == 401


def test_bearer_auth_rejects_wrong_token():
    app = BearerTokenAuthMiddleware(ok_app, token="secret")
    messages = anyio.run(
        collect_response,
        app,
        [(b"authorization", b"Bearer wrong")],
    )
    assert response_status(messages) == 401


def test_bearer_auth_accepts_correct_token():
    app = BearerTokenAuthMiddleware(ok_app, token="secret")
    messages = anyio.run(
        collect_response,
        app,
        [(b"authorization", b"Bearer secret")],
    )
    assert response_status(messages) == 200


def test_get_sse_middleware_includes_health_check_without_token(monkeypatch):
    monkeypatch.delenv("MCP_BEARER_TOKEN", raising=False)
    middleware = get_sse_middleware()
    assert len(middleware) == 1
    assert middleware[0].cls is HealthCheckMiddleware


def test_get_sse_middleware_enabled_with_token(monkeypatch):
    monkeypatch.setenv("MCP_BEARER_TOKEN", "secret")
    middleware = get_sse_middleware()
    assert len(middleware) == 2
    assert middleware[0].cls is HealthCheckMiddleware
    assert middleware[1].cls is BearerTokenAuthMiddleware
    assert middleware[1].kwargs == {"token": "secret"}


def test_health_check_bypasses_bearer_auth_when_enabled(monkeypatch):
    monkeypatch.setenv("MCP_BEARER_TOKEN", "secret")
    app = apply_middleware(ok_app, get_sse_middleware())
    messages = anyio.run(collect_response, app, None, "/healthz")
    assert response_status(messages) == 200


def test_malformed_bearer_header_returns_401():
    app = BearerTokenAuthMiddleware(ok_app, token="secret")
    messages = anyio.run(collect_response, app, [(b"authorization", b"Bearer \xff")])
    assert response_status(messages) == 401


@pytest.mark.parametrize(("headers", "status"), [
    ([(b"host", b"localhost:8000")], 200),
    ([(b"host", b"localhost:9000")], 200),
    ([(b"host", b"127.0.0.1:9000")], 200),
    ([(b"host", b"[::1]:9000")], 200),
    ([(b"host", b"localhost:9000.evil.test")], 403),
    ([(b"host", b"[::1]:8000"), (b"origin", b"http://[::1]:8000")], 200),
    ([(b"host", b"mcp.example.com"), (b"origin", b"https://ui.example.com")], 200),
    ([(b"host", b"unlisted.example")], 403),
    ([(b"host", b"localhost:8000"), (b"origin", b"null")], 403),
    ([(b"host", b"localhost:8000"), (b"origin", b"http://localhost:9000")], 403),
    ([(b"host", b"localhost:8000"), (b"origin", b"http://localhost:8000"), (b"origin", b"http://localhost:8000")], 403),
    ([(b"host", b"localhost:8000"), (b"host", b"localhost:8000")], 403),
    ([], 403),
])
def test_http_allowlists(monkeypatch, headers, status):
    monkeypatch.delenv("MCP_BEARER_TOKEN", raising=False)
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", " mcp.example.com ")
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "https://ui.example.com")
    app = apply_middleware(ok_app, get_http_middleware("0.0.0.0", 8000))
    assert response_status(anyio.run(collect_response, app, headers)) == status


def test_readiness_reports_npm_access_without_error_details():
    from unittest.mock import MagicMock

    from nginx_proxy_manager_mcp.auth import ReadinessMiddleware
    from nginx_proxy_manager_mcp.npm_client import NPMConnectionError

    client = MagicMock()
    client.get.return_value = []
    app = BearerTokenAuthMiddleware(ReadinessMiddleware(ok_app, client), token="secret")
    assert response_status(anyio.run(collect_response, app, None, "/readyz")) == 401
    client.get.assert_not_called()
    headers = [(b"authorization", b"Bearer secret")]
    assert response_status(anyio.run(collect_response, app, headers, "/readyz")) == 200
    client.get.assert_called_once_with("/nginx/proxy-hosts", timeout=5)
    client.get.side_effect = NPMConnectionError("upstream detail")
    messages = anyio.run(collect_response, app, headers, "/readyz")
    assert response_status(messages) == 503
    assert messages[-1]["body"] == b'{"ok":false}'
