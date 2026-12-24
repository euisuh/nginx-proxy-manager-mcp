import pytest


def test_validate_env_fails_on_missing_vars(monkeypatch):
    monkeypatch.delenv("NPM_URL", raising=False)
    monkeypatch.delenv("NPM_EMAIL", raising=False)
    monkeypatch.delenv("NPM_PASSWORD", raising=False)
    from nginx_proxy_manager_mcp.server import validate_env
    with pytest.raises(SystemExit) as exc:
        validate_env()
    assert exc.value.code == 1


def test_validate_env_passes_with_all_vars(monkeypatch):
    monkeypatch.setenv("NPM_URL", "http://npm.test")
    monkeypatch.setenv("NPM_EMAIL", "admin@test.com")
    monkeypatch.setenv("NPM_PASSWORD", "testpass")
    from nginx_proxy_manager_mcp.server import validate_env
    validate_env()  # should not raise


def test_get_transport_defaults_to_sse(monkeypatch):
    monkeypatch.delenv("MCP_TRANSPORT", raising=False)
    from nginx_proxy_manager_mcp.server import get_transport
    assert get_transport() == "sse"


def test_get_transport_accepts_stdio(monkeypatch):
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")
    from nginx_proxy_manager_mcp.server import get_transport
    assert get_transport() == "stdio"


def test_get_transport_rejects_unknown_value(monkeypatch):
    monkeypatch.setenv("MCP_TRANSPORT", "websocket")
    from nginx_proxy_manager_mcp.server import get_transport
    with pytest.raises(SystemExit) as exc:
        get_transport()
    assert exc.value.code == 1


def test_get_host_defaults_to_loopback(monkeypatch):
    monkeypatch.delenv("MCP_HOST", raising=False)
    from nginx_proxy_manager_mcp.server import get_host
    assert get_host() == "127.0.0.1"


def test_get_host_uses_env_value(monkeypatch):
    monkeypatch.setenv("MCP_HOST", "0.0.0.0")
    from nginx_proxy_manager_mcp.server import get_host
    assert get_host() == "0.0.0.0"


@pytest.mark.parametrize("transport", ["http", "streamable-http"])
def test_streamable_http_transport(monkeypatch, transport):
    from nginx_proxy_manager_mcp.server import get_transport

    monkeypatch.setenv("MCP_TRANSPORT", transport)
    assert get_transport() == "http"


def test_non_loopback_requires_a_token_or_opt_in(monkeypatch):
    from nginx_proxy_manager_mcp.server import validate_http_bind

    monkeypatch.delenv("MCP_BEARER_TOKEN", raising=False)
    monkeypatch.delenv("MCP_ALLOW_UNAUTHENTICATED", raising=False)
    validate_http_bind("::1")
    with pytest.raises(SystemExit):
        validate_http_bind("0.0.0.0")
    monkeypatch.setenv("MCP_ALLOW_UNAUTHENTICATED", "true")
    validate_http_bind("0.0.0.0")


def test_streamable_http_endpoint_enforces_bearer_auth(monkeypatch):
    from fastmcp import FastMCP
    from starlette.testclient import TestClient

    from nginx_proxy_manager_mcp.server import get_http_middleware

    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-token")
    app = FastMCP("test").http_app(transport="http", middleware=get_http_middleware("127.0.0.1", 8000), json_response=True)
    initialize = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
    }
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        assert client.post("/mcp", json=initialize, headers={"Origin": "https://unlisted.example"}).status_code == 403
        assert client.get("/healthz").status_code == 200
        assert client.post("/mcp", json=initialize).status_code == 401
        response = client.post("/mcp", json=initialize, headers={
            "Authorization": "Bearer test-token", "Accept": "application/json, text/event-stream",
        })
        assert response.status_code == 200
        assert response.json()["result"]["serverInfo"]["name"] == "test"


def test_healthz_bypasses_host_allowlist_when_bound_to_all_interfaces(monkeypatch):
    from fastmcp import FastMCP
    from starlette.testclient import TestClient

    from nginx_proxy_manager_mcp.server import get_http_middleware

    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-token")
    app = FastMCP("test").http_app(transport="http", middleware=get_http_middleware("0.0.0.0", 8000), json_response=True)
    with TestClient(app, base_url="http://10.1.2.3:8000") as client:
        assert client.get("/healthz").status_code == 200
        assert client.post("/mcp", json={}).status_code == 403


def test_metrics_and_readyz_enforce_host_allowlist(monkeypatch):
    from fastmcp import FastMCP
    from starlette.testclient import TestClient

    from nginx_proxy_manager_mcp.server import get_http_middleware

    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-token")
    app = FastMCP("test").http_app(transport="http", middleware=get_http_middleware("0.0.0.0", 8000), json_response=True)
    with TestClient(app, base_url="http://10.1.2.3:8000") as client:
        assert client.get("/healthz").status_code == 200
        for path in ("/metrics", "/readyz"):
            assert client.get(path, headers={"Authorization": "Bearer test-token"}).status_code == 403
