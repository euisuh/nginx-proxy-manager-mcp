import asyncio

import pytest
import respx
import httpx
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from nginx_proxy_manager_mcp.npm_client import NPMAPIError, NPMClient, NPMConnectionError, NPMTimeoutError


@pytest.fixture(autouse=True)
def set_env(monkeypatch):
    monkeypatch.setenv("NPM_URL", "http://npm.test")
    monkeypatch.setenv("NPM_EMAIL", "admin@test.com")
    monkeypatch.setenv("NPM_PASSWORD", "testpass")


@respx.mock
def test_authenticate_on_first_request():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "tok123"})
    )
    respx.get("http://npm.test/api/nginx/proxy-hosts").mock(
        return_value=httpx.Response(200, json=[])
    )
    client = NPMClient()
    assert client.token is None
    result = client.get("/nginx/proxy-hosts")
    assert result == []
    assert client.token == "tok123"


@respx.mock
def test_reauth_on_401():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "new-tok"})
    )
    call_count = 0

    def hosts_handler(request):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return httpx.Response(401)
        return httpx.Response(200, json=[{"id": 1}])

    respx.get("http://npm.test/api/nginx/proxy-hosts").mock(side_effect=hosts_handler)
    client = NPMClient()
    client.token = "expired"
    result = client.get("/nginx/proxy-hosts")
    assert result == [{"id": 1}]
    assert call_count == 2


def test_concurrent_401s_refresh_once(monkeypatch):
    expired_requests = Barrier(2, timeout=5)
    auth_requests = []

    def respond(request):
        if request.url.path == "/api/tokens":
            auth_requests.append(request)
            return httpx.Response(200, json={"token": "new-token"})
        if request.headers["Authorization"] == "Bearer expired":
            expired_requests.wait()
            return httpx.Response(401)
        assert request.headers["Authorization"] == "Bearer new-token"
        return httpx.Response(200, json=[])

    http = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: http(transport=httpx.MockTransport(respond), **kwargs))
    with NPMClient() as client:
        client.token = "expired"
        with ThreadPoolExecutor(max_workers=2) as workers:
            requests = [workers.submit(client.get, "/nginx/proxy-hosts") for _ in range(2)]
            assert [request.result() for request in requests] == [[], []]
    assert len(auth_requests) == 1


@respx.mock
def test_get_raises_structured_error_on_non_401_error():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "tok"})
    )
    respx.get("http://npm.test/api/nginx/proxy-hosts").mock(
        return_value=httpx.Response(500, json={"message": "database unavailable"})
    )
    client = NPMClient()
    with pytest.raises(NPMAPIError) as exc:
        client.get("/nginx/proxy-hosts")
    assert exc.value.method == "GET"
    assert exc.value.path == "/nginx/proxy-hosts"
    assert exc.value.status_code == 500
    assert "database unavailable" in str(exc.value)


@respx.mock
def test_missing_env_raises(monkeypatch):
    monkeypatch.delenv("NPM_URL")
    with pytest.raises(KeyError):
        NPMClient()


@respx.mock
def test_second_401_raises_structured_error():
    """Second 401 after re-auth must raise, not loop."""
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "new-tok"})
    )
    respx.get("http://npm.test/api/nginx/proxy-hosts").mock(
        return_value=httpx.Response(401)
    )
    client = NPMClient()
    client.token = "expired"
    with pytest.raises(NPMAPIError) as exc:
        client.get("/nginx/proxy-hosts")
    assert exc.value.status_code == 401


@respx.mock
def test_missing_email_env_raises(monkeypatch):
    monkeypatch.delenv("NPM_EMAIL")
    with pytest.raises(KeyError):
        NPMClient()


@respx.mock
def test_authentication_error_is_structured_and_redacted():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(401, json={"error": "bad credentials"})
    )
    client = NPMClient()
    with pytest.raises(NPMAPIError) as exc:
        client.get("/nginx/proxy-hosts")
    assert exc.value.method == "POST"
    assert exc.value.path == "/tokens"
    assert exc.value.status_code == 401
    assert "bad credentials" in str(exc.value)
    assert "testpass" not in str(exc.value)


@respx.mock
def test_error_with_non_json_body_uses_response_text():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "tok"})
    )
    respx.get("http://npm.test/api/nginx/proxy-hosts").mock(
        return_value=httpx.Response(502, text="bad gateway")
    )
    client = NPMClient()
    with pytest.raises(NPMAPIError) as exc:
        client.get("/nginx/proxy-hosts")
    assert "bad gateway" in str(exc.value)


@respx.mock
def test_npm_nested_error_message_is_extracted():
    # NPM's express error handler responds with {"error": {"code": ..., "message": ...}}.
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "tok"})
    )
    respx.put("http://npm.test/api/nginx/proxy-hosts/1").mock(
        return_value=httpx.Response(
            400, json={"error": {"code": 400, "message": "data must NOT have additional properties"}}
        )
    )
    client = NPMClient()
    with pytest.raises(NPMAPIError) as exc:
        client.put("/nginx/proxy-hosts/1", json={})
    assert exc.value.detail == "data must NOT have additional properties"


@respx.mock
def test_connection_error_is_actionable_and_redacted():
    respx.post("http://npm.test/api/tokens").mock(side_effect=httpx.ConnectError("refused"))
    client = NPMClient()
    with pytest.raises(NPMConnectionError) as exc:
        client.get("/nginx/proxy-hosts")
    message = str(exc.value)
    assert "http://npm.test" in message and "refused" in message
    assert "testpass" not in message


@respx.mock
def test_token_is_sent_only_in_authorization_header():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "secret-jwt"})
    )
    route = respx.get("http://npm.test/api/nginx/streams").mock(
        return_value=httpx.Response(200, json=[])
    )
    NPMClient().get("/nginx/streams")
    request = route.calls.last.request
    assert request.headers["authorization"] == "Bearer secret-jwt"
    assert "secret-jwt" not in str(request.url)


@respx.mock
def test_npm_version_is_read_once_without_auth():
    route = respx.get("http://npm.test/api/").mock(
        return_value=httpx.Response(
            200, json={"status": "OK", "version": {"major": 2, "minor": 12, "revision": 6}}
        )
    )
    client = NPMClient()
    assert client.npm_version() == (2, 12)
    assert client.npm_version() == (2, 12)
    assert route.call_count == 1
    assert "authorization" not in route.calls.last.request.headers
    assert client.token is None


@respx.mock
def test_npm_version_missing_defaults_to_current_schema():
    respx.get("http://npm.test/api/").mock(return_value=httpx.Response(200, json={"status": "OK"}))
    assert NPMClient().npm_version() >= (2, 13)


@respx.mock
def test_empty_success_body_returns_none():
    respx.post("http://npm.test/api/tokens").mock(
        return_value=httpx.Response(200, json={"token": "tok"})
    )
    respx.post("http://npm.test/api/nginx/proxy-hosts/1/enable").mock(
        return_value=httpx.Response(200)
    )
    assert NPMClient().post("/nginx/proxy-hosts/1/enable") is None


@respx.mock
def test_certificate_requests_get_a_longer_read_timeout():
    respx.post("http://npm.test/api/tokens").respond(200, json={"token": "jwt"})
    create = respx.post("http://npm.test/api/nginx/certificates").respond(201, json={"id": 1})
    renew = respx.post("http://npm.test/api/nginx/certificates/1/renew").respond(200, json={"id": 1})
    client = NPMClient()
    client.post("/nginx/certificates", json={"meta": {"propagation_seconds": 600}})
    client.post("/nginx/certificates/1/renew")
    assert create.calls.last.request.extensions["timeout"]["read"] == 720
    assert renew.calls.last.request.extensions["timeout"]["read"] >= 300
    assert renew.calls.last.request.extensions["timeout"]["connect"] == 30


@respx.mock
def test_error_redacts_known_credentials_and_caps_detail():
    respx.post("http://npm.test/api/tokens").respond(200, json={"token": "jwt-sentinel"})
    respx.get("http://npm.test/api/nginx/proxy-hosts").respond(
        500, text="http://user:pass@npm.test testpass jwt-sentinel " + "x" * 1000,
    )
    with pytest.raises(NPMAPIError) as exc:
        NPMClient().get("/nginx/proxy-hosts")
    assert len(exc.value.detail) == 512
    assert "http://npm.test" in exc.value.detail
    for secret in ("user:pass", "testpass", "jwt-sentinel"):
        assert secret not in str(exc.value)


@respx.mock
def test_login_failure_omits_upstream_response_body():
    respx.post("http://npm.test/api/tokens").respond(401, text="testpass upstream-sensitive")
    with pytest.raises(NPMAPIError, match="bad credentials") as exc:
        NPMClient().get("/nginx/streams")
    assert "testpass" not in str(exc.value)
    assert "upstream-sensitive" not in str(exc.value)



@respx.mock
def test_structured_error_omits_sensitive_fields_before_stringification():
    respx.post("http://npm.test/api/tokens").respond(200, json={"token": "jwt"})
    respx.get("http://npm.test/api/nginx/proxy-hosts").respond(
        400, json={"error": {"context": [{"password": r"secret\with-escapes", "field": "name"}]}},
    )
    with pytest.raises(NPMAPIError) as exc:
        NPMClient().get("/nginx/proxy-hosts")
    assert exc.value.detail == "{'context': [{'field': 'name'}]}"


@pytest.mark.parametrize("path, payload", [
    ("/nginx/access-lists", {"items": [{"password": r"secret\with-escapes"}]}),
    ("/nginx/certificates", {"meta": {"dns_provider_credentials": r"secret\with-escapes"}}),
])
@respx.mock
def test_credential_writes_suppress_upstream_error_bodies(path, payload):
    respx.post("http://npm.test/api/tokens").respond(200, json={"token": "jwt"})
    respx.post(f"http://npm.test/api{path}").respond(
        400, json={"error": {"message": "Rate limited", "arbitrary_field": payload}},
    )
    with pytest.raises(NPMAPIError, match="HTTP 400: Rate limited") as exc:
        NPMClient().post(path, json=payload)
    assert "with-escapes" not in str(exc.value)


@pytest.mark.parametrize("body", ["<html>unavailable</html>", "[]", '{"version":{"major":"invalid"}}'])
@respx.mock
def test_npm_version_rejects_malformed_responses(body):
    respx.get("http://npm.test/api/").respond(200, text=body)
    with pytest.raises(NPMAPIError, match="HTTP 200: unrecognised version response"):
        NPMClient().npm_version()


@respx.mock
def test_certificate_schema_rejection_refreshes_cached_version_and_retries():
    import json

    version = respx.get("http://npm.test/api/").mock(side_effect=[
        httpx.Response(200, json={"version": {"major": 2, "minor": 12}}),
        httpx.Response(200, json={"version": {"major": 2, "minor": 13}}),
    ])
    respx.post("http://npm.test/api/tokens").respond(200, json={"token": "jwt"})
    create = respx.post("http://npm.test/api/nginx/certificates").mock(side_effect=[
        httpx.Response(400, json={"error": {"message": "additionalProperties: letsencrypt_email"}}),
        httpx.Response(201, json={"id": 3}),
    ])
    client = NPMClient()
    assert client.npm_version() == (2, 12)
    meta = {"letsencrypt_email": "test@example.com", "letsencrypt_agree": True, "dns_challenge": False}
    assert client.post("/nginx/certificates", json={"meta": meta}) == {"id": 3}
    assert [json.loads(call.request.content)["meta"] for call in create.calls] == [meta, {"dns_challenge": False}]
    assert client.npm_version() == (2, 13)
    assert version.call_count == 2


@respx.mock
def test_timeout_budget_includes_first_login_and_401_retry(monkeypatch):
    ticks = [0]
    monkeypatch.setattr("nginx_proxy_manager_mcp.npm_client.monotonic", lambda: ticks[0])
    timeouts = []

    def respond(request):
        timeouts.append(request.extensions["timeout"]["read"])
        ticks[0] += 1
        if request.url.path == "/api/tokens":
            return httpx.Response(200, json={"token": f"jwt-{ticks[0]}"})
        return httpx.Response(401) if ticks[0] == 2 else httpx.Response(200, json=[])

    respx.post("http://npm.test/api/tokens").mock(side_effect=respond)
    respx.get("http://npm.test/api/nginx/certificates").mock(side_effect=respond)
    assert NPMClient().get("/nginx/certificates", timeout=5) == []
    assert timeouts == [5, 4, 3, 2]


@pytest.mark.parametrize(("endpoint", "payload"), [
    ("proxy-hosts", {"locations": [{"advanced_config": "# upstream marker"}]}),
    ("proxy-hosts", {"advanced_config": "# upstream marker"}),
    ("redirection-hosts", {"advanced_config": "# upstream marker"}),
])
@respx.mock
def test_directive_write_errors_hide_upstream_body(endpoint, payload):
    path = f"/nginx/{endpoint}/1"
    respx.put(f"http://npm.test/api{path}").respond(500, text="Nginx failed: upstream marker")
    client = NPMClient()
    client.token = "jwt"
    with pytest.raises(NPMAPIError, match="HTTP 500: request failed") as error:
        client.put(path, json=payload)
    assert "upstream marker" not in str(error.value)


@pytest.mark.parametrize("explicit_timeout", [True, False])
def test_deadline_stops_trickling_response(monkeypatch, explicit_timeout):
    class TickStream(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            for _ in range(100):
                await asyncio.sleep(0.01)
                yield b" "

        async def aclose(self):
            self.closed = True

    stream = TickStream()
    http = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=stream))
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: http(transport=transport, **kwargs))
    if not explicit_timeout:
        real_wait_for = asyncio.wait_for

        async def short_wait_for(awaitable, timeout):
            assert 0 < timeout <= 30
            return await real_wait_for(awaitable, timeout=0.08)

        monkeypatch.setattr(asyncio, "wait_for", short_wait_for)
    client = NPMClient()
    client.token = "jwt"
    with pytest.raises(NPMTimeoutError):
        client.get("/nginx/proxy-hosts", **({"timeout": 0.08} if explicit_timeout else {}))
    assert stream.closed


@pytest.mark.parametrize("kwargs", [{}, {"timeout": 5}])
@respx.mock
def test_request_rejects_oversize_response(kwargs):
    respx.get("http://npm.test/api/nginx/proxy-hosts").respond(200, content=b" " * (8 * 1024 * 1024 + 1))
    client = NPMClient()
    client.token = "jwt"
    with pytest.raises(NPMConnectionError, match="exceeds 8 MiB"):
        client.get("/nginx/proxy-hosts", **kwargs)


@respx.mock
def test_npm_client_disables_environment_proxy(monkeypatch):
    from unittest.mock import Mock

    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test")
    http = Mock(wraps=httpx.AsyncClient)
    monkeypatch.setattr(httpx, "AsyncClient", http)
    respx.post("http://npm.test/api/tokens").respond(200, json={"token": "jwt"})
    respx.get("http://npm.test/api/nginx/proxy-hosts").respond(200, json=[])
    assert NPMClient().get("/nginx/proxy-hosts") == []
    assert len(http.call_args_list) == 2
    assert all(call.kwargs["trust_env"] is False for call in http.call_args_list)


def test_ca_file_is_passed_to_httpx(monkeypatch):
    from unittest.mock import Mock, patch
    import ssl

    monkeypatch.setenv("NPM_CA_FILE", "/tmp/ca.pem")
    context = Mock(spec=ssl.SSLContext)
    with patch("ssl.create_default_context", return_value=context) as create:
        client = NPMClient()
    create.assert_called_once_with(cafile="/tmp/ca.pem")
    assert client._verify is context


def test_verify_tls_false_warns_and_disables(monkeypatch, capsys):
    monkeypatch.setenv("NPM_VERIFY_TLS", "false")
    assert NPMClient()._verify is False
    assert "NPM_VERIFY_TLS=false" in capsys.readouterr().err


def test_ca_file_and_verify_false_conflict(monkeypatch):
    monkeypatch.setenv("NPM_CA_FILE", "/tmp/ca.pem")
    monkeypatch.setenv("NPM_VERIFY_TLS", "false")
    with pytest.raises(ValueError, match="mutually exclusive"):
        NPMClient()


def test_default_verifies_tls():
    assert NPMClient()._verify is True


@respx.mock
def test_certificate_error_keeps_npm_reason_but_strips_payload_secrets():
    respx.post("http://npm.test/api/nginx/certificates").respond(
        400, text="Rate limit hit; dns_cloudflare_api_token = sEcReT-tok-123 rejected",
    )
    client = NPMClient()
    client.token = "jwt"
    payload = {"meta": {"dns_provider_credentials": "dns_cloudflare_api_token = sEcReT-tok-123"}}
    with pytest.raises(NPMAPIError, match="Rate limit hit") as exc:
        client.post("/nginx/certificates", json=payload)
    assert "sEcReT-tok-123" not in str(exc.value)
