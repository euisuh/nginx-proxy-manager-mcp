import asyncio
import json
import ssl
from datetime import datetime, timezone
from unittest.mock import MagicMock, call

import pytest
from fastmcp import FastMCP

from nginx_proxy_manager_mcp.server import register_all
from nginx_proxy_manager_mcp.tools.diagnose import DiagnoseTools, register_diagnose_tools


@pytest.fixture
def data():
    return {
        "/nginx/proxy-hosts": [
            {"id": 1, "domain_names": ["app.example.com"], "forward_scheme": "http",
             "forward_host": "app", "forward_port": 3000, "enabled": 1,
             "certificate_id": 10, "meta": {"private": True}},
            {"id": 2, "domain_names": ["*.example.com"], "certificate_id": 99},
            {"id": 3, "domain_names": ["no-cert.example.org"], "certificate_id": 0},
        ],
        "/nginx/redirection-hosts": [
            {"id": 4, "domain_names": ["APP.EXAMPLE.COM"], "forward_scheme": "https",
             "forward_domain_name": "example.org", "forward_http_code": 301,
             "enabled": 0, "certificate_id": 10, "meta": {"private": True}},
        ],
        "/nginx/certificates": [
            {"id": 10, "domain_names": ["*.example.com"], "provider": "letsencrypt",
             "expires_on": "2026-10-25 00:00:00"},
            {"id": 11, "domain_names": ["other.org"], "provider": "other",
             "expires_on": "2027-03-01T00:00:00Z"},
            {"id": 12, "domain_names": ["old.org"], "provider": "letsencrypt",
             "expires_on": "2026-10-10T00:00:00Z"},
        ],
        "/nginx/streams": [],
    }


@pytest.fixture
def client(data):
    client = MagicMock()
    client.get.side_effect = data.__getitem__
    return client


@pytest.fixture
def tools(client, monkeypatch):
    monkeypatch.setattr(
        "nginx_proxy_manager_mcp.tools.diagnose._now",
        lambda: datetime(2026, 10, 18, tzinfo=timezone.utc),
    )
    return DiagnoseTools(client)


@pytest.mark.parametrize("domain", ["app.example.com", "APP.Example.COM"])
def test_find_exact_case_and_wildcard(tools, client, data, domain):
    result = tools.find_host_by_domain(domain)
    assert result == {
        "proxy_hosts": [
            {"id": 1, "domain_names": ["app.example.com"], "forward_scheme": "http",
             "forward_host": "app", "forward_port": 3000, "enabled": 1,
             "certificate_id": 10,
             "certificate": {"id": 10, "provider": "letsencrypt", "expires_on": "2026-10-25 00:00:00"}},
            {"id": 2, "domain_names": ["*.example.com"], "certificate_id": 99, "certificate": None},
        ],
        "redirection_hosts": [
            {"id": 4, "domain_names": ["APP.EXAMPLE.COM"], "forward_scheme": "https",
             "forward_domain_name": "example.org", "forward_http_code": 301,
             "enabled": 0, "certificate_id": 10,
             "certificate": {"id": 10, "provider": "letsencrypt", "expires_on": "2026-10-25 00:00:00"}},
        ],
        "certificates": [data["/nginx/certificates"][0]],
    }
    assert client.mock_calls == [call.get(path) for path in data if path != "/nginx/streams"]


@pytest.mark.parametrize("domain", ["example.com", "absent.org", "badexample.com"])
def test_find_no_match_or_wildcard_apex(tools, domain):
    assert tools.find_host_by_domain(domain) == {
        "proxy_hosts": [], "redirection_hosts": [], "certificates": [],
    }


def test_find_without_certificate(tools):
    result = tools.find_host_by_domain("no-cert.example.org")
    assert result["proxy_hosts"][0]["certificate"] is None


@pytest.mark.parametrize("domain", ["https://example.com", "a.*.example.com", ""])
def test_find_validates_domain_before_fetch(tools, client, domain):
    with pytest.raises(ValueError):
        tools.find_host_by_domain(domain)
    client.get.assert_not_called()


def test_expiry_window_sorted_expired_and_used_by(tools, client, data):
    data["/nginx/streams"] = [{"id": 30, "certificate_id": 12}, {"id": 31, "certificate_id": 10}]
    assert tools.list_expiring_certificates() == [
        {**data["/nginx/certificates"][2], "days_left": -8, "used_by": [{"type": "stream", "id": 30}]},
        {**data["/nginx/certificates"][0], "days_left": 7,
         "used_by": [{"type": "proxy_host", "id": 1}, {"type": "redirection_host", "id": 4}, {"type": "stream", "id": 31}]},
    ]
    assert client.mock_calls == [call.get(path) for path in data]


@pytest.mark.parametrize("expiry", [
    "2026-11-17 00:00:00", "2026-11-17T00:00:00Z", "2026-11-17T02:00:00+02:00",
])
def test_expiry_boundary_and_formats(tools, data, expiry):
    data["/nginx/certificates"] = [
        {"id": 20, "expires_on": expiry},
        {"id": 21, "expires_on": "2026-11-17T00:00:01Z"},
    ]
    result = tools.list_expiring_certificates(30)
    assert [cert["id"] for cert in result] == [20]
    assert result[0]["days_left"] == 30


def test_expiry_missing_dates_and_empty_data(tools, data):
    data["/nginx/certificates"] = [{"id": 20}, {"id": 21, "expires_on": None}]
    assert tools.list_expiring_certificates() == []
    for path in data:
        data[path] = []
    assert tools.list_expiring_certificates() == []


@pytest.mark.parametrize("days", [1, 3650])
def test_valid_days_limits(tools, days):
    assert tools.list_expiring_certificates(days)[0]["days_left"] == -8


@pytest.mark.parametrize("days", [0, -1, 3651, True, 1.5, "30", None])
def test_bad_days_before_fetch(tools, client, days):
    with pytest.raises(ValueError, match="days"):
        tools.list_expiring_certificates(days)
    client.get.assert_not_called()


@pytest.mark.parametrize("read_only", [False, True])
@pytest.mark.parametrize("register", [register_diagnose_tools, register_all])
def test_diagnose_registration(register, read_only):
    mcp = FastMCP("diagnose-test")
    register(mcp, object(), read_only=read_only)
    names = {tool.name for tool in asyncio.run(mcp.list_tools())}
    assert {"find_host_by_domain", "list_expiring_certificates"} <= names


def test_wildcard_matches_one_label_only():
    from nginx_proxy_manager_mcp.tools.diagnose import _matches

    assert _matches("a.example.com", ["*.example.com"])
    assert not _matches("a.b.example.com", ["*.example.com"])
    assert not _matches("example.com", ["*.example.com"])


def test_expiring_certificates_keeps_malformed_timestamps(tools, data):
    bad = {"id": 99, "domain_names": ["broken.example.com"], "expires_on": "malformed"}
    data["/nginx/certificates"].append(bad)
    result = tools.list_expiring_certificates()
    assert result[0]["id"] != bad["id"]
    assert result[-1]["id"] == bad["id"]
    assert result[-1]["days_left"] is None
    assert result[-1]["parse_error"]


def test_routing_wildcard_can_cover_multiple_labels():
    from nginx_proxy_manager_mcp.tools.diagnose import _matches

    assert _matches("a.b.example.com", ["*.example.com"], route=True)
    assert not _matches("a.b.example.com", ["*.example.com"])


@pytest.mark.parametrize(("not_after", "status"), [
    ("Oct 25 00:00:00 2026 GMT", "expiry_matches"),
    ("Oct 24 00:00:00 2026 GMT", "served_expires_earlier"),
    ("Oct 26 00:00:00 2026 GMT", "served_expires_later"),
])
def test_certificate_deployment_resource_is_read_only(monkeypatch, not_after, status):
    from fastmcp import Client

    monkeypatch.setenv("NPM_TLS_PROBE_HOST", "npm-edge.test")
    connect = MagicMock()
    context = MagicMock()
    def peer_cert(binary_form=False):
        return b"test leaf" if binary_form else {"notAfter": not_after}

    context.wrap_socket.return_value.__enter__.return_value.getpeercert.side_effect = peer_cert
    monkeypatch.setattr("socket.create_connection", connect)
    monkeypatch.setattr("ssl.create_default_context", lambda *, cafile: context)
    npm = MagicMock()
    npm.get.return_value = {"domain_names": ["*.example.com"], "expires_on": "2026-10-25 00:00:00"}
    mcp = FastMCP("test")
    register_all(mcp, npm, read_only=True)

    async def read():
        async with Client(mcp) as mcp_client:
            resource = await mcp_client.read_resource("npm://certs/deployment/10/App.Example.com")
            return json.loads(resource[0].text)

    report = asyncio.run(read())
    assert report["status"] == status
    from hashlib import sha256

    fingerprint = sha256(b"test leaf").hexdigest()
    assert report["served_sha256"] == fingerprint
    npm.get.assert_called_once_with("/nginx/certificates/10")
    connect.assert_called_once_with(("npm-edge.test", 443), timeout=5)
    context.wrap_socket.assert_called_once_with(connect.return_value.__enter__.return_value, server_hostname="app.example.com")

    async def verify(expected):
        async with Client(mcp) as mcp_client:
            result = await mcp_client.call_tool("get_certificate_deployment", {
                "certificate_id": 10, "domain": "app.example.com", "expected_sha256": expected,
            })
            return result.data["fingerprint_matches"]

    assert asyncio.run(verify(fingerprint.upper())) is True
    assert asyncio.run(verify("0" * 64)) is False


def test_certificate_deployment_surfaces_verification_failure(monkeypatch, tools, data):
    monkeypatch.setenv("NPM_TLS_PROBE_HOST", "npm-edge.test")
    data["/nginx/certificates/10"] = data["/nginx/certificates"][0]
    connect = MagicMock()
    context = MagicMock()
    error = ssl.SSLCertVerificationError()
    error.verify_message = "certificate has expired"
    context.wrap_socket.side_effect = error
    monkeypatch.setattr("socket.create_connection", connect)
    monkeypatch.setattr("ssl.create_default_context", lambda *, cafile: context)

    assert tools.get_certificate_deployment(10, "example.com") == {"status": "domain_not_covered"}
    connect.assert_not_called()
    assert tools.get_certificate_deployment(10, "app.example.com") == {
        "configured_expires_on": "2026-10-25T00:00:00+00:00",
        "status": "certificate_unverified",
        "detail": "certificate has expired",
    }



def test_metrics_publish_configured_expiry_with_http_auth(client):
    from starlette.middleware import Middleware
    from starlette.testclient import TestClient

    from nginx_proxy_manager_mcp.auth import BearerTokenAuthMiddleware
    from nginx_proxy_manager_mcp.npm_client import NPMConnectionError

    client.get.side_effect = None
    client.get.return_value = [
        {"id": 10, "expires_on": "2038-01-19T03:14:07Z", "domain_names": ["internal.example"]},
        {"id": 20, "expires_on": "invalid"},
        {"id": "bad", "expires_on": "2038-01-19T03:14:07Z"},
    ]
    mcp = FastMCP("metrics")
    register_diagnose_tools(mcp, client, read_only=True)
    app = mcp.http_app(middleware=[Middleware(BearerTokenAuthMiddleware, token="test")])
    http = TestClient(app)
    assert http.get("/metrics").status_code == 401
    client.get.assert_not_called()
    headers = {"Authorization": "Bearer test"}
    response = http.get("/metrics", headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert response.text.splitlines()[-1] == 'npm_certificate_expiry_timestamp_seconds{certificate_id="10"} 2147483647.0'
    assert 'certificate_id="20"' not in response.text
    assert "internal.example" not in response.text
    client.get.assert_called_once_with("/nginx/certificates", timeout=5)

    client.get.side_effect = NPMConnectionError("private failure detail")
    response = http.get("/metrics", headers=headers)
    assert response.status_code == 503
    assert "private failure detail" not in response.text


def test_certificate_deployment_probe_settings(monkeypatch, tools, data):
    monkeypatch.setenv("NPM_TLS_PROBE_HOST", "npm-edge.test")
    monkeypatch.setenv("NPM_TLS_PROBE_PORT", "8443")
    monkeypatch.setenv("NPM_TLS_PROBE_CAFILE", "/operator/ca.pem")
    data["/nginx/certificates/10"] = data["/nginx/certificates"][0]
    connect = MagicMock(side_effect=OSError)
    context_factory = MagicMock()
    monkeypatch.setattr("socket.create_connection", connect)
    monkeypatch.setattr("ssl.create_default_context", context_factory)
    assert tools.get_certificate_deployment(10, "app.example.com")["status"] == "tls_connection_failed"
    context_factory.assert_called_once_with(cafile="/operator/ca.pem")
    connect.assert_called_once_with(("npm-edge.test", 8443), timeout=5)
    for port in ("65536", "0", "not-a-port"):
        monkeypatch.setenv("NPM_TLS_PROBE_PORT", port)
        with pytest.raises(ValueError):
            tools.get_certificate_deployment(10, "app.example.com")


@pytest.mark.parametrize(("directive", "address", "earlier_deny", "users", "satisfy_any", "ineffective"), [
    ("allow", "all", False, False, False, True),
    ("allow", "all", False, True, False, False),
    ("allow", "0.0.0.0/0", False, True, True, True),
    ("allow", "::/0", False, False, False, True),
    ("allow", "all", True, False, False, False),
])
def test_exposure_access_rule_order(directive, address, earlier_deny, users, satisfy_any, ineffective):
    from nginx_proxy_manager_mcp.tools.diagnose import _ineffective_access_list

    deny = {"directive": "deny", "address": "1.2.3.4"}
    allow = {"directive": directive, "address": address}
    assert _ineffective_access_list({
        "items": [{"username": "user"}] if users else [],
        "clients": [deny, allow] if earlier_deny else [allow, deny],
        "satisfy_any": satisfy_any,
    }) is ineffective


def test_config_snapshot_omits_secrets():
    rows = {
        "/nginx/proxy-hosts": [{
            "id": 1, "domain_names": ["a.example.com"], "forward_host": "stack_web_1", "forward_port": 80,
            "certificate_id": 3, "advanced_config": "secret-directive", "meta": {"x": 1}, "owner_user_id": 1,
            "locations": [{"path": "/x", "forward_host": "b", "advanced_config": "hidden"}],
        }],
        "/nginx/redirection-hosts": [{"id": 2, "domain_names": ["r.example.com"], "forward_domain_name": "a.example.com"}],
        "/nginx/streams": [{"id": 3, "incoming_port": 25, "forwarding_host": "mail", "forwarding_port": 25}],
        "/nginx/access-lists": [{
            "id": 4, "name": "Admins", "clients": [{"address": "10.0.0.0/8", "directive": "allow"}],
            "items": [{"username": "bob", "password": "hunter2", "hint": "h"}],
        }],
    }
    client = MagicMock()
    client.get.side_effect = lambda path, **kw: rows[path]
    snapshot = DiagnoseTools(client).get_config_snapshot()
    text = json.dumps(snapshot)
    for leaked in ("secret-directive", "hidden", "hunter2", "owner_user_id", '"meta"'):
        assert leaked not in text
    assert snapshot["proxy_hosts"][0]["forward_host"] == "stack_web_1"
    assert snapshot["proxy_hosts"][0]["certificate_id"] == 3
    assert snapshot["access_lists"][0]["items"] == [{"username": "bob"}]
    assert snapshot["streams"][0]["incoming_port"] == 25


def test_probe_cafile_error_is_config_error(monkeypatch, tools, data):
    monkeypatch.setenv("NPM_TLS_PROBE_HOST", "npm-edge.test")
    monkeypatch.setenv("NPM_TLS_PROBE_CAFILE", "/nonexistent/ca.pem")
    data["/nginx/certificates/10"] = data["/nginx/certificates"][0]
    with pytest.raises(ValueError, match="NPM_TLS_PROBE_CAFILE unreadable"):
        tools.get_certificate_deployment(10, "app.example.com")
