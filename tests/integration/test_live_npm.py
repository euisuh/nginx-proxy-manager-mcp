"""Run the MCP resource tools against a real NPM container.

Requires NPM_LIVE_URL and explicit authorization for a disposable instance.
"""
import os
import secrets
import subprocess
import time

import httpx
import pytest

PROXY = os.environ.get("NPM_LIVE_PROXY_URL", "http://localhost:8080").rstrip("/")
BASE = os.environ.get("NPM_LIVE_URL", "").rstrip("/")
EMAIL = os.environ.get("NPM_LIVE_EMAIL") or f"integration-{secrets.token_hex(8)}@example.com"
PASSWORD = os.environ.get("NPM_LIVE_PASSWORD") or secrets.token_urlsafe(32)

def wait_for_api() -> dict:
    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            resp = httpx.get(f"{BASE}/api/", timeout=5)
            if resp.status_code == 200:
                return resp.json()
        except httpx.HTTPError:
            pass
        time.sleep(3)
    raise TimeoutError(f"NPM did not answer at {BASE}/api/")


def create_admin() -> None:
    body = {
        "name": "Integration",
        "nickname": "integration",
        "email": EMAIL,
        "roles": ["admin"],
        "is_disabled": False,
        "auth": {"type": "password", "secret": PASSWORD},
    }
    resp = httpx.post(f"{BASE}/api/users", json=body, timeout=30)
    assert resp.status_code in (200, 201), f"admin setup failed: {resp.status_code}"


def prepare_admin() -> None:
    if os.environ.get("NPM_LIVE_DISPOSABLE") != "true":
        pytest.skip("set NPM_LIVE_DISPOSABLE=true only for a disposable NPM instance")
    if wait_for_api().get("setup") is False:
        create_admin()


@pytest.fixture(scope="module")
def client():
    if not BASE:
        pytest.skip("NPM_LIVE_URL not set")
    prepare_admin()
    from nginx_proxy_manager_mcp.npm_client import NPMClient

    with pytest.MonkeyPatch.context() as env:
        env.setenv("NPM_URL", BASE)
        env.setenv("NPM_EMAIL", EMAIL)
        env.setenv("NPM_PASSWORD", PASSWORD)
        with NPMClient() as c:
            c._authenticate()
            yield c


def test_version_probe(client):
    major, minor = client.npm_version()
    assert (major, minor) >= (2, 12)


def test_proxy_host_create_list_delete(client):
    from nginx_proxy_manager_mcp.tools.proxy_hosts import ProxyHostTools

    tools = ProxyHostTools(client)
    domain = "integration.example.test"
    created = tools.create_proxy_host(
        domain_names=[domain], forward_scheme="http", forward_host="127.0.0.1", forward_port=8080,
        dry_run=False,
    )
    host_id = created["id"]
    try:
        assert domain in [d for h in tools.list_proxy_hosts() for d in h["domain_names"]]
        assert tools.get_proxy_host(host_id)["forward_port"] == 8080
        tools.update_proxy_host(host_id, forward_port=8081)
        assert tools.get_proxy_host(host_id)["forward_port"] == 8081
    finally:
        assert tools.delete_proxy_host(host_id, dry_run=False) is True
    assert host_id not in [h["id"] for h in tools.list_proxy_hosts()]


def test_redirection_update(client):
    from nginx_proxy_manager_mcp.tools.redirection_hosts import RedirectionHostTools

    tools = RedirectionHostTools(client)
    host_id = tools.create_redirection_host(["redirect.example.test"], "target.example.test")["id"]
    try:
        tools.update_redirection_host(host_id, forward_http_code=308)
        updated = tools.get_redirection_host(host_id)
        assert updated["forward_http_code"] == 308
        assert updated["forward_domain_name"] == "target.example.test"
    finally:
        assert tools.delete_redirection_host(host_id) is True


def test_stream_update(client):
    from nginx_proxy_manager_mcp.tools.streams import StreamTools

    tools = StreamTools(client)
    stream_id = tools.create_stream(9022, "127.0.0.1", 22)["id"]
    try:
        tools.update_stream(stream_id, forwarding_port=2222)
        updated = tools.get_stream(stream_id)
        assert updated["forwarding_port"] == 2222
        assert updated["incoming_port"] == 9022
    finally:
        assert tools.delete_stream(stream_id) is True


def test_access_list_update_preserves_basic_auth(client):
    from nginx_proxy_manager_mcp.tools.access_lists import AccessListTools
    from nginx_proxy_manager_mcp.tools.proxy_hosts import ProxyHostTools

    access = AccessListTools(client)
    proxy = ProxyHostTools(client)
    domain = "protected.example.test"
    credentials = ("alice", "integration-alice")
    list_id = access.create_access_list(
        "Private",
        # NPM 2.12 adds a deny-all rule even when the IP rule list is empty.
        clients=[{"directive": "allow", "address": "0.0.0.0/0"}],
        items=[{"username": credentials[0], "password": credentials[1]}],
    )["id"]
    try:
        host_id = proxy.create_proxy_host([domain], "http", "127.0.0.1", 81, access_list_id=list_id)["id"]
        try:
            headers = {"Host": domain}
            # NPM signals a reload before new Nginx workers begin serving this host.
            deadline = time.monotonic() + 5
            while True:
                response = httpx.get(f"{PROXY}/api/", headers=headers, auth=credentials, timeout=5)
                if response.status_code == 200 and response.headers.get("content-type", "").startswith("application/json"):
                    break
                assert time.monotonic() < deadline, f"proxy did not reach the NPM API: {response.status_code}"
                time.sleep(0.1)
            assert httpx.get(PROXY, headers=headers, timeout=5).status_code == 401
            assert httpx.get(PROXY, headers=headers, auth=credentials, timeout=5).status_code == 200

            access.update_access_list(list_id, name="Still private")
            updated = access.get_access_list(list_id)
            assert updated["name"] == "Still private"
            assert updated["items"][0]["password"] == ""
            access.update_access_list(list_id, items=[*updated["items"], {"username": "bob", "password": "integration-bob"}])
            assert httpx.get(PROXY, headers=headers, timeout=5).status_code == 401
            for auth in (credentials, ("bob", "integration-bob")):
                assert httpx.get(PROXY, headers=headers, auth=auth, timeout=5).status_code == 200
        finally:
            assert proxy.delete_proxy_host(host_id) is True
    finally:
        assert access.delete_access_list(list_id) is True


def test_expiring_certificates_parse_real_npm_timestamp(client, tmp_path):
    from nginx_proxy_manager_mcp.npm_client import NPMClient
    from nginx_proxy_manager_mcp.tools.diagnose import DiagnoseTools
    from nginx_proxy_manager_mcp.tools.ssl_certs import SSLCertTools

    domain = "cert.example.test"
    key, cert = tmp_path / "fixture.key", tmp_path / "fixture.crt"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN={domain}",
    ], check=True, capture_output=True)
    cert_id = client.post("/nginx/certificates", json={"provider": "other", "nice_name": domain})["id"]
    try:
        # Earlier resource changes reload Nginx and can close pooled connections.
        with NPMClient() as uploader:
            uploader.post(f"/nginx/certificates/{cert_id}/upload", files={
                "certificate": (cert.name, cert.read_bytes()),
                "certificate_key": (key.name, key.read_bytes()),
            })
        expiry = next(row for row in DiagnoseTools(client).list_expiring_certificates() if row["id"] == cert_id)
        assert expiry["days_left"] in {1, 2}
        assert expiry["expires_on"]
    finally:
        assert SSLCertTools(client).delete_certificate(cert_id) is True



@pytest.mark.parametrize(("api_info", "needs_admin"), [
    ({"version": {"major": 2, "minor": 12}}, False),
    ({"setup": False}, True),
    ({"setup": True}, False),
])
def test_prepare_admin_only_when_setup_is_explicitly_incomplete(monkeypatch, api_info, needs_admin):
    import sys
    from unittest.mock import Mock

    module = sys.modules[__name__]
    create = Mock()
    monkeypatch.setenv("NPM_LIVE_DISPOSABLE", "true")
    monkeypatch.setattr(module, "wait_for_api", lambda: api_info)
    monkeypatch.setattr(module, "create_admin", create)
    prepare_admin()
    assert create.call_count == int(needs_admin)

def test_prepare_admin_requires_disposable_opt_in(monkeypatch):
    import sys
    from unittest.mock import Mock

    probe = Mock()
    monkeypatch.delenv("NPM_LIVE_DISPOSABLE", raising=False)
    monkeypatch.setattr(sys.modules[__name__], "wait_for_api", probe)
    with pytest.raises(pytest.skip.Exception, match="NPM_LIVE_DISPOSABLE"):
        prepare_admin()
    probe.assert_not_called()


def test_exposure_report_flags_ineffective_and_missing_lists(client):
    from contextlib import ExitStack

    from nginx_proxy_manager_mcp.tools.access_lists import AccessListTools
    from nginx_proxy_manager_mcp.tools.diagnose import DiagnoseTools
    from nginx_proxy_manager_mcp.tools.proxy_hosts import ProxyHostTools

    access = AccessListTools(client)
    proxy = ProxyHostTools(client)
    with ExitStack() as cleanup:
        access_id = access.create_access_list(
            "Exposure audit",
            clients=[{"directive": "allow", "address": "0.0.0.0/0"}],
            items=[{"username": "alice", "password": "integration-alice"}],
            satisfy_any=True,
        )["id"]
        cleanup.callback(access.delete_access_list, access_id)
        host_ids = {}
        for label, list_id, finding in (
            ("allow-all", access_id, "access_list_ineffective"),
            ("no-list", None, "enabled_without_access_list"),
        ):
            host_id = proxy.create_proxy_host(
                [f"{label}.example.test"], "http", "127.0.0.1", 81, access_list_id=list_id,
            )["id"]
            cleanup.callback(proxy.delete_proxy_host, host_id)
            host_ids[host_id] = finding

        report = DiagnoseTools(client).get_exposure_report()
        rows = {row["id"]: row for row in report["proxy_hosts"]}
        for host_id, finding in host_ids.items():
            assert finding in rows[host_id]["findings"]
