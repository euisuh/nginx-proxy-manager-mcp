"""Calls go through the MCP protocol layer (FastMCP in-memory client) to a real
NPMClient whose HTTP traffic is mocked with respx."""
import asyncio

import httpx
import pytest
import respx
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from pydantic import TypeAdapter

from nginx_proxy_manager_mcp.npm_client import NPMClient
from nginx_proxy_manager_mcp.server import register_all
from nginx_proxy_manager_mcp.tools import register_tools

NPM = "http://npm.test/api"


@pytest.fixture
def npm(monkeypatch):
    monkeypatch.setenv("NPM_URL", "http://npm.test")
    monkeypatch.setenv("NPM_EMAIL", "admin@test.com")
    monkeypatch.setenv("NPM_PASSWORD", "testpass")
    with respx.mock(assert_all_called=False) as mock:
        mock.post(f"{NPM}/tokens").mock(return_value=httpx.Response(200, json={"token": "jwt"}))
        mock.get(f"{NPM}/").mock(return_value=httpx.Response(
            200, json={"status": "OK", "version": {"major": 2, "minor": 16, "revision": 0}},
        ))
        yield mock


def call(tool, args, read_only=False):
    mcp = FastMCP("e2e")
    register_all(mcp, NPMClient(), read_only)

    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(tool, args)

    return asyncio.run(run())


def test_wildcard_dns_certificate_end_to_end(npm):
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[])
    route = npm.post(f"{NPM}/nginx/certificates").mock(
        return_value=httpx.Response(201, json={"id": 9, "provider": "letsencrypt"}),
    )
    result = call("create_letsencrypt_cert", {
        "domain_names": ["*.example.com"],
        "dns_challenge": True,
        "dns_provider": "cloudflare",
        "dns_provider_credentials": "dns_cloudflare_api_token = s3cret",
    })
    assert result.data["id"] == 9
    sent = route.calls.last.request
    assert sent.headers["authorization"] == "Bearer jwt"
    assert b'"letsencrypt_email"' not in sent.content


def test_get_access_list_end_to_end(npm):
    route = npm.get(f"{NPM}/nginx/access-lists/3").mock(return_value=httpx.Response(200, json={
        "id": 3, "name": "lan", "clients": [], "items": [{"username": "a", "password": "", "hint": "x***"}],
    }))
    result = call("get_access_list", {"id": 3})
    assert route.calls.last.request.url.params["expand"] == "items,clients"
    assert "hint" not in result.data["items"][0]


def test_npm_error_reaches_client_with_message(npm):
    npm.get(f"{NPM}/nginx/proxy-hosts/4").mock(return_value=httpx.Response(
        404, json={"error": {"code": 404, "message": "Not Found - 4"}},
    ))
    with pytest.raises(ToolError, match="HTTP 404: Not Found - 4"):
        call("get_proxy_host", {"id": 4})


def test_validation_error_sends_nothing(npm):
    route = npm.post(f"{NPM}/nginx/proxy-hosts")
    with pytest.raises(ToolError, match="forward_port"):
        call("create_proxy_host", {
            "domain_names": ["a.example.com"], "forward_scheme": "http",
            "forward_host": "app", "forward_port": 70000,
        })
    assert not route.called


def test_read_only_mode_hides_mutating_tools(npm):
    with pytest.raises(ToolError):
        call("delete_certificate", {"id": 1}, read_only=True)


@pytest.mark.parametrize(("tool", "args", "method", "path"), [
    ("delete_proxy_host", {"id": True}, "DELETE", "proxy-hosts/1"),
    ("update_proxy_host", {"id": 1, "access_list_id": False}, "GET", "proxy-hosts/1"),
    ("create_stream", {"incoming_port": True, "forwarding_host": "app", "forwarding_port": 80}, "POST", "streams"),
])
def test_boolean_integer_arguments_rejected(npm, tool, args, method, path):
    route = npm.request(method, f"{NPM}/nginx/{path}")
    with pytest.raises(ToolError, match="valid integer"):
        call(tool, args)
    assert not route.called


def test_access_list_merge_keeps_passwords_private(npm):
    import json

    path = f"{NPM}/nginx/access-lists/3"
    stored = {"id": 3, "items": [{"username": "alice", "password": "", "hint": "a***"}], "clients": []}
    npm.get(path, params={"expand": "items,clients"}).respond(200, json=stored)
    npm.get(path).respond(200, json={"id": 3})
    items = [{"username": "alice", "password": ""}, {"username": "bob", "password": "sentinel-password"}]
    update = npm.put(path).respond(200, json={**stored, "items": [*stored["items"], items[1]]})

    preview = call("update_access_list", {"id": 3, "items": items, "dry_run": True}).data
    assert "sentinel-password" not in str(preview)
    assert not update.called
    result = call("update_access_list", {"id": 3, "items": items}).data
    assert json.loads(update.calls.last.request.content)["items"] == items
    assert result["items"] == [{"username": "alice", "password": ""}, {"username": "bob", "password": ""}]


def test_blank_password_requires_existing_username(npm):
    path = f"{NPM}/nginx/access-lists/3"
    npm.get(path).respond(200, json={"id": 3, "items": [], "clients": []})
    update = npm.put(path)
    with pytest.raises(ToolError, match="password must be a non-empty string"):
        call("update_access_list", {"id": 3, "items": [{"username": "new", "password": ""}]})
    assert not update.called


def test_create_access_list_redacts_preview_and_response(npm):
    item = {"username": "alice", "password": "sentinel-password"}
    inputs = {"name": "private", "items": [item]}
    post = npm.post(f"{NPM}/nginx/access-lists").respond(
        201, json={"id": 3, "items": [{**item, "hint": "s****"}]},
    )
    preview = call("create_access_list", {**inputs, "dry_run": True}).data
    assert preview["json"]["items"] == [{"username": "alice", "password": ""}]
    assert not post.called
    result = call("create_access_list", inputs).data
    assert b"sentinel-password" in post.calls.last.request.content
    assert result["items"] == [{"username": "alice", "password": ""}]


def test_certificate_timeout_recovers_matching_record(npm):
    from datetime import datetime, timedelta, timezone

    cert = {
        "id": 9, "provider": "letsencrypt", "domain_names": ["a.example.com"],
    }

    def create_then_timeout(request):
        cert["created_on"] = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        raise httpx.ReadTimeout("slow ACME", request=request)

    post = npm.post(f"{NPM}/nginx/certificates").mock(side_effect=create_then_timeout)
    npm.get(f"{NPM}/nginx/certificates").mock(side_effect=lambda request: httpx.Response(
        200, json=[{**cert, "id": 8}, *([cert] if "created_on" in cert else [])],
    ))
    proxy = npm.post(f"{NPM}/nginx/proxy-hosts")
    result = call("create_proxy_host_with_letsencrypt", {
        "domain_names": ["a.example.com"], "forward_scheme": "http",
        "forward_host": "app", "forward_port": 80,
    }).data
    assert result["failed_step"] == "create_certificate"
    assert result["created_certificate"] == cert
    assert result["certificate_creation_uncertain"] is True
    assert "check list_certificates before retrying" in result["error"]
    assert post.calls.last.request.extensions["timeout"]["read"] == 300
    assert not proxy.called


@pytest.mark.parametrize(("status", "payload"), [(302, None), (200, {}), (200, {"id": True})])
def test_combined_proxy_creation_requires_valid_id(npm, status, payload):
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[])
    npm.post(f"{NPM}/nginx/certificates").respond(201, json={"id": 9})
    npm.post(f"{NPM}/nginx/proxy-hosts").mock(return_value=httpx.Response(status, json=payload))
    result = call("create_proxy_host_with_letsencrypt", {
        "domain_names": ["a.example.com"], "forward_scheme": "http",
        "forward_host": "app", "forward_port": 80,
    }).data
    assert result["ok"] is False
    assert result["failed_step"] == "create_proxy_host"
    assert result["created_certificate"]["id"] == 9


@pytest.mark.parametrize("kind", ["proxy", "redirection"])
def test_advanced_host_settings_on_create_and_update(npm, kind, monkeypatch):
    monkeypatch.setenv("NPM_ALLOW_ADVANCED_CONFIG", "true")
    import json

    path = f"{NPM}/nginx/{kind}-hosts"
    fields = {"advanced_config": "# custom", "http2_support": True, "hsts_enabled": True, "hsts_subdomains": True}
    args = {"domain_names": ["a.example.com"]}
    if kind == "proxy":
        args.update(forward_host="app", forward_port=80, forward_scheme="http")
        fields["locations"] = [{"path": "/api", "forward_scheme": "http", "forward_host": "app", "forward_port": 8080,
                                "advanced_config": "# location config"}]
    else:
        args["forward_domain_name"] = "example.com"
    post = npm.post(path).respond(201, json={"id": 1})
    call(f"create_{kind}_host", {**args, **fields})
    payload = json.loads(post.calls.last.request.content)
    assert all(payload[key] == value for key, value in fields.items())
    npm.get(f"{path}/1").respond(200, json={**args, **fields, "id": 1})
    put = npm.put(f"{path}/1").respond(200, json={"id": 1})
    changes = {"advanced_config": "", "http2_support": False}
    if kind == "proxy":
        changes["locations"] = []
    call(f"update_{kind}_host", {"id": 1, **changes})
    payload = json.loads(put.calls.last.request.content)
    assert all(payload[key] == value for key, value in {**fields, **changes}.items())


def test_location_rejects_boolean_port(npm):
    route = npm.post(f"{NPM}/nginx/proxy-hosts")
    with pytest.raises(ToolError, match="location forward_port"):
        call("create_proxy_host", {
            "domain_names": ["a.example.com"], "forward_scheme": "http", "forward_host": "app", "forward_port": 80,
            "locations": [{"path": "/api", "forward_scheme": "http", "forward_host": "app", "forward_port": True}],
        })
    assert not route.called


@pytest.mark.parametrize("path", ["/api/%20v1", "/", "= /api", "/api ", "/api\n", "/api#fragment", "/api%xx"])
def test_custom_locations_require_literal_paths(npm, path):
    route = npm.post(f"{NPM}/nginx/proxy-hosts").respond(201, json={"id": 1})
    args = {
        "domain_names": ["app.example.com"], "forward_scheme": "http", "forward_host": "app", "forward_port": 80,
        "locations": [{"path": path, "forward_scheme": "http", "forward_host": "app", "forward_port": 80}],
    }
    if path in {"/api/%20v1", "/"}:
        call("create_proxy_host", args)
        assert route.called
    else:
        with pytest.raises(ToolError, match="literal URL path"):
            call("create_proxy_host", args)
        assert not route.called


def test_audit_resources_available_in_read_only_mode(npm):
    import json

    npm.get(f"{NPM}/nginx/streams").respond(200, json=[])

    npm.get(f"{NPM}/nginx/proxy-hosts").respond(200, json=[{"id": 1, "advanced_config": "private"}])
    npm.get(f"{NPM}/nginx/redirection-hosts").respond(200, json=[])
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[
        {"id": 2, "domain_names": ["test.example.com"], "expires_on": "2020-01-01 00:00:00"},
    ])
    mcp = FastMCP("read-only")
    register_all(mcp, NPMClient(), read_only=True)

    async def run():
        async with Client(mcp) as client:
            hosts = await client.read_resource("npm://hosts")
            certs = await client.read_resource("npm://certs/expiring")
            assert json.loads(hosts[0].text) == {"proxy_hosts": [{"id": 1}], "redirection_hosts": []}
            assert json.loads(certs[0].text)[0]["id"] == 2

    asyncio.run(run())



@pytest.mark.parametrize(("tool", "args"), [
    ("create_proxy_host", {"domain_names": ["app.example.com"], "forward_scheme": "http",
                           "forward_host": "app", "forward_port": 80, "advanced_config": "# custom"}),
    ("update_proxy_host", {"id": 1, "locations": [{"path": "/api", "forward_scheme": "http",
                            "forward_host": "app", "forward_port": 80, "advanced_config": "# custom"}]}),
    ("update_redirection_host", {"id": 1, "advanced_config": "# custom"}),
])
def test_advanced_config_requires_operator_opt_in(npm, monkeypatch, tool, args):
    monkeypatch.delenv("NPM_ALLOW_ADVANCED_CONFIG", raising=False)
    with pytest.raises(ToolError, match="NPM_ALLOW_ADVANCED_CONFIG"):
        call(tool, args)


@pytest.mark.parametrize(("tool", "args"), [
    ("list_certificates", {}),
    ("get_certificate", {"id": 1}),
    ("find_host_by_domain", {"domain": "app.example.com"}),
])
def test_certificate_tools_omit_private_material(npm, tool, args):
    cert = {"id": 1, "domain_names": ["app.example.com"], "meta": {
        "certificate_key": "private-key-sentinel", "dns_provider_credentials": "dns-sentinel",
        "keep": True,
    }}
    if tool == "get_certificate":
        npm.get(f"{NPM}/nginx/certificates/1").respond(200, json=cert)
    else:
        npm.get(f"{NPM}/nginx/certificates").respond(200, json=[cert])
    if tool == "find_host_by_domain":
        npm.get(f"{NPM}/nginx/proxy-hosts").respond(200, json=[])
        npm.get(f"{NPM}/nginx/redirection-hosts").respond(200, json=[])
    result = call(tool, args).data
    if tool == "find_host_by_domain":
        result = result["certificates"]
    if tool != "get_certificate":
        result = result[0]
    assert result["meta"] == {"keep": True}

@pytest.mark.parametrize(("tool", "args"), [
    ("create_letsencrypt_cert", {"domain_names": ["test.example"], "dns_provider_credentials": {"value": "dns-sentinel"}}),
    ("create_access_list", {"name": "test", "items": {"password": "password-sentinel"}}),
])
def test_validation_errors_hide_inputs_from_client_and_logs(npm, caplog, capsys, tool, args):
    with pytest.raises(ToolError, match="Invalid tool arguments") as exc:
        call(tool, args)
    logs = caplog.text + capsys.readouterr().err
    assert "Error calling tool" in logs
    for output in (str(exc.value), logs):
        assert "sentinel" not in output
        assert "input_value" not in output


@pytest.mark.parametrize("kind", ["proxy", "redirection"])
def test_advanced_config_is_private_in_outputs_but_preserved_in_updates(npm, kind):
    import json

    root = f"{NPM}/nginx/{kind}-hosts"
    secret = "# authorization sentinel"
    stored = {"id": 1, "advanced_config": secret}
    if kind == "proxy":
        stored["locations"] = [{"path": "/api", "advanced_config": secret}]
    npm.get(root).respond(200, json=[stored])
    npm.get(f"{root}/1").respond(200, json=stored)
    update = npm.put(f"{root}/1").respond(200, json=stored)

    assert secret not in str(call(f"list_{kind}_hosts", {}, read_only=True).data)
    assert secret not in str(call(f"get_{kind}_host", {"id": 1}, read_only=True).data)
    assert secret not in str(call(f"update_{kind}_host", {"id": 1, "dry_run": True}).data)
    assert not update.called
    assert secret not in str(call(f"update_{kind}_host", {"id": 1}).data)
    assert json.loads(update.calls.last.request.content) == {k: v for k, v in stored.items() if k != "id"}


def test_proxy_location_round_trip_preserves_stored_directives(npm, monkeypatch):
    import json

    monkeypatch.delenv("NPM_ALLOW_ADVANCED_CONFIG", raising=False)
    url = f"{NPM}/nginx/proxy-hosts/1"
    location = {"path": "/api", "forward_scheme": "http", "forward_host": "app", "forward_port": 80}
    stored = {"id": 1, "locations": [{**location, "advanced_config": "# existing"}]}
    npm.get(url).respond(200, json=stored)
    update = npm.put(url).respond(200, json=stored)

    visible = call("get_proxy_host", {"id": 1}).data["locations"]
    assert visible == [location]
    new = {**location, "path": "/new"}
    call("update_proxy_host", {"id": 1, "locations": [*visible, new]})
    assert json.loads(update.calls.last.request.content)["locations"] == [*stored["locations"], new]

    call("update_proxy_host", {"id": 1, "locations": [{**location, "advanced_config": ""}]})
    assert json.loads(update.calls.last.request.content)["locations"] == [{**location, "advanced_config": ""}]


@pytest.mark.parametrize("change", [
    {"forward_domain_name": "new.example.com"}, {"forward_scheme": "http"}, {"forward_http_code": 303},
])
def test_redirect_update_requires_approval_to_preserve_hidden_config(npm, change):
    import json

    url = f"{NPM}/nginx/redirection-hosts/1"
    stored = {"id": 1, "forward_domain_name": "old.example.com", "forward_scheme": "https",
              "forward_http_code": 302, "advanced_config": "return 302 https://old.example.com;"}
    npm.get(url).respond(200, json=stored)
    update = npm.put(url).respond(200, json=stored)
    args = {"id": 1, **change}
    for dry_run in (True, False):
        with pytest.raises(ToolError, match="explicit approval"):
            call("update_redirection_host", {**args, "dry_run": dry_run})
    assert not update.called
    output = call("update_redirection_host", {**args, "preserve_advanced_config": True}).data
    payload = json.loads(update.calls.last.request.content)
    assert payload == {k: v for k, v in (stored | change).items() if k != "id"}
    assert "advanced_config" not in output


def test_tls_deployment_resource_with_real_npm_client(npm, monkeypatch):
    monkeypatch.setenv("NPM_TLS_PROBE_HOST", "listener.test")
    route = npm.get(f"{NPM}/nginx/certificates/10").respond(200, json={"domain_names": ["other.test"]})
    mcp = FastMCP("resource")
    register_all(mcp, NPMClient(), read_only=True)

    async def run():
        async with Client(mcp) as client:
            result = await client.read_resource("npm://certs/deployment/10/app.test")
            assert "domain_not_covered" in result[0].text

    asyncio.run(run())
    assert route.called


def test_exposure_report_groups_routes_and_flags_access_list_findings(npm):
    npm.get(f"{NPM}/nginx/access-lists", params={"expand": "items,clients"}).respond(200, json=[
        {"name": "Malformed"},
        {"id": 3, "name": "LAN", "items": [{"password": "secret"}]},
        {"id": 4, "name": "Empty", "items": [], "clients": []},
        {"id": 5, "name": "Open", "satisfy_any": True, "items": [{"password": "secret"}],
         "clients": [{"directive": "allow", "address": "all"}]},
        {"id": 6, "name": "Restricted", "clients": [{"directive": "deny", "address": "all"}]},
        {"id": 8, "name": "Allow only", "clients": [{"directive": "allow", "address": "10.0.0.0/8"}]},
    ])
    npm.get(f"{NPM}/nginx/proxy-hosts").respond(200, json=[
        {"id": 1, "enabled": True, "domain_names": ["app.test"], "access_list_id": 3,
         "locations": [{"path": "/api", "forward_host": "worker", "advanced_config": "private"}]},
        {"id": 2, "enabled": True, "access_list_id": 7},
        {"id": 3, "enabled": False, "access_list_id": 0},
        {"id": 4, "enabled": True, "access_list_id": 4},
        {"id": 5, "enabled": True, "access_list_id": 5},
        {"id": 6, "enabled": True, "access_list_id": 6},
        {"id": 7, "enabled": True, "access_list_id": 0},
        {"id": 8, "enabled": True, "access_list_id": 8},
    ])
    npm.get(f"{NPM}/nginx/redirection-hosts").respond(200, json=[
        {"id": 4, "enabled": True, "forward_domain_name": "target.test"},
    ])
    npm.get(f"{NPM}/nginx/streams").respond(200, json=[
        {"id": 5, "enabled": True, "incoming_port": 9022, "forwarding_port": 22, "tcp_forwarding": True},
    ])
    import json

    mcp = FastMCP("exposure-test")
    register_all(mcp, NPMClient(), read_only=True)

    async def read_report():
        async with Client(mcp) as client:
            blocks = await client.read_resource("npm://exposure")
            report = json.loads(blocks[0].text)
            assert (await client.call_tool("get_exposure_report", {})).data == report
            return report

    report = asyncio.run(read_report())
    protected, missing, disabled, empty, allow_all, restricted, unattached, allow_only = report["proxy_hosts"]
    assert protected["access_list_name"] == "LAN"
    assert protected["locations"] == [{"path": "/api", "forward_host": "worker"}]
    assert missing["findings"] == ["access_list_missing"]
    assert disabled["findings"] == protected["findings"] == restricted["findings"] == []
    assert empty["findings"] == allow_all["findings"] == ["access_list_ineffective"]
    assert allow_only["findings"] == []
    assert unattached["findings"] == ["enabled_without_access_list"]
    assert report["redirection_hosts"][0]["findings"] == []
    assert report["redirection_hosts"][0]["forward_domain_name"] == "target.test"
    stream = report["streams"][0]
    assert stream["incoming_port"] == 9022 and stream["forwarding_port"] == 22
    assert stream["findings"] == ["listener_without_access_control"]
    assert "password" not in str(report)


def test_combined_wildcard_dns_options_and_preview(npm):
    import json

    args = {
        "domain_names": ["*.example.com"], "forward_scheme": "http",
        "forward_host": "app", "forward_port": 80, "dns_challenge": True,
        "dns_provider": "cloudflare", "dns_provider_credentials": "dns-sentinel",
        "propagation_seconds": 30, "http2_support": True, "hsts_enabled": True,
        "hsts_subdomains": True,
    }
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[])
    cert = npm.post(f"{NPM}/nginx/certificates").respond(201, json={"id": 3})
    proxy = npm.post(f"{NPM}/nginx/proxy-hosts").respond(201, json={"id": 4})
    npm.get(f"{NPM}/nginx/proxy-hosts/4").respond(200, json={"id": 4, "certificate_id": 3, "ssl_forced": True, "meta": {"nginx_online": True}})
    preview = call("create_proxy_host_with_letsencrypt", {**args, "dry_run": True}).data
    assert "dns-sentinel" not in str(preview)
    assert not cert.called and not proxy.called
    assert call("create_proxy_host_with_letsencrypt", args).data["ok"]
    cert_request = json.loads(cert.calls.last.request.content)["meta"]
    assert cert_request["dns_provider_credentials"] == "dns-sentinel"
    assert cert_request["propagation_seconds"] == 30
    proxy_request = json.loads(proxy.calls.last.request.content)
    assert all(proxy_request[key] for key in ("http2_support", "hsts_enabled", "hsts_subdomains"))


@pytest.mark.parametrize("combined", [False, True])
def test_certificate_preview_when_version_probe_is_unavailable(npm, combined):
    npm.get(f"{NPM}/").mock(side_effect=httpx.ConnectError("offline"))
    cert = npm.post(f"{NPM}/nginx/certificates")
    args = {"dry_run": True, "domain_names": ["app.test"]}
    if combined:
        args.update(forward_host="app", forward_port=80, forward_scheme="http")
    tool = "create_proxy_host_with_letsencrypt" if combined else "create_letsencrypt_cert"
    result = call(tool, args).data
    preview = result["steps"][0] if combined else result
    assert "version unknown" in preview["note"]
    assert preview["json"]["meta"] == {"dns_challenge": False}
    assert not cert.called


@pytest.mark.parametrize("location", [False, True])
def test_proxy_update_requires_approval_to_transfer_hidden_config(npm, location):
    import json

    url = f"{NPM}/nginx/proxy-hosts/1"
    upstream = {"forward_scheme": "http", "forward_host": "old", "forward_port": 80}
    old = {**upstream, "advanced_config": "# hidden"}
    new = {**upstream, "forward_host": "new"}
    stored = {"id": 1, "locations": [{"path": "/api", **old}]} if location else {"id": 1, **old}
    changes = {"locations": [{"path": "/api", **new}]} if location else new
    npm.get(url).respond(200, json=stored)
    update = npm.put(url).respond(200, json={"id": 1})

    for dry_run in (False, True):
        with pytest.raises(ToolError, match="explicit approval"):
            call("update_proxy_host", {"id": 1, **changes, "dry_run": dry_run})
    assert not update.called

    call("update_proxy_host", {"id": 1, **changes, "preserve_advanced_config": True})
    sent = json.loads(update.calls.last.request.content)
    target = sent["locations"][0] if location else sent
    assert target["advanced_config"] == "# hidden"
    assert target["forward_host"] == "new"


def test_combined_proxy_reports_saved_but_offline_host(npm):
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[])
    npm.post(f"{NPM}/nginx/certificates").respond(201, json={"id": 9})
    npm.post(f"{NPM}/nginx/proxy-hosts").respond(201, json={"id": 4})
    npm.get(f"{NPM}/nginx/proxy-hosts/4").respond(200, json={
        "id": 4, "meta": {"nginx_online": False, "nginx_err": "hidden config"},
    })
    result = call("create_proxy_host_with_letsencrypt", {
        "domain_names": ["a.example.com"], "forward_scheme": "http",
        "forward_host": "app", "forward_port": 80,
    }).data
    assert result["ok"] is False
    assert result["failed_step"] == "create_proxy_host"
    assert result["created_certificate"]["id"] == 9
    assert result["created_proxy_host"] == {"id": 4, "meta": {"nginx_online": False}}


def test_certificate_job_survives_disconnect_and_prevents_duplicate_order(npm):
    from threading import Event

    started, release = Event(), Event()
    cert = {
        "id": 9, "provider": "letsencrypt", "domain_names": ["A.example.com", "b.example.com."],
        "expires_on": "2099-01-01T00:00:00Z",
    }
    certificates = []

    def issue(request):
        started.set()
        assert release.wait(5)
        certificates.append(cert)
        return httpx.Response(201, json=cert)

    npm.get(f"{NPM}/nginx/certificates").mock(side_effect=lambda _: httpx.Response(200, json=certificates))
    order = npm.post(f"{NPM}/nginx/certificates").mock(side_effect=issue)
    npm.post(f"{NPM}/nginx/proxy-hosts").respond(201, json={"id": 4})
    npm.get(f"{NPM}/nginx/proxy-hosts/4").respond(200, json={"id": 4, "certificate_id": 9, "ssl_forced": True, "meta": {"nginx_online": True}})
    mcp = FastMCP("jobs")
    register_all(mcp, NPMClient(), read_only=False)
    args = {"domain_names": ["a.example.com", "b.example.com"]}
    combined = "create_proxy_host_with_letsencrypt"

    async def run():
        async with Client(mcp) as first:
            job = (await first.call_tool(combined, {
                **args, "forward_host": "app", "forward_port": 80, "forward_scheme": "http",
                "background": True,
            })).data
        assert await asyncio.to_thread(started.wait, 3)
        async with Client(mcp) as second:
            status_args = {"job_id": job["job_id"]}
            running = (await second.call_tool("get_certificate_job", status_args)).data
            assert running == {"status": "running", "step": "create_certificate", "completed_steps": []}
            duplicate = (await second.call_tool("create_letsencrypt_cert", {
                "domain_names": ["B.EXAMPLE.COM", "a.example.com."],
            })).data
            assert duplicate == {"ok": False, "error": "issuance already in progress"}
            release.set()

            async def poll():
                while True:
                    status = (await second.call_tool("get_certificate_job", status_args)).data
                    if status["status"] != "running":
                        return status
                    await asyncio.sleep(0.01)

            final = await asyncio.wait_for(poll(), 3)
            assert final["status"] == "succeeded"
            assert final["completed_steps"] == ["create_certificate", "create_proxy_host"]
            assert final["result"]["proxy_host"]["id"] == 4
            reused = (await second.call_tool("create_letsencrypt_cert", args)).data
            assert reused == {**cert, "reused": True}
            assert order.call_count == 1

    try:
        asyncio.run(run())
    finally:
        release.set()


def test_synchronous_certificate_progress_notification(npm, monkeypatch):
    from concurrent.futures import wait
    from threading import Event

    heartbeat = Event()
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[])

    def issue(request):
        assert heartbeat.wait(3)
        return httpx.Response(201, json={"id": 9})

    npm.post(f"{NPM}/nginx/certificates").mock(side_effect=issue)
    monkeypatch.setattr("nginx_proxy_manager_mcp.tools.ssl_certs.wait", lambda futures, timeout: wait(futures, 0.05))
    mcp = FastMCP("progress")
    register_all(mcp, NPMClient(), read_only=False)

    async def progress(progress, total, message):
        assert progress >= 1
        assert message == "Waiting for NPM certificate workflow"
        heartbeat.set()

    async def run():
        async with Client(mcp) as client:
            result = await client.call_tool(
                "create_letsencrypt_cert", {"domain_names": ["a.example.com"]}, progress_handler=progress,
            )
            assert result.data == {"id": 9}

    asyncio.run(run())


@pytest.mark.parametrize(("code", "status"), [
    (200, "success_without_credentials"), (401, "access_denied"), (403, "access_denied"), (301, "redirect"),
])
def test_exposure_probe_targets_operator_listener(npm, monkeypatch, code, status):
    monkeypatch.setenv("NPM_EXPOSURE_PROBE_URL", "http://listener.test:8080")
    npm.get(f"{NPM}/nginx/access-lists").respond(200, json=[])
    npm.get(f"{NPM}/nginx/proxy-hosts").respond(200, json=[
        {"id": 1, "enabled": 1, "domain_names": ["app.test"]},
        {"id": 2, "enabled": 0, "domain_names": ["disabled.test"]},
    ])
    npm.get(f"{NPM}/nginx/redirection-hosts").respond(200, json=[])
    npm.get(f"{NPM}/nginx/streams").respond(200, json=[])
    probe = npm.get("http://listener.test:8080/").respond(
        code, headers={"location": "http://elsewhere.test/"}, text="private response body",
    )

    for domain in ("disabled.test", "other.test"):
        with pytest.raises(ToolError, match="enabled proxy hostname"):
            call("get_exposure_report", {"probe_domain": domain}, read_only=True)
    assert not probe.called
    report = call("get_exposure_report", {"probe_domain": "APP.test."}, read_only=True).data
    assert report["proxy_hosts"][0]["http_probe"] == {"domain": "app.test", "status": status, "status_code": code}
    assert "private response body" not in str(report)
    assert "http_probe" not in report["proxy_hosts"][1]
    assert probe.call_count == 1
    headers = probe.calls.last.request.headers
    assert headers["host"] == "app.test"
    assert "authorization" not in headers
    assert "cookie" not in headers


@pytest.mark.parametrize(("saved_tls", "error"), [
    ({"certificate_id": 0, "ssl_forced": True}, "HTTPS enforcement"),
    ({"certificate_id": 9, "ssl_forced": False}, "HTTPS enforcement"),
    (None, "could not be verified"),
])
def test_failed_deployment_identifies_reused_certificate(npm, saved_tls, error):
    cert = {"id": 9, "provider": "letsencrypt", "domain_names": ["app.test"], "expires_on": "2099-01-01T00:00:00Z"}
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[cert])
    write = npm.post(f"{NPM}/nginx/certificates")
    npm.post(f"{NPM}/nginx/proxy-hosts").respond(201, json={"id": 4, "meta": {"nginx_err": "hidden config"}})
    get = npm.get(f"{NPM}/nginx/proxy-hosts/4")
    if saved_tls is None:
        get.respond(503)
    else:
        get.respond(200, json={"id": 4, "meta": {"nginx_online": True}, **saved_tls})
    result = call("create_proxy_host_with_letsencrypt", {
        "domain_names": ["app.test"], "forward_scheme": "http", "forward_host": "app", "forward_port": 80,
    }).data
    assert result["ok"] is False
    assert error in result["error"]
    assert result["reused_certificate"] == {**cert, "reused": True}
    assert "created_certificate" not in result
    assert result["created_proxy_host"]["id"] == 4
    assert "nginx_err" not in str(result["created_proxy_host"])
    assert not write.called


@pytest.mark.parametrize("force_new", [False, True])
def test_proxy_timeout_reports_certificate_ownership(npm, force_new):
    cert = {"id": 9, "provider": "letsencrypt", "domain_names": ["app.test"], "expires_on": "2099-01-01T00:00:00Z"}
    npm.get(f"{NPM}/nginx/certificates").respond(200, json=[cert])
    issue = npm.post(f"{NPM}/nginx/certificates").respond(201, json={"id": 10})
    npm.post(f"{NPM}/nginx/proxy-hosts").mock(side_effect=httpx.ReadTimeout("host may have been saved"))
    result = call("create_proxy_host_with_letsencrypt", {
        "domain_names": ["app.test"], "forward_scheme": "http", "forward_host": "app", "forward_port": 80,
        "force_new": force_new,
    }).data
    assert result["ok"] is False
    assert result["proxy_creation_uncertain"] is True
    if force_new:
        assert issue.called
        assert result["created_certificate"] == {"id": 10}
    else:
        assert not issue.called
        assert "created_certificate" not in result
        assert result["reused_certificate"] == {**cert, "reused": True}


def test_offline_host_after_write_is_reported_as_failure(npm):
    stored = {"id": 1, "domain_names": ["a.example"], "meta": {"nginx_online": False, "nginx_err": "dup location"}}
    npm.get(f"{NPM}/nginx/proxy-hosts/1").respond(200, json=stored)
    npm.put(f"{NPM}/nginx/proxy-hosts/1").respond(200, json=stored)
    data = call("update_proxy_host", {"id": 1}).data
    assert data["ok"] is False and "offline" in data["error"]
    assert data["host"]["id"] == 1 and "dup location" not in str(data)
    assert call("get_proxy_host", {"id": 1}, read_only=True).data.get("ok") is None


def test_dry_run_preview_marks_hidden_advanced_config(npm, monkeypatch):
    monkeypatch.setenv("NPM_ALLOW_ADVANCED_CONFIG", "true")
    data = call("create_proxy_host", {
        "domain_names": ["a.example"], "forward_scheme": "http", "forward_host": "svc",
        "forward_port": 80, "advanced_config": "# secret-sentinel", "dry_run": True,
    }).data
    assert data["json"]["advanced_config"] == "<hidden: 17 bytes>"
    assert "secret-sentinel" not in str(data)


def test_disabled_tools_patterns_are_not_registered(npm, monkeypatch):
    monkeypatch.setenv("NPM_DISABLED_TOOLS", "delete_*, renew_certificate")
    mcp = FastMCP("e2e")
    register_all(mcp, NPMClient(), False)
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert "create_proxy_host" in names
    assert not {n for n in names if n.startswith("delete_")} and "renew_certificate" not in names


def test_tool_body_validation_errors_hide_upstream_values():
    def get_thing() -> dict:
        """Body that fails pydantic validation on upstream data."""
        return TypeAdapter(int).validate_python("upstream-sentinel")

    mcp = FastMCP("t")
    register_tools(mcp, [get_thing], read_only=False)

    async def run():
        async with Client(mcp) as client:
            await client.call_tool("get_thing", {})

    with pytest.raises(ToolError, match="Invalid tool arguments") as exc:
        asyncio.run(run())
    assert "upstream-sentinel" not in str(exc.value)
