from unittest.mock import MagicMock
import pytest
from nginx_proxy_manager_mcp.tools.ssl_certs import SSLCertTools


@pytest.fixture
def client():
    c = MagicMock()
    c.npm_version.return_value = (2, 16)
    return c


@pytest.fixture
def tools(client):
    return SSLCertTools(client)


def test_list_certificates(tools, client):
    client.get.return_value = [{"id": 1, "domain_names": ["example.com"], "expires_on": "2026-12-01"}]
    result = tools.list_certificates()
    assert len(result) == 1
    client.get.assert_called_once_with("/nginx/certificates")


def test_create_letsencrypt_cert_legacy_npm_sends_email(tools, client):
    client.npm_version.return_value = (2, 12)
    client.post.return_value = {"id": 5, "provider": "letsencrypt"}
    result = tools.create_letsencrypt_cert(
        domain_names=["example.com", "www.example.com"],
        email="admin@example.com",
    )
    assert result["provider"] == "letsencrypt"
    payload = client.post.call_args[1]["json"]
    assert payload["provider"] == "letsencrypt"
    assert payload["domain_names"] == ["example.com", "www.example.com"]
    assert payload["meta"]["letsencrypt_email"] == "admin@example.com"
    assert payload["meta"]["letsencrypt_agree"] is True


def test_create_letsencrypt_cert_dry_run_does_not_post(tools, client):
    client.npm_version.return_value = (2, 12)
    result = tools.create_letsencrypt_cert(
        domain_names=["example.com", "www.example.com"],
        email="admin@example.com",
        dry_run=True,
    )
    assert result["dry_run"] is True
    assert result["method"] == "POST"
    assert result["path"] == "/nginx/certificates"
    assert result["json"]["domain_names"] == ["example.com", "www.example.com"]
    assert result["json"]["meta"]["letsencrypt_email"] == "admin@example.com"
    client.post.assert_not_called()


def test_create_letsencrypt_cert_npm_2_13_omits_removed_meta_fields(tools, client):
    # NPM >= 2.13 rejects letsencrypt_email/letsencrypt_agree (additionalProperties: false).
    client.post.return_value = {"id": 6}
    tools.create_letsencrypt_cert(domain_names=["example.com"], email="admin@example.com")
    payload = client.post.call_args[1]["json"]
    assert payload == {
        "provider": "letsencrypt",
        "domain_names": ["example.com"],
        "meta": {"dns_challenge": False},
    }


def test_create_letsencrypt_cert_email_optional_on_npm_2_13(tools, client):
    client.post.return_value = {"id": 6}
    tools.create_letsencrypt_cert(domain_names=["example.com"])
    assert "letsencrypt_email" not in client.post.call_args[1]["json"]["meta"]


def test_create_letsencrypt_cert_legacy_npm_requires_email(tools, client):
    client.npm_version.return_value = (2, 12)
    with pytest.raises(ValueError, match="email is required"):
        tools.create_letsencrypt_cert(domain_names=["example.com"])
    client.post.assert_not_called()


def test_create_letsencrypt_cert_rejects_bad_email(tools, client):
    with pytest.raises(ValueError, match="email"):
        tools.create_letsencrypt_cert(domain_names=["example.com"], email="not-an-email")
    client.post.assert_not_called()


def test_renew_certificate(tools, client):
    client.post.return_value = {"id": 5}
    tools.renew_certificate(5)
    client.post.assert_called_once_with("/nginx/certificates/5/renew")


def test_renew_certificate_dry_run_does_not_post(tools, client):
    result = tools.renew_certificate(5, dry_run=True)
    assert result == {"dry_run": True, "method": "POST", "path": "/nginx/certificates/5/renew"}
    client.post.assert_not_called()


@pytest.mark.parametrize(
    "kwargs, expected_ids",
    [
        ({}, [1, 2]),
        ({"compact": True}, [1, 2]),
        ({"domain": "EXAMPLE"}, [1]),
        ({"domain": "absent"}, []),
        ({"compact": True, "domain": "example"}, [1]),
    ],
)
def test_list_certificates_filters(tools, client, kwargs, expected_ids):
    keys = ["id", "provider", "domain_names", "expires_on"]
    first = {key: f"value-{key}" for key in reversed(keys)}
    first.update(
        id=1, enabled=1, domain_names=["other.org", "App.Example.com"], extra={"nested": True}
    )
    second = {"id": 2, "enabled": 0, "domain_names": ["b.org"], "extra": 9}
    items = [first, second]
    client.get.return_value = items
    original = [dict(item) for item in items]

    result = tools.list_certificates(**kwargs)

    assert [item["id"] for item in result] == expected_ids
    if kwargs.get("compact"):
        expected = [
            {key: item[key] for key in keys if key in item}
            for item in items
            if item["id"] in expected_ids
        ]
        assert result == expected
        for item in result:
            assert list(item) == [key for key in keys if key in item]
    else:
        assert result == [item for item in items if item["id"] in expected_ids]
    if not kwargs:
        assert result is items
    assert items == original
    client.get.assert_called_once_with("/nginx/certificates")


def test_get_certificate(tools, client):
    client.get.return_value = {"id": 5, "provider": "letsencrypt"}
    assert tools.get_certificate(5)["id"] == 5
    client.get.assert_called_once_with("/nginx/certificates/5")


def test_delete_certificate(tools, client):
    client.delete.return_value = True
    assert tools.delete_certificate(5) is True
    client.delete.assert_called_once_with("/nginx/certificates/5")


def test_delete_certificate_dry_run_does_not_delete(tools, client):
    result = tools.delete_certificate(5, dry_run=True)
    assert result == {"dry_run": True, "method": "DELETE", "path": "/nginx/certificates/5"}
    client.delete.assert_not_called()


def test_get_and_delete_certificate_reject_bad_id(tools, client):
    with pytest.raises(ValueError):
        tools.get_certificate(0)
    with pytest.raises(ValueError):
        tools.delete_certificate(-3)
    client.get.assert_not_called()
    client.delete.assert_not_called()


DNS_ARGS = {
    "dns_challenge": True,
    "dns_provider": "cloudflare",
    "dns_provider_credentials": "dns_cloudflare_api_token = s3cret",
}


def test_create_letsencrypt_cert_dns_challenge_wildcard(tools, client):
    client.post.return_value = {"id": 7}
    tools.create_letsencrypt_cert(
        domain_names=["*.example.com", "example.com"], propagation_seconds=60, **DNS_ARGS,
    )
    assert client.post.call_args[1]["json"]["meta"] == {
        "dns_challenge": True,
        "dns_provider": "cloudflare",
        "dns_provider_credentials": "dns_cloudflare_api_token = s3cret",
        "propagation_seconds": 60,
    }


def test_create_letsencrypt_cert_dns_dry_run_redacts_credentials(tools, client):
    result = tools.create_letsencrypt_cert(domain_names=["*.example.com"], dry_run=True, **DNS_ARGS)
    assert result["json"]["meta"]["dns_provider_credentials"] == "<redacted>"
    assert "s3cret" not in str(result)
    client.post.assert_not_called()


def test_create_letsencrypt_cert_dns_challenge_requires_provider_and_credentials(tools, client):
    with pytest.raises(ValueError, match="dns_provider"):
        tools.create_letsencrypt_cert(domain_names=["example.com"], dns_challenge=True)
    with pytest.raises(ValueError, match="dns_provider"):
        tools.create_letsencrypt_cert(
            domain_names=["example.com"], dns_challenge=True, dns_provider="cloudflare",
        )
    client.post.assert_not_called()


def test_create_letsencrypt_cert_dns_fields_need_dns_challenge(tools, client):
    with pytest.raises(ValueError, match="dns_challenge=True"):
        tools.create_letsencrypt_cert(domain_names=["example.com"], dns_provider="cloudflare")
    client.post.assert_not_called()


def test_create_letsencrypt_cert_rejects_negative_propagation(tools, client):
    with pytest.raises(ValueError, match="propagation_seconds"):
        tools.create_letsencrypt_cert(
            domain_names=["example.com"], propagation_seconds=-1, **DNS_ARGS,
        )


def test_create_letsencrypt_cert_wildcard_over_http_is_rejected(tools, client):
    with pytest.raises(ValueError, match="wildcard"):
        tools.create_letsencrypt_cert(domain_names=["*.example.com"])
    client.post.assert_not_called()


def test_create_does_not_reuse_expired_or_custom_certificate(tools, client):
    client.get.return_value = [
        {"id": 1, "domain_names": ["example.com"], "provider": "letsencrypt", "expires_on": "2000-01-01"},
        {"id": 2, "domain_names": ["example.com"], "provider": "other", "expires_on": "2099-01-01"},
    ]
    client.post.return_value = {"id": 3}
    assert tools.create_letsencrypt_cert(["example.com"]) == {"id": 3}
    client.post.assert_called_once()


@pytest.mark.parametrize(("cert_id", "days_left", "force_new", "minimum_days"), [
    (0, 90, False, 30), (True, 90, False, 30), (5, 1, False, 30),
    (5, 90, True, 30), (5, 45, False, 60),
])
def test_issuance_skips_ineligible_certificate(tools, client, monkeypatch, cert_id, days_left, force_new, minimum_days):
    from datetime import datetime, timedelta, timezone

    monkeypatch.setenv("NPM_CERT_REUSE_MIN_DAYS", str(minimum_days))
    client.npm_version.return_value = (2, 16)
    client.get.return_value = [{
        "id": cert_id, "provider": "letsencrypt", "domain_names": ["app.test"],
        "expires_on": (datetime.now(timezone.utc) + timedelta(days=days_left)).isoformat(),
    }]
    client.post.return_value = {"id": 7}
    assert tools.create_letsencrypt_cert(["app.test"], force_new=force_new) == {"id": 7}
    client.post.assert_called_once()


def test_background_job_reports_certificate_after_unexpected_deployment_failure(tools, client):
    client.get.return_value = []
    client.post.return_value = {"id": 7}
    client._redact.side_effect = lambda text: text

    def finish(cert):
        raise KeyError("private exception detail")

    job_id = tools._run_issuance({"domain_names": ["app.test"]}, True, None, finish)["job_id"]
    future, _ = tools._jobs[job_id]
    future.result(timeout=5)
    job = tools.get_certificate_job(job_id)
    assert job == {
        "status": "failed", "step": "create_proxy_host", "completed_steps": ["create_certificate"],
        "result": {"ok": False, "failed_step": "create_proxy_host", "error": "'private exception detail'", "created_certificate": {"id": 7}},
    }


def test_delete_certificate_blocked_when_in_use(tools, client):
    data = {
        "/nginx/proxy-hosts": [{"id": 1, "certificate_id": 5}, {"id": 2, "certificate_id": 9}],
        "/nginx/redirection-hosts": [{"id": 3, "certificate_id": 5}],
        "/nginx/streams": [],
    }
    client.get.side_effect = lambda path, **kw: data[path]
    result = tools.delete_certificate(5)
    assert result["ok"] is False
    assert result["used_by"] == [{"type": "proxy_host", "id": 1}, {"type": "redirection_host", "id": 3}]
    client.delete.assert_not_called()
    assert tools.delete_certificate(5, dry_run=True)["ok"] is False


def test_delete_certificate_force_overrides_guard(tools, client):
    client.get.side_effect = lambda path, **kw: [{"id": 1, "certificate_id": 5}]
    client.delete.return_value = True
    assert tools.delete_certificate(5, force=True) is True
    client.delete.assert_called_once_with("/nginx/certificates/5")


def test_renew_certificate_blocks_concurrent_same_id(tools, client):
    import threading
    started, release = threading.Event(), threading.Event()

    def slow(*_a, **_k):
        started.set()
        release.wait(5)
        return {"id": 5}

    client.post.side_effect = slow
    first = tools.renew_certificate(5, background=True)
    assert started.wait(5)
    try:
        assert tools.renew_certificate(5) == {"ok": False, "error": "issuance already in progress"}
    finally:
        release.set()
    assert first["status"] == "running"
    tools._workers.shutdown(wait=True)
    assert tools.get_certificate_job(first["job_id"])["status"] == "succeeded"
    assert client.post.call_count == 1


def test_renew_certificate_timeout_is_uncertain(tools, client):
    from nginx_proxy_manager_mcp.npm_client import NPMTimeoutError
    client.post.side_effect = NPMTimeoutError("timed out")
    result = tools.renew_certificate(5)
    assert result["ok"] is False and result["renewal_uncertain"] is True
    assert tools.renew_certificate(5)["renewal_uncertain"] is True  # key released after failure


def test_renew_certificate_background_job_reports_uncertain(tools, client):
    from nginx_proxy_manager_mcp.npm_client import NPMTimeoutError
    client.post.side_effect = NPMTimeoutError("timed out")
    job = tools.renew_certificate(5, background=True)
    tools._workers.shutdown(wait=True)
    status = tools.get_certificate_job(job["job_id"])
    assert status["status"] == "failed" and status["result"]["renewal_uncertain"] is True


def test_background_cert_jobs_run_on_daemon_threads(tools, client):
    import threading
    release, seen = threading.Event(), []

    def slow(*_a, **_k):
        seen.append(threading.current_thread().daemon)
        release.wait(5)
        return {"id": 5}

    client.post.side_effect = slow
    tools.renew_certificate(5, background=True)
    deadline = threading.Event()
    while not seen and not deadline.wait(0.01):
        pass
    release.set()
    tools._workers.shutdown(wait=True)
    assert seen == [True]
