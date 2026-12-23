from __future__ import annotations

from threading import Lock
from typing import Any
from weakref import WeakValueDictionary

from nginx_proxy_manager_mcp.npm_client import NPMAPIError, NPMConnectionError


# NPM backend/schema/paths/nginx/{proxy-hosts,redirection-hosts}/hostID/put.json,
# streams/streamID/put.json, access-lists/listID/put.json requestBody properties.
UPDATE_FIELDS = {
    "proxy-hosts": {
        "domain_names", "forward_scheme", "forward_host", "forward_port",
        "certificate_id", "ssl_forced", "hsts_enabled", "hsts_subdomains",
        "trust_forwarded_proto", "http2_support", "block_exploits", "caching_enabled",
        "allow_websocket_upgrade", "access_list_id", "advanced_config", "enabled",
        "meta", "locations",
    },
    "redirection-hosts": {
        "domain_names", "forward_http_code", "forward_scheme", "forward_domain_name",
        "preserve_path", "certificate_id", "ssl_forced", "hsts_enabled",
        "hsts_subdomains", "http2_support", "block_exploits", "advanced_config", "meta",
    },
    "streams": {
        "incoming_port", "forwarding_host", "forwarding_port", "tcp_forwarding",
        "udp_forwarding", "certificate_id", "meta",
    },
    "access-lists": {"name", "satisfy_any", "pass_auth", "items", "clients"},
}

# NPM backend/schema/common.json: access_items/access_clients items properties.
ACCESS_ENTRY_FIELDS = {
    "items": {"username", "password"},
    "clients": {"address", "directive"},
}


_update_locks: WeakValueDictionary[tuple[str, int], Any] = WeakValueDictionary()
_update_locks_guard = Lock()


def resource_update_lock(resource: str, resource_id: int) -> Any:
    """Share a lock for the lifetime of overlapping updates to the same resource."""
    key = (resource, resource_id)
    with _update_locks_guard:
        lock = _update_locks.get(key)
        if lock is None:
            lock = _update_locks[key] = Lock()
        return lock


def update_payload(
    resource: str, existing: dict[str, Any], updates: dict[str, Any],
) -> dict[str, Any]:
    """Merge changes while retaining only fields accepted by the NPM PUT schema."""
    payload = {
        key: value for key, value in {**existing, **updates}.items()
        if key in UPDATE_FIELDS[resource]
    }
    if resource == "access-lists":
        for key, fields in ACCESS_ENTRY_FIELDS.items():
            if key in payload:
                payload[key] = [
                    {field: value for field, value in entry.items() if field in fields}
                    for entry in payload[key]
                ]
    return payload


def letsencrypt_payload(
    client: Any,
    domain_names: list[str],
    email: str | None,
    dns_challenge: bool = False,
    dns_provider: str | None = None,
    dns_provider_credentials: str | None = None,
    propagation_seconds: int | None = None,
    *, dry_run: bool = False,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Build a POST /nginx/certificates body for the connected NPM version.

    NPM 2.13.0 removed letsencrypt_email/letsencrypt_agree from the certificate meta
    schema (additionalProperties: false) and registers with the NPM user's account
    email instead, so sending them makes every request fail with HTTP 400.
    """
    dns_fields = {
        "dns_provider": dns_provider,
        "dns_provider_credentials": dns_provider_credentials,
        "propagation_seconds": propagation_seconds,
    }
    if dns_challenge:
        if not dns_provider or not dns_provider_credentials:
            raise ValueError("dns_challenge requires dns_provider and dns_provider_credentials")
        if propagation_seconds is not None and (
            not isinstance(propagation_seconds, int) or propagation_seconds < 0
        ):
            raise ValueError("propagation_seconds must be a non-negative integer")
    else:
        if any(value is not None for value in dns_fields.values()):
            raise ValueError("dns_provider, dns_provider_credentials and propagation_seconds need dns_challenge=True")
        if any(name.startswith("*.") for name in domain_names):
            raise ValueError("wildcard domains need dns_challenge=True; Let's Encrypt has no HTTP-01 for wildcards")
    meta: dict[str, Any] = {"dns_challenge": dns_challenge}
    meta.update({key: value for key, value in dns_fields.items() if value is not None})
    notes = {}
    try:
        version = client.npm_version()
    except (NPMAPIError, NPMConnectionError):
        if not dry_run:
            raise
        version = (2, 13)
        notes["note"] = "NPM version unknown; preview omits legacy email and agreement fields."
    if version < (2, 13):
        if email is None:
            raise ValueError("email is required for Let's Encrypt on NPM versions before 2.13")
        meta.update(letsencrypt_email=email, letsencrypt_agree=True)
    return {"provider": "letsencrypt", "domain_names": domain_names, "meta": meta}, notes


def redact_certificate_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Copy of a certificate request with the DNS API secret masked, for previews."""
    if "dns_provider_credentials" not in payload["meta"]:
        return payload
    return {**payload, "meta": {**payload["meta"], "dns_provider_credentials": "<redacted>"}}
