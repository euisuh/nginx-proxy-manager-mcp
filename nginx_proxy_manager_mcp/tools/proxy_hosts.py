from __future__ import annotations
from typing import Annotated, Optional, TYPE_CHECKING

from pydantic import Field, StrictInt

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from nginx_proxy_manager_mcp.npm_client import NPMClient

from nginx_proxy_manager_mcp.npm_client import NPMTimeoutError, NPMConnectionError, NPMAPIError
from nginx_proxy_manager_mcp.tools import register_tools
from nginx_proxy_manager_mcp.tools.filters import filter_items
from nginx_proxy_manager_mcp.tools.payloads import letsencrypt_payload, redact_certificate_payload, resource_update_lock, update_payload
from nginx_proxy_manager_mcp.tools.previews import dry_run_preview
from nginx_proxy_manager_mcp.tools.ssl_certs import SSLCertTools
from nginx_proxy_manager_mcp.validation import (
    validate_advanced_config,
    validate_domain_names,
    validate_email,
    validate_forward_scheme,
    validate_host,
    validate_optional_positive_id,
    validate_port,
    validate_positive_id,
    validate_proxy_locations,
)


class ProxyHostTools:
    def __init__(self, client: NPMClient) -> None:
        self.client = client

    def list_proxy_hosts(
        self,
        domain: Annotated[Optional[str], Field(description="Case-insensitive substring to match against any domain name; omit for all domains.")] = None,
        enabled: Annotated[Optional[bool], Field(description="Keep items with this enabled status; omit for both enabled and disabled items.")] = None,
        compact: Annotated[bool, Field(description="Return only summary fields when True; defaults to full NPM objects.")] = False,
    ) -> list[dict]:
        """List proxy hosts configured in NPM, including their current status. Use this to find host IDs before get, update, enable, disable, or delete operations. It does not change NPM or request a certificate. Filter domain names by a case-insensitive substring with domain. Filter status with enabled. Set compact=True to return only summary fields. Returns a list of host objects with IDs, domains, forwarding settings, and status."""
        return filter_items(
            self.client.get("/nginx/proxy-hosts"),
            domain=domain,
            enabled=enabled,
            compact=compact,
            compact_keys=(
                "id",
                "domain_names",
                "forward_scheme",
                "forward_host",
                "forward_port",
                "certificate_id",
                "ssl_forced",
                "enabled",
            ),
        )

    def get_proxy_host(self, id: Annotated[StrictInt, Field(description="ID of the proxy host, from the matching list tool.")]) -> dict:
        """Fetch one proxy host by ID, including its configured fields and current status. Use this for details about one host; use list_proxy_hosts to find IDs or inspect all hosts. This is read-only and does not reload Nginx. Returns the NPM host object, including domains, forwarding settings, and status."""
        validate_positive_id(id)
        return self.client.get(f"/nginx/proxy-hosts/{id}")

    def create_proxy_host(
        self,
        domain_names: Annotated[list[str], Field(description="Domain names routed by this host or certificate.")],
        forward_scheme: Annotated[str, Field(description="Upstream scheme: http or https.")],
        forward_host: Annotated[str, Field(description="Upstream hostname or IP address.")],
        forward_port: Annotated[StrictInt, Field(description="Upstream TCP port number.")],
        ssl_forced: Annotated[bool, Field(description="Whether NPM redirects HTTP requests to HTTPS.")] = False,
        certificate_id: Annotated[Optional[StrictInt], Field(description="NPM certificate ID to attach; omit for no certificate.")] = None,
        access_list_id: Annotated[Optional[StrictInt], Field(description="NPM access-list ID to attach; omit for no access list.")] = None,
        block_exploits: Annotated[bool, Field(description="Whether NPM enables its exploit-blocking option.")] = True,
        caching_enabled: Annotated[bool, Field(description="Whether NPM enables proxy caching.")] = False,
        allow_websocket_upgrade: Annotated[bool, Field(description="Whether NPM allows WebSocket upgrades.")] = False,
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
        advanced_config: Annotated[str, Field(description="Additional Nginx directives for this host.")] = "",
        http2_support: Annotated[bool, Field(description="Enable HTTP/2 for TLS connections.")] = False,
        hsts_enabled: Annotated[bool, Field(description="Send the Strict-Transport-Security header.")] = False,
        hsts_subdomains: Annotated[bool, Field(description="Include subdomains in the HSTS policy.")] = False,
        locations: Annotated[Optional[list[dict]], Field(description="Custom locations with path, forward_scheme, forward_host, forward_port, and optional advanced_config.")] = None,
    ) -> dict:
        """Create a proxy host that routes the supplied domains to an HTTP or HTTPS upstream. Use this when configuring proxying without requesting a certificate; use create_proxy_host_with_letsencrypt to request one and force HTTPS. NPM stores the host configuration and applies it through its normal config handling. Returns the created host object with its ID, domains, and forwarding settings. Set dry_run=True to preview the exact request without changing NPM."""
        if locations is not None:
            validate_proxy_locations(locations)
        validate_advanced_config(advanced_config, locations)
        validate_domain_names(domain_names)
        validate_forward_scheme(forward_scheme)
        validate_host(forward_host, "forward_host")
        validate_port(forward_port, "forward_port")
        validate_optional_positive_id(certificate_id, "certificate_id")
        validate_optional_positive_id(access_list_id, "access_list_id")
        payload = {
            "domain_names": domain_names,
            "forward_scheme": forward_scheme,
            "forward_host": forward_host,
            "forward_port": forward_port,
            "ssl_forced": ssl_forced,
            "certificate_id": certificate_id or 0,
            "access_list_id": access_list_id or 0,
            "block_exploits": block_exploits,
            "caching_enabled": caching_enabled,
            "allow_websocket_upgrade": allow_websocket_upgrade,
            "advanced_config": advanced_config,
            "http2_support": http2_support,
            "hsts_enabled": hsts_enabled,
            "hsts_subdomains": hsts_subdomains,
            "meta": {},
            "locations": locations or [],
        }
        if dry_run:
            return dry_run_preview("POST", "/nginx/proxy-hosts", payload)
        return self.client.post("/nginx/proxy-hosts", json=payload)

    def create_proxy_host_with_letsencrypt(
        self,
        domain_names: Annotated[list[str], Field(description="Domain names routed by this host or certificate.")],
        forward_scheme: Annotated[str, Field(description="Upstream scheme: http or https.")],
        forward_host: Annotated[str, Field(description="Upstream hostname or IP address.")],
        forward_port: Annotated[StrictInt, Field(description="Upstream TCP port number.")],
        access_list_id: Annotated[Optional[StrictInt], Field(description="NPM access-list ID to attach; omit for no access list.")] = None,
        block_exploits: Annotated[bool, Field(description="Whether NPM enables its exploit-blocking option.")] = True,
        caching_enabled: Annotated[bool, Field(description="Whether NPM enables proxy caching.")] = False,
        allow_websocket_upgrade: Annotated[bool, Field(description="Whether NPM allows WebSocket upgrades.")] = False,
        email: Annotated[Optional[str], Field(description="Let's Encrypt account email. Required on NPM before 2.13; ignored on 2.13+, where NPM uses the NPM user's account email.")] = None,
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
        dns_challenge: Annotated[bool, Field(description="Use DNS-01 validation instead of HTTP-01. Required for wildcard domains; needs dns_provider and dns_provider_credentials.")] = False,
        dns_provider: Annotated[Optional[str], Field(description="Certbot DNS plugin ID known to NPM, for example cloudflare, route53 or digitalocean. Only with dns_challenge=True.")] = None,
        dns_provider_credentials: Annotated[Optional[str], Field(description="Credentials file contents for the DNS plugin, for example 'dns_cloudflare_api_token = ...'. Only with dns_challenge=True. The MCP server removes credentials from NPM responses and redacts them in dry-run previews.")] = None,
        propagation_seconds: Annotated[Optional[StrictInt], Field(description="Seconds to wait for DNS propagation before validation; omit for the plugin default. Only with dns_challenge=True.")] = None,
        http2_support: Annotated[bool, Field(description="Enable HTTP/2 for TLS connections.")] = False,
        hsts_enabled: Annotated[bool, Field(description="Send the Strict-Transport-Security header.")] = False,
        hsts_subdomains: Annotated[bool, Field(description="Include subdomains in the HSTS policy.")] = False,
    ) -> dict:
        """Request a Let's Encrypt certificate, then create a proxy host using that certificate with HTTPS forced. Use this for a new TLS-enabled proxy; use create_proxy_host when a certificate already exists or HTTPS forcing is not wanted. This triggers a certificate request before creating the host; failures report failed_step and any created certificate. Supports DNS-01 for wildcard domains and optional HTTP/2 and HSTS. Returns ok plus certificate and proxy_host objects on success. Set dry_run=True to preview the exact request without changing NPM."""
        validate_domain_names(domain_names)
        validate_forward_scheme(forward_scheme)
        validate_host(forward_host, "forward_host")
        validate_port(forward_port, "forward_port")
        if email is not None:
            validate_email(email)
        validate_optional_positive_id(access_list_id, "access_list_id")
        cert_payload, notes = letsencrypt_payload(
            self.client, domain_names, email, dns_challenge,
            dns_provider, dns_provider_credentials, propagation_seconds, dry_run=dry_run,
        )
        proxy_payload = {
            "domain_names": domain_names,
            "forward_scheme": forward_scheme,
            "forward_host": forward_host,
            "forward_port": forward_port,
            "ssl_forced": True,
            "certificate_id": "<created certificate id>",
            "access_list_id": access_list_id or 0,
            "block_exploits": block_exploits,
            "caching_enabled": caching_enabled,
            "allow_websocket_upgrade": allow_websocket_upgrade,
            "advanced_config": "",
            "http2_support": http2_support,
            "hsts_enabled": hsts_enabled,
            "hsts_subdomains": hsts_subdomains,
            "meta": {},
            "locations": [],
        }
        if dry_run:
            return {
                "dry_run": True,
                "steps": [
                    {**dry_run_preview("POST", "/nginx/certificates", redact_certificate_payload(cert_payload)), **notes},
                    dry_run_preview("POST", "/nginx/proxy-hosts", proxy_payload),
                ],
            }

        certs = SSLCertTools(self.client)
        previous_ids: set[int] | None = None
        try:
            previous_ids = {cert["id"] for cert in certs.list_certificates()}
            certificate = self.client.post("/nginx/certificates", json=cert_payload)
        except (NPMAPIError, NPMConnectionError) as exc:
            recovered = None
            if isinstance(exc, NPMTimeoutError) and previous_ids is not None:
                try:
                    requested = {name.lower().rstrip(".") for name in domain_names}
                    matches = [
                        cert for cert in certs.list_certificates()
                        if cert["id"] not in previous_ids and cert.get("provider") == "letsencrypt"
                        and {name.lower().rstrip(".") for name in cert.get("domain_names", [])} == requested
                    ]
                    if len(matches) == 1:
                        recovered = matches[0]
                except (NPMAPIError, NPMConnectionError):
                    pass
            return {
                "ok": False,
                "failed_step": "create_certificate",
                "error": str(exc),
                "created_certificate": recovered,
                "created_proxy_host": None,
            }

        certificate_id = certificate.get("id") if isinstance(certificate, dict) else None
        if type(certificate_id) is not int or certificate_id <= 0:
            return {
                "ok": False,
                "failed_step": "create_certificate",
                "error": "NPM did not return a certificate id",
                "created_certificate": certificate,
                "created_proxy_host": None,
            }

        proxy_payload["certificate_id"] = certificate_id
        try:
            proxy_host = self.client.post("/nginx/proxy-hosts", json=proxy_payload)
            host_id = proxy_host.get("id") if isinstance(proxy_host, dict) else None
            if type(host_id) is not int or host_id <= 0:
                raise NPMAPIError("POST", "/nginx/proxy-hosts", 200, "NPM did not return a proxy host id")
        except RuntimeError as exc:
            return {
                "ok": False,
                "failed_step": "create_proxy_host",
                "error": str(exc),
                "created_certificate": certificate,
                "created_proxy_host": None,
            }

        return {
            "ok": True,
            "certificate": certificate,
            "proxy_host": proxy_host,
        }

    def update_proxy_host(
        self,
        id: Annotated[StrictInt, Field(description="ID of the proxy host, from the matching list tool.")],
        domain_names: Annotated[Optional[list[str]], Field(description="Domain names routed by this host or certificate. For updates, omit to keep the current value.")] = None,
        forward_scheme: Annotated[Optional[str], Field(description="Upstream scheme: http or https. For updates, omit to keep the current value.")] = None,
        forward_host: Annotated[Optional[str], Field(description="Upstream hostname or IP address. For updates, omit to keep the current value.")] = None,
        forward_port: Annotated[Optional[StrictInt], Field(description="Upstream TCP port number. For updates, omit to keep the current value.")] = None,
        ssl_forced: Annotated[Optional[bool], Field(description="Whether NPM redirects HTTP requests to HTTPS. For updates, omit to keep the current value.")] = None,
        certificate_id: Annotated[Optional[StrictInt], Field(description="NPM certificate ID to attach, or 0 to detach. Omit to keep the current value.")] = None,
        access_list_id: Annotated[Optional[StrictInt], Field(description="NPM access-list ID to attach, or 0 to detach. Omit to keep the current value.")] = None,
        block_exploits: Annotated[Optional[bool], Field(description="Whether NPM enables its exploit-blocking option. For updates, omit to keep the current value.")] = None,
        caching_enabled: Annotated[Optional[bool], Field(description="Whether NPM enables proxy caching. For updates, omit to keep the current value.")] = None,
        allow_websocket_upgrade: Annotated[Optional[bool], Field(description="Whether NPM allows WebSocket upgrades. For updates, omit to keep the current value.")] = None,
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
        advanced_config: Annotated[Optional[str], Field(description="Additional Nginx directives for this host. Omit to keep the current value.")] = None,
        http2_support: Annotated[Optional[bool], Field(description="Enable HTTP/2 for TLS connections. Omit to keep the current value.")] = None,
        hsts_enabled: Annotated[Optional[bool], Field(description="Send the Strict-Transport-Security header. Omit to keep the current value.")] = None,
        hsts_subdomains: Annotated[Optional[bool], Field(description="Include subdomains in the HSTS policy. Omit to keep the current value.")] = None,
        locations: Annotated[Optional[list[dict]], Field(description="Custom locations with path, forward_scheme, forward_host, forward_port, and optional advanced_config. Omit to keep the current value.")] = None,
    ) -> dict:
        """Update writable settings on an existing proxy host by ID. Use this to change routing or options; use enable_proxy_host or disable_proxy_host for status only. NPM receives the merged writable host fields, without requesting a certificate. Returns the updated host object with its ID and current settings. Set dry_run=True to preview the exact request without changing NPM."""
        if locations is not None:
            validate_proxy_locations(locations)
        validate_advanced_config(advanced_config, locations)
        validate_positive_id(id)
        if domain_names is not None:
            validate_domain_names(domain_names)
        if forward_scheme is not None:
            validate_forward_scheme(forward_scheme)
        if forward_host is not None:
            validate_host(forward_host, "forward_host")
        if forward_port is not None:
            validate_port(forward_port, "forward_port")
        validate_optional_positive_id(certificate_id or None, "certificate_id")  # 0 detaches
        validate_optional_positive_id(access_list_id or None, "access_list_id")  # 0 detaches
        with resource_update_lock("proxy-hosts", id):
            existing = self.client.get(f"/nginx/proxy-hosts/{id}")
            if locations is not None:
                stored_configs = {
                    row["path"]: row["advanced_config"]
                    for row in existing.get("locations") or []
                    if isinstance(row, dict) and isinstance(row.get("path"), str) and "advanced_config" in row
                }
                locations = [
                    {"advanced_config": stored_configs[row["path"]], **row}
                    if row["path"] in stored_configs else row
                    for row in locations
                ]
            updates = {
                k: v
                for k, v in {
                    "domain_names": domain_names,
                    "forward_scheme": forward_scheme,
                    "forward_host": forward_host,
                    "forward_port": forward_port,
                    "ssl_forced": ssl_forced,
                    "certificate_id": certificate_id,
                    "access_list_id": access_list_id,
                    "block_exploits": block_exploits,
                    "caching_enabled": caching_enabled,
                    "allow_websocket_upgrade": allow_websocket_upgrade,
                    "advanced_config": advanced_config,
                    "http2_support": http2_support,
                    "hsts_enabled": hsts_enabled,
                    "hsts_subdomains": hsts_subdomains,
                    "locations": locations,
                }.items()
                if v is not None
            }
            existing = update_payload("proxy-hosts", existing, updates)
            if dry_run:
                return dry_run_preview("PUT", f"/nginx/proxy-hosts/{id}", existing)
            return self.client.put(f"/nginx/proxy-hosts/{id}", json=existing)

    def delete_proxy_host(self, id: Annotated[StrictInt, Field(description="ID of the proxy host, from the matching list tool.")], dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False) -> bool | dict:
        """Permanently delete a proxy host by ID, removing its configured domain routing from NPM. Use disable_proxy_host to stop routing while keeping the host; list_proxy_hosts helps confirm the ID. Deletion cannot be undone and NPM applies the configuration change. Returns True on success. Set dry_run=True to preview the exact request without changing NPM."""
        validate_positive_id(id)
        if dry_run:
            return dry_run_preview("DELETE", f"/nginx/proxy-hosts/{id}")
        return self.client.delete(f"/nginx/proxy-hosts/{id}")

    def enable_proxy_host(self, id: Annotated[StrictInt, Field(description="ID of the proxy host, from the matching list tool.")], dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False) -> dict:
        """Enable a disabled proxy host by ID so NPM serves its configured domain routing again. Use update_proxy_host to change host settings; use list_proxy_hosts to confirm status and ID. This changes NPM host state and applies its configuration. Returns the updated host object. Set dry_run=True to preview the exact request without changing NPM."""
        validate_positive_id(id)
        if dry_run:
            return dry_run_preview("POST", f"/nginx/proxy-hosts/{id}/enable")
        with resource_update_lock("proxy-hosts", id):
            return self.client.post(f"/nginx/proxy-hosts/{id}/enable")

    def disable_proxy_host(self, id: Annotated[StrictInt, Field(description="ID of the proxy host, from the matching list tool.")], dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False) -> dict:
        """Disable a proxy host by ID while retaining its configuration. Use delete_proxy_host to remove it; use list_proxy_hosts to check its current status. This changes NPM host state and stops that host from serving traffic. Returns the updated host object. Set dry_run=True to preview the exact request without changing NPM."""
        validate_positive_id(id)
        if dry_run:
            return dry_run_preview("POST", f"/nginx/proxy-hosts/{id}/disable")
        with resource_update_lock("proxy-hosts", id):
            return self.client.post(f"/nginx/proxy-hosts/{id}/disable")


def register_proxy_host_tools(mcp: FastMCP, client: NPMClient, *, read_only: bool = False) -> None:
    tools = ProxyHostTools(client)
    register_tools(mcp, (
        tools.list_proxy_hosts,
        tools.get_proxy_host,
        tools.create_proxy_host,
        tools.create_proxy_host_with_letsencrypt,
        tools.update_proxy_host,
        tools.delete_proxy_host,
        tools.enable_proxy_host,
        tools.disable_proxy_host,
    ), read_only)
