from __future__ import annotations

import hashlib
import os
import re
import socket
import ssl
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Annotated, TYPE_CHECKING, Any

import httpx
from pydantic import Field, StrictInt
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import PlainTextResponse

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from nginx_proxy_manager_mcp.npm_client import NPMClient

from nginx_proxy_manager_mcp.npm_client import NPMAPIError, NPMConnectionError
from nginx_proxy_manager_mcp.tools import register_tools
from nginx_proxy_manager_mcp.tools.payloads import UPDATE_FIELDS
from nginx_proxy_manager_mcp.tools.proxy_hosts import ProxyHostTools
from nginx_proxy_manager_mcp.tools.redirection_hosts import RedirectionHostTools
from nginx_proxy_manager_mcp.tools.ssl_certs import SSLCertTools
from nginx_proxy_manager_mcp.validation import validate_domain_names, validate_host, validate_port


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_expiry(raw_expiry: Any) -> datetime:
    if not isinstance(raw_expiry, str):
        raise ValueError("expected a date string")
    expires = datetime.fromisoformat(raw_expiry.replace("Z", "+00:00"))
    return expires if expires.tzinfo is not None else expires.replace(tzinfo=timezone.utc)


def _matches(domain: str, names: list[str], *, route: bool = False) -> bool:
    domain = domain.lower().rstrip(".")
    for name in names:
        name = name.lower().rstrip(".")
        if domain == name or (name.startswith("*.") and domain.endswith(name[1:]) and (route or "." not in domain[: -len(name) + 1])):
            return True
    return False


def _ineffective_access_list(access_list: dict) -> bool:
    rules = [rule for rule in access_list.get("clients") or [] if isinstance(rule, dict)]
    has_users = bool(access_list.get("items"))
    if not rules:
        return not has_users
    if has_users and not access_list.get("satisfy_any"):
        return False
    for rule in rules:
        if rule.get("directive") == "deny":
            break
        if rule.get("directive") == "allow" and rule.get("address") in ("all", "0.0.0.0/0", "::/0"):
            return True
    return False


class DiagnoseTools:
    def __init__(self, client: NPMClient) -> None:
        self.client = client

    def get_certificate_deployment(
        self,
        certificate_id: Annotated[StrictInt, Field(description="Configured NPM certificate ID.")],
        domain: Annotated[str, Field(description="Concrete hostname for TLS verification.")],
        expected_sha256: Annotated[str | None, Field(description="Optional expected leaf SHA-256 fingerprint, as 64 hex digits.")] = None,
    ) -> dict:
        """Check the verified TLS leaf served by NPM against the configured expiry and an optional expected fingerprint. Returns deployment status, expiry dates when available, and the verified leaf fingerprint."""
        if expected_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
            raise ValueError("expected_sha256 must be 64 hex digits")
        target = os.environ.get("NPM_TLS_PROBE_HOST")
        if not target:
            raise ValueError("Certificate deployment checks require NPM_TLS_PROBE_HOST")
        validate_host(target, "NPM_TLS_PROBE_HOST")
        port = validate_port(int(os.environ.get("NPM_TLS_PROBE_PORT", "443")), "NPM_TLS_PROBE_PORT")
        validate_domain_names([domain])
        if domain.startswith("*."):
            raise ValueError("Use a concrete TLS hostname")
        domain = domain.lower().removesuffix(".")
        certificate = SSLCertTools(self.client).get_certificate(certificate_id)
        if not _matches(domain, certificate.get("domain_names", [])):
            return {"status": "domain_not_covered"}
        try:
            configured = _parse_expiry(certificate.get("expires_on"))
        except ValueError:
            return {"status": "configured_expiry_unavailable"}

        result: dict[str, Any] = {"configured_expires_on": configured.isoformat()}
        try:
            context = ssl.create_default_context(cafile=os.environ.get("NPM_TLS_PROBE_CAFILE") or None)
        except OSError as exc:
            raise ValueError(f"NPM_TLS_PROBE_CAFILE unreadable: {exc}") from exc
        try:
            with socket.create_connection((target, port), timeout=5) as connection:
                with context.wrap_socket(connection, server_hostname=domain) as tls:
                    expiry = (tls.getpeercert() or {}).get("notAfter")
                    leaf = tls.getpeercert(binary_form=True)
            if leaf:
                fingerprint = hashlib.sha256(leaf).hexdigest()
                result["served_sha256"] = fingerprint
                if expected_sha256 is not None:
                    result["fingerprint_matches"] = fingerprint == expected_sha256.lower()
            if not isinstance(expiry, str):
                return {**result, "status": "served_expiry_unavailable"}
            served = datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), timezone.utc)
        except ssl.SSLCertVerificationError as exc:
            return {**result, "status": "certificate_unverified", "detail": exc.verify_message}
        except OSError:
            return {**result, "status": "tls_connection_failed"}
        except ValueError:
            return {**result, "status": "served_expiry_unavailable"}

        status = "expiry_matches"
        if served < configured:
            status = "served_expires_earlier"
        elif served > configured:
            status = "served_expires_later"
        return {**result, "status": status, "served_expires_on": served.isoformat()}

    def find_host_by_domain(
        self,
        domain: Annotated[str, Field(description="Domain name to match exactly or against stored wildcard domains, case-insensitively.")],
    ) -> dict:
        """Find proxy hosts, redirection hosts, and certificates serving a domain using exact or wildcard matching. This read-only lookup joins hosts to their assigned certificates. Returns compact host summaries with certificate details and certificates matching the domain."""
        validate_domain_names([domain])
        proxy_hosts = self.client.get("/nginx/proxy-hosts")
        redirection_hosts = self.client.get("/nginx/redirection-hosts")
        certificates = self.client.get("/nginx/certificates")
        certificate_by_id = {cert["id"]: cert for cert in certificates}
        result: dict[str, Any] = {}
        host_keys = (
            "id", "domain_names", "forward_scheme", "forward_host", "forward_port",
            "forward_domain_name", "forward_http_code", "enabled", "certificate_id",
        )
        for group, hosts in (("proxy_hosts", proxy_hosts), ("redirection_hosts", redirection_hosts)):
            result[group] = []
            for host in hosts:
                if not _matches(domain, host.get("domain_names", []), route=True):
                    continue
                summary = {key: host[key] for key in host_keys if key in host}
                cert = certificate_by_id.get(host.get("certificate_id"))
                summary["certificate"] = (
                    {key: cert.get(key) for key in ("id", "provider", "expires_on")}
                    if cert is not None else None
                )
                result[group].append(summary)
        result["certificates"] = [
            cert for cert in certificates if _matches(domain, cert.get("domain_names", []))
        ]
        return result

    def get_config_snapshot(self) -> dict:
        """Export the live NPM routing configuration as one JSON document for backup, review or diffing between instances. Covers proxy hosts, redirection hosts, streams and access lists using each resource's writable fields plus its ID. This is read-only and omits advanced_config, certificate private keys, DNS credentials and access-list passwords (only usernames are kept); certificates appear as certificate_id references. Returns an object with proxy_hosts, redirection_hosts, streams and access_lists lists."""
        def pick(row: dict, resource: str) -> dict:
            return {key: row[key] for key in ("id", *sorted(UPDATE_FIELDS[resource] - {"advanced_config", "meta"})) if key in row}

        snapshot: dict[str, list[dict]] = {}
        for key, resource in (("proxy_hosts", "proxy-hosts"), ("redirection_hosts", "redirection-hosts"), ("streams", "streams")):
            rows = snapshot[key] = []
            for host in self.client.get(f"/nginx/{resource}"):
                row = pick(host, resource)
                if resource == "proxy-hosts":
                    row["locations"] = [
                        {k: v for k, v in location.items() if k != "advanced_config"}
                        for location in row.get("locations") or []
                    ]
                rows.append(row)
        snapshot["access_lists"] = [
            {**pick(row, "access-lists"), "items": [{"username": item.get("username")} for item in row.get("items") or []]}
            for row in self.client.get("/nginx/access-lists", params={"expand": "items,clients"})
        ]
        return snapshot

    def get_exposure_report(
        self,
        probe_domain: Annotated[str | None, Field(description="Optionally request / without credentials for one enabled proxy hostname through the configured HTTP listener.")] = None,
    ) -> dict:
        """Map configured routes to destinations and flag gaps in NPM access controls. Returns grouped proxy hosts, redirects, and stream listeners. Set probe_domain to record the HTTP response from the MCP server's network location."""
        if probe_domain is not None:
            probe_domain = validate_host(probe_domain, "probe_domain").lower().rstrip(".")
            target = httpx.URL(os.environ.get("NPM_EXPOSURE_PROBE_URL", ""))
            if (
                target.scheme != "http" or not target.host or target.userinfo
                or target.raw_path != b"/" or target.fragment
            ):
                raise ValueError("NPM_EXPOSURE_PROBE_URL must be an HTTP listener origin")
        lists = {
            row["id"]: row
            for row in self.client.get("/nginx/access-lists", params={"expand": "items,clients"})
            if isinstance(row, dict) and type(row.get("id")) is int
        }
        groups = {
            "proxy_hosts": ("domain_names", "forward_scheme", "forward_host", "forward_port", "ssl_forced"),
            "redirection_hosts": ("domain_names", "forward_scheme", "forward_domain_name", "forward_http_code"),
            "streams": ("incoming_port", "forwarding_host", "forwarding_port", "tcp_forwarding", "udp_forwarding"),
        }
        report: dict[str, list[dict]] = {}
        for group, fields in groups.items():
            rows = report[group] = []
            for host in self.client.get(f"/nginx/{group.replace('_', '-')}"):
                row = {key: host[key] for key in ("id", "enabled", "certificate_id", *fields) if key in host}
                list_id = host.get("access_list_id") if group == "proxy_hosts" else None
                row["access_list_id"] = list_id or None
                access_list = lists.get(list_id)
                row["access_list_name"] = access_list.get("name") if access_list is not None else None
                if group == "proxy_hosts":
                    row["locations"] = [
                        {key: location[key] for key in ("path", "forward_scheme", "forward_host", "forward_port") if key in location}
                        for location in host.get("locations") or []
                    ]
                findings = []
                if list_id and list_id not in lists:
                    findings.append("access_list_missing")
                if host.get("enabled"):
                    if group == "streams":
                        findings.append("listener_without_access_control")
                    elif group == "proxy_hosts" and not list_id:
                        findings.append("enabled_without_access_list")
                    elif access_list is not None and _ineffective_access_list(access_list):
                        findings.append("access_list_ineffective")
                row["findings"] = findings
                rows.append(row)
        if probe_domain is not None:
            for row in report["proxy_hosts"]:
                if row.get("enabled") and any(
                    name.lower().rstrip(".") == probe_domain for name in row.get("domain_names", [])
                ):
                    row["http_probe"] = self._probe_http(target, probe_domain)
                    break
            else:
                raise ValueError("probe_domain must exactly match an enabled proxy hostname")
        return report

    @staticmethod
    def _probe_http(target: httpx.URL, domain: str) -> dict:
        try:
            with httpx.stream(
                "GET", target, headers={"Host": domain}, timeout=5, trust_env=False, follow_redirects=False,
            ) as response:
                code = response.status_code
        except httpx.RequestError:
            return {"domain": domain, "status": "connection_failed"}

        status = "other_response"
        if 200 <= code < 300:
            status = "success_without_credentials"
        elif code in (401, 403):
            status = "access_denied"
        elif 300 <= code < 400:
            status = "redirect"
        return {"domain": domain, "status": status, "status_code": code}

    def list_expiring_certificates(
        self,
        days: Annotated[StrictInt, Field(description="Expiry window in days, from 1 to 3650; expired certificates are always included.")] = 30,
    ) -> list[dict]:
        """List certificates expiring within the requested UTC time window, including certificates already expired, sorted by expiry. This read-only lookup also finds hosts using each certificate. Returns certificate summaries with days_left and proxy host, redirection host, or stream references in used_by."""
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 3650:
            raise ValueError("days must be an integer between 1 and 3650")
        proxy_hosts = self.client.get("/nginx/proxy-hosts")
        redirection_hosts = self.client.get("/nginx/redirection-hosts")
        certificates = self.client.get("/nginx/certificates")
        streams = self.client.get("/nginx/streams")
        used_by: dict[int, list[dict]] = defaultdict(list)
        for host_type, hosts in (("proxy_host", proxy_hosts), ("redirection_host", redirection_hosts), ("stream", streams)):
            for host in hosts:
                if host.get("certificate_id"):
                    used_by[host["certificate_id"]].append({"type": host_type, "id": host["id"]})

        now = _now()
        cutoff = now + timedelta(days=days)
        expiring = []
        unknown = []
        for cert in certificates:
            raw_expiry = cert.get("expires_on")
            if raw_expiry is None or raw_expiry == "":
                continue
            summary = {key: cert.get(key) for key in ("id", "domain_names", "provider", "expires_on")}
            summary["used_by"] = used_by.get(cert["id"], [])
            try:
                expires = _parse_expiry(raw_expiry)
            except ValueError:
                summary.update(days_left=None, parse_error="Invalid NPM certificate expiry")
                unknown.append(summary)
                continue
            if expires <= cutoff:
                summary["days_left"] = (expires - now).days
                expiring.append((expires, summary))
        return [summary for _, summary in sorted(expiring, key=lambda item: item[0])] + unknown


def register_diagnose_tools(mcp: FastMCP, client: NPMClient, *, read_only: bool = False) -> None:
    tools = DiagnoseTools(client)
    register_tools(mcp, (
        tools.find_host_by_domain,
        tools.get_exposure_report,
        tools.get_config_snapshot,
        tools.get_certificate_deployment,
        tools.list_expiring_certificates,
    ), read_only)

    @mcp.resource("npm://hosts", mime_type="application/json")
    async def host_inventory() -> dict:
        """Summarize proxy and redirection hosts for an NPM routing audit."""
        return {
            "proxy_hosts": await run_in_threadpool(ProxyHostTools(client).list_proxy_hosts, compact=True),
            "redirection_hosts": await run_in_threadpool(RedirectionHostTools(client).list_redirection_hosts, compact=True),
        }

    @mcp.resource("npm://exposure", mime_type="application/json")
    async def exposure_report() -> dict:
        """Map configured routes to upstreams and flag missing NPM access controls."""
        return await run_in_threadpool(tools.get_exposure_report)

    @mcp.resource("npm://certs/expiring", mime_type="application/json")
    async def certificate_inventory() -> list[dict]:
        """Summarize expired certificates and certificates expiring within 30 days."""
        return await run_in_threadpool(tools.list_expiring_certificates)

    @mcp.resource("npm://certs/deployment/{certificate_id}/{domain}", mime_type="application/json")
    async def certificate_deployment(certificate_id: int, domain: str) -> dict:
        """Compare a configured certificate expiry with the verified TLS leaf served for a domain."""
        return await run_in_threadpool(tools.get_certificate_deployment, certificate_id, domain)


    @mcp.custom_route("/metrics", methods=["GET"])
    async def certificate_metrics(request: Request) -> PlainTextResponse:
        try:
            certificates = await run_in_threadpool(client.get, "/nginx/certificates", timeout=5)
        except (NPMAPIError, NPMConnectionError):
            return PlainTextResponse("Certificate inventory unavailable\n", status_code=503)
        if not isinstance(certificates, list):
            return PlainTextResponse("Certificate inventory unavailable\n", status_code=503)
        metric = "npm_certificate_expiry_timestamp_seconds"
        lines = [
            f"# HELP {metric} Configured certificate expiration as Unix time.",
            f"# TYPE {metric} gauge",
        ]
        for certificate in certificates:
            certificate_id = certificate.get("id")
            if type(certificate_id) is not int or certificate_id <= 0:
                continue
            try:
                expires = _parse_expiry(certificate.get("expires_on"))
            except ValueError:
                continue
            lines.append(f'{metric}{{certificate_id="{certificate_id}"}} {expires.timestamp()}')
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")
