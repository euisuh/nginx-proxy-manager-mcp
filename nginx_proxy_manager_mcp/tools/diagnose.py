from __future__ import annotations

import os
import socket
import ssl
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Annotated, TYPE_CHECKING, Any

from pydantic import Field, StrictInt
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import PlainTextResponse

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from nginx_proxy_manager_mcp.npm_client import NPMClient

from nginx_proxy_manager_mcp.npm_client import NPMAPIError, NPMConnectionError
from nginx_proxy_manager_mcp.tools import register_tools
from nginx_proxy_manager_mcp.tools.proxy_hosts import ProxyHostTools
from nginx_proxy_manager_mcp.tools.redirection_hosts import RedirectionHostTools
from nginx_proxy_manager_mcp.tools.ssl_certs import SSLCertTools
from nginx_proxy_manager_mcp.validation import validate_domain_names, validate_host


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


class DiagnoseTools:
    def __init__(self, client: NPMClient) -> None:
        self.client = client

    def certificate_deployment(self, certificate_id: int, domain: str) -> dict:
        target = os.environ.get("NPM_TLS_PROBE_HOST")
        if not target:
            raise ValueError("Certificate deployment checks require NPM_TLS_PROBE_HOST")
        validate_host(target, "NPM_TLS_PROBE_HOST")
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

        result = {"configured_expires_on": configured.isoformat()}
        try:
            context = ssl.create_default_context()
            with socket.create_connection((target, 443), timeout=5) as connection:
                with context.wrap_socket(connection, server_hostname=domain) as tls:
                    expiry = (tls.getpeercert() or {}).get("notAfter")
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

    def exposure_report(self) -> dict:
        """Map configured proxy routes, redirects and stream listeners to their destinations and flag enabled routes without an attached NPM access list. This read-only report uses NPM configuration only."""
        lists = {row["id"]: row.get("name") for row in self.client.get("/nginx/access-lists")}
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
                row["access_list_name"] = lists.get(list_id)
                if group == "proxy_hosts":
                    row["locations"] = [
                        {key: location[key] for key in ("path", "forward_scheme", "forward_host", "forward_port") if key in location}
                        for location in host.get("locations") or []
                    ]
                findings = []
                if list_id and list_id not in lists:
                    findings.append("access_list_missing")
                if host.get("enabled") and not list_id:
                    findings.append("enabled_without_access_list")
                row["findings"] = findings
                rows.append(row)
        return report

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
        tools.list_expiring_certificates,
    ), read_only)

    @mcp.resource("npm://hosts", mime_type="application/json")
    def host_inventory() -> dict:
        """Summarize proxy and redirection hosts for an NPM routing audit."""
        return {
            "proxy_hosts": ProxyHostTools(client).list_proxy_hosts(compact=True),
            "redirection_hosts": RedirectionHostTools(client).list_redirection_hosts(compact=True),
        }

    @mcp.resource("npm://exposure", mime_type="application/json")
    def exposure_report() -> dict:
        """Map configured routes to upstreams and flag missing NPM access controls."""
        return tools.exposure_report()

    @mcp.resource("npm://certs/expiring", mime_type="application/json")
    def certificate_inventory() -> list[dict]:
        """Summarize expired certificates and certificates expiring within 30 days."""
        return tools.list_expiring_certificates()

    @mcp.resource("npm://certs/deployment/{certificate_id}/{domain}", mime_type="application/json")
    def certificate_deployment(certificate_id: int, domain: str) -> dict:
        """Compare a configured certificate expiry with the verified TLS leaf served for a domain."""
        return tools.certificate_deployment(certificate_id, domain)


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
