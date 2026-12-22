from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Annotated, TYPE_CHECKING, Any

from pydantic import Field, StrictInt

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from nginx_proxy_manager_mcp.npm_client import NPMClient

from nginx_proxy_manager_mcp.tools import register_tools
from nginx_proxy_manager_mcp.tools.proxy_hosts import ProxyHostTools
from nginx_proxy_manager_mcp.tools.redirection_hosts import RedirectionHostTools
from nginx_proxy_manager_mcp.validation import validate_domain_names


def _now() -> datetime:
    return datetime.now(timezone.utc)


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

    def list_expiring_certificates(
        self,
        days: Annotated[StrictInt, Field(description="Expiry window in days, from 1 to 3650; expired certificates are always included.")] = 30,
    ) -> list[dict]:
        """List certificates expiring within the requested UTC time window, including certificates already expired, sorted by expiry. This read-only lookup also finds hosts using each certificate. Returns certificate summaries with days_left and proxy or redirection host references in used_by."""
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 3650:
            raise ValueError("days must be an integer between 1 and 3650")
        proxy_hosts = self.client.get("/nginx/proxy-hosts")
        redirection_hosts = self.client.get("/nginx/redirection-hosts")
        certificates = self.client.get("/nginx/certificates")
        used_by: dict[int, list[dict]] = defaultdict(list)
        for host_type, hosts in (("proxy_host", proxy_hosts), ("redirection_host", redirection_hosts)):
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
                if not isinstance(raw_expiry, str):
                    raise ValueError("expected a date string")
                expires = datetime.fromisoformat(raw_expiry.replace("Z", "+00:00"))
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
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

    @mcp.resource("npm://certs/expiring", mime_type="application/json")
    def certificate_inventory() -> list[dict]:
        """Summarize expired certificates and certificates expiring within 30 days."""
        return tools.list_expiring_certificates()
