import ipaddress
import os
import re
import sys
from typing import Literal

from fastmcp import FastMCP
from starlette.middleware import Middleware

from nginx_proxy_manager_mcp.auth import (
    BearerTokenAuthMiddleware, HealthCheckMiddleware, HTTPAllowlistMiddleware, ReadinessMiddleware,
)
from nginx_proxy_manager_mcp.npm_client import NPMClient
from nginx_proxy_manager_mcp.tools.access_lists import register_access_list_tools
from nginx_proxy_manager_mcp.tools.diagnose import register_diagnose_tools
from nginx_proxy_manager_mcp.tools.proxy_hosts import register_proxy_host_tools
from nginx_proxy_manager_mcp.tools.redirection_hosts import register_redirection_host_tools
from nginx_proxy_manager_mcp.tools.ssl_certs import SSLCertTools, register_ssl_cert_tools
from nginx_proxy_manager_mcp.tools.streams import register_stream_tools


def validate_env() -> None:
    required = ["NPM_URL", "NPM_EMAIL", "NPM_PASSWORD"]
    missing = [v for v in required if not os.environ.get(v)]
    if missing:
        print(f"ERROR: Missing required env vars: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)


def get_transport() -> Literal["http", "sse", "stdio"]:
    transport = os.environ.get("MCP_TRANSPORT", "sse").lower()
    if transport in {"http", "streamable-http"}:
        return "http"
    if transport == "sse":
        return "sse"
    if transport == "stdio":
        return "stdio"
    print("ERROR: MCP_TRANSPORT must be one of: http, streamable-http, sse, stdio", file=sys.stderr)
    sys.exit(1)


def get_sse_middleware() -> list[Middleware]:
    token = os.environ.get("MCP_BEARER_TOKEN")
    middleware = [Middleware(HealthCheckMiddleware)]
    if not token:
        return middleware
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        print("ERROR: MCP_BEARER_TOKEN contains invalid bearer token characters", file=sys.stderr)
        sys.exit(1)
    middleware.append(Middleware(BearerTokenAuthMiddleware, token=token))
    return middleware


def get_host() -> str:
    return os.environ.get("MCP_HOST", "127.0.0.1")


def get_http_middleware(host: str, port: int) -> list[Middleware]:
    local = {"localhost", "127.0.0.1", "[::1]"}
    bind = f"[{host}]" if ":" in host else host
    hosts = local | {f"{name}:{port}" for name in local}
    if host not in {"0.0.0.0", "::"}:
        hosts.update({bind, f"{bind}:{port}"})
    origins = {f"http://{name}:{port}" if port != 80 else f"http://{name}" for name in local}
    for values, setting, grammar in (
        (hosts, "MCP_ALLOWED_HOSTS", r"(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]+)?"),
        (origins, "MCP_ALLOWED_ORIGINS", r"https?://(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]+)?"),
    ):
        extra = {entry.strip().lower() for entry in os.environ.get(setting, "").split(",") if entry.strip()}
        if any(not re.fullmatch(grammar, entry) for entry in extra):
            print(f"ERROR: {setting} requires comma-separated exact values", file=sys.stderr)
            sys.exit(1)
        values.update(extra)
    health, *auth = get_sse_middleware()  # /healthz first: probes send Host: <podIP>
    return [health, Middleware(
        HTTPAllowlistMiddleware,
        hosts={value.lower().encode("ascii") for value in hosts},
        origins={value.encode("ascii") for value in origins},
    ), *auth]


def register_all(mcp: FastMCP, client: NPMClient, read_only: bool) -> None:
    certs = SSLCertTools(client)
    register_proxy_host_tools(mcp, client, read_only=read_only, certs=certs)
    register_ssl_cert_tools(mcp, client, read_only=read_only, tools=certs)
    register_access_list_tools(mcp, client, read_only=read_only)
    register_redirection_host_tools(mcp, client, read_only=read_only)
    register_stream_tools(mcp, client, read_only=read_only)
    register_diagnose_tools(mcp, client, read_only=read_only)


def validate_http_bind(host: str) -> None:
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback and not os.environ.get("MCP_BEARER_TOKEN") and (
        os.environ.get("MCP_ALLOW_UNAUTHENTICATED", "").lower() != "true"
    ):
        print("ERROR: Non-loopback HTTP requires MCP_BEARER_TOKEN or MCP_ALLOW_UNAUTHENTICATED=true", file=sys.stderr)
        sys.exit(1)


def build_server(client: NPMClient | None = None) -> FastMCP:
    mode = os.environ.get("NPM_READ_ONLY", "false").strip().lower()
    if mode not in {"1", "true", "yes", "0", "false", "no"}:
        print("ERROR: NPM_READ_ONLY must be one of: 1, true, yes, 0, false, no", file=sys.stderr)
        sys.exit(1)
    if client is None:
        validate_env()
        client = NPMClient()
    read_only = mode in {"1", "true", "yes"}
    mcp = FastMCP("nginx-proxy-manager-mcp")
    register_all(mcp, client, read_only)
    if read_only:
        print("NPM read-only mode: mutating tools disabled", file=sys.stderr)
    return mcp


def main() -> None:
    transport = get_transport()
    if transport == "stdio":
        build_server().run(transport="stdio")
    else:
        host = get_host()
        port = int(os.environ.get("MCP_PORT", "8000"))
        validate_http_bind(host)
        middleware = get_http_middleware(host, port)
        validate_env()
        with NPMClient() as client:
            middleware.append(Middleware(ReadinessMiddleware, client=client))
            build_server(client).run(transport=transport, host=host, port=port, middleware=middleware)


if __name__ == "__main__":
    main()
