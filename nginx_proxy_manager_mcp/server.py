import ipaddress
import os
import re
import sys
from typing import Literal

from fastmcp import FastMCP
from starlette.middleware import Middleware

from nginx_proxy_manager_mcp.auth import BearerTokenAuthMiddleware, HealthCheckMiddleware, ReadinessMiddleware
from nginx_proxy_manager_mcp.npm_client import NPMClient
from nginx_proxy_manager_mcp.tools.access_lists import register_access_list_tools
from nginx_proxy_manager_mcp.tools.diagnose import register_diagnose_tools
from nginx_proxy_manager_mcp.tools.proxy_hosts import register_proxy_host_tools
from nginx_proxy_manager_mcp.tools.redirection_hosts import register_redirection_host_tools
from nginx_proxy_manager_mcp.tools.ssl_certs import register_ssl_cert_tools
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


def register_all(mcp: FastMCP, client: NPMClient, read_only: bool) -> None:
    register_proxy_host_tools(mcp, client, read_only=read_only)
    register_ssl_cert_tools(mcp, client, read_only=read_only)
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
    if client is None:
        validate_env()
        client = NPMClient()
    read_only = os.environ.get("NPM_READ_ONLY", "").lower() in {"1", "true", "yes"}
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
        middleware = get_sse_middleware()
        validate_env()
        with NPMClient() as client:
            middleware.append(Middleware(ReadinessMiddleware, client=client))
            build_server(client).run(transport=transport, host=host, port=port, middleware=middleware)


if __name__ == "__main__":
    main()
