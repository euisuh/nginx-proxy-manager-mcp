# Nginx Proxy Manager MCP

<!-- mcp-name: io.github.euisuh/nginx-proxy-manager-mcp -->

[![CI](https://github.com/euisuh/nginx-proxy-manager-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/euisuh/nginx-proxy-manager-mcp/actions/workflows/ci.yml)
[![Docker](https://github.com/euisuh/nginx-proxy-manager-mcp/actions/workflows/docker.yml/badge.svg)](https://github.com/euisuh/nginx-proxy-manager-mcp/actions/workflows/docker.yml)
[![Python Package](https://github.com/euisuh/nginx-proxy-manager-mcp/actions/workflows/python-package.yml/badge.svg)](https://github.com/euisuh/nginx-proxy-manager-mcp/actions/workflows/python-package.yml)
[![PyPI](https://img.shields.io/pypi/v/nginx-proxy-manager-mcp-server)](https://pypi.org/project/nginx-proxy-manager-mcp-server/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Glama MCP server](https://glama.ai/mcp/servers/euisuh/nginx-proxy-manager-mcp/badges/score.svg)](https://glama.ai/mcp/servers/euisuh/nginx-proxy-manager-mcp)

An MCP server for [Nginx Proxy Manager](https://nginxproxymanager.com/). It lets Claude and other MCP clients manage proxy hosts, redirection hosts, TCP/UDP streams, Let's Encrypt certificates, and access lists through typed tools instead of clicking through the NPM admin UI.

```text
"Point blog.example.com at the container on port 3000 with HTTPS"
      │
      ▼
Claude / MCP client ──► Nginx Proxy Manager MCP ──HTTP + JWT──► NPM API
```

![Dry-run preview of creating an HTTPS proxy host](docs/demo.gif)

The demo calls `create_proxy_host_with_letsencrypt(dry_run=True)` against a mocked NPM API and prints both request previews. No real NPM instance or credentials are used. To record it again, install the development dependencies and VHS, then run `vhs docs/demo.tape` from the repository root; [`docs/demo.py`](docs/demo.py) uses the same respx mocking approach as the tests.

## Why this exists

Reverse-proxy changes are repetitive homelab work: create a host, point it at a container, attach a certificate, maybe restrict it to an access list. That is exactly the kind of operational task an AI assistant can handle well when it has narrow, typed tools and a local admin boundary.

This server runs either:

- as a Streamable HTTP Docker sidecar next to an existing NPM container, or
- as a stdio MCP server for local clients.

## Features

- 38 MCP tools for common NPM operations (table below).
- `dry_run` on all mutating tools to preview NPM requests before applying them.
- One-shot `create_proxy_host_with_letsencrypt` requests a certificate, then creates an HTTPS-forced proxy host. Both issuance tools reuse a Let's Encrypt certificate with the same normalized domain set and more than 30 days remaining by default and reject concurrent requests for that set. For long DNS-01 requests, use `background=True` and poll `get_certificate_job` with the returned ID.
- Let's Encrypt over HTTP-01 or DNS-01 (wildcards), with the request shape picked from the NPM version reported by `GET /api/`.
- `NPM_READ_ONLY=true` registers only the 16 `list_`/`get_`/`find_` tools.
- JWT auth against the NPM API with in-memory token caching and automatic re-authentication on `401`.
- Docker sidecar deployment that binds the MCP port to localhost by default.
- Offline pytest suite with mocked NPM API responses, including end-to-end calls through the MCP protocol layer; CI runs it on Python 3.10–3.14.
- Ruff quality gate and contributor templates for public maintenance.
- Python wheel build validation and MCP directory metadata for promotion readiness.
- No token persistence and no hardcoded credentials.

## Tools

<!-- tools:start -->
| Tool | Category | Read-only | Description |
|---|---|---|---|
| `list_proxy_hosts` | Proxy hosts | yes | List proxy hosts configured in NPM, including their current status. |
| `get_proxy_host` | Proxy hosts | yes | Fetch one proxy host by ID, including its configured fields and current status. |
| `create_proxy_host` | Proxy hosts |  | Create a proxy host that routes the supplied domains to an HTTP or HTTPS upstream. |
| `create_proxy_host_with_letsencrypt` | Proxy hosts |  | Request a Let's Encrypt certificate, then create a proxy host using that certificate with HTTPS forced. |
| `update_proxy_host` | Proxy hosts |  | Update writable settings on an existing proxy host by ID. |
| `delete_proxy_host` | Proxy hosts |  | Permanently delete a proxy host by ID, removing its configured domain routing from NPM. |
| `enable_proxy_host` | Proxy hosts |  | Enable a disabled proxy host by ID so NPM serves its configured domain routing again. |
| `disable_proxy_host` | Proxy hosts |  | Disable a proxy host by ID while retaining its configuration. |
| `list_certificates` | Certificates | yes | List SSL certificates known to NPM, including expiry information when provided by NPM. |
| `get_certificate` | Certificates | yes | Fetch one certificate by ID, including provider, domain names, expiry and meta. |
| `get_certificate_job` | Certificates | yes | Get the current step or final result of a background certificate job. |
| `create_letsencrypt_cert` | Certificates |  | Request a new Let's Encrypt certificate for the supplied domains, over HTTP-01 by default or DNS-01 with dns_challenge=True (required for wildcards). |
| `delete_certificate` | Certificates |  | Permanently delete a certificate by ID, for example one left behind when create_proxy_host_with_letsencrypt fails at the proxy step. |
| `renew_certificate` | Certificates |  | Request renewal of an existing certificate by ID. |
| `list_access_lists` | Access lists | yes | List access lists configured in NPM. |
| `get_access_list` | Access lists | yes | Fetch one access list by ID, including its client rules and basic-auth user metadata. |
| `create_access_list` | Access lists |  | Create an access list containing optional IP allow/deny rules and basic-auth users. |
| `update_access_list` | Access lists |  | Update writable fields on an existing access list by ID, including client rules and basic-auth users. |
| `delete_access_list` | Access lists |  | Permanently delete an access list by ID from NPM. |
| `list_redirection_hosts` | Redirection hosts | yes | List configured redirection hosts and their current status. |
| `get_redirection_host` | Redirection hosts | yes | Fetch one redirection host by ID with its configured destination and status. |
| `create_redirection_host` | Redirection hosts |  | Create a host that redirects requests for domains to a destination using the selected HTTP status. |
| `update_redirection_host` | Redirection hosts |  | Update writable settings on an existing redirection host by ID. |
| `delete_redirection_host` | Redirection hosts |  | Permanently delete a redirection host by ID, removing its redirect configuration from NPM. |
| `enable_redirection_host` | Redirection hosts |  | Enable a disabled redirection host by ID so NPM serves its redirect again. |
| `disable_redirection_host` | Redirection hosts |  | Disable a redirection host by ID while keeping its configuration in NPM. |
| `list_streams` | Streams | yes | List configured TCP/UDP streams and their current status. |
| `get_stream` | Streams | yes | Fetch one TCP/UDP stream by ID, including its forwarding ports and protocol settings. |
| `create_stream` | Streams |  | Create a TCP/UDP port forward from an incoming port to a destination host and port. |
| `update_stream` | Streams |  | Update writable port, destination, or protocol fields on an existing stream by ID. |
| `delete_stream` | Streams |  | Permanently delete a TCP/UDP stream by ID; NPM stops forwarding that port immediately and this cannot be undone. |
| `enable_stream` | Streams |  | Enable a disabled TCP/UDP stream by ID so NPM forwards its incoming port again. |
| `disable_stream` | Streams |  | Disable a TCP/UDP stream by ID while retaining its forwarding configuration. |
| `find_host_by_domain` | Diagnostics | yes | Find proxy hosts, redirection hosts, and certificates serving a domain using exact or wildcard matching. |
| `get_exposure_report` | Diagnostics | yes | Map configured routes to destinations and flag gaps in NPM access controls. |
| `get_config_snapshot` | Diagnostics | yes | Export the live NPM routing configuration as one JSON document for backup, review or diffing between instances. |
| `get_certificate_deployment` | Diagnostics | yes | Check the verified TLS leaf served by NPM against the configured expiry and an optional expected fingerprint. |
| `list_expiring_certificates` | Diagnostics | yes | List certificates expiring within the requested UTC time window, including certificates already expired, sorted by expiry. |
<!-- tools:end -->

Both Let's Encrypt creation tools keep their synchronous default and send progress every five seconds while waiting when the client supplies a progress token. Background jobs continue after the client disconnects. Job IDs and results live in the MCP server process, with up to four active issuance workflows and up to 32 retained job records. After a server restart or an ambiguous NPM timeout, check `list_certificates` and `list_proxy_hosts` before retrying. If NPM saves a proxy host but deployment fails or cannot be verified, the combined tool reports failure and returns the saved host for inspection.

When changing a proxy or custom-location upstream, pass `preserve_advanced_config=True` to approve forwarding with its existing hidden directives, or explicitly clear the directives with `advanced_config=""`.

The table is generated by [`docs/tools_table.py`](docs/tools_table.py) from the registered tools; `tests/test_readme.py` fails if it drifts. Read-only tools are the ones `NPM_READ_ONLY` keeps.

List tools support optional server-side filtering after fetching from NPM: `domain` matches a case-insensitive substring in any domain name for proxy hosts, redirection hosts, and certificates; `enabled` filters proxy hosts, redirection hosts, and streams by status. All four accept `compact=True` to return only summary fields. Filters combine, and calls without arguments return the full list with sensitive fields omitted. For example, `list_proxy_hosts(domain="example", enabled=True, compact=True)` lists enabled hosts matching "example" with compact output.

Read the `npm://exposure` MCP resource or call `get_exposure_report` to review domains, upstreams, custom locations, redirects, and TCP/UDP listeners. The read-only report flags missing access-list references and enabled proxy hosts with absent or ineffective lists. Enabled streams get the informational `listener_without_access_control` finding. Redirects carry no access-list finding. Public reachability depends on DNS, firewalls, and controls outside NPM. NPM appends an implicit deny-all to IP rules. An access list is flagged as ineffective if it has neither users nor IP rules, or if a catch-all allow appears before any deny and the list has no users or uses `satisfy_any`. Catch-all rules include `all`, `0.0.0.0/0`, and `::/0`.

Set `NPM_EXPOSURE_PROBE_URL=http://app` for the bundled Compose network, or use the HTTP origin of an NPM listener reachable from the MCP server. Call `get_exposure_report(probe_domain="app.example.com")` to probe the root path of one enabled proxy hostname. The probe sends the hostname as the HTTP Host header, sends no credentials, and reports the status without following redirects or reading the body. A 2xx response succeeded without credentials, while a 401 or 403 denied access. Observations apply to the listener, path, and MCP server's network location. A redirect leaves the destination's access controls unverified.

All mutating tools expose `dry_run=True`. Previews contain `method` and `path`, plus `json` when the request has a body; the HTTPS workflow returns two previews in `steps`. The flag suppresses mutating requests, though some previews read current state. Update tools send only the fields in NPM’s PUT schema. CI exercises update round-trips on NPM 2.12.6 and 2.17.1. Concurrent updates to the same resource are serialized within one MCP process. Changes made directly in NPM or through another MCP process can still race because NPM PUT does not expose a conditional update.

## Compared to other NPM MCP servers

Competitor facts below come only from their linked READMEs fetched with `gh api repos/<owner>/nginx-proxy-manager-mcp/readme` on 2026-10-13. “not documented” means the README does not establish the capability, not that it is absent. Auth guard means inbound MCP client authentication, distinct from NPM API login.

| Repository | Tool count documented | Dry-run support | Transport | Auth guard |
|---|---:|---|---|---|
| [euisuh (this server)](https://github.com/euisuh/nginx-proxy-manager-mcp) | 38 | `dry_run` on all mutating tools | stdio, Streamable HTTP, SSE | HTTP bearer token (`MCP_BEARER_TOKEN`); `/healthz` exempt |
| [b3nw](https://github.com/b3nw/nginx-proxy-manager-mcp/blob/725d323b96c5d4e88790b8c88ea790a1133fc2d1/README.md) | 14 named tools (13 catalog rows plus `list_instances`) | not documented | stdio, HTTP | HTTP bearer token (`NPM_MCP_AUTH_TOKEN`) |
| [omichelbraga](https://github.com/omichelbraga/nginx-proxy-manager-mcp/blob/c6568f0f090c8a087ac9f3a56ac468c139e0a3cb/README.md) | 66 | DELETE without `confirm: true` previews affected resources; general `dry_run` not documented | stdio, Streamable HTTP | Optional bearer token (`NPM_MCP_BEARER_TOKEN`); unset means no inbound auth |
| [drmogie](https://github.com/drmogie/nginx-proxy-manager-mcp/blob/91c4176b544de6b64b9d16ff6dc891a352951145/README.md) | 4 named tools (`npm_status`, `npm_hosts`, `npm_audit_log`, `npm_call`) | Changes show what will be sent and require `confirm`; `dry_run` not documented | not documented | not documented |

This server's implementations expose `dry_run` on every mutating tool, provide the one-shot `create_proxy_host_with_letsencrypt` workflow, and publish the Docker sidecar at `127.0.0.1:8000:8000`. These are verified in [`tools/`](nginx_proxy_manager_mcp/tools/), [`server.py`](nginx_proxy_manager_mcp/server.py), and [`docker-compose.yml`](docker-compose.yml). They do not establish that other servers lack equivalent capabilities.

## Quick start: Docker sidecar

The bundled `docker-compose.yml` starts both Nginx Proxy Manager and this MCP sidecar from source. If you already run NPM, copy only the `nginx-proxy-manager-mcp` service into your existing compose file.

```bash
git clone https://github.com/euisuh/nginx-proxy-manager-mcp.git
cd nginx-proxy-manager-mcp
cp .env.example .env
# edit .env — NPM_EMAIL / NPM_PASSWORD for an existing NPM user, plus MCP_BEARER_TOKEN for the sidecar
docker compose up -d
```

`NPM_URL` defaults to `http://app:81`, the NPM admin API on the internal Docker network. Leave it as-is when both services share a compose stack; point it at your NPM host otherwise.

To use the published GHCR image instead of building locally:

```yaml
services:
  nginx-proxy-manager-mcp:
    image: ghcr.io/euisuh/nginx-proxy-manager-mcp:latest
    restart: unless-stopped
    environment:
      NPM_URL: http://app:81
      NPM_EMAIL: ${NPM_EMAIL}
      NPM_PASSWORD: ${NPM_PASSWORD}
      MCP_TRANSPORT: http
      MCP_HOST: 0.0.0.0
      MCP_PORT: 8000
      NPM_READ_ONLY: ${NPM_READ_ONLY:-false}
      NPM_EXPOSURE_PROBE_URL: ${NPM_EXPOSURE_PROBE_URL:-}
      NPM_CERT_REUSE_MIN_DAYS: ${NPM_CERT_REUSE_MIN_DAYS:-30}
      NPM_TLS_PROBE_HOST: ${NPM_TLS_PROBE_HOST:-}
      NPM_TLS_PROBE_PORT: ${NPM_TLS_PROBE_PORT:-443}
      NPM_TLS_PROBE_CAFILE: ${NPM_TLS_PROBE_CAFILE:-}
      MCP_ALLOW_UNAUTHENTICATED: ${MCP_ALLOW_UNAUTHENTICATED:-false}
      MCP_BEARER_TOKEN: ${MCP_BEARER_TOKEN:-}
      MCP_ALLOWED_HOSTS: ${MCP_ALLOWED_HOSTS:-}
      MCP_ALLOWED_ORIGINS: ${MCP_ALLOWED_ORIGINS:-}
    ports:
      - "127.0.0.1:8000:8000"
```

Register the Streamable HTTP endpoint with Claude Code:

```bash
claude mcp add --transport http npm http://localhost:8000/mcp -H "Authorization: Bearer YOUR_TOKEN"
```

Or add it manually to an MCP client config:

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "url": "http://localhost:8000/mcp",
      "headers": {"Authorization": "Bearer YOUR_TOKEN"}
    }
  }
}
```

More examples live in [`examples/`](examples/): Claude Desktop, Claude Code, Cursor, and Windsurf.

## Quick start: uvx / pipx

If you do not want Docker, run it from PyPI (package `nginx-proxy-manager-mcp-server`):

```bash
NPM_URL=http://localhost:81 \
NPM_EMAIL=admin@example.com \
NPM_PASSWORD=... \
MCP_TRANSPORT=stdio \
uvx nginx-proxy-manager-mcp-server
```

Or from a local checkout:

```bash
git clone https://github.com/euisuh/nginx-proxy-manager-mcp.git
cd nginx-proxy-manager-mcp

NPM_URL=http://localhost:81 \
NPM_EMAIL=admin@example.com \
NPM_PASSWORD=... \
MCP_TRANSPORT=stdio \
uvx --from . nginx-proxy-manager-mcp
```

Or install it into an isolated environment:

```bash
pipx install nginx-proxy-manager-mcp-server
```

Version 0.6.0 on PyPI requires Python 3.12+. Version 0.7.0 targets Python 3.10+.

Claude Desktop (`claude_desktop_config.json`) launching it with uvx:

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "command": "uvx",
      "args": ["nginx-proxy-manager-mcp-server"],
      "env": {
        "NPM_URL": "http://localhost:81",
        "NPM_EMAIL": "mcp@example.com",
        "NPM_PASSWORD": "...",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

Claude Code, same launch:

```bash
claude mcp add npm \
  -e NPM_URL=http://localhost:81 -e NPM_EMAIL=mcp@example.com -e NPM_PASSWORD=... \
  -e MCP_TRANSPORT=stdio \
  -- uvx nginx-proxy-manager-mcp-server
```

To check a launch without touching NPM, list tools: tool listing makes no NPM request, and NPM is contacted on the first tool call.

## Quick start: stdio

Use stdio when you want the MCP client to launch the server process directly instead of talking to a sidecar.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
NPM_URL=http://localhost:81 \
NPM_EMAIL=admin@example.com \
NPM_PASSWORD=... \
MCP_TRANSPORT=stdio \
nginx-proxy-manager-mcp
```

Example client config:

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "command": "/path/to/nginx-proxy-manager-mcp/.venv/bin/python",
      "args": ["-m", "nginx_proxy_manager_mcp.server"],
      "env": {
        "NPM_URL": "http://localhost:81",
        "NPM_EMAIL": "admin@example.com",
        "NPM_PASSWORD": "...",
        "MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

## Configuration

| Variable | Required | Default | Description |
|---|---:|---|---|
| `NPM_URL` | yes | — | Base URL of the NPM admin API (`http://app:81` inside Docker) |
| `NPM_CA_FILE` | no | system trust | PEM CA bundle path used to verify an HTTPS `NPM_URL` (self-signed or private CA). Mount the file read-only when using Docker. |
| `NPM_VERIFY_TLS` | no | `true` | `false`, `0`, or `no` disables certificate verification for `NPM_URL` and logs a warning to stderr. Prefer `NPM_CA_FILE`; setting both fails startup. |
| `NPM_EMAIL` | yes | — | Email of the NPM user the server logs in as (see [NPM credential scope](#npm-credential-scope)) |
| `NPM_PASSWORD` | yes | — | That user's password |
| `NPM_READ_ONLY` | no | `false` | `1`, `true`, or `yes` enables read-only tools only. `0`, `false`, or `no` enables all tools. Values are trimmed and case-insensitive. Other values fail startup. |
| `NPM_DISABLED_TOOLS` | no | empty | Comma-separated tool names or `*` globs to leave unregistered, e.g. `delete_*,renew_certificate`. Applies on top of `NPM_READ_ONLY`. |
| `MCP_ALLOW_UNAUTHENTICATED` | no | `false` | Allow HTTP or SSE without a bearer token on a non-loopback bind |
| `MCP_TRANSPORT` | no | `sse` | MCP transport: `http` (alias `streamable-http`), `sse` (legacy), or `stdio` |
| `MCP_HOST` | no | `127.0.0.1` | Bind address for HTTP and SSE; Docker Compose sets `0.0.0.0` inside the container while publishing only to localhost |
| `MCP_ALLOWED_HOSTS` | no | unset | Additional exact HTTP Host values, comma-separated. Include the port when clients send one. |
| `MCP_ALLOWED_ORIGINS` | no | unset | Additional exact browser origins, comma-separated. Include the scheme and any non-default port. |
| `NPM_CERT_REUSE_MIN_DAYS` | no | `30` | A matching certificate must have more than this many days left to be reused. Accepts 0 through 3650. |
| `NPM_EXPOSURE_PROBE_URL` | no | unset | HTTP origin of the NPM listener for optional no-credentials exposure probes. |
| `NPM_ALLOW_ADVANCED_CONFIG` | no | `false` | `true` lets create and update tools send raw Nginx `advanced_config` directives. Off by default. |
| `NPM_TLS_PROBE_HOST` | no | unset | NPM TLS listener hostname or IP as seen by the MCP server. Enables certificate deployment checks. |
| `NPM_TLS_PROBE_PORT` | no | `443` | HTTPS port reachable from the MCP server. |
| `NPM_TLS_PROBE_CAFILE` | no | system trust | PEM CA bundle path on the MCP server. Mount the file read-only when using Docker. |
| `MCP_PORT` | no | `8000` | Bind port for HTTP and SSE |
| `MCP_BEARER_TOKEN` | no | — | Bearer token for Streamable HTTP and SSE requests |

Set `NPM_READ_ONLY=true` to expose only read-only tools.

`delete_certificate` and `delete_access_list` refuse to run while a host still uses the resource and return `{"ok": false, "used_by": [...]}`; pass `force=True` to override. `get_config_snapshot` exports hosts, redirects, streams and access lists as one JSON document (no passwords, keys or `advanced_config`) for backup or diffing.

Missing required variables make the server exit with a clear error at startup rather than fail on the first API call.

Both HTTP transports expose `GET /metrics` (Prometheus certificate expiry gauges, see the [TLS observatory guide](docs/tls-observatory.md)) and `GET /healthz`, an unauthenticated liveness endpoint that returns a small JSON response. It does not contact NPM or validate credentials; use it for container and reverse-proxy health checks only.

## NPM compatibility

Request bodies follow the JSON schemas in NPM's `backend/schema/` and were checked against tags v2.12.6, v2.13.0, and v2.16.0; v2.17.1 is covered by live CI only. NPM rejects unknown fields (`additionalProperties: false`), so version differences matter:

- NPM 2.13.0 removed `meta.letsencrypt_email` and `meta.letsencrypt_agree` and uses the NPM user's account email for Let's Encrypt. The server reads the version once from the unauthenticated `GET /api/` and only sends those fields to NPM older than 2.13; there, `email` is required.
- Update tools send only the fields in NPM's PUT schema (see [#19](https://github.com/euisuh/nginx-proxy-manager-mcp/issues/19)).

The live CI matrix exercises proxy, redirection, stream, and access-list updates, checks exposure findings against real access lists, and uploads a short-lived test certificate to check expiry parsing.

## Architecture

```text
┌───────────────┐   MCP over HTTP/stdio   ┌──────────────────────────┐
│ Claude/Cursor │ ─────────────────────► │ Nginx Proxy Manager MCP  │
│ / MCP client  │                        │ server.py + tools/       │
└───────────────┘                         └───────────┬──────────────┘
                                                       │ HTTP + Bearer JWT
                                                       ▼
                                           ┌──────────────────────────┐
                                           │ Nginx Proxy Manager API  │
                                           │ app:81 / localhost:81    │
                                           └──────────────────────────┘
```

- `nginx_proxy_manager_mcp/server.py` validates required env vars, builds the FastMCP app, registers every tool module, and serves Streamable HTTP, SSE, or stdio.
- `nginx_proxy_manager_mcp/npm_client.py` wraps `httpx`, exchanges the email/password for a JWT on first use, caches the token in memory, and re-authenticates once on `401`. HTTPX environment proxies and `SSL_CERT_*` CA overrides are disabled; use `NPM_CA_FILE` to trust a private CA. [HTTPX environment variables](https://www.python-httpx.org/environment_variables/) API errors carry bounded, redacted details. Certificate timeouts report uncertain completion.
- `nginx_proxy_manager_mcp/tools/` keeps one module per NPM resource. Adding a resource means adding one `register_*_tools(mcp, client)` function and one registration line.

Use `/readyz` to check whether the configured NPM account can list proxy hosts. The endpoint returns HTTP 503 if that API call fails and requires the MCP bearer token when configured.

Certificate issuance and renewal use longer timeouts. Pass `force_new=True` to either issuance tool to bypass reuse. The combined HTTPS tool verifies the saved certificate assignment, HTTPS enforcement, and Nginx deployment status. Deployment failures identify reused certificates in `reused_certificate`. If certificate issuance times out, `certificate_creation_uncertain` marks any candidate returned in `created_certificate` as unconfirmed. Check `list_certificates` before retrying or deleting a candidate. A timed-out host creation sets `proxy_creation_uncertain`.

Proxy and redirection host create and update tools accept `advanced_config`, `http2_support`, `hsts_enabled`, and `hsts_subdomains`. Proxy host tools also accept `locations`. Pass an empty list to clear custom locations. Supplying nonempty Nginx directives, including within custom locations, requires the operator to set `NPM_ALLOW_ADVANCED_CONFIG=true` on the MCP server. Omitted fields preserve existing directives, including in replacement location lists when the path matches exactly. Empty strings can clear the directives. MCP results and previews omit `advanced_config` recursively because directives can contain credentials. Changing a proxy upstream or redirect destination with hidden directives requires `preserve_advanced_config=True` or an explicit `advanced_config` value.

New or replacement location paths must start with `/` and use ASCII letters, digits, `/`, `.`, `_`, `~`, `-`, or percent-encoded bytes. The path is passed as a literal Nginx location prefix.

Clients that support MCP resources can attach `npm://hosts` for a compact routing inventory or `npm://certs/expiring` for the 30-day certificate report. Both resources are available in read-only mode.

Call `get_certificate_deployment` or read `npm://certs/deployment/{certificate_id}/{domain}` after renewal to compare NPM’s expiry with the verified leaf and get its SHA-256 fingerprint. The tool accepts an expected fingerprint. For continuous TLS monitoring, see the [TLS observatory guide](docs/tls-observatory.md).

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e . -r requirements-dev.txt
pytest -q
```

Live integration tests require `NPM_LIVE_URL` and `NPM_LIVE_DISPOSABLE=true`. They create and delete resources. Use a disposable instance. An unconfigured instance receives a randomly generated admin login by default. For an initialized disposable instance, provide its login through `NPM_LIVE_EMAIL` and `NPM_LIVE_PASSWORD`.

Tests mock the NPM API with [respx](https://lundberg.github.io/respx/), so the suite runs offline and touches no real infrastructure. CI runs the same command on every push and pull request.

## Releases

See [CHANGELOG.md](CHANGELOG.md) for release notes.

Tagged releases (`vX.Y.Z`) publish the `nginx-proxy-manager-mcp-server` package to PyPI via trusted publishing (`.github/workflows/publish.yml`) and multi-architecture Docker images to GitHub Container Registry:

- `ghcr.io/euisuh/nginx-proxy-manager-mcp:<version>` for tags such as `v0.2.0`
- `ghcr.io/euisuh/nginx-proxy-manager-mcp:<major>.<minor>` for semver tags
- `ghcr.io/euisuh/nginx-proxy-manager-mcp:latest` for the newest tagged release

Publishing requires the live NPM matrix to pass. Release builds use pinned actions and hash-verified Python dependencies. The Docker and PyPI workflows publish only on pushes to protected release tags that match the package version. Configure a GitHub tag ruleset for `v*.*.*` before releasing. Pull requests and manual runs build without publishing.

## Security

Anything that can reach this MCP server has the NPM permissions of the account in `NPM_EMAIL`, so it can change proxy hosts and certificates.

HTTP and SSE accept loopback Host values on any port plus a concrete bind hostname or IP by default. Requests with an Origin header must match an allowed origin. The default origins are `http://localhost`, `http://127.0.0.1`, and `http://[::1]` on `MCP_PORT`. Set `MCP_ALLOWED_HOSTS=mcp.example.com` when a reverse proxy forwards that Host, and add `MCP_ALLOWED_ORIGINS=https://mcp.example.com` if browser clients send that Origin. Native clients can omit Origin. `/healthz` is exempt from the Host and Origin checks; `/readyz` and `/metrics` are not. [MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)

### NPM credential scope

The server needs no NPM admin rights. It only calls `/api/tokens`, `/api/nginx/*`, and the unauthenticated `GET /api/`. It never touches users, settings, or the audit log. Create a dedicated NPM user (Users → Add User) instead of reusing your admin login:

- Permissions are per resource: proxy hosts, redirection hosts, streams, access lists, and certificates, each `manage`, `view`, or `hidden` (NPM `permission-object.json`). Grant `manage` only where the assistant should make changes.
- Item visibility `all` lets the user see hosts created by others; `user` limits it to items it created.
- For an inspect-only setup, pair a `view`-only NPM user with `NPM_READ_ONLY=true`. NPM enforces the first and the server enforces the second.
- On NPM 2.13+, Let's Encrypt registers with this user's email, so give it a real address.

### Deployment

- Do not expose the MCP endpoint publicly.
- Keep the Docker port bound to `127.0.0.1` unless you have another trusted network boundary.
- The bundled stack publishes the NPM admin UI at `127.0.0.1:81`. For remote administration, tunnel that port over SSH or explicitly bind it to a private VPN interface.
- HTTP and SSE bind to loopback by default. A non-loopback bind requires `MCP_BEARER_TOKEN` or an explicit `MCP_ALLOW_UNAUTHENTICATED=true` on a trusted network.
- Set `MCP_BEARER_TOKEN` for HTTP deployments that can be reached by anything beyond the local machine, and configure clients to send `Authorization: Bearer YOUR_TOKEN`.
- Use environment variables or a secrets manager for NPM credentials; do not commit `.env`.
- The NPM JWT lives in process memory, is sent only in the `Authorization` header, and is never logged or written to disk. Upstream errors strip known credentials and URL userinfo and cap the returned detail.
- Both Let’s Encrypt tools support DNS-01 for wildcard certificates. Certificate previews include a version-unknown note when the NPM version endpoint is unavailable.
- DNS-01 takes the DNS provider credentials as a tool argument, so they appear in the MCP client's transcript. NPM never returns them, and dry-run previews show `<redacted>`.
- Access-list results and dry runs blank passwords and remove password hints. During updates, use a blank password to retain an existing username’s password. Supply a password for new users.
- The container runs as a non-root user.

See [SECURITY.md](SECURITY.md) for reporting and deployment guidance.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Near-term priorities are broader NPM resource coverage and operational hardening.

## Listings

- [PyPI](https://pypi.org/project/nginx-proxy-manager-mcp-server/): `nginx-proxy-manager-mcp-server`.
- [Glama](https://glama.ai/mcp/servers/euisuh/nginx-proxy-manager-mcp): claimed listing, rated A for license, quality and maintenance.
- [awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers): listed under Cloud Platforms.
- [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.euisuh/nginx-proxy-manager-mcp): `io.github.euisuh/nginx-proxy-manager-mcp`.
- [MCPRush](https://mcprush.com/euisuh/nginx-proxy-manager-mcp).

Directory metadata lives in [`server.json`](server.json) (MCP Registry), [`glama.json`](glama.json) (Glama maintainer verification) and [`smithery.yaml`](smithery.yaml) (stdio launch config for Smithery-style directories).

## Limitations

- Covers proxy hosts, redirection hosts, streams, certificates, and access lists only. 404 hosts, users, audit log, and settings are not implemented.
- Certificates: Let's Encrypt (HTTP-01, or DNS-01 via a certbot DNS plugin NPM knows). No custom certificate upload or download.
- `update_access_list` replaces basic-auth users wholesale when `items` is given, and each item needs its password (NPM cannot return stored passwords).
- Integration tests against live NPM 2.12.6 and 2.17.1 containers cover login, version detection, CRUD round-trips, access-list rules, and certificate expiry parsing. Additional request shapes are checked with mocked tests.
- One NPM instance per server process; there is no multi-tenant or multi-host routing.
- HTTP bearer-token auth protects the HTTP endpoint, but there is no per-tool authorization after a client is authenticated.
- `/healthz` reports only process liveness, not NPM reachability.
- Written against the NPM v2 API; older or forked NPM builds may differ.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Adding a new NPM resource follows a fixed shape:

1. Create `nginx_proxy_manager_mcp/tools/<resource>.py` with a `register_<resource>_tools(mcp, client)` function.
2. Register it in `register_all()` in `nginx_proxy_manager_mcp/server.py`.
3. Add `tests/test_<resource>.py` covering each tool with respx-mocked NPM responses.
4. Regenerate the README tool table with `python docs/tools_table.py`.
5. Run `ruff check .` and `pytest -q`.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/).

## Author

Built and maintained by [Euisuh Jeong](https://github.com/euisuh) to manage a homelab reverse proxy from Claude Code.

## License

MIT — see [LICENSE](LICENSE).
