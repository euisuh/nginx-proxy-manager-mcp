# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Tags: <https://github.com/euisuh/nginx-proxy-manager-mcp/releases>.

## [Unreleased]

### 0.7.0 (pending publication)

- `create_*`, `update_*` and `enable_*` tools return `ok: false` with the saved host when NPM reports `meta.nginx_online` false (Nginx rejected the config).
- Reject duplicate location paths; location `forward_host` may carry an upstream path (`svc/v1`) so NPM-created locations round-trip.
- Dry-run previews show `advanced_config` as `<hidden: N bytes>` instead of omitting it.
- Certificate background jobs run on daemon threads, so shutdown no longer waits for a stalled certificate request. Jobs do not survive a restart.
- Add `NPM_DISABLED_TOOLS` to unregister tools by name or glob.

- The MCP server offers 38 tools for proxy hosts, redirects, streams, access lists, and certificates.
- Add `get_config_snapshot`, a read-only JSON export of hosts, redirects, streams and access lists without secrets.
- `delete_certificate` and `delete_access_list` refuse to delete a resource that hosts still use unless `force=True`.
- Upstream hosts (`forward_host`, `forwarding_host`, location hosts) accept underscores, so Docker container names like `stack_web_1` work.
- Add `NPM_CA_FILE` and `NPM_VERIFY_TLS` for HTTPS NPM instances with a private CA or self-signed certificate.
- Serialize enable and disable of redirection hosts and streams like proxy hosts.
- Add Streamable HTTP on `/mcp` and authenticated NPM readiness checks and read-only audit resources.
- Support DNS-01 and wildcard certificates, including certificate get and delete tools.
- Fix Let’s Encrypt payloads for NPM 2.13+ and report uncertain completion on timeouts.
- Add custom proxy locations, advanced host settings, and access-list password preservation.
- Support Python 3.10+ and cover NPM 2.12.6 and 2.17.1 in live CI.
- Certificate and access-list write errors keep NPM's reason (rate limit, DNS plugin error) with payload secrets scrubbed.
- Background certificate jobs report the redacted error message, not only the exception class.
- `/healthz` answers before the Host allowlist, so probes with `Host: <podIP>` work when bound to `0.0.0.0`.

## [0.6.0] - 2026-10-18

- `NPM_READ_ONLY=true` registers only `list_`, `get_` and `find_` tools.
- `domain`, `enabled` and `compact` filters on list tools.
- Add `find_host_by_domain` and `list_expiring_certificates` (32 tools).

## [0.5.2] - 2026-10-16

- Richer tool and parameter descriptions for all 30 tools. No behavior change.

## [0.5.1] - 2026-10-13

- First PyPI release (`nginx-proxy-manager-mcp-server`).
- Fix: update tools send only fields NPM's PUT schema accepts (#19).

## [0.5.0] - 2026-07-24

- Ruff CI gate, community templates and client examples, installable package layout.

## [0.4.0] - 2026-07-24

- Input validation and clearer API errors.

## [0.3.0] - 2026-07-24

- Optional bearer auth for SSE; redirection host and stream tools.

## [0.2.0] - 2026-07-24

- `dry_run` previews for mutating tools; proxy host certificate workflow.

## [0.1.0] - 2026-07-24

- Initial release: MCP transport polish, GHCR Docker images.

[Unreleased]: https://github.com/euisuh/nginx-proxy-manager-mcp/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/euisuh/nginx-proxy-manager-mcp/releases/tag/v0.6.0
