# Monitor TLS certificate expiry

Scrape `/metrics` on the MCP server with either HTTP transport. The endpoint is available in read-only mode and uses the same bearer auth as the MCP connection.

```yaml
scrape_configs:
  - job_name: npm-certificates
    static_configs:
      - targets: ["127.0.0.1:8000"]
    authorization:
      credentials_file: /run/secrets/npm_mcp_bearer_token
```

`/metrics` is subject to the Host allowlist. When Prometheus scrapes by service name or pod IP, add that Host, for example `MCP_ALLOWED_HOSTS=nginx-proxy-manager-mcp:8000`, or the scrape gets 403.

`npm_certificate_expiry_timestamp_seconds` reports the configured expiry as Unix time with an NPM `certificate_id` label. Certificates with missing or invalid expiry dates are omitted. If NPM cannot serve the inventory, the scrape fails with HTTP 503. The MCP tool `list_expiring_certificates` lists where each certificate is assigned, including TCP streams.

Alert on configured certificates with fewer than 14 days remaining, including expired certificates.

```promql
npm_certificate_expiry_timestamp_seconds - time() < 14 * 24 * 60 * 60
```

## Compare with deployed certificates

Set `NPM_TLS_PROBE_HOST` to the NPM TLS listener hostname or IP reachable by the MCP server, such as `app` on the bundled Compose network. Read `npm://certs/deployment/42/app.example.com` with an MCP client after renewal. The resource works in read-only mode and uses the requested domain for TLS SNI and hostname verification. The probe uses port 443 by default. Set `NPM_TLS_PROBE_PORT` for a mapped listener port. The default CA store provides trust unless you set `NPM_TLS_PROBE_CAFILE` to a PEM CA bundle available to the MCP server.

`expiry_matches` means the served leaf passed TLS verification and has the same expiry as the selected NPM record. `served_expires_earlier` can indicate a certificate that has yet to be deployed, and `served_expires_later` can indicate a different active certificate. Use the returned `served_sha256` to identify the verified leaf. Call `get_certificate_deployment` with `certificate_id`, `domain`, and `expected_sha256` (64 hex digits from your trusted copy of the intended leaf) to get a `fingerprint_matches` result alongside the expiry comparison. `certificate_unverified` reports a TLS verification failure such as an expired leaf or an untrusted chain. The resource performs checks on demand and never renews certificates.

Use a [Prometheus Blackbox Exporter](https://github.com/prometheus/blackbox_exporter) HTTPS probe for each endpoint you operate. Label each probe target with the corresponding NPM `certificate_id`. For multiple NPM instances, also label both inventory and endpoint targets with the same deployment identifier, then include it in the join.

This query flags endpoints where a served certificate expires before the configured leaf certificate. Inspect the served leaf and intermediates to distinguish a pending deployment from an expiring intermediate. Monitor `probe_success` for transport and certificate-validation failures.

```promql
probe_ssl_earliest_cert_expiry
  < on(certificate_id) group_left
  npm_certificate_expiry_timestamp_seconds
```

Alert on a verified endpoint whose served chain expires in fewer than 14 days even if its NPM inventory record has already been renewed.

```promql
(probe_ssl_earliest_cert_expiry - time() < 14 * 24 * 60 * 60)
  and (probe_success == 1)
```
