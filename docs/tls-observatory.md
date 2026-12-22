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

`npm_certificate_expiry_timestamp_seconds` reports the configured expiry as Unix time with an NPM `certificate_id` label. Certificates with missing or invalid expiry dates are omitted. If NPM cannot serve the inventory, the scrape fails with HTTP 503. The MCP tool `list_expiring_certificates` lists where each certificate is assigned, including TCP streams.

Alert on configured certificates with fewer than 14 days remaining, including expired certificates.

```promql
npm_certificate_expiry_timestamp_seconds - time() < 14 * 24 * 60 * 60
```

## Compare with deployed certificates

Use a [Prometheus Blackbox Exporter](https://github.com/prometheus/blackbox_exporter) HTTPS probe for each endpoint you operate. Label each probe target with the corresponding NPM `certificate_id`. For multiple NPM instances, also label both inventory and endpoint targets with the same deployment identifier, then include it in the join.

This query flags endpoints where a served certificate expires before the configured leaf certificate. Inspect the served leaf and intermediates to distinguish a pending deployment from an expiring intermediate. Monitor `probe_success` for transport and certificate-validation failures.

```promql
probe_ssl_earliest_cert_expiry
  < on(certificate_id) group_left
  npm_certificate_expiry_timestamp_seconds
```
