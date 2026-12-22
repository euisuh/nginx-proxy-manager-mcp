# Claude Code examples

## Streamable HTTP sidecar

```bash
claude mcp add --transport http nginx-proxy-manager http://localhost:8000/mcp
```

If `MCP_BEARER_TOKEN` is set, add the header:

```bash
claude mcp add --transport http nginx-proxy-manager http://localhost:8000/mcp \
  -H "Authorization: Bearer YOUR_TOKEN"
```

## stdio

```bash
claude mcp add nginx-proxy-manager \
  --env NPM_URL=http://localhost:81 \
  --env NPM_EMAIL=admin@example.com \
  --env NPM_PASSWORD=replace-me \
  --env MCP_TRANSPORT=stdio \
  -- /path/to/nginx-proxy-manager-mcp/.venv/bin/python -m nginx_proxy_manager_mcp.server
```
