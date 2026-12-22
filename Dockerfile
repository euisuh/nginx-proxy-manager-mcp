FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

LABEL org.opencontainers.image.source="https://github.com/euisuh/nginx-proxy-manager-mcp"

WORKDIR /app

RUN groupadd -r npmcp && useradd -r -g npmcp npmcp

COPY requirements-runtime.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-runtime.txt

COPY pyproject.toml README.md LICENSE ./
COPY nginx_proxy_manager_mcp ./nginx_proxy_manager_mcp
RUN python -m pip install --no-cache-dir --no-deps --no-build-isolation .

USER npmcp

CMD ["nginx-proxy-manager-mcp"]
