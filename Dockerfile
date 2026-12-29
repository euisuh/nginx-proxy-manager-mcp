FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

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
