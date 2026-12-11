# odin MCP server image (official MCP Python SDK, Streamable HTTP on port 8001).
# Multi-stage, non-root, pinned base, multi-arch (amd64/arm64). Build context: repo root.
FROM python:3.12.10-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.6.14 /uv /uvx /bin/

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY services ./services
COPY packages ./packages
COPY intelligence ./intelligence
RUN uv sync --frozen --no-dev --package odin-mcp-server --package odin-api

FROM python:3.12.10-slim-bookworm AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN groupadd --gid 10001 odin \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin odin

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=odin:odin services ./services
COPY --chown=odin:odin packages ./packages
COPY --chown=odin:odin intelligence ./intelligence

USER odin

EXPOSE 8001

HEALTHCHECK --interval=20s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import socket; s=socket.create_connection(('127.0.0.1', 8001), 2); s.close()"]

CMD ["python", "services/mcp-server/server.py"]
