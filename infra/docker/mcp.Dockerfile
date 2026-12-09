# odin MCP server image (official MCP Python SDK, Streamable HTTP on port 8001).
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /uvx /bin/

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY services ./services
COPY packages ./packages
COPY intelligence ./intelligence
RUN uv sync --frozen --no-dev --package odin-mcp-server --package odin-api

EXPOSE 8001
CMD ["python", "services/mcp-server/server.py"]
