# odin API image (FastAPI) — multi-stage, non-root, pinned base, multi-arch (amd64/arm64).
# Build context: repo root.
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
RUN uv sync --frozen --no-dev --package odin-api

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
COPY --chown=odin:odin infra/migrations ./infra/migrations

USER odin

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
    CMD ["sh", "-c", "python -c \"import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\\\"PORT\\\", \\\"8000\\\")}/health', timeout=2)\""]

CMD ["sh", "-c", "exec uvicorn services.api.main:app --host 0.0.0.0 --port ${PORT:-8000} --no-access-log"]
