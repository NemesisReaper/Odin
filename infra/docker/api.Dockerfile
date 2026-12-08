# odin API image (FastAPI). Build context: repo root.
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /uvx /bin/

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install dependencies first (cached layer), then the source.
COPY pyproject.toml uv.lock ./
COPY services ./services
COPY packages ./packages
COPY intelligence ./intelligence
RUN uv sync --frozen --no-dev --package odin-api

COPY infra/migrations ./infra/migrations

EXPOSE 8000
CMD ["uvicorn", "services.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
