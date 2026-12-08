# odin

Monorepo for **ContextGuard**, an engineering-intelligence app for Jira, Confluence and Bitbucket
(Atlassian Codegeist 2026, Apps for Software Teams). The Forge app in `apps/forge` is a thin UI
that forwards authenticated calls via Forge Remote to the FastAPI backend in `services/api`.

## Quickstart

```bash
cp .env.example .env               # 1. local config (no secrets committed)
uv sync                            # 2. Python 3.12 workspace (services, packages, intelligence)
make up                            # 3. Postgres+pgvector and the API on :8000
make migrate                       # 4. Alembic migrations
curl localhost:8000/health         # 5. expect db: ok, pgvector: true
make test && make lint             # 6. pytest + ruff
make up PROFILE=dev                # 7. add the Cloudflare quick tunnel
export REMOTE_BASE_URL=$(make -s tunnel-url)   # 8. public HTTPS URL for Forge Remote
(cd apps/forge && npm ci && cd static/main-custom-ui && npm ci)  # 9. JS deps (Node 24, see .nvmrc)
make forge-build                   # 10. build Custom UI, deploy to development
```

## Layout

| Path | What |
| --- | --- |
| `apps/forge` | Forge app (Custom UI admin page + issue panel). Own npm project. |
| `services/api` | FastAPI backend (Forge Remote target), FIT auth. |
| `services/mcp-server` | MCP server (placeholder). |
| `packages/policy`, `packages/evidence` | Shared Python packages. |
| `intelligence/*` | Intelligence modules (placeholders). |
| `infra/docker`, `infra/migrations` | Dockerfiles, DB init, Alembic. |
| `docs/architecture` | Forge constraints, scope plan, environments. |
| `tests/` | unit, integration, security, e2e. |
