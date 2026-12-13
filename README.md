# odin

<!-- INVENTORY:START -->
**ContextGuard (`odin`)** is a deterministic engineering-intelligence and agent-governance Forge app for software teams using Jira and Confluence. It gives engineering leads tenant-isolated evidence, exclusive agent write leases with fencing tokens, continuous decision drift detection, static blast-radius analysis, and requirements traceability.

- **Install link**: `<INSTALL_LINK_PLACEHOLDER>` *(populated upon production deploy)*
- **Full inventory**: see [docs/product/capability-inventory.md](docs/product/capability-inventory.md)

| Capability Status | Count |
| :--- | ---: |
| Working (tested & verified) | 29 |
| Partial (scoped / pending prod config) | 2 |
| Roadmap (not yet built) | 8 |

**Honest Limits**
- Static dependency analysis covers Python and TypeScript/JavaScript only (no runtime tracing).
- Ambiguity detection uses deterministic English-only lexicon and heuristic rules (no LLM).
- All intelligence engines are deterministic and non-LLM.
- Backend runs externally via Forge Remote (not Runs on Atlassian).
- Graph freshness equals the timestamp of the last local/CI odin-index snapshot upload.
- Ingest-token uploads represent the uploader's claims and are scoped to one registered repository.
<!-- INVENTORY:END -->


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
