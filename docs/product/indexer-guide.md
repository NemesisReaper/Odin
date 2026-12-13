# Indexer Guide (`odin-index`) — ContextGuard

`odin-index` parses a local git repository using Tree-sitter (Python and TypeScript/JavaScript) and uploads structural dependency edges (zero source code) to ContextGuard.

## 1. Register a Repository & Create an Ingest Token
In the Jira issue panel (**Impact -> Register repo & ingest token**) or via API:
1. Register a logical repository (`POST /v1/repositories`).
2. Mint a scoped ingest token (`POST /v1/repositories/{id}/ingest-tokens`, scope `graph:write`). The raw `odin_ing_...` token is shown **once** and stored only as a SHA-256 hash.

## 2. Run Locally
```bash
export ODIN_INGEST_TOKEN="odin_ing_<YOUR_TOKEN>"

# Index a single commit snapshot
uv run python tools/odin-index/odin_index.py snapshot \
  --repo . --commit HEAD \
  --repo-id <REPO_UUID> \
  --upload https://<YOUR_PUBLIC_HOSTNAME>

# Index a diff (maps changed hunks to AST symbols & extracts Jira keys like KAN-1)
uv run python tools/odin-index/odin_index.py diff \
  --repo . --base HEAD~1 --head HEAD \
  --repo-id <REPO_UUID> \
  --upload https://<YOUR_PUBLIC_HOSTNAME>
```

## 3. Optional `odin-architecture.yml`
Place `odin-architecture.yml` at the repository root to declare components, owners, allowed dependencies, and rules (`forbidden_import`, `layer_order`, `no_component_cycles`):
```yaml
components:
  - name: contracts
    paths: ["packages/contracts/**"]
    owner: platform-arch
  - name: auth-service
    paths: ["services/auth_service/**"]
    owner: auth-team
  - name: api-gateway
    paths: ["services/api_gateway/**"]
    owner: edge-team

allowed_deps:
  api-gateway: [contracts]
  auth-service: [contracts]

rules:
  - id: no-gateway-to-auth-internals
    kind: forbidden_import
    severity: high
    from_component: api-gateway
    to_component: auth-service
    description: "api-gateway must depend only on contracts"
```

## 4. CI Example (GitHub Actions)
```yaml
name: ContextGuard Dependency Graph
on: [push, pull_request]
jobs:
  index:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
      - uses: astral-sh/setup-uv@v5
      - run: uv sync --frozen
      - name: Upload structural graph diff
        env:
          ODIN_INGEST_TOKEN: ${{ secrets.ODIN_INGEST_TOKEN }}
        run: |
          uv run python tools/odin-index/odin_index.py diff \
            --repo . --base HEAD~1 --head HEAD \
            --repo-id "${{ vars.ODIN_REPO_ID }}" \
            --upload "${{ vars.ODIN_API_URL }}"
```
> Store `ODIN_INGEST_TOKEN` in CI secrets only; never pass it on the command line or log it. Revoke compromised tokens immediately via `POST /v1/ingest-tokens/{id}/revoke`.

## 5. Requirement Coverage Markers (`covers` edges)
`odin-index` extracts explicit test-to-requirement markers as **identifiers only** (never comments, never arbitrary strings) matching the strict regex `^[A-Z][A-Z0-9]{1,15}-[0-9]{1,8}#AC[1-9][0-9]*$`:

- **Python (`pytest`)**:
  ```python
  @pytest.mark.covers("KAN-1#AC1")
  def test_refresh_token_expiry(): ...
  ```
- **TypeScript / JavaScript**:
  ```ts
  covers("KAN-1#AC2");
  ```

Non-matching strings, variables, and comments are ignored. Matched markers emit static `covers` edges (`src_key` = test symbol/file, `dst_key` = requirement ID, `file`, `line_start`, `line_end`) that feed the traceability matrix.
