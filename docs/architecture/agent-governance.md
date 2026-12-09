# ContextGuard (`odin`) Agent Governance Architecture

*Step 3 (M4 core): agent identities, immutable task contracts, deterministic policy engine, exclusive resource leases with fencing tokens, write gate, and recovery.*

## 1. Governance Model

- **Agent identity (`agent`)**: Registered by a human (`POST /v1/agents`), carrying owner, provider/model, environment, lifecycle status (`active`, `suspended`, `revoked`), and `trust_state` constrained to `'unrated'` only (set by humans; no automated trust promotion).
- **Immutable versioned contracts (`task_contract`)**: Humans create or amend task contracts (`POST /v1/task-contracts`). Amendments insert a new version (`version = prev + 1`, `amended_by = human_principal`). `odin_app` has `SELECT, INSERT` only, and trigger `trg_task_contract_immutable` rejects `UPDATE` and `DELETE` for all roles.
- **Scoped executions & credentials (`agent_execution`, `agent_credential`)**: Starting an execution (`POST /v1/agents/{id}/executions`) generates a short-lived bearer token (`odin_exec_<random>`), returns the raw token **once**, and stores only its SHA-256 hash (`token_hash`) scoped to `(tenant_id, repo, change_id, allowed_tools, expires_at)`.
- **Strict token separation**:
  - Human endpoints accept **only** verified Forge Invocation Tokens (FIT). `odin_exec_...` tokens are rejected (`401 unauthenticated`).
  - Agent & MCP endpoints accept **only** `odin_exec_...` tokens. FIT JWTs are rejected (`401 unauthenticated`).

## 2. Deterministic Policy Engine (`packages/policy`, pure functions, zero I/O)

- **`normalize_resource_path(repo, path)`**: Rejects absolute paths, `..` segments, null bytes, backslashes, control chars, empty segments, and over-long paths (> 512 chars); collapses `.` and duplicate slashes; applies Unicode NFC; strips trailing slash; casefolds by default (configurable) so `Auth/` and `auth/` cannot bypass a lease on case-insensitive filesystems.
- **`paths_overlap(a, b)`**: Segment-aware overlap (equal, ancestor, or descendant; directory globs `/**` / `/*` scope the directory prefix). `services/auth` overlaps `services/auth/login.py` but **never** overlaps `services/authz`.
- **`evaluate_task_contract(contract, action)`**: Deterministic evaluation order:
  1. Contract expiry (`contract_expired`)
  2. Repo match (`invalid_scope`)
  3. Allowed tools (`permission_denied`)
  4. Tool-call and files-touched budgets (`budget_exceeded`)
  5. Path normalization (`invalid_scope`)
  6. Prohibited globs — **prohibited always wins over allowed** (`invalid_scope`)
  7. Allowed globs (`invalid_scope`)
  8. Protected / `requires_approval` paths (`infra/migrations/**`, `pyproject.toml`, `uv.lock`, `package.json`, `compose.yaml`, `apps/forge/manifest.yml`, `**/.env*`, `**/*.pem`, `**/*.key`, `**/*secret*`) -> `approval_required` unless an approved `approval_request` exists.

## 3. Exclusive Lease Semantics & Fencing Tokens (`services/api/governance.py`)

- **Atomic acquisition**: Runs inside a single PostgreSQL `SERIALIZABLE` transaction paired with a per-`(tenant_id, repo)` transaction-scoped advisory lock (`pg_advisory_xact_lock`). Checks overlap against all `active` AND `revoked_frozen` unexpired leases; grants all-or-nothing or returns `409 lease_conflict` with conflict metadata (`owner_execution_id`, `resource_path`, `expires_at`, `status`). Retries `40001` serialization failures up to 5 times before returning `503 retryable_conflict`.
- **Idempotent acquire**: Retrying with the same `Idempotency-Key` and fingerprint returns the exact same `lease_id` and `fencing_token`.
- **Monotonic fencing tokens (`fencing_counter`)**: Strictly increasing `bigint` per `(tenant_id, repo)`. Any re-grant after expiry produces a higher token; `validate_resource_write`, `renew_resource_lease`, and `release_resource_lease` reject any non-current token with `409 stale_fencing_token`.
- **Lazy expiry + background sweep**: Every check compares `expires_at > now()` lazily so an expired lease is never valid even if the sweeper has not run yet. `odin-worker` also periodically marks expired leases `status = 'expired'`.

## 4. Recovery & Deterministic Anomaly Rules (No ML)

- **Human revoke (`POST /v1/executions/{id}/revoke`)**, **worker heartbeat timeout (`sweep_governance_once`)**, and **repeated-denial auto-suspension** (`anomaly_max_denials` within `anomaly_window_seconds`) all execute the exact same `freeze_execution(...)` path:
  1. Marks `agent_execution` `revoked` / `timed_out` / `suspended`.
  2. Sets `agent_credential.revoked_at = now()` (immediate auth failure).
  3. Moves active leases to **`revoked_frozen`**: the revoked agent can no longer write or renew, while other agents remain blocked until TTL expiry or an audited human `POST /v1/leases/{id}/override-release` with a mandatory reason.

## 5. Write Gate & Honest Enforcement Limits (`tools/odin-gate/`)

- `odin-gate validate` (used as a git `pre-commit` hook via `odin-gate install-hook` and in CI) and `odin-gate apply-patch` (controlled patcher that validates before writing) call `POST /v1/agent/validate-write` with `ODIN_EXECUTION_TOKEN`, `ODIN_LEASE_ID`, and `ODIN_FENCING_TOKEN`, exiting non-zero on any denial.
- **Honest enforcement boundary**: ContextGuard enforces leases and contracts **only** for writes that pass through `odin-gate`, the git pre-commit hook, CI checks, or `odin-gate apply-patch`. Direct local filesystem writes by a rogue process that bypasses the gate and commits without hooks are out of scope for this layer and are **not** claimed to be prevented.
