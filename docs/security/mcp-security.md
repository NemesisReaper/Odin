# ContextGuard (`odin`) MCP Server Security Model

*SDK pinned: official `mcp==2.3.0` (`modelcontextprotocol/python-sdk`, pinned exactly in `services/mcp-server/pyproject.toml` and `uv.lock`), `MCPServer` over Streamable HTTP (`/mcp`, stateless JSON responses), local-only compose service `mcp` bound to `127.0.0.1:8001` (not routed through the Forge tunnel).*

## 1. Authentication & Authorization

- **Agent-only credentials**: Every tool call extracts `Authorization: Bearer <token>` from `Context.headers` and validates it via `authenticate_agent_token(engine, raw_token)`:
  - Rejects missing headers, non-`odin_exec_...` tokens, and Forge Invocation Tokens (`eyJ...`) with `unauthenticated`.
  - Computes `sha256(raw_token)` and resolves the tenant via `odin_lookup_agent_credential(token_hash)` (`SECURITY DEFINER`, `SET search_path = public, pg_temp`, `EXECUTE` granted only to `odin_app`).
  - Verifies credential is neither revoked nor expired, execution is `running`/`pending`, and agent is `active`.
- **Tenant isolation**: Tenant UUID comes **exclusively** from the verified credential record. All database work executes as `odin_app` (`NOBYPASSRLS`) inside `tenant_transaction(engine, tenant_id)` (`set_config('odin.tenant_id', ..., true)`).
- **No Atlassian tokens**: Neither the MCP server nor any agent ever receives `x-forge-oauth-user` or `x-forge-oauth-system` tokens.
- **Tool authorization**: Every call checks `tool_name` against both the credential's `allowed_tools` and the immutable `TaskContractSpec`. Every allow and deny is persisted in `policy_decision` and `audit_event`.

## 2. Typed Tool Surface & Schema Enforcement

| Tool | Mutating? | Strict Schema / Guardrails |
| --- | --- | --- |
| `acquire_resource_lease` | Yes (`idempotency_key` required) | Server-side path normalization (`packages/policy`), `SERIALIZABLE` overlap check, bounded `ttl_seconds`. |
| `renew_resource_lease` | Yes | Requires valid UUID `lease_id`, matching `owner_execution_id`, current `fencing_token >= 1`, non-expired active lease. |
| `validate_resource_write` | No (audited) | Server-side path normalization, lazy expiry, fencing token match, lease coverage, contract & approval evaluation. |
| `release_resource_lease` | Yes | Owner-only, current `fencing_token >= 1`; cannot release `revoked_frozen` leases. |
| `get_change_context` | No (read-only) | Scoped strictly to `agent_ctx.change_id`. Wraps `title` and `excerpt` with `{"untrusted_content": true, "value": ...}` and top-level `trust_boundary: "untrusted_external_data"`. |
| `submit_evidence` | Yes (`idempotency_key` required) | `evidence_type` strictly constrained to `Literal["code_derived_fact", "test_result", "agent_inference"]` (human/approved types rejected at JSON-schema validation); enforces excerpt size cap. |
| `request_human_approval` | Yes (`idempotency_key` required) | Creates a `pending` `approval_request` for a protected path; only a human FIT caller can decide it (`POST /v1/approvals/{id}/decide`). |

## 3. Untrusted-Data Handling & Prompt-Injection Boundary

- External Jira/Confluence text returned by `get_change_context` is explicitly tagged as untrusted external data (`trust_boundary: "untrusted_external_data"`, `untrusted_content: true`).
- Agents cannot mutate their own `task_contract` (`task_contract` is insert-only and human-FIT-only), cannot approve their own `approval_request`, and cannot bypass server-side path normalization.

## 4. Stable Error Codes

All tools return structured payloads `{ok: false, error: {code, message, trace_id, details?}}` using:
`unauthenticated`, `permission_denied`, `lease_conflict`, `stale_fencing_token`, `invalid_scope`, `approval_required`, `budget_exceeded`, `contract_expired`, `idempotency_conflict`, `validation_error`, `source_unavailable`.

Schema violations (wrong types, missing required fields, disallowed `evidence_type` enum values) are rejected at the MCP SDK protocol layer (`is_error = True`) before tool logic executes.
