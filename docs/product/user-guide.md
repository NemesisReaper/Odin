# ContextGuard (`odin`) User Guide

> **Architecture notice:** ContextGuard uses an **external backend** (Forge Remote) hosted on a dedicated Linux VM behind HTTPS (Caddy + PostgreSQL with forced row-level security). It is **not** a "Runs on Atlassian" app.

## 1. Installation
1. Install the **odin** Forge app on your Jira site (and optionally Confluence on the same site; both product installations share a single site tenant keyed by `cloudId` + environment).
2. Open **Jira Settings -> Apps -> ContextGuard (Admin page)** to confirm:
   - API status is **Reachable**
   - Worker heartbeat is **Healthy**
   - Your Jira (and Confluence, if installed) installations appear under **Tenant & Product Installations**

## 2. First Run (Jira Issue Panel)
Open any Jira issue (e.g., `KAN-1`) and expand the **ContextGuard** issue panel:
1. **Refresh sources**: Click **Refresh sources** to fetch the issue summary, status, and any explicitly linked Confluence pages (fetched by page ID using your Atlassian user token). Once verified, the Change flips to `source_verified = true` and bounded excerpts + SHA-256 hashes appear under **Evidence**.
2. **Create a decision**: Under **Decision**, create a `Go`, `Hold`, or `Risk Accepted` verdict with deterministic conditions (`jira_issue_status`, `source_version_unchanged`, `evidence_fresh`, `test_result_pass`, `no_open_findings`, `approval_recorded`, `manual_attestation`). When a linked Confluence page changes or an observation goes stale, ContextGuard flips validity (`valid` -> `invalid` or `potentially_stale`) without ever altering your human verdict.
3. **Optional sample data**: Use **Load sample data [SAMPLE]** on the first-run checklist to preview the workflow; click **Remove sample data** at any time to clean it up.

## 3. Connecting an Coding Agent over MCP
ContextGuard exposes a typed MCP server (`mcp==2.3.0`, Streamable HTTP on port `8001`). By default, MCP is **local-only** and disabled on the public edge.

### Step A: Register an Agent & Issue a Short-Lived Execution Token (Human Only)
```bash
# 1. Register agent identity (requires human Forge Invocation Token)
POST /v1/agents
{ "name": "cursor-auth-agent", "owner": "alice", "provider": "anthropic", "model": "claude-sonnet" }

# 2. Create an immutable TaskContract scoped to a Change and repo paths
POST /v1/task-contracts
{
  "change_id": "<CHANGE_UUID>",
  "repo": "odin",
  "allowed_paths": ["services/auth/**"],
  "prohibited_paths": ["services/auth/secrets/**"],
  "allowed_tools": [
    "acquire_resource_lease",
    "renew_resource_lease",
    "validate_resource_write",
    "release_resource_lease",
    "get_change_context",
    "check_decision_validity"
  ],
  "max_tool_calls": 50,
  "max_files_touched": 10
}

# 3. Start an execution (raw token `odin_exec_...` is returned ONCE; stored SHA-256 hashed)
POST /v1/agents/<AGENT_UUID>/executions
{ "change_id": "<CHANGE_UUID>", "contract_id": "<CONTRACT_UUID>", "ttl_seconds": 1800 }
```

### Step B: Configure Your MCP Client
```json
{
  "mcpServers": {
    "contextguard": {
      "transport": "streamable-http",
      "url": "http://127.0.0.1:8001/mcp",
      "headers": {
        "Authorization": "Bearer odin_exec_<YOUR_SHORT_LIVED_TOKEN>"
      }
    }
  }
}
```

### Step C: Enforce Writes via `odin-gate`
Install the pre-commit write gate in your local repository so out-of-scope or stale-fencing-token writes are blocked:
```bash
odin-gate install-hook
export ODIN_API_URL=https://<YOUR_PUBLIC_HOSTNAME>
export ODIN_EXECUTION_TOKEN=odin_exec_<TOKEN>
export ODIN_LEASE_ID=<LEASE_UUID>
export ODIN_FENCING_TOKEN=<INTEGER>
```
> **Honest boundary:** `odin-gate` enforces writes passing through the git hook, controlled patcher (`odin-gate apply-patch`), or CI. Direct filesystem writes bypassing the gate are not prevented.
