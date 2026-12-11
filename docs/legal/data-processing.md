# Data Processing & Architecture Disclosure — ContextGuard (`odin`)

*Status: Draft for legal review. Last updated: 2026-12-10.*

## 1. Hosting Model
ContextGuard uses **Forge Remote** with an **external backend** running on a single hardened Linux VM (Docker Compose + PostgreSQL 16 + Caddy automatic HTTPS). It is **not** a "Runs on Atlassian" app.

## 2. What Leaves Atlassian Cloud
| Flow | Direction | Data Transmitted | Token Used |
| --- | --- | --- | --- |
| Issue panel / Admin page (`invokeRemote`) | Atlassian -> ContextGuard | Verified Forge Invocation Token (FIT), issue key, human decisions/actions | FIT + user OAuth token (only on explicit Refresh) |
| User-initiated Refresh (`POST /v1/changes/{id}/sources/refresh`) | ContextGuard -> Atlassian REST API | Read-only GET for Jira issue and explicitly linked Confluence pages by ID | Caller's `x-forge-oauth-user` (never persisted) |
| Source-change triggers (`avi:jira:updated:issue`, `avi:confluence:updated:page`) | Atlassian -> ContextGuard | Event metadata (issue key / page ID, version, status changelog) | FIT only (no OAuth token; zero outbound Atlassian calls) |

## 3. What Is Stored & Where
- **Primary database**: PostgreSQL 16 (`pgvector`) on the application VM inside a private Docker network (no host-published port).
- **Stored items**: Tenant site metadata, bounded excerpts (max 4,000 chars), SHA-256 content hashes, version numbers, decisions, condition evaluations, agent contracts/leases, and redacted audit events.
- **Never stored**: Full source documents, Atlassian OAuth tokens, raw agent execution tokens, or raw secrets (scrubbed pre-persistence by `odin_evidence.redaction`).
- **Backups**: Nightly `pg_dump` compressed and encrypted with AES-256-CBC (PBKDF2, 200,000 iterations) before off-VM sync; retained for 14 days by default.

## 4. Deletion vs. Append-Only Audit Trail (Design Trade-off)
ContextGuard maintains a per-tenant SHA-256 hash-chained `audit_event` table that rejects `UPDATE` and `DELETE` at runtime. When a tenant is purged (`POST /v1/admin/delete-my-data` or after the post-uninstall grace period):
- **Chosen strategy (`tombstone_and_purge`)**: Inside the tenant-verified `SECURITY DEFINER` function `odin_purge_tenant_data(...)`, all rows belonging to that `tenant_id` across all 33 tenant tables — **including `audit_event` payloads and chain rows** — are permanently deleted. One minimal non-personal `tenant_deletion_record` (storing `sha256(cloud_id)`, environment, timestamp, and row counts — zero PII or content) is retained as a compliance receipt.
- **Why this trade-off**: Compared to per-tenant crypto-shredding (which adds KMS operational complexity on a single-VM deployment), `tombstone_and_purge` guarantees physical erasure of all tenant payloads while leaving every other tenant's data and hash chain completely intact and verifiable (`verify_chain` continues to pass for all remaining tenants).

## 5. Sub-processors
| Sub-processor | Role | Data Exposed |
| --- | --- | --- |
| Atlassian Cloud | Host platform (Jira, Confluence, Forge) | All native customer content |
| VM Hosting Provider *(configured at deployment, e.g., Oracle Cloud / Hetzner)* | Compute & storage for external backend | Encrypted-in-transit API traffic & PostgreSQL storage |
| Off-VM Backup Object Storage *(configured via `BACKUP_REMOTE_TARGET`)* | Encrypted backup archive | AES-256 encrypted `.dump.enc` archives only (passphrase never stored with backups) |
| Let's Encrypt (via Caddy ACME) | TLS certificate issuance | Public hostname only (no customer data) |
