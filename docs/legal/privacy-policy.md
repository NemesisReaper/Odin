# Privacy Policy — ContextGuard (`odin`)

*Status: Draft for legal review before Marketplace listing. Last updated: 2026-12-10.*

## 1. Overview
ContextGuard (`odin`) is an engineering-intelligence and AI-agent governance application for Atlassian Jira and Confluence Cloud. ContextGuard operates an **external backend** (Forge Remote) hosted on a dedicated Linux virtual machine — it is **not** a "Runs on Atlassian" app.

## 2. Information We Process
- **Atlassian tenant & identity metadata**: Site `cloudId`, `siteUrl`, Forge `installationId` per product, environment type, and Atlassian `accountId` of users performing authenticated actions.
- **Bounded engineering excerpts & hashes**: Short, length-capped excerpts (default max 4,000 characters), version numbers, statuses, and SHA-256 content hashes of Jira issues and explicitly linked Confluence pages fetched on user-initiated refresh. We do **not** store full Jira or Confluence documents.
- **Governance & decision records**: Human Go/Hold/Risk Accepted decisions, condition definitions, tri-state evaluation results, agent identities, task contracts, resource leases, and tamper-evident audit logs.
- **Credentials we NEVER store**: Atlassian OAuth tokens (`x-forge-oauth-user`, `x-forge-oauth-system`) and Forge Invocation Tokens are never persisted to the database, logs, or audit payloads. Agent execution tokens are stored strictly as SHA-256 hashes.

## 3. How We Use Information
We process data solely to provide engineering decision tracking, source staleness detection, release readiness evaluation, and agent lease enforcement for your Atlassian site. We do **not** sell customer data, use it for advertising, or train machine-learning models on it.

## 4. Data Isolation & Security
- Every customer site is isolated at the PostgreSQL layer using **forced Row-Level Security (RLS)** enforced against a least-privilege non-superuser role (`odin_app`, `NOBYPASSRLS`).
- All traffic between Atlassian Cloud and ContextGuard is encrypted via HTTPS (TLS 1.2+/1.3).
- Nightly database backups are encrypted at rest with AES-256 before leaving the host.

## 5. Retention & Deletion
- Active tenant data is retained while at least one product installation remains active.
- Uninstalling all product installations schedules automatic permanent deletion after **30 days** (configurable grace period).
- Site administrators can trigger **immediate permanent deletion** at any time via **Jira Admin -> ContextGuard -> Delete my data immediately** (`POST /v1/admin/delete-my-data`).
- Upon deletion, all tenant data and audit event payloads are purged, leaving only a minimal non-personal deletion receipt (SHA-256 hash of `cloudId`, timestamp, and purged row counts).

## 6. Contact
For privacy inquiries or data-subject requests, contact: `privacy@<PUBLIC_HOSTNAME>` *(TODO(verify): replace with real domain contact before launch)*.
