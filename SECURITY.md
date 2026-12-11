# Security Policy — ContextGuard (`odin`)

## Architecture & Security Controls
- **External backend**: ContextGuard runs an external FastAPI + PostgreSQL backend behind Caddy (automatic HTTPS). It is **not** a "Runs on Atlassian" app.
- **Cryptographic authentication**: Every Forge Remote request verifies the RS256 Forge Invocation Token (FIT) against Atlassian's JWKS with issuer, audience, and configured `app.id` checks. Agent MCP requests use separate short-lived SHA-256-hashed tokens (`odin_exec_...`); agent tokens are rejected on human endpoints and FIT tokens are rejected on MCP endpoints.
- **Multi-tenant isolation**: Site-level tenancy (`cloud_id` + `environment`) enforced by **forced PostgreSQL Row-Level Security (RLS)** on every tenant table under the least-privilege `odin_app` role (`NOSUPERUSER`, `NOBYPASSRLS`, `NOINHERIT`).
- **No stored Atlassian tokens**: `x-forge-oauth-user` and `x-forge-oauth-system` headers are used in-memory only and scrubbed by pre-persistence redaction before any logging or audit write.
- **Network isolation**: In production (`compose.prod.yaml`), only Caddy publishes ports 80 and 443. PostgreSQL, API, Worker, and MCP publish zero host ports.

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.

- **Contact**: `security@<PUBLIC_HOSTNAME>` *(TODO(verify): replace with monitored security alias before launch)*
- **Response target**: Acknowledgement within 48 hours; remediation plan within 7 days for confirmed high/critical issues.
- Include reproduction steps, affected endpoint/component, and impact assessment.
