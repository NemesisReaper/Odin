# Terms of Service — ContextGuard (`odin`)

*Status: Draft for legal review before Marketplace listing. Last updated: 2026-12-10.*

## 1. Acceptance
By installing or using ContextGuard (`odin`) on an Atlassian Cloud site, you agree to these Terms on behalf of your organization.

## 2. Service Description & Honest Boundaries
- ContextGuard provides deterministic engineering decision-drift tracking, release readiness checks, and AI-agent lease/write-gate governance via an external Forge Remote backend.
- **Human authority**: ContextGuard never automatically changes a human Go/Hold/Risk Accepted verdict and never auto-approves releases or protected-path changes.
- **Enforcement boundary**: Resource leases and write-gate validation enforce only writes that pass through `odin-gate` (git hook, controlled patcher, or CI) or the MCP server. Direct filesystem or repository writes that bypass the gate are outside the enforcement boundary.

## 3. Customer Responsibilities
- Maintain appropriate Atlassian Jira/Confluence permissions for users accessing ContextGuard.
- Keep issued short-lived agent execution tokens (`odin_exec_...`) confidential and revoke compromised executions promptly via the Jira panel or API.

## 4. Availability & Support
During hackathon/beta operation, ContextGuard is provided "as is" on a best-effort basis without a formal uptime SLA. See `docs/product/support.md` for support channels.

## 5. Termination & Data Deletion
You may uninstall ContextGuard at any time via Atlassian Marketplace / Manage Apps or trigger immediate data deletion from the ContextGuard Admin page. Upon uninstallation of all product instances, tenant data is permanently deleted after the configured 30-day grace period.
