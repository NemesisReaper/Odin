# ContextGuard Scope Plan

*Checked against Atlassian Forge OAuth 2.0 scope documentation on 2026-12-09.*

## Currently requested in `apps/forge/manifest.yml`

| Scope | Why it is present today |
| --- | --- |
| `read:jira-work` | Default scope from the initial Jira app install; retained so no existing permission is dropped. |

### Forge Remote token decision (bootstrap)

Neither `auth.appSystemToken` (`read:app-system-token`) nor `auth.appUserToken` (`read:app-user-token`) is enabled on `odin-api-endpoint` yet. The issue panel only calls `GET /v1/whoami`, which authenticates solely with the Forge Invocation Token (FIT) in the `Authorization: Bearer <FIT>` header and does not call any Atlassian product REST API from the backend. We will enable them only when backend features actually need to call Jira, Confluence, or Bitbucket APIs.

## Planned scopes (not yet requested)

Every scope below is **not yet requested** in `apps/forge/manifest.yml`. Adding any of them will trigger a Forge major-version upgrade requiring site-admin approval.

### Forge Remote auth tokens

| Scope | Feature that needs it | Status |
| --- | --- | --- |
| `read:app-system-token` | Background ingestion, indexing, and webhook-triggered syncs calling Atlassian APIs as the app (`x-forge-oauth-system`). | not yet requested |
| `read:app-user-token` | User-scoped UI reads/actions enforcing the signed-in user's Jira/Confluence permissions (`x-forge-oauth-user`). | not yet requested |

### Jira Cloud

| Scope | Feature that needs it | Status |
| --- | --- | --- |
| `read:jira-user` | Resolving assignees, reporters, and reviewers for coordination and ownership intelligence. | not yet requested |
| `write:jira-work` | Posting ContextGuard review comments, risk summaries, and verification updates on issues. | not yet requested |
| `read:issue:jira` | Granular issue detail reads and Jira product event triggers (`avi:jira:created:issue`, `avi:jira:updated:issue`). | not yet requested |
| `read:issue-meta:jira` | Reading issue types, fields, and project metadata for dependency and risk analysis. | not yet requested |
| `read:issue.property:jira` | Reading structured ContextGuard metadata stored on Jira issue properties. | not yet requested |
| `write:issue.property:jira` | Storing lightweight ContextGuard pointers/status on Jira issue properties. | not yet requested |
| `read:comment:jira` | Ingesting issue discussion threads for intent and decision-drift extraction. | not yet requested |
| `write:comment:jira` | Posting automated ContextGuard summaries and drift alerts as issue comments. | not yet requested |
| `read:comment.property:jira` | Reading comment-level metadata for idempotent bot comments. | not yet requested |
| `read:project:jira` | Mapping projects and components for organizational memory and coordination. | not yet requested |
| `read:sprint:jira-software` | Reading Jira Software sprint boundaries for delivery risk and calibration. | not yet requested |
| `read:board-scope:jira-software` | Reading board/backlog context for team coordination signals. | not yet requested |

### Confluence Cloud

| Scope | Feature that needs it | Status |
| --- | --- | --- |
| `read:page:confluence` | Ingesting ADRs, RFCs, and design specs for organizational memory and decision-drift detection. | not yet requested |
| `read:space:confluence` | Scoping ingestion and tenant boundaries by Confluence space. | not yet requested |
| `read:content-details:confluence` | Reading page metadata, version history, and authors. | not yet requested |
| `read:comment:confluence` | Capturing design review discussions on specs and ADRs. | not yet requested |
| `search:confluence` | CQL search to link Jira issues to relevant design docs and past decisions. | not yet requested |

### Bitbucket Cloud

| Scope | Feature that needs it | Status |
| --- | --- | --- |
| `read:repository:bitbucket` | Reading repository metadata, branches, and file trees for dependency and semantic-change analysis. | not yet requested |
| `read:pullrequest:bitbucket` | Ingesting pull requests, diffs, and review comments for semantic-change, risk, and verification intelligence. | not yet requested |
| `read:pipeline:bitbucket` | Reading CI/CD pipeline results for verification and calibration signals. | not yet requested |
| `read:workspace:bitbucket` | Resolving workspace membership and repository inventory. | not yet requested |

## Sources

- [Forge Permissions Reference](https://developer.atlassian.com/platform/forge/manifest-reference/permissions/) (checked 2026-12-09)
- [Jira Cloud Platform Scopes](https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/) (checked 2026-12-09)
- [Confluence Cloud Scopes](https://developer.atlassian.com/cloud/confluence/scopes-for-oauth-2-3LO-and-forge-apps/) (checked 2026-12-09)
- [Bitbucket Cloud Forge Scopes](https://developer.atlassian.com/platform/forge/manifest-reference/scopes-for-bitbucket/) (checked 2026-12-09)
