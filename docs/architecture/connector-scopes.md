# Step 2 Connector Scope Plan & Auth Design

*Checked against official Atlassian Forge, Jira Cloud, and Confluence Cloud documentation on 2026-12-09.*

## 1. Proposed Scope List (Step 2 Only)

Only scopes strictly required for Step 2 (authorized Jira & Confluence reads, Evidence refresh, and Jira/Confluence update events) are listed. No write scopes, Bitbucket scopes, or later-step scopes are included.

| Scope | Kind | Status | Feature(s) needing it | Could a narrower scope suffice? |
| --- | --- | --- | --- | --- |
| `read:jira-work` | Classic (Jira) | **Already requested** | 1. `GET /rest/api/3/issue/{key}` (summary, ADF description, status, labels, comments, `issuelinks`, `updated`).<br>2. `GET /rest/api/3/issue/{key}/remotelink` (Jira-to-Confluence remote links).<br>3. Receiving `avi:jira:updated:issue` Forge events. | **No.** While REST reads alone could use multiple granular scopes (`read:issue:jira`, `read:comment:jira`, `read:issue-meta:jira`), Atlassian's Forge Jira events reference explicitly requires `read:jira-work` for `avi:jira:updated:issue`, and `read:jira-work` is already installed. |
| `read:page:confluence` | Granular (Confluence v2) | **New** | `GET /wiki/api/v2/pages/{id}` and `GET /wiki/api/v2/pages?title=...&space-id=...` (with `body-format=atlas_doc_format` / `storage`), plus `version.number` and `version.createdAt` (and `/versions` if needed). | **No.** Narrowest Confluence REST API v2 scope that grants read access to page body and version metadata. |
| `read:space:confluence` | Granular (Confluence v2) | **New** | `GET /wiki/api/v2/spaces` to resolve a space key/name (e.g. `"Odin"`) to its v2 `spaceId` when fetching a page by title within a space. | **No.** Narrowest Confluence v2 scope for reading space IDs/keys. |
| `read:confluence-content.summary` | Classic (Confluence) | **New** | Receiving `avi:confluence:updated:page` Forge events on the remote trigger endpoint. | **No.** Atlassian's Forge Confluence events reference explicitly mandates `read:confluence-content.summary` for all page, live doc, and blog post events; granular scopes alone do not satisfy this event requirement. |
| `read:app-user-token` | Forge Remote | **New** | Enables `auth.appUserToken.enabled: true` on `odin-api-endpoint` so Forge delivers `x-forge-oauth-user` to `/v1/changes/{id}/sources/refresh` and retrieval-time access checks. | **No.** Required by Forge whenever any `endpoint` enables `appUserToken`. |

### Explicitly NOT requested in Step 2

| Scope | Why omitted |
| --- | --- |
| `read:app-system-token` | Step 2's webhook worker only marks dependent Evidence/Changes `stale` from event metadata and makes **no** background Atlassian API calls. Omitting it enforces least privilege; it will only be requested in a future step if background metadata-only polling/fetching is introduced. |
| `write:jira-work`, `write:comment:jira`, `write:confluence-content` | No write-back features in Step 2. |
| All Bitbucket, Jira Software, and Rovo scopes | Out of scope for Step 2. |

---

## 2. Auth Design Choice & Documented Conflicts / Nuances

### Design

1. **User-initiated reads (`x-forge-oauth-user`)**:
   - `POST /v1/changes/{id}/sources/refresh` and retrieval-time excerpt access re-checks use the signed-in caller's `x-forge-oauth-user` token (`endpoint.auth.appUserToken.enabled: true` on `odin-api-endpoint`).
   - Atlassian enforces that exact user's Jira and Confluence permissions. A `403` or `404` from Atlassian maps to `permission_denied` / `source_unavailable`, never marks `source_verified = true`, and never reveals whether an inaccessible item exists.
   - Tokens are used only in-memory for the outbound HTTP call and are **never** persisted to Postgres, `audit_event`, `event_inbox`, or logs.
2. **Event / webhook-driven background work (no token needed in Step 2)**:
   - `odin-events-endpoint` (receiving `avi:jira:updated:issue` and `avi:confluence:updated:page`) verifies the Forge Invocation Token (FIT), enqueues a deduplicated metadata-only record into `event_inbox`, and responds `2xx` within the 5-second Forge Remote event timeout.
   - Both `appUserToken` and `appSystemToken` remain disabled (`false`) on `odin-events-endpoint` in Step 2.
   - If a future step enables `appSystemToken` (`read:app-system-token`) for background reconciliation, that worker will store only hashes, version numbers, and freshness metadata — never content excerpts that a user might not be permitted to view.

### Documented Conflicts & Platform Nuances (checked 2026-12-09)

1. **Classic vs. granular scopes on Forge events**:
   - Atlassian recommends granular scopes for Confluence REST API v2 (`read:page:confluence`, `read:space:confluence`), **but** Forge's event references still mandate classic scopes (`read:jira-work` for `avi:jira:updated:issue`, and `read:confluence-content.summary` for `avi:confluence:updated:page`). Therefore Step 2 mixes granular REST scopes with the two classic event scopes.
2. **No user token on triggers**:
   - Per Atlassian's *Calling Atlassian app APIs from a remote*, `x-forge-oauth-user` is only sent when a user is in session; product event triggers run outside a user session and cannot deliver `appUserToken`. This aligns cleanly with our design (triggers only enqueue metadata and mark items `stale`).
3. **Event payload visibility**:
   - Product event payloads are generated under the app's installation permissions, not per-viewer. To avoid leaking restricted content, `event_inbox` stores only minimal routing/dedupe metadata (`source_type`, `source_external_id`, `event_type`, `timestamp`, `source_version`), never raw issue descriptions or Confluence page bodies.
4. **Cross-app API base URLs & Confluence installation**:
   - Forge delivers `app.apiBaseUrl` for the invoking product (e.g. `https://api.atlassian.com/ex/jira/<cloudId>`) and lists all installed product contexts in `app.installation.contexts` (including `https://api.atlassian.com/ex/confluence/<cloudId>` once installed on Confluence).
   - To call Confluence REST API v2 and receive `avi:confluence:updated:page` on `odin-labs.atlassian.net`, the app needs both:
     - `forge install --upgrade -e development --site odin-labs.atlassian.net --product jira`
     - `forge install -e development --site odin-labs.atlassian.net --product confluence`
   - `TODO(verify)`: confirm during `forge lint` whether adding `avi:confluence:updated:page` + Confluence scopes requires declaring `app.compatibility` (`jira` / `confluence`) on an existing Jira-only app, or whether `forge install --product confluence` works without changing `app.compatibility`.

---

## 3. Proposed `apps/forge/manifest.yml` Diff (Awaiting Approval)

```diff
   endpoint:
     - key: odin-api-endpoint
       remote: odin-backend
+      auth:
+        appUserToken:
+          enabled: true
+        appSystemToken:
+          enabled: false
+    - key: odin-events-endpoint
+      remote: odin-backend
+      route:
+        path: /v1/events/forge
+      auth:
+        appUserToken:
+          enabled: false
+        appSystemToken:
+          enabled: false
+  trigger:
+    - key: odin-source-events
+      endpoint: odin-events-endpoint
+      events:
+        - avi:jira:updated:issue
+        - avi:confluence:updated:page
+      filter:
+        ignoreSelf: true
   function:
     - key: resolver
       handler: jira-admin-page.handler
...
 permissions:
   scopes:
     - read:jira-work
+    - read:page:confluence
+    - read:space:confluence
+    - read:confluence-content.summary
+    - read:app-user-token
   external:
     fetch:
       backend:
         - remote: odin-backend
```

*(Note: `app.id`, `remotes`, and `permissions.external.fetch.backend` remain completely unchanged.)*

---

## 4. Sources (all checked 2026-12-09)

- [Forge Jira Events Reference](https://developer.atlassian.com/platform/forge/events-reference/jira/)
- [Forge Confluence Events Reference](https://developer.atlassian.com/platform/forge/events-reference/confluence/)
- [Forge Trigger Module Reference](https://developer.atlassian.com/platform/forge/manifest-reference/modules/trigger/)
- [Forge Endpoint Module Reference](https://developer.atlassian.com/platform/forge/manifest-reference/endpoint/)
- [Calling Atlassian App APIs from a Remote](https://developer.atlassian.com/platform/forge/remote/calling-product-apis/)
- [Jira Cloud OAuth 2.0 & Forge Scopes](https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/)
- [Confluence Cloud OAuth 2.0 & Forge Scopes](https://developer.atlassian.com/cloud/confluence/scopes-for-oauth-2-3LO-and-forge-apps/)
