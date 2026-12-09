# Atlassian Forge Platform Constraints for ContextGuard

> **Product:** ContextGuard (`odin`) — Engineering-intelligence Forge app with an external FastAPI backend reached via Forge Remote, backed by Postgres + `pgvector`, integrating Jira, Confluence, and Bitbucket.
> **Verification date:** All live Atlassian developer documentation checked **2026-12-09**.

---

## 1. Runtime Versions, Memory & Ephemeral Disk

- **Supported Node.js runtimes (`app.runtime.name`):**
  - `nodejs26.x` (recommended)
  - `nodejs24.x`
  - `nodejs22.x`
  - Legacy JavaScript sandbox runtime is deprecated and ceased functioning on February 28, 2025.
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/ (checked 2026-12-09)
- **CPU architecture (`app.runtime.architecture`):** `x86_64` (default) or `arm64` (`arm64` is not available on Atlassian Government Cloud).
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/ (checked 2026-12-09)
- **Memory per invocation (`app.runtime.memoryMB`):**
  - Default: **512 MB**
  - Allowed range: **128 MB** to **1,024 MB** (max **1,024 MB**). Increasing memory also scales CPU allocation.
  - Overridable per function via `modules.function[].runtime.memoryMB`.
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/ , https://developer.atlassian.com/platform/forge/manifest-reference/modules/function/ , https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **Ephemeral disk space (`/tmp`):** **512 MB** per invocation; only guaranteed for a single invocation and may be cleared between executions.
  - Source: https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **Manifest size limit:** **200 KB** maximum for `manifest.yml`.
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/ (checked 2026-12-09)

---

## 2. Invocation Time Limits & Rate Limits

### Execution Time Limits by Module Type

| Module / Invocation Type | Default Timeout | Max Timeout | Notes | Source |
| :--- | :--- | :--- | :--- | :--- |
| Standard `function` / UI resolver | 25s | 25s | Hard limit before invocation is stopped. | https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09) |
| UI module invoking Forge Remote (`invokeRemote` via `@forge/bridge`) | 25s | 25s | Same 25s cap as UI modules; no automatic retries. | https://developer.atlassian.com/platform/forge/limits-invocation/ , https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09) |
| Async event consumer (`consumer` module) | 55s | 900s | Configure `timeoutSeconds` (1–900) on the referenced `function` module. Single outbound `fetch` timeout in async events: **180s** (only reachable with long-running functions). | https://developer.atlassian.com/platform/forge/limits-invocation/ , https://developer.atlassian.com/platform/forge/manifest-reference/modules/function/ (checked 2026-12-09) |
| Scheduled trigger (`scheduledTrigger` module -> Forge function) | 55s | 900s | Configure `timeoutSeconds` (1–900) on the referenced `function` module. If a function is shared across multiple modules, the lowest `timeoutSeconds` applies. | https://developer.atlassian.com/platform/forge/limits-invocation/ , https://developer.atlassian.com/platform/forge/manifest-reference/modules/function/ (checked 2026-12-09) |
| Events & scheduled triggers delivered to Forge Remote | 5s | 5s | Applies to remote backends receiving Atlassian app/lifecycle events or scheduled triggers directly. | https://developer.atlassian.com/platform/forge/limits-invocation/ , https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09) |
| Web trigger (`webtrigger`), `action`, `rovo:agentConnector` | 55s | 55s | **Current documented value: 55s.** See conflict note below. | https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09) |

> **Documented conflict note (25s vs 55s on web triggers and actions):** Older Forge documentation and community references frequently cited a **25s** timeout for web triggers and actions (matching standard functions). As of the live *Invocation limits* page (last updated Sep 1, 2026), Atlassian explicitly lists **55 seconds** for `webtrigger`, `action`, and `rovo:agentConnector` modules, while `manifest-reference/modules/web-trigger/` and `runtime-reference/web-trigger/` defer directly to *Invocation limits*. Whether an `action` backed by a Forge Remote `endpoint` (rather than a hosted `function`) inherits the 55s action cap or the 25s UI remote contract is **not confirmed** in the live docs.
> Sources: https://developer.atlassian.com/platform/forge/limits-invocation/ , https://developer.atlassian.com/platform/forge/manifest-reference/modules/web-trigger/ , https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-action/ (checked 2026-12-09)

### Related Invocation Rate & Module Limits

- **User-led invocations (fixed 1-minute window):** **1,200/min** per user per installation; **7,000/min** and **300/sec** (whichever is hit first) per installation.
  - Source: https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **Web trigger management API:** Get `1,000/min`, Create `500/min`, Delete `500/min` (per app/env/context or web trigger ID).
  - Source: https://developer.atlassian.com/platform/forge/limits-web-trigger/ (checked 2026-12-09)
- **Scheduled triggers:** Max **5** scheduled trigger modules per app; max **1** with `fiveMinute` interval.
  - Source: https://developer.atlassian.com/platform/forge/limits-scheduled-trigger/ (checked 2026-12-09)

---

## 3. Async Events API (`@forge/events` Queue)

- **Timeouts:** Default consumer timeout is **55s**; configurable up to **900s** (15 minutes) via `timeoutSeconds: 1..900` on the consumer's `function` module in `manifest.yml`. Single outbound `fetch` call inside a long-running async consumer is capped at **180s**.
  - Sources: https://developer.atlassian.com/platform/forge/runtime-reference/async-events-api/ , https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **Queue push & payload limits (per installation):**
  - Max **50 events** per `queue.push()` request; max **500 events/minute**.
  - Max **200 KB** combined payload per push request; max **100 KB** per individual event when the consumer function specifies `timeoutSeconds > 55`.
  - Max **4 KB** for `retryData`.
  - Max **900s** (15 min) for `delayInSeconds` (`0`–`900`).
  - Max **1,000** cyclic async push requests originating from a single initial invocation.
  - Concurrency control: optional `concurrency: { key, limit }` on `PushEvent` (scoped per installation across queues).
  - Sources: https://developer.atlassian.com/platform/forge/limits-async-events/ , https://developer.atlassian.com/platform/forge/runtime-reference/async-events-api/ (checked 2026-12-09)
- **Delivery, retry, and retention behaviour:**
  - **At-least-once** delivery within a **24-hour** retention window (extendable by up to 72 hours to **96 hours** total for platform-level errors or platform degradation).
  - Automatic retries use **exponential backoff** up to approximately **15 minutes** between attempts until delivery succeeds (no retry request, app-level error, or platform-level error).
  - If the retention window is exceeded due to **app-level errors**, the event is **dropped**. If exceeded due to **platform-level errors**, automatic retries stop without dropping the event.
  - Custom app-initiated retries via `InvocationError` support `retryAfter` capped at **900s**.
  - Retried deliveries receive `retryContext` (`retryCount` — not incremented by platform errors — `retryReason`, `retryData`, `retentionWindow`).
  - Source: https://developer.atlassian.com/platform/forge/runtime-reference/async-events-api/ (checked 2026-12-09)

---

## 4. Forge Remote Event & Lifecycle Delivery

- **Contract:** HTTP `POST` over HTTPS to the manifest-configured `endpoint` (`remote` + `route.path`).
- **Timeout:** **5 seconds** hard timeout.
- **Trigger `filter.ignoreSelf` limitation (verified via `forge lint` on 2026-12-09):** `filter.ignoreSelf: true` works only with Jira events (`Trigger filtering with ignoreSelf works only with Jira events`). Confluence triggers must be declared separately and filter `selfGenerated: true` in the remote handler.
- **Status codes & redirects:** Only `2xx` counts as success. `3xx` redirects are **not followed** and are treated as errors. `401` indicates JWT (FIT) validation failure.
- **Redelivery on non-2xx or timeout:**
  - Automatic retries with a fixed **60-second** delay per attempt, up to a maximum of **4 attempts**.
  - `retryOptions` cannot be customized for remote invocations; `retryData` is always `null`.
  - Request body includes `retryContext` with `retryCount`, `retryData: null`, and `retryReason` (`INVALID_REMOTE_INVOCATION_ERROR`, `TIMEOUT_ERROR`, or `INVALID_FORGE_INVOCATION_TOKEN`).
- **Architectural rule:** Remote event/lifecycle handlers **must** validate the FIT, enqueue the payload onto an internal durable queue, and return `2xx` well within 5s.
- Sources: https://developer.atlassian.com/platform/forge/remote/sending-product-events/ , https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09)

---

## 5. `invoke` / `invokeRemote` Payload Limits

- **Front-end invocation request payload (`invoke` and `invokeRemote` via `@forge/bridge`):** **500 KB** maximum.
- **Front-end invocation response payload (`invoke` and `invokeRemote` via `@forge/bridge`):** **5 MB** maximum.
- **General Forge function invocation request payload:** **5 MB** maximum.
- Source: https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)

---

## 6. Egress Permissions & Lint Rules

- **Manifest syntax:**
  - Direct string or `EgressPermission` object (`address`, `category: analytics`, `inScopeEUD`) under `permissions.external.fetch.backend` (Forge functions/resolvers) or `permissions.external.fetch.client` (Custom UI `connect-src` CSP & `router.navigate`).
  - Referencing a remote by key (preferred for PINNED data residency eligibility):
    ```yaml
    permissions:
      external:
        fetch:
          backend:
            - remote: remote-backend
    remotes:
      - key: remote-backend
        baseUrl: "https://example-dev.io"
        operations:
          - fetch
    ```
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/permissions/ (checked 2026-12-09)
- **Without declaration:** Any outbound `fetch` / HTTP request from a Forge function to an undeclared external domain is **rejected** and the invocation fails. Atlassian app API redirects are treated as internal traffic; third-party redirects to another external domain must be declared. (Forge Remote requests do not follow redirects.)
  - Source: https://developer.atlassian.com/platform/forge/runtime-egress-permissions/ (checked 2026-12-09)
- **Egress & network request limits:**
  - Per invocation: **100 egress requests per runtime minute (rounded up)** (excluding `requestJira` / `requestConfluence`). E.g., default timeout = 100 requests; `timeoutSeconds: 90` = 200 requests.
  - Per app (egress): **50,000 requests/minute** (excluding `requestJira` / `requestConfluence`).
  - Per app (all network requests, including Atlassian APIs): **3,000,000 requests/minute per app** and **100,000 requests/minute per app per tenant**.
  - Source: https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **Domain lint rules (`forge lint`, `valid-permissions-required`, `egress-permission-required`):**
  - Valid formats: `https`/`wss` URL (no trailing `*` required), bare domain name (`www.example-dev.com`), wildcard subdomain (`*.example.com`, `*.static.example.com`), or generic `*`.
  - **Wildcard caveat:** `*.example-dev.com` does **not** match the apex/parent domain `example-dev.com`; add both entries if both are needed.
  - **Allowed character regex:** `^(\*\.)?[.a-zA-Z0-9_\-\/:~#%]+$` — query strings (`?key=val`) and invalid special characters are rejected by `forge lint`.
  - Adding or expanding egress permissions or `remotes` triggers a **major version upgrade** requiring admin re-consent (`forge install --upgrade`).
  - Sources: https://developer.atlassian.com/platform/forge/manifest-reference/permissions/ , https://developer.atlassian.com/platform/forge/runtime-egress-permissions/ (checked 2026-12-09)

---

## 7. Forge Invocation Token (FIT), Headers & Isolated Cloud

- **Verification parameters (Commercial Cloud):**
  - **JWKS URL:** `https://forge.cdn.prod.atlassian-dev.net/.well-known/jwks.json`
  - **Issuer (`iss`):** `forge/invocation-token`
  - **Audience (`aud`):** Your Forge app ID (`ari:cloud:ecosystem::app/<uuid>`). Also verify `app.id` matches a trusted app ID from configuration/Developer Console rather than trusting the token's own value.
  - Source: https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09)
- **Full FIT claim list:**
  - Standard JWT claims: `aud`, `iss`, `iat`, `nbf`, `exp`, `jti` (the doc example shows `exp - iat = 25s`, though a fixed FIT TTL guarantee is **not confirmed** in prose).
  - `app` (required object):
    - `app.id` (string, required): Forge app ARI.
    - `app.installationId` (string, required): Installation ARI — **recommended primary key for remote storage** (stable across upgrades; changes on uninstall/reinstall or site recreation).
    - `app.apiBaseUrl` (url, required): Scoped Atlassian REST API base URL.
    - `app.appVersion` (string, required): Deployed app version (e.g. `"2.0.0"`).
    - `app.version` (string, **deprecated** — scheduled removal Sep 24, 2025; use `app.appVersion`).
    - `app.environment` (required object): `app.environment.type` (`DEVELOPMENT` | `STAGING` | `PRODUCTION`), `app.environment.id`.
    - `app.module` (required object): `app.module.type` (e.g. `xen:macro` or `core:endpoint`), `app.module.key`.
    - `app.installation` (required object): `app.installation.id`, `app.installation.contexts[]` (`name`, `apiBaseUrl`, `cloudId` [Jira/Confluence only], `workspaceId` [Bitbucket only]).
    - `app.license` (optional object, paid production apps only): `active` (`isActive` deprecated), `billingPeriod`, `capabilitySet` (`capabilityStandard` | `capabilityAdvanced`), `ccpEntitlementId`, `ccpEntitlementSlug`, `isEvaluation`, `subscriptionEndDate`, `supportEntitlementNumber` (deprecated/null), `trialEndDate`, `type`, `modes` (`["USER_ACCESS"]`).
  - `context` (optional object): `context.localId`, `context.cloudId` (Jira/Confluence), `context.workspaceId` (Bitbucket), `context.moduleKey`, `context.siteUrl`, `context.extension` (frontend invocations; backend invocations include only `context.cloudId` for Jira/Confluence or `{}`).
  - `principal` (string, UI modules only): Invoking user's Atlassian `accountId` (or the impersonated user's `accountId` during admin impersonation).
  - `actorAccountId` (string, optional): Admin's `accountId` present only during admin impersonation ("Log in as user").
  - `icLabel` (string, optional): Present only for Isolated Cloud (IC) invocations (e.g. `"orange"`).
  - Source: https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09)
- **Isolated Cloud (IC) JWKS handling:**
  - Extract `icLabel` from the unverified FIT payload.
  - **Security critical:** Validate `icLabel` against regex `^[a-z0-9_-]{1,50}$` before interpolation to prevent URL injection.
  - Construct the JWKS URL from the IC URL template provided during IC onboarding (example pattern: `https://some-domain.{IC_LABEL}.net/some-path.json`, plus optional `storageUrlTemplate`), then verify the FIT signature and claims against that JWKS endpoint.
  - Source: https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09)
- **Request headers Forge sends to remotes & token TTLs:**
  - `authorization` (required): `Bearer <FIT>`
  - `x-b3-traceid` (required): 64- or 128-bit distributed trace ID.
  - `x-b3-spanid` (required): 64- or 128-bit span ID.
  - `x-forge-oauth-system` (optional): App system OAuth token; included when `endpoint.auth.appSystemToken.enabled: true` (frontend/triggers) or `remotes.auth.appSystemToken.enabled: true` (backend `invokeRemote`) and `read:app-system-token` scope is declared. **Minimum TTL: 2 hours.**
  - `x-forge-oauth-user` (optional): User OAuth token; included when `endpoint.auth.appUserToken.enabled: true` or `remotes.auth.appUserToken.enabled: true`, `read:app-user-token` scope + at least one user scope is declared, and a user session exists (not sent for events or scheduled triggers). **Maximum TTL: 4 hours.**
  - OAuth tokens **must be treated as opaque** and never logged or shared.
  - Source: https://developer.atlassian.com/platform/forge/remote/essentials/ , https://developer.atlassian.com/platform/forge/manifest-reference/remotes/ (checked 2026-12-09)

---

## 8. Data Handling, Tenant Isolation & Manifest `remotes` Examples

- **No cross-invocation persistence in Forge functions:** Developers must not persist customer/tenant data to `/tmp`, disk, warm-start globals, or long-running child processes beyond a single invocation.
  - Sources: https://developer.atlassian.com/platform/forge/manifest-reference/ , https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **Tenant isolation on external backends:** Under the Forge Shared Responsibility Model, with Forge Remote the developer supplies and operates the backend runtime and is solely responsible for tenant isolation, authorization controls across roles, secret rotation (at least every 90 days), and data retention/deletion. Atlassian strongly recommends keying remote storage by `app.installationId` (with manual remapping on uninstall/reinstall).
  - Sources: https://developer.atlassian.com/platform/forge/shared-responsibility-model/ , https://developer.atlassian.com/platform/forge/remote/essentials/ (checked 2026-12-09)
- **`remotes` `baseUrl` regions, `operations`, and `storage.inScopeEUD`:**
  - `baseUrl` accepts a single string or a region map (`baseUrl.default` + `baseUrl.<region>`, e.g., `US`, `EU`).
  - `operations` accepts `storage`, `compute` (**required for `invokeRemote`**), `fetch`, `other`. If `operations` is omitted, Forge assumes remote storage of in-scope End-User Data (EUD).
  - `storage.inScopeEUD` (`true` | `false`) is required when `operations` includes `storage`.
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/remotes/ (checked 2026-12-09)

### Exact YAML Examples from Manifest `remotes` Reference

Source: https://developer.atlassian.com/platform/forge/manifest-reference/remotes/ (checked 2026-12-09)

**1. Remotes using region-based URLs to store in-scope End-User Data (PINNED eligible):**
```yaml
remotes:
  - key: remote-backend
    baseUrl:
      default: "https://backend.example.com"
      US: "https://us-backend.example.com"
      EU: "https://eu-backend.example.com"
    operations:
      - storage
    storage:
      inScopeEUD: true
```

**2. Remotes using region-based URLs without storing in-scope End-User Data:**
```yaml
remotes:
  - key: remote-backend
    baseUrl:
      default: "https://backend.example.com"
      US: "https://us-backend.example.com"
      EU: "https://eu-backend.example.com"
    operations:
      - storage
    storage:
      inScopeEUD: false
```

**3. Apps that egress data without storing it on a remote backend:**
```yaml
remotes:
  - key: remote-backend
    baseUrl: "https://backend.example.com"
    operations:
      - compute
      - fetch
      - other
```

**4. With hosted storage, remotes not storing in-scope End-User Data:**
```yaml
permissions:
  scopes:
    - storage:app
remotes:
  - key: remote-backend
    baseUrl: "https://backend.example.com"
    operations:
      - storage
    storage:
      inScopeEUD: false
```

---

## 9. Exact OAuth / Forge Scopes & Bitbucket Rate Limits

> Atlassian recommends using **classic scopes** where available and keeping total scopes under **50** per app.

### Jira Scopes
- **Classic (recommended):**
  - `read:jira-work` — read issues, search, attachments, worklogs; also required for Jira issue product events (`avi:jira:created:issue`, `avi:jira:updated:issue`, `avi:jira:viewed:issue`, etc.).
  - `write:jira-work` — create/edit issues and post comments.
  - `read:jira-user` — view user profiles and receive user events.
  - `manage:jira-webhook` — fetch, register, refresh, and delete dynamic Jira webhooks.
- **Granular (use only when classic scopes cannot cover the operation, e.g., issue properties):**
  - Issues & comments: `read:issue:jira`, `write:issue:jira`, `read:comment:jira`, `write:comment:jira`
  - Issue properties: `read:issue.property:jira`, `write:issue.property:jira`, `delete:issue.property:jira`
  - Webhooks: `read:webhook:jira`, `write:webhook:jira`, `delete:webhook:jira`
- Sources: https://developer.atlassian.com/platform/forge/manifest-reference/scopes-product-jira/ , https://developer.atlassian.com/platform/forge/events-reference/jira/ (checked 2026-12-09)

### Confluence Scopes
- **Classic:**
  - `read:confluence-content.all` — read full Confluence content.
  - `read:confluence-content.summary` — read content summaries; required for page/live doc/blogpost product events (`avi:confluence:created:page`, `avi:confluence:updated:page`, etc.).
  - `write:confluence-content` — create/update content (also required for trashed/deleted page events).
  - `read:confluence-space.summary` — read space summaries.
  - `search:confluence` — search Confluence content via CQL/search APIs.
- **Granular (v2 REST API / fine-grained access):**
  - `read:page:confluence`, `read:content:confluence`, `read:content-details:confluence`, `read:content.metadata:confluence`, `read:hierarchical-content:confluence`, `read:space:confluence`, `read:space-details:confluence`, `read:comment:confluence`
- Sources: https://developer.atlassian.com/platform/forge/manifest-reference/scopes-product-confluence/ , https://developer.atlassian.com/platform/forge/events-reference/confluence/ (checked 2026-12-09)

### Bitbucket Forge Scopes
- `read:repository:bitbucket` — read repositories, commits, and subscribe to repo/push/commit-comment events (`avi:bitbucket:created:repository`, `avi:bitbucket:updated:repository`, `avi:bitbucket:push:repository`, `avi:bitbucket:created:commit-comment`).
- `read:pullrequest:bitbucket` — read pull requests and subscribe to PR events (`avi:bitbucket:created:pullrequest`, `avi:bitbucket:updated:pullrequest`, `avi:bitbucket:fulfilled:pullrequest`, `avi:bitbucket:created:pullrequest-comment`, etc.).
- Optional supporting scopes: `read:workspace:bitbucket`, `read:project:bitbucket`, `read:user:bitbucket`, `read:pipeline:bitbucket`, `read:webhook:bitbucket`, `write:pullrequest:bitbucket` (if posting PR review comments).
- Sources: https://developer.atlassian.com/cloud/bitbucket/rest/intro/#forge-app-and-api-token-scopes , https://developer.atlassian.com/platform/forge/events-reference/bitbucket/ (checked 2026-12-09)

### Forge Platform Scopes (for Forge Remote & Storage)
- `read:app-system-token` — required when `appSystemToken.enabled: true`.
- `read:app-user-token` — required when `appUserToken.enabled: true`.
- `storage:app` — required if using Forge hosted storage or Forge Workflows.
- Sources: https://developer.atlassian.com/platform/forge/manifest-reference/remotes/ , https://developer.atlassian.com/platform/forge/runtime-reference/workflows-api/ (checked 2026-12-09)

### Bitbucket Cloud REST API Rate Limits
- **Window:** 1-hour rolling window.
- **Unauthenticated:** **60 requests/hour** per IP across all API resources.
- **Authenticated `/2.0/repositories/*` (repos, commits, PRs):**
  - Base: **1,000 requests/hour** (measured per user ID / token).
  - **Scaled rate limits** (Standard or Premium workspaces with **100+ paid users**, using workspace/project/repo access tokens or Forge `asApp` requests): **+10 requests/hour per paid user**, capped at **10,000 requests/hour** (applies to the `api` resource group).
- **Other authenticated endpoints:**
  - Git operations (HTTPS/SSH): **60,000 req/hr**
  - Raw file downloads: **5,000 req/hr**
  - Archive files (`.zip`, `.gz`): **1,500 files/hr**
  - Webhook operations (list/add/remove): **1,000 req/hr**
  - Application properties: **2,000 req/hr**
  - Invitations: **100 req/min**
- Source: https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/ (checked 2026-12-09)

---

## 10. Rovo Agent (`rovo:agent`), `action`, and Rovo MCP (`rovo:mcp`)

- **`rovo:agent`:**
  - **Availability:** Available for Jira and Confluence (chat side panel, `/ai` editor toolbar, Automation rules, and Forge bridge `rovo` API). Customer site enablement / Rovo entitlement: **not confirmed for this account**.
  - **Limits & constraints:** `name` max **30 chars**; `prompt` inline string or resource path (requires Forge CLI >= `10.6.0`); supports `actions`, `skills` (`rovo:skill`, Preview), `conversationStarters`, `followUpPrompt`. Data access is scoped strictly to workspaces/products where the app is installed.
  - Source: https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-agent/ (checked 2026-12-09)
- **`action`:**
  - **Implementation:** Backed by a Forge `function` or a Forge Remote `endpoint`.
  - **Limits:** **55s** runtime limit (`limits-invocation`); **5 MB** data/dependency size limit; `actionVerb` (`GET`, `CREATE`, `UPDATE`, `DELETE`, `TRIGGER` — Automation-triggered agents will **not** invoke `CREATE`, `UPDATE`, `DELETE`, or `TRIGGER` actions).
  - Sources: https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-action/ , https://developer.atlassian.com/platform/forge/limits-invocation/ (checked 2026-12-09)
- **`rovo:mcp` (Forge MCP / Remote MCP Server exposure):**
  - **Availability:** **Preview** (fully supported, suitable for early adopters in production, subject to shorter deprecation windows). Account/site enablement: **not confirmed for this account**.
  - **Limits:** At most **1 `rovo:mcp` module per app**; `name` max **30 chars**; at most **50 actions** in `tools`, each action key **< 64 chars**.
  - **Mandatory upcoming requirement:** Starting **January 5, 2027**, apps defining `rovo:mcp` must also declare `app.rovo` metadata (`tag` <= 8 chars, `description` <= 100 chars, `keywords` combined <= 50 chars) or deployments will be blocked.
  - **Third-party MCP clients (Preview):** Disabled by default; a site/org admin must enable tool exposure per site in Atlassian Administration. Exposed at `https://mcp.atlassian.com/forge/<appId>` via OAuth 2.1 enforcing the invoking user's site permissions.
  - Sources: https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-mcp/ , https://developer.atlassian.com/platform/forge/manifest-reference/ (checked 2026-12-09)

---

## 11. Forge Workflows (`@forge/workflows`)

- **Availability:** **Early Access Program (EAP)** — requires explicit EAP enrollment plus experimental releases of Forge CLI and `@forge/workflows`. Enrollment status: **not confirmed for this account**.
- **Constraints & requirements:**
  - Must use **TypeScript** and the default Webpack bundler (`manual@2026` bundler is not supported).
  - Must declare `storage:app` scope (run state is persisted in Forge app storage).
  - Built on Forge async events and Forge storage; runs count toward existing async events and storage limits.
  - Tasks run in the background with **app permissions only** (no user context), pass plain JSON between steps, must finish within the function timeout, and **may execute twice** (side effects must be idempotent).
- Source: https://developer.atlassian.com/platform/forge/runtime-reference/workflows-api/ (checked 2026-12-09)

---

## 12. Implications for ContextGuard

1. **Offload all heavy compute to FastAPI:** Embedding generation, `pgvector` indexing/hybrid retrieval, LLM reasoning, and cross-repo diff/graph analysis must run in the external FastAPI + worker infrastructure—not inside Forge's 25s/1,024 MB serverless functions. Declare `operations: [compute, storage]` (and region-specific `baseUrl`s with `inScopeEUD: true` if pursuing `PINNED` data residency).
2. **Ack Forge Remote webhooks within 5s and enqueue:** Every Jira/Confluence/Bitbucket event or lifecycle delivery to FastAPI has a hard **5s** timeout and retries 4x at 60s intervals on non-2xx. Handlers must verify the FIT, push the event onto a durable backend queue (e.g., Postgres job table / Redis / Celery / Dramatiq) with idempotency keys, and immediately return `202 Accepted` (or `200 OK`).
3. **Keep `invokeRemote` fast; start-then-poll for long jobs:** UI `invokeRemote` calls hit a **25s** timeout with zero automatic retries. Interactive queries should target <5s; any long-running analysis (deep repo audit, multi-doc synthesis, backfill) must return a `jobId` immediately and let the UI poll a lightweight status endpoint.
4. **Paginate UI payloads well below 500 KB / 5 MB:** Keep all `@forge/bridge` `invoke` / `invokeRemote` requests strictly under **500 KB** (ideally <100 KB) and paginate/stream/truncate responses well below **5 MB** (also respecting the **5 MB** `action` limit for Rovo tools).
5. **Derive tenant identity exclusively from the verified FIT:** Never trust tenant/site/user IDs from request bodies or query params. Validate the FIT signature against the Commercial JWKS (or regex-validated `icLabel` IC JWKS template), enforce `iss == "forge/invocation-token"`, `aud == TRUSTED_APP_ID`, and `app.id == TRUSTED_APP_ID`. Partition all Postgres/`pgvector` rows by `app.installationId` (storing `cloudId`/`workspaceId` as secondary metadata for reinstallation recovery), and treat `x-forge-oauth-system` / `x-forge-oauth-user` as opaque secrets that are never logged.
6. **Design Bitbucket sync for 1,000 req/hr base limits:** Use Forge `asApp` calls (to qualify for scaled rate limits on 100+ seat Standard/Premium workspaces), rely on event-driven incremental sync (`avi:bitbucket:push:repository`, PR events) rather than polling, and implement per-workspace token-bucket rate limiting and caching.

---

## 13. Open Questions

1. **FIT exact TTL:** The FIT example in *Forge Remote essentials* shows `exp - iat = 25s`, but an explicit guaranteed FIT TTL is **not confirmed** in the prose docs.
2. **Remote-backed `action` timeout:** `limits-invocation` states **55s** for `action` modules, while `remote/essentials` states **25s** for UI remote calls and **5s** for event/scheduled remote calls. Whether a Rovo `action` backed by a Forge Remote `endpoint` gets 55s or 25s is **not confirmed**.
3. **Rovo (`rovo:agent`, `rovo:mcp`) availability on target account/sites:** Preview/GA module docs are confirmed, but Rovo entitlement and external MCP admin enablement are **not confirmed for this account**.
4. **Forge Workflows (`@forge/workflows`) EAP access:** Confirmed as EAP in docs, but enrollment eligibility and timeline to GA are **not confirmed for this account**. (ContextGuard should not depend on `@forge/workflows` for core orchestration; use the FastAPI backend worker queue instead.)
5. **Isolated Cloud (IC) onboarding URL templates:** Exact production IC `jwksUrlTemplate` and `storageUrlTemplate` domains are only provided during IC onboarding and are **not confirmed** publicly.
6. **Data residency (`PINNED`) regions required for ContextGuard:** Exact set of `baseUrl.<region>` keys needed (e.g., `US`, `EU`, `AU`, `DE`, `SG`, etc.) for target customers is **not confirmed**; full list of supported Atlassian realm codes should be verified on the Forge Data Residency page before finalizing multi-region deployment.
