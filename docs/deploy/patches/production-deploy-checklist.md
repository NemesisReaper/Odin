# Production Deploy Checklist — ContextGuard (`odin`)

> **Do not apply patches or deploy to production until the production VM (`PUBLIC_HOSTNAME`) is live and TLS is verified.**

## 1. Pre-Deploy Checks (Local)
1. Use Node 24: `source ~/.nvm/nvm.sh && nvm use`
2. Verify manifest invariants: `make check-manifest`
3. Optional (only if enabling Forge-managed uninstall hook before production):
   - Review `docs/deploy/patches/0001-add-pre-uninstall-module.patch`
   - Dry-run: `git apply --check docs/deploy/patches/0001-add-pre-uninstall-module.patch`
4. Verify expected scopes (exactly 4, read-only, no write/manage scopes):
   - `read:jira-work`
   - `read:page:confluence`
   - `read:confluence-content.summary`
   - `read:app-user-token`
5. Verify expected egress:
   - Single remote `odin-backend` with `baseUrl: ${REMOTE_BASE_URL}` (pointing to `https://${PUBLIC_HOSTNAME}`, no wildcards, no query strings).
6. Run `make prod-check` and `make smoke-prod PUBLIC_URL=https://${PUBLIC_HOSTNAME}`.

## 2. Single Production Deploy
```bash
cd apps/forge/static/main-custom-ui && npm run build
cd ../..
export REMOTE_BASE_URL="https://${PUBLIC_HOSTNAME}"
forge lint
forge deploy -e production
```

## 3. Distribution & Fresh-Site Verification
1. Enable sharing/distribution in Atlassian Developer Console for `odin` (`production` environment) and copy the install link into `README.md` (`<INSTALL_LINK_PLACEHOLDER>`).
2. Install on a **fresh** Jira site (no Confluence pages, no repository) and open any issue:
   - Confirm empty states render cleanly (zero invented criteria).
   - Click **Load sample data** and verify all sections populate with `[SAMPLE]` labels.
   - Click **Remove sample data** and verify sample rows are removed while audit chain verifies `ok=true`.
3. Uninstall test on the test site:
   - Confirm installation transitions to `uninstalled`, agent tokens/leases are revoked, and grace-period purge job is enqueued.
