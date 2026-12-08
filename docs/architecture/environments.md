# Forge Environments & Deployment Strategy

*Checked against Atlassian Forge documentation on 2026-12-09.*

## Environments

| Environment | `REMOTE_BASE_URL` | Backend hosting | Notes |
| --- | --- | --- | --- |
| `development` | Ephemeral Cloudflare Quick Tunnel (`https://<random>.trycloudflare.com`) | Local Docker Compose (`make up PROFILE=dev`) | Forge invokes remotes from Atlassian's cloud, so `localhost` cannot be used as `baseUrl`. Every time the `tunnel` container restarts, the URL changes. |
| `staging` | Stable HTTPS staging hostname (TBD) | Managed container/VM with TLS | Used for pre-submission verification without churning major versions on dev tunnels. |
| `production` | Stable HTTPS production hostname (TBD) | Managed container/VM with TLS, region-aware URLs if PINNED data residency is targeted | Must never use an ephemeral tunnel. |

## Manifest variable injection

`apps/forge/manifest.yml` declares `REMOTE_BASE_URL` under `environment.variables` and references it as `baseUrl: ${REMOTE_BASE_URL}` on the `odin-backend` remote.

- The Forge CLI substitutes `${REMOTE_BASE_URL}` from the shell environment at deploy/lint time (build-time manifest variable, **not** a runtime `forge variables set` value).
- Always export `REMOTE_BASE_URL` (HTTPS, no trailing slash, no query string) before running `forge lint` or `forge deploy`.

## Major-version upgrades on remote changes

Per Atlassian's [App versions](https://developer.atlassian.com/platform/forge/versions/) and [Endpoint manifest reference](https://developer.atlassian.com/platform/forge/manifest-reference/endpoint/) (checked 2026-12-09):

- **Adding a `remotes` entry, modifying a remote `baseUrl`, adding/modifying `endpoint` entries, or changing `permissions.external.fetch.backend` triggers a major-version upgrade** upon `forge deploy`. When deploying with `--non-interactive`, Forge CLI requires `--approve MAJOR_VERSION_RULE` to acknowledge the major-version bump.
- Unlike minor versions (which roll out automatically), a new major version is **not** active on an installed site until a site admin approves the upgrade via:

```bash
cd apps/forge
forge install --upgrade -e development --site odin-labs.atlassian.net --product jira
```

- **Dev workflow implication**: because a Cloudflare quick tunnel generates a new `trycloudflare.com` hostname whenever the `tunnel` container is recreated, restarting the tunnel and redeploying will bump the `development` major version and require re-running `forge install --upgrade`. Keep the `tunnel` container running during a dev session (you can restart `api` without restarting `tunnel` via `docker compose restart api`), or switch `development` to a named Cloudflare Tunnel with a stable hostname later.
- **Production implication**: `production` must use a stable custom domain (`https://api.<domain>`) from day one so routine backend deploys never change `manifest.yml` or force customer admins to approve major upgrades.

## Sources

- [Manifest Variables](https://developer.atlassian.com/platform/forge/manifest-reference/variables/) (checked 2026-12-09)
- [Remotes Reference](https://developer.atlassian.com/platform/forge/manifest-reference/remotes/) (checked 2026-12-09)
- [Endpoint Reference](https://developer.atlassian.com/platform/forge/manifest-reference/endpoint/) (checked 2026-12-09)
- [App Versions](https://developer.atlassian.com/platform/forge/versions/) (checked 2026-12-09)
