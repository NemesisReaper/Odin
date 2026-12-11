# Production Operations Runbook — ContextGuard (`odin`)

*Provider-neutral runbook for deploying and operating `odin` on a single Linux VM (Ubuntu 24.04 LTS, `arm64` or `amd64`, ~2 OCPU / 12 GB RAM) with Docker Compose + Caddy.*

> **External backend disclosure:** `odin` runs as a Forge Remote external backend, not "Runs on Atlassian".

---

## 1. Ubuntu Host Hardening Checklist (Exact Commands)

Run once on a fresh Ubuntu 24.04 VM as a sudo-capable user:

```bash
# 1. Disable SSH password & root login (SSH keys only)
sudo tee /etc/ssh/sshd_config.d/99-odin-hardening.conf >/dev/null <<'EOF'
PasswordAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
X11Forwarding no
EOF
sudo sshd -t && sudo systemctl reload ssh

# 2. Firewall: allow ONLY SSH (22), HTTP (80), HTTPS (443)
sudo apt-get update && sudo apt-get install -y ufw unattended-upgrades
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable
sudo ufw status verbose

# 3. Automatic security updates
sudo dpkg-reconfigure -f noninteractive unattended-upgrades
sudo systemctl enable --now unattended-upgrades
```

---

## 2. Secrets & Environment Setup (Outside the Repo)

```bash
sudo mkdir -p /etc/odin
sudo cp /opt/odin/.env.production.example /etc/odin/odin.env
sudo chown root:root /etc/odin/odin.env
sudo chmod 600 /etc/odin/odin.env
# Generate high-entropy secrets (32 bytes hex) and edit /etc/odin/odin.env:
openssl rand -hex 32   # POSTGRES_PASSWORD
openssl rand -hex 32   # ODIN_APP_PASSWORD
openssl rand -hex 32   # METRICS_TOKEN
openssl rand -hex 32   # BACKUP_PASSPHRASE
sudoedit /etc/odin/odin.env
```
Ensure `ODIN_ENV=production`, `PUBLIC_HOSTNAME=<your-domain>`, `PUBLIC_BASE_URL=https://<your-domain>`, and `DATABASE_URL` uses `odin_app` (never `odin`).

---

## 3. Initial Deploy & Migrations

```bash
cd /opt/odin
# Build production images (or pull multi-arch images built via `make build-prod-multiarch`)
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml build

# Start Postgres first and run migrations as owner (`odin`)
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml up -d db
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml --profile tools run --rm migrate

# Start API, Worker, and Caddy (ONLY Caddy publishes ports 80 & 443)
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml up -d api worker caddy

# Verify production readiness & external smoke check
make smoke-prod PUBLIC_URL=https://<PUBLIC_HOSTNAME>
```

---

## 4. Boot Persistence & VM Reboot Recovery Verification

Install the systemd unit so the stack starts automatically on reboot:

```bash
sudo cp /opt/odin/infra/systemd/odin.service /etc/systemd/system/odin.service
sudo systemctl daemon-reload
sudo systemctl enable --now odin.service
```

**Verify auto-recovery after a real VM reboot:**
```bash
sudo reboot
# Reconnect via SSH after ~60 seconds, then verify:
sudo systemctl status odin.service --no-pager
sudo docker compose -f /opt/odin/compose.prod.yaml ps
make smoke-prod PUBLIC_URL=https://<PUBLIC_HOSTNAME>
```
All containers (`db`, `api`, `worker`, `caddy`) must report `Up (healthy)` and `make smoke-prod` must exit `0`.

---

## 5. Backups & Tested Restores

Configure nightly encrypted backups via root cron (`/etc/cron.d/odin-backup`):
```cron
15 2 * * * root set -a && . /etc/odin/odin.env && set +a && cd /opt/odin && COMPOSE_FILE=compose.prod.yaml BACKUP_DIR=/var/backups/odin ./scripts/backup.sh >> /var/log/odin-backup.log 2>&1
```

**Run the restore verification test** (decrypts latest archive into a scratch DB, verifies row counts and `verify_chain` for every tenant, then drops the scratch DB):
```bash
sudo bash -c 'set -a && . /etc/odin/odin.env && set +a && cd /opt/odin && COMPOSE_FILE=compose.prod.yaml BACKUP_DIR=/var/backups/odin ./scripts/restore_test.sh'
```

---

## 6. Secret Rotation

1. **`ODIN_APP_PASSWORD`**:
   - Update `ALTER ROLE odin_app WITH PASSWORD '<new>';` via owner `psql`.
   - Update `ODIN_APP_PASSWORD` and `DATABASE_URL` in `/etc/odin/odin.env`.
   - Restart `api` and `worker`: `docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml up -d --force-recreate api worker`.
2. **`METRICS_TOKEN`**:
   - Replace `METRICS_TOKEN` in `/etc/odin/odin.env` and recreate `api` (and update scraper).
3. **`BACKUP_PASSPHRASE`**:
   - Replace `BACKUP_PASSPHRASE` in `/etc/odin/odin.env`, run `scripts/backup.sh` and `scripts/restore_test.sh` immediately, and retain the previous passphrase securely until old archives expire.

---

## 7. Rolling Upgrade

```bash
cd /opt/odin
git pull --ff-only
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml build api worker
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml --profile tools run --rm migrate
sudo docker compose --env-file /etc/odin/odin.env -f compose.prod.yaml up -d --no-deps api worker
make smoke-prod PUBLIC_URL=https://<PUBLIC_HOSTNAME>
```

---

## 8. Internal Metrics Inspection (On-VM Only)

`/internal/metrics` is blocked by Caddy on the public edge. Inspect it from inside the compose network:
```bash
sudo docker compose -f /opt/odin/compose.prod.yaml exec -T api \
  python -c "import os, urllib.request; req=urllib.request.Request('http://127.0.0.1:8000/internal/metrics', headers={'X-Metrics-Token': os.environ['METRICS_TOKEN']}); print(urllib.request.urlopen(req).read().decode())"
```
