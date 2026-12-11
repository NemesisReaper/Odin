# Oracle Cloud VM Deployment Notes — ContextGuard (`odin`)

*Provider-specific setup for Oracle Cloud Infrastructure (OCI) Ampere A1 (arm64) or E4/E5 (amd64). Kept separate from the provider-neutral [runbook.md](file:///Users/nssiddarth/Documents/odin/docs/deploy/runbook.md).*

## 1. Instance Sizing
- **Recommended shape**: `VM.Standard.A1.Flex` (`arm64`), **2 OCPU / 12 GB RAM**, 50 GB Boot Volume, **Ubuntu 24.04 Minimal (aarch64)**.
- `compose.prod.yaml` resource limits total ~2.0 CPU and ~7.5 GB RAM (leaving headroom for OS page cache and Docker).

## 2. OCI Security List / Network Security Group (NSG)
Configure ingress rules on the VCN Subnet Security List (or NSG) allowing **only**:
- `TCP 22` (SSH — restrict source CIDR to your admin IP if static)
- `TCP 80` (`0.0.0.0/0` — Caddy ACME HTTP-01 challenge & HTTPS redirect)
- `TCP 443` (`0.0.0.0/0` — HTTPS Forge Remote traffic)

Do **not** open `5432`, `8000`, or `8001` in OCI Security Lists.

## 3. OCI Ubuntu `iptables` Note
OCI Ubuntu images ship with restrictive default `iptables` rules alongside `ufw`. After enabling `ufw` (see `runbook.md`), verify `iptables-persistent` does not drop ports 80/443:
```bash
sudo iptables -L INPUT -n --line-numbers
# Ensure ports 80 and 443 are accepted before any REJECT rule.
```

## 4. DNS & Automatic TLS
1. Reserve a static Public IPv4 address on the OCI VNIC.
2. Create an `A` record for `${PUBLIC_HOSTNAME}` pointing to that static IPv4.
3. Set `PUBLIC_HOSTNAME` and `PUBLIC_BASE_URL=https://${PUBLIC_HOSTNAME}` in `/etc/odin/odin.env`.
4. Caddy automatically obtains and renews a Let's Encrypt certificate on first start.

## 5. Off-VM Backups to OCI Object Storage (S3-Compatible)
1. Create a private OCI Object Storage bucket (e.g., `odin-backups`) and generate a Customer Secret Key.
2. Configure `rclone` or `aws` CLI with the OCI S3-compatible endpoint (`https://<namespace>.compat.objectstorage.<region>.oraclecloud.com`).
3. Set `BACKUP_REMOTE_TARGET=oci:odin-backups` in `/etc/odin/odin.env` so `scripts/backup.sh` replicates every encrypted `.dump.enc` archive off-VM.
