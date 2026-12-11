#!/usr/bin/env bash
# Nightly encrypted PostgreSQL backup for ContextGuard (odin).
# Produces a compressed custom-format pg_dump, encrypts it with AES-256-CBC (PBKDF2),
# writes a SHA-256 checksum, optionally syncs to an off-VM target (rclone/aws/scp),
# and prunes local backups older than BACKUP_RETENTION_DAYS.
#
# Required env:
#   BACKUP_PASSPHRASE   Passphrase for encryption (NEVER commit or log)
# Optional env:
#   COMPOSE_FILE        Defaults to compose.prod.yaml (or compose.yaml locally)
#   POSTGRES_USER       Defaults to odin
#   POSTGRES_DB         Defaults to odin
#   BACKUP_DIR          Defaults to ./backups (or /var/backups/odin in prod)
#   BACKUP_RETENTION_DAYS Defaults to 14
#   BACKUP_REMOTE_TARGET  Optional off-VM target (e.g. s3://bucket/odin-backups or rclone remote)

set -euo pipefail

if [[ -z "${BACKUP_PASSPHRASE:-}" ]]; then
  echo "ERROR: BACKUP_PASSPHRASE must be set." >&2
  exit 1
fi

COMPOSE_FILE="${COMPOSE_FILE:-compose.prod.yaml}"
POSTGRES_USER="${POSTGRES_USER:-odin}"
POSTGRES_DB="${POSTGRES_DB:-odin}"
BACKUP_DIR="${BACKUP_DIR:-./backups}"
BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/odin-${POSTGRES_DB}-${STAMP}.dump.enc"
SHA_FILE="${OUT_FILE}.sha256"

echo "[backup] Dumping database '${POSTGRES_DB}' via ${COMPOSE_FILE}..."
docker compose -f "${COMPOSE_FILE}" exec -T db \
  pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -Fc -Z 6 --no-owner --no-acl \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass env:BACKUP_PASSPHRASE -out "${OUT_FILE}"

chmod 600 "${OUT_FILE}"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${OUT_FILE}" > "${SHA_FILE}"
else
  shasum -a 256 "${OUT_FILE}" > "${SHA_FILE}"
fi

echo "[backup] Encrypted backup written: ${OUT_FILE} ($(wc -c < "${OUT_FILE}" | tr -d ' ') bytes)"

# Optional off-VM replication.
if [[ -n "${BACKUP_REMOTE_TARGET:-}" ]]; then
  if command -v rclone >/dev/null 2>&1; then
    echo "[backup] Syncing to off-VM target via rclone: ${BACKUP_REMOTE_TARGET}"
    rclone copy "${OUT_FILE}" "${BACKUP_REMOTE_TARGET}"
    rclone copy "${SHA_FILE}" "${BACKUP_REMOTE_TARGET}"
  elif command -v aws >/dev/null 2>&1 && [[ "${BACKUP_REMOTE_TARGET}" == s3://* ]]; then
    echo "[backup] Uploading to S3: ${BACKUP_REMOTE_TARGET}"
    aws s3 cp "${OUT_FILE}" "${BACKUP_REMOTE_TARGET}/"
    aws s3 cp "${SHA_FILE}" "${BACKUP_REMOTE_TARGET}/"
  else
    echo "WARNING: BACKUP_REMOTE_TARGET is set but neither rclone nor aws CLI is available." >&2
  fi
fi

# Retention pruning.
find "${BACKUP_DIR}" -maxdepth 1 -type f -name "odin-${POSTGRES_DB}-*.dump.enc*" \
  -mtime +"${BACKUP_RETENTION_DAYS}" -delete

echo "[backup] Done."
