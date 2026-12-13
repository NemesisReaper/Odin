#!/usr/bin/env bash
# Restore verification script for ContextGuard (odin).
# Decrypts the latest backup in BACKUP_DIR, restores it into a scratch database
# (`odin_restore_scratch`), verifies row counts and `verify_chain` for EVERY active
# tenant, then drops the scratch database. Exits non-zero on any integrity failure.
#
# Required env:
#   BACKUP_PASSPHRASE   Passphrase used by scripts/backup.sh
# Optional env:
#   COMPOSE_FILE        Defaults to compose.prod.yaml (or compose.yaml locally)
#   POSTGRES_USER       Defaults to odin
#   POSTGRES_DB         Defaults to odin
#   BACKUP_DIR          Defaults to ./backups
#   BACKUP_FILE         Specific .dump.enc file (defaults to newest in BACKUP_DIR)

set -euo pipefail

if [[ -z "${BACKUP_PASSPHRASE:-}" ]]; then
  echo "ERROR: BACKUP_PASSPHRASE must be set." >&2
  exit 1
fi

COMPOSE_FILE="${COMPOSE_FILE:-compose.prod.yaml}"
POSTGRES_USER="${POSTGRES_USER:-odin}"
POSTGRES_DB="${POSTGRES_DB:-odin}"
BACKUP_DIR="${BACKUP_DIR:-./backups}"
SCRATCH_DB="odin_restore_scratch"

if [[ -n "${BACKUP_FILE:-}" ]]; then
  LATEST="${BACKUP_FILE}"
else
  LATEST="$(ls -1t "${BACKUP_DIR}"/odin-"${POSTGRES_DB}"-*.dump.enc 2>/dev/null | head -n 1 || true)"
fi

if [[ -z "${LATEST}" || ! -f "${LATEST}" ]]; then
  echo "ERROR: No encrypted backup found in ${BACKUP_DIR}." >&2
  exit 1
fi

echo "[restore-test] Verifying checksum & decrypting ${LATEST}..."
if [[ -f "${LATEST}.sha256" ]]; then
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${LATEST}.sha256"
  else
    shasum -a 256 -c "${LATEST}.sha256"
  fi
fi

TMP_DUMP="$(mktemp /tmp/odin-restore-XXXXXX.dump)"
cleanup() {
  rm -f "${TMP_DUMP}"
  docker compose -f "${COMPOSE_FILE}" exec -T db \
    psql -U "${POSTGRES_USER}" -d postgres \
    -c "DROP DATABASE IF EXISTS ${SCRATCH_DB} WITH (FORCE);" >/dev/null 2>&1 || true
}
trap cleanup EXIT

openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass env:BACKUP_PASSPHRASE \
  -in "${LATEST}" -out "${TMP_DUMP}"

echo "[restore-test] Creating scratch database ${SCRATCH_DB}..."
docker compose -f "${COMPOSE_FILE}" exec -T db \
  psql -U "${POSTGRES_USER}" -d postgres \
  -c "DROP DATABASE IF EXISTS ${SCRATCH_DB} WITH (FORCE);"
docker compose -f "${COMPOSE_FILE}" exec -T db \
  psql -U "${POSTGRES_USER}" -d postgres \
  -c "CREATE DATABASE ${SCRATCH_DB} OWNER ${POSTGRES_USER};"
docker compose -f "${COMPOSE_FILE}" exec -T db \
  psql -U "${POSTGRES_USER}" -d "${SCRATCH_DB}" \
  -c "CREATE EXTENSION IF NOT EXISTS vector;"

echo "[restore-test] Running pg_restore into ${SCRATCH_DB}..."
docker compose -f "${COMPOSE_FILE}" exec -T db \
  pg_restore -U "${POSTGRES_USER}" -d "${SCRATCH_DB}" --no-owner --no-acl --exit-on-error \
  < "${TMP_DUMP}"

echo "[restore-test] Running per-table RLS-safe row count comparison & audit chain verification..."
SOURCE_DB_URL="${SOURCE_CHECK_DATABASE_URL:-postgresql+psycopg://${POSTGRES_USER}:${POSTGRES_PASSWORD:-change-me-locally}@localhost:5432/${POSTGRES_DB}}"
RESTORE_DB_URL="${RESTORE_CHECK_DATABASE_URL:-postgresql+psycopg://${POSTGRES_USER}:${POSTGRES_PASSWORD:-change-me-locally}@localhost:5432/${SCRATCH_DB}}"
PYTHONPATH=. uv run python - "${SOURCE_DB_URL}" "${RESTORE_DB_URL}" <<'PY'
import sys
from uuid import UUID
from sqlalchemy import create_engine, text
from odin_evidence.audit import verify_chain

src_url, dst_url = sys.argv[1], sys.argv[2]
src_eng = create_engine(src_url, pool_pre_ping=True)
dst_eng = create_engine(dst_url, pool_pre_ping=True)

with src_eng.connect() as sconn, dst_eng.connect() as dconn:
    rev = dconn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    tables = sconn.execute(
        text(
            """
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r'
              AND (
                  c.relname = 'tenant'
                  OR EXISTS (
                      SELECT 1 FROM information_schema.columns col
                      WHERE col.table_schema = 'public'
                        AND col.table_name = c.relname
                        AND col.column_name = 'tenant_id'
                  )
              )
            ORDER BY c.relname
            """
        )
    ).scalars().all()

    mismatches = []
    non_empty_checked = 0
    for tbl in tables:
        sc = int(sconn.execute(text(f'SELECT COUNT(*) FROM "{tbl}"')).scalar_one())
        dc = int(dconn.execute(text(f'SELECT COUNT(*) FROM "{tbl}"')).scalar_one())
        if sc > 0:
            non_empty_checked += 1
        if sc > 0 and dc == 0:
            mismatches.append(f"{tbl}: source={sc} restored=0 (possible FORCED RLS empty dump!)")
        elif sc != dc:
            mismatches.append(f"{tbl}: source={sc} restored={dc}")

    tenants = dconn.execute(text("SELECT id, cloud_id, status FROM tenant")).mappings().all()
    print(
        f"[restore-test] alembic_version={rev} tables_compared={len(tables)} "
        f"non_empty_tables={non_empty_checked} tenants={len(tenants)}"
    )
    if mismatches:
        print("[restore-test] ERROR: Row count mismatch between source and restored DB:", file=sys.stderr)
        for m in mismatches:
            print(f"  - {m}", file=sys.stderr)
        sys.exit(1)

    for t in tenants:
        tid = UUID(str(t["id"]))
        res = verify_chain(dconn, tid)
        print(
            f"[restore-test] tenant={tid} ({t['cloud_id']}, status={t['status']}): "
            f"verify_chain ok={res.ok} checked={res.checked_events} broken_seq={res.broken_seq}"
        )
        if not res.ok:
            sys.exit(1)

src_eng.dispose()
dst_eng.dispose()
print("[restore-test] SUCCESS: backup decrypted, restored, all table counts match, and audit chains verified.")
PY
