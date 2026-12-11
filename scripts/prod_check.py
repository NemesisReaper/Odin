#!/usr/bin/env python3
"""Automated production readiness verifier (`make prod-check`).

Checks:
  1. No dev credentials / production settings validation (`validate_production_settings`)
  2. `compose.prod.yaml` publishes ONLY ports 80/443 on `caddy` (zero on db/api/worker/mcp)
  3. No dev tunnel (`cloudflared` / `trycloudflare.com`) in `compose.prod.yaml` or `PUBLIC_BASE_URL`
  4. Rate limits enabled
  5. Optional DB checks (when `PROD_CHECK_DATABASE_URL` or `DATABASE_URL` is provided):
     - Migrations current (`0007_production_ops`)
     - Forced RLS on `tenant` and every tenant-owned table
     - Runtime role is non-superuser, NOBYPASSRLS, not table owner
     - Every SECURITY DEFINER function in `public` has fixed `search_path` & no PUBLIC execute
     - `verify_chain` passes for every active tenant
  6. Optional live HTTP checks (when `PUBLIC_URL` is provided):
     - `/health` 200 ok
     - `/ready` 200 ready
     - `/v1/whoami` unauthenticated returns 401 `unauthenticated`
     - `/internal/metrics` blocked externally (404/401)
"""

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import yaml
from odin_evidence.audit import verify_chain
from sqlalchemy import create_engine, text

from services.api.admin_routes import EXPECTED_SCHEMA_REVISION
from services.api.config import Settings, validate_production_settings

REPO_ROOT = Path(__file__).resolve().parents[1]
NON_TENANT_TABLES = frozenset(
    {
        "alembic_version",
        "worker_heartbeat",
        "tenant_deletion_record",
    }
)


def check_compose_prod(compose_path: Path) -> list[str]:
    errors: list[str] = []
    if not compose_path.is_file():
        return [f"Missing {compose_path}"]

    raw = compose_path.read_text(encoding="utf-8")
    if "cloudflared" in raw or "trycloudflare.com" in raw:
        errors.append("compose.prod.yaml must not reference cloudflared or trycloudflare.com")

    data = yaml.safe_load(raw) or {}
    services: dict[str, Any] = data.get("services") or {}
    for svc_name, svc in services.items():
        ports = svc.get("ports") or []
        if svc_name != "caddy":
            if ports:
                errors.append(f"Service '{svc_name}' publishes host ports {ports}; only caddy may")
        else:
            if not ports:
                errors.append("Service 'caddy' must publish ports 80 and 443")
            for p in ports:
                p_str = str(p)
                if not re.search(r":(80|443)(/tcp|/udp)?$", p_str):
                    errors.append(f"Caddy publishes unexpected container port: {p_str}")
    return errors


def check_settings_prod(settings: Settings) -> list[str]:
    try:
        validate_production_settings(settings)
        return []
    except RuntimeError as exc:
        return [str(exc)]


def check_database_prod(db_url: str, *, allow_maint_role: bool = False) -> list[str]:
    errors: list[str] = []
    eng = create_engine(db_url, pool_pre_ping=True)
    try:
        with eng.connect() as conn:
            rev = conn.execute(
                text("SELECT version_num FROM alembic_version LIMIT 1")
            ).scalar_one_or_none()
            if rev != EXPECTED_SCHEMA_REVISION:
                errors.append(
                    f"Migrations not current: expected {EXPECTED_SCHEMA_REVISION}, got {rev}"
                )

            role = (
                conn.execute(
                    text(
                        "SELECT current_user, r.rolsuper, r.rolbypassrls "
                        "FROM pg_roles r WHERE r.rolname = current_user"
                    )
                )
                .mappings()
                .one()
            )
            if role["current_user"] == "odin_app" and (role["rolsuper"] or role["rolbypassrls"]):
                errors.append("odin_app must be NOSUPERUSER and NOBYPASSRLS")

            if not allow_maint_role:
                maint = conn.execute(
                    text("SELECT 1 FROM pg_roles WHERE rolname = 'odin_audit_maint'")
                ).scalar_one_or_none()
                if maint is not None:
                    errors.append("Test-only role 'odin_audit_maint' must not exist in production")

            # Forced RLS on every tenant table (tables with tenant_id column + tenant itself).
            rls_rows = (
                conn.execute(
                    text(
                        """
                        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                               pg_get_userbyid(c.relowner) AS owner
                        FROM pg_class c
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'public' AND c.relkind = 'r'
                        """
                    )
                )
                .mappings()
                .all()
            )
            for r in rls_rows:
                name = r["relname"]
                if name in NON_TENANT_TABLES:
                    continue
                if not r["relrowsecurity"] or not r["relforcerowsecurity"]:
                    errors.append(f"Table '{name}' does not have ENABLE + FORCE ROW LEVEL SECURITY")
                if r["owner"] == "odin_app":
                    errors.append(f"Runtime role 'odin_app' must not own table '{name}'")

            # Catalog-wide check on EVERY SECURITY DEFINER function in public schema.
            secdef_rows = (
                conn.execute(
                    text(
                        """
                        SELECT p.oid, p.proname, p.proconfig,
                               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec
                        FROM pg_proc p
                        JOIN pg_namespace n ON n.oid = p.pronamespace
                        WHERE n.nspname = 'public' AND p.prosecdef = true
                        """
                    )
                )
                .mappings()
                .all()
            )
            for fn in secdef_rows:
                cfg = [c.replace(" ", "").lower() for c in (fn["proconfig"] or [])]
                if "search_path=public,pg_temp" not in cfg:
                    errors.append(
                        f"SECURITY DEFINER function '{fn['proname']}' missing fixed search_path"
                    )
                if fn["public_exec"]:
                    errors.append(
                        f"SECURITY DEFINER function '{fn['proname']}' grants EXECUTE to PUBLIC"
                    )

            # Audit chain verify for every active tenant (only possible if connected as owner).
            if role["current_user"] != "odin_app":
                tenants = conn.execute(
                    text("SELECT id FROM tenant WHERE status = 'active'")
                ).scalars()
                for tid in tenants:
                    res = verify_chain(conn, UUID(str(tid)))
                    if not res.ok:
                        errors.append(
                            f"Audit chain verification failed for tenant {tid} "
                            f"(broken_seq={res.broken_seq})"
                        )
    finally:
        eng.dispose()
    return errors


def check_live_http(public_url: str, *, insecure_tls: bool = False) -> list[str]:
    errors: list[str] = []
    base = public_url.rstrip("/")
    with httpx.Client(verify=not insecure_tls, timeout=10.0) as client:
        r_health = client.get(f"{base}/health")
        if r_health.status_code != 200 or r_health.json().get("status") != "ok":
            errors.append(f"/health failed: {r_health.status_code} {r_health.text}")

        r_ready = client.get(f"{base}/ready")
        if r_ready.status_code != 200 or not r_ready.json().get("ready"):
            errors.append(f"/ready failed: {r_ready.status_code} {r_ready.text}")

        r_unauth = client.get(f"{base}/v1/whoami")
        if (
            r_unauth.status_code != 401
            or r_unauth.json().get("error", {}).get("code") != "unauthenticated"
        ):
            errors.append(f"/v1/whoami negative auth check failed: {r_unauth.status_code}")

        r_metrics = client.get(f"{base}/internal/metrics")
        if r_metrics.status_code not in (401, 403, 404):
            errors.append(f"/internal/metrics must not be publicly open: {r_metrics.status_code}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="ContextGuard production readiness checker")
    parser.add_argument("--compose-file", default=str(REPO_ROOT / "compose.prod.yaml"))
    parser.add_argument("--db-url", default=os.environ.get("PROD_CHECK_DATABASE_URL", ""))
    parser.add_argument("--public-url", default=os.environ.get("PUBLIC_URL", ""))
    parser.add_argument("--insecure-tls", action="store_true")
    parser.add_argument("--allow-maint-role", action="store_true")
    parser.add_argument("--check-env-settings", action="store_true")
    args = parser.parse_args()

    errors: list[str] = []
    errors.extend(check_compose_prod(Path(args.compose_file)))

    if args.check_env_settings or os.environ.get("ODIN_ENV", "").lower() == "production":
        settings = Settings(odin_env="production", _env_file=None)
        errors.extend(check_settings_prod(settings))

    if args.db_url:
        errors.extend(check_database_prod(args.db_url, allow_maint_role=args.allow_maint_role))

    if args.public_url:
        errors.extend(check_live_http(args.public_url, insecure_tls=args.insecure_tls))

    if errors:
        print("PROD-CHECK FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("prod-check: ALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
