"""Database access, tenant provisioning, and RLS transaction helper.

The API connects strictly as the least-privilege runtime role (`odin_app`, NOBYPASSRLS).
Every tenant-scoped transaction runs `SELECT set_config('odin.tenant_id', :tenant_id, true)`
before any query so Postgres enforces row-level security automatically.
"""

import time
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from uuid import UUID

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, OperationalError

from services.api.config import get_settings


class InstallationTenantMismatchError(Exception):
    """Raised when an installation_id is presented for a different site tenant."""

    def __init__(self, message: str, *, existing_tenant_id: UUID | None = None) -> None:
        super().__init__(message)
        self.existing_tenant_id = existing_tenant_id


@lru_cache
def get_engine() -> Engine:
    cfg = get_settings()
    return create_engine(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
        pool_pre_ping=True,
        pool_recycle=240,
        connect_args={"connect_timeout": cfg.db_connect_timeout_seconds},
    )


def connect_with_fast_retry(engine: Engine) -> Connection:
    """Open a DB connection with one fast retry (< 4s total) for Neon scale-to-zero wakeups."""
    try:
        return engine.connect()
    except OperationalError:
        time.sleep(0.25)
        return engine.connect()


def check_db() -> tuple[bool, bool]:
    """Return (db_ok, pgvector_installed) from real queries."""
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
            row = conn.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).first()
            return True, row is not None
    except Exception:  # noqa: BLE001 - health check must never raise
        return False, False


def provision_tenant(
    engine: Engine,
    *,
    cloud_id: str,
    installation_id: str,
    site_url: str | None,
    environment: str,
    product: str = "unknown",
    api_base_url: str | None = None,
) -> UUID:
    """Resolve the site tenant via SECURITY DEFINER helper and upsert its installation row."""
    try:
        with engine.begin() as conn:
            row = conn.execute(
                text(
                    "SELECT odin_provision_tenant("
                    ":cloud_id, :installation_id, :site_url, :environment, :product, :api_base_url"
                    ")"
                ),
                {
                    "cloud_id": cloud_id,
                    "installation_id": installation_id,
                    "site_url": site_url,
                    "environment": environment,
                    "product": product,
                    "api_base_url": api_base_url,
                },
            ).scalar_one()
    except DBAPIError as exc:
        orig = getattr(exc, "orig", None)
        sqlstate = getattr(orig, "sqlstate", None)
        if sqlstate == "42501" and "already linked to a different tenant" in str(orig):
            diag = getattr(orig, "diag", None)
            hint = getattr(diag, "message_hint", None)
            existing_id: UUID | None = None
            if isinstance(hint, str):
                try:
                    existing_id = UUID(hint)
                except ValueError:
                    existing_id = None
            raise InstallationTenantMismatchError(
                "Installation is already linked to a different site tenant",
                existing_tenant_id=existing_id,
            ) from exc
        raise
    return UUID(str(row))


def mark_installation_uninstalled(
    conn: Connection,
    *,
    tenant_id: UUID,
    installation_id: str,
) -> str:
    """Mark one product installation uninstalled; returns updated tenant.status."""
    status = conn.execute(
        text("SELECT odin_mark_installation_uninstalled(:tenant_id, :installation_id)"),
        {"tenant_id": tenant_id, "installation_id": installation_id},
    ).scalar_one()
    return str(status)


def set_tenant_context(conn: Connection, tenant_id: UUID) -> None:
    """Bind `odin.tenant_id` for the current transaction (transaction-local)."""
    conn.execute(
        text("SELECT set_config('odin.tenant_id', :tenant_id, true)"),
        {"tenant_id": str(tenant_id)},
    )


@contextmanager
def tenant_transaction(engine: Engine, tenant_id: UUID) -> Iterator[Connection]:
    """Open a DB transaction with `odin.tenant_id` set transaction-locally."""
    with engine.begin() as conn:
        set_tenant_context(conn, tenant_id)
        yield conn
