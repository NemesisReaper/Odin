"""Database access, tenant provisioning, and RLS transaction helper.

The API connects strictly as the least-privilege runtime role (`odin_app`, NOBYPASSRLS).
Every tenant-scoped transaction runs `SELECT set_config('odin.tenant_id', :tenant_id, true)`
before any query so Postgres enforces row-level security automatically.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from uuid import UUID

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import Connection

from services.api.config import get_settings


@lru_cache
def get_engine() -> Engine:
    return create_engine(
        get_settings().database_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 3},
    )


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
) -> UUID:
    """Upsert a tenant via the SECURITY DEFINER helper and return its internal UUID."""
    with engine.begin() as conn:
        row = conn.execute(
            text(
                "SELECT odin_provision_tenant(:cloud_id, :installation_id, :site_url, :environment)"
            ),
            {
                "cloud_id": cloud_id,
                "installation_id": installation_id,
                "site_url": site_url,
                "environment": environment,
            },
        ).scalar_one()
    return UUID(str(row))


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
