"""Database access. Only health probes for now; no product tables yet."""

from functools import lru_cache

from sqlalchemy import Engine, create_engine, text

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
