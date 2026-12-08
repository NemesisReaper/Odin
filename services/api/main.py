"""ContextGuard backend API. Called by the Forge app through Forge Remote."""

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from services.api.auth import ForgeAuth
from services.api.config import get_settings
from services.api.db import check_db
from services.api.errors import install_error_handlers
from services.api.log import RequestContextMiddleware, configure_logging

configure_logging(get_settings().log_level)

app = FastAPI(title="odin-api", version="0.0.0", docs_url=None, redoc_url=None)
app.add_middleware(RequestContextMiddleware)
install_error_handlers(app)


@app.get("/health")
def health() -> JSONResponse:
    """Unauthenticated liveness + dependency check (real DB queries)."""
    db_ok, pgvector = check_db()
    body = {
        "status": "ok" if db_ok and pgvector else "degraded",
        "db": "ok" if db_ok else "error",
        "pgvector": pgvector,
    }
    return JSONResponse(status_code=200 if db_ok else 503, content=body)


@app.get("/v1/whoami")
async def whoami(ctx: ForgeAuth) -> dict:
    """Tenant + app context, taken only from the verified Forge Invocation Token."""
    return {
        "tenant": {
            "installation_id": ctx.installation_id,
            "cloud_id": ctx.cloud_id,
            "workspace_id": ctx.workspace_id,
            "site_url": ctx.site_url,
        },
        "app": {
            "id": ctx.app_id,
            "version": ctx.app_version,
            "environment": {"type": ctx.environment_type, "id": ctx.environment_id},
            "module": {"type": ctx.module_type, "key": ctx.module_key},
        },
        "principal": ctx.principal,
    }
