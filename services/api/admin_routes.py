"""Production operations, readiness, metrics, lifecycle uninstall, and admin routes."""

import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlparse
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse
from odin_evidence.audit import AuditWriter
from pydantic import BaseModel, Field
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

from services.api.atlassian import AtlassianClient, HttpAtlassianClient, api_base_urls_from_ctx
from services.api.auth import ForgeAuth, get_db_engine
from services.api.config import Settings, get_settings
from services.api.db import mark_installation_uninstalled, tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    require_idempotency_key,
    store_idempotency,
)
from services.api.log import get_request_id, get_trace_id
from services.api.security import metrics

EXPECTED_SCHEMA_REVISION = "0009_requirements_traceability"
SAMPLE_TAG = "[SAMPLE]"
ALLOWED_ADMIN_MODULE_TYPES = frozenset({"jira:adminPage"})
_audit = AuditWriter()

router = APIRouter()


def get_admin_atlassian_client(
    settings: Annotated[Settings, Depends(get_settings)],
) -> AtlassianClient:
    return HttpAtlassianClient(
        call_timeout_seconds=settings.atlassian_call_timeout_seconds,
        max_response_bytes=settings.atlassian_max_response_bytes,
        max_retries=settings.atlassian_max_retries,
    )


def _require_human_principal(ctx: ForgeAuth) -> str:
    if not ctx.principal:
        raise ApiError(
            ErrorCode.PERMISSION_DENIED,
            "This endpoint requires an authenticated human Atlassian principal",
        )
    return ctx.principal


def _expected_confirm_site(site_url: str | None, cloud_id: str | None) -> str:
    if site_url:
        parsed = urlparse(site_url)
        if parsed.hostname:
            return parsed.hostname.lower()
        return site_url.strip().lower()
    return (cloud_id or "").strip().lower()


def _revoke_tenant_agent_access(
    conn: Connection, *, tenant_id: UUID, reason: str
) -> dict[str, int]:
    now = datetime.now(UTC)
    cred_res = conn.execute(
        text(
            "UPDATE agent_credential SET revoked_at = COALESCE(revoked_at, :now) "
            "WHERE tenant_id = :t AND revoked_at IS NULL"
        ),
        {"t": tenant_id, "now": now},
    )
    lease_res = conn.execute(
        text(
            "UPDATE lease SET status = 'revoked_frozen', released_at = COALESCE(released_at, :now) "
            "WHERE tenant_id = :t AND status = 'active'"
        ),
        {"t": tenant_id, "now": now},
    )
    exec_res = conn.execute(
        text(
            "UPDATE agent_execution "
            "SET status = 'revoked', ended_at = COALESCE(ended_at, :now), "
            "    reason = :reason, updated_at = :now "
            "WHERE tenant_id = :t AND status IN ('pending', 'running')"
        ),
        {"t": tenant_id, "now": now, "reason": reason},
    )
    return {
        "credentials_revoked": cred_res.rowcount,
        "leases_frozen": lease_res.rowcount,
        "executions_revoked": exec_res.rowcount,
    }


def handle_installation_uninstall(
    conn: Connection,
    *,
    tenant_id: UUID,
    installation_id: str,
    actor_type: str,
    actor_id: str,
    grace_period_days: int,
    trace_id: str | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Mark installation uninstalled, revoke credentials/leases, and schedule purge if last."""
    tenant_status = mark_installation_uninstalled(
        conn, tenant_id=tenant_id, installation_id=installation_id
    )
    revoked = _revoke_tenant_agent_access(
        conn, tenant_id=tenant_id, reason=f"installation_uninstalled:{installation_id}"
    )

    scheduled_for: datetime | None = None
    jobs_cancelled = 0
    if tenant_status == "pending_deletion":
        now = datetime.now(UTC)
        scheduled_for = now + timedelta(days=max(0, grace_period_days))
        cancel_res = conn.execute(
            text(
                "UPDATE job_queue "
                "SET status = 'dead_letter', last_error = 'tenant_uninstalled', updated_at = :now "
                "WHERE tenant_id = :t AND status = 'queued' "
                "AND job_type <> 'purge_tenant_data'"
            ),
            {"t": tenant_id, "now": now},
        )
        jobs_cancelled = cancel_res.rowcount
        conn.execute(
            text(
                "INSERT INTO job_queue (tenant_id, job_type, status, payload, run_after) "
                "VALUES (:t, 'purge_tenant_data', 'queued', CAST(:p AS jsonb), :run_after)"
            ),
            {
                "t": tenant_id,
                "p": json.dumps(
                    {
                        "requested_by": actor_id,
                        "reason": f"grace_period_expired:{installation_id}",
                    }
                ),
                "run_after": scheduled_for,
            },
        )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="lifecycle.installation_uninstalled",
        target_type="tenant_installation",
        target_id=installation_id,
        outcome="success",
        trace_id=trace_id,
        request_id=request_id,
        payload={
            "tenant_status": tenant_status,
            "revoked": revoked,
            "jobs_cancelled": jobs_cancelled,
            "deletion_scheduled_for": scheduled_for.isoformat() if scheduled_for else None,
        },
    )
    return {
        "tenant_id": str(tenant_id),
        "installation_id": installation_id,
        "tenant_status": tenant_status,
        "revoked": revoked,
        "jobs_cancelled": jobs_cancelled,
        "deletion_scheduled_for": scheduled_for.isoformat() if scheduled_for else None,
    }


def purge_tenant_data(
    conn: Connection, *, tenant_id: UUID, requested_by: str, reason: str
) -> dict[str, Any]:
    """Invoke the SECURITY DEFINER purge function for `tenant_id`."""
    res = conn.execute(
        text("SELECT odin_purge_tenant_data(:t, :by, :reason)"),
        {"t": tenant_id, "by": requested_by, "reason": reason},
    ).scalar_one()
    return dict(res) if isinstance(res, dict) else json.loads(str(res))


# ── Readiness & Internal Metrics ─────────────────────────────────────────────


@router.get("/ready")
def ready(
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    checks: dict[str, Any] = {
        "db": {"ok": False},
        "migrations": {"ok": False, "expected": EXPECTED_SCHEMA_REVISION, "current": None},
        "worker_heartbeat": {"ok": False, "last_seen_at": None},
        "audit_verify": {"ok": metrics.snapshot()["audit_verify_failures"] == 0},
    }
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            checks["db"]["ok"] = True

            rev = conn.execute(
                text("SELECT version_num FROM alembic_version LIMIT 1")
            ).scalar_one_or_none()
            checks["migrations"]["current"] = rev
            checks["migrations"]["ok"] = rev == EXPECTED_SCHEMA_REVISION

            hb = conn.execute(
                text("SELECT MAX(last_seen_at) FROM worker_heartbeat")
            ).scalar_one_or_none()
            if hb is not None:
                age = (datetime.now(UTC) - hb).total_seconds()
                checks["worker_heartbeat"]["last_seen_at"] = hb.isoformat()
                checks["worker_heartbeat"]["age_seconds"] = round(max(0.0, age), 1)
                checks["worker_heartbeat"]["ok"] = age <= settings.worker_heartbeat_max_age_seconds
    except Exception as exc:  # noqa: BLE001 - readiness must never crash
        checks["db"]["error"] = type(exc).__name__

    all_ok = all(bool(c.get("ok")) for c in checks.values())
    return JSONResponse(
        status_code=200 if all_ok else 503,
        content={"ready": all_ok, "checks": checks},
    )


@router.get("/internal/metrics")
def internal_metrics(
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
    x_metrics_token: Annotated[str | None, Header(alias="X-Metrics-Token")] = None,
) -> dict[str, Any]:
    if settings.metrics_token:
        if not x_metrics_token or not hmac.compare_digest(x_metrics_token, settings.metrics_token):
            raise ApiError(ErrorCode.UNAUTHENTICATED, "Invalid or missing metrics token")
    elif settings.is_production:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Metrics token is not configured")

    queue_counts: dict[str, int] = {
        "queued": 0,
        "processing": 0,
        "completed": 0,
        "dead_letter": 0,
    }
    try:
        with engine.connect() as conn:
            for row in conn.execute(
                text("SELECT status, job_count FROM odin_queue_metrics()")
            ).mappings():
                queue_counts[str(row["status"])] = int(row["job_count"])
    except Exception:  # noqa: BLE001, S110 - metrics best-effort if DB unavailable
        pass

    snap = metrics.snapshot()
    snap["queue"] = queue_counts
    snap["dead_letter_count"] = queue_counts.get("dead_letter", 0)
    return snap


# ── Lifecycle Uninstall Endpoint ─────────────────────────────────────────────


@router.post("/v1/lifecycle/pre-uninstall", status_code=202)
def pre_uninstall(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Fast-ack Forge preUninstall lifecycle handler (enqueues job, returns 202 immediately).

    Per Atlassian Forge docs, preUninstall is non-blocking (55s max; failures/timeouts do not
    block uninstallation), so we enqueue idempotently and perform revocation + grace-period
    purge scheduling asynchronously in the worker.
    """
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        existing_job = conn.execute(
            text(
                "SELECT id FROM job_queue "
                "WHERE job_type = 'handle_pre_uninstall' "
                "AND status IN ('queued', 'processing') "
                "AND payload->>'installation_id' = :inst "
                "LIMIT 1"
            ),
            {"inst": ctx.installation_id},
        ).scalar_one_or_none()
        enqueued = False
        if existing_job is None:
            conn.execute(
                text(
                    "INSERT INTO job_queue (tenant_id, job_type, status, payload, run_after) "
                    "VALUES (:t, 'handle_pre_uninstall', 'queued', CAST(:p AS jsonb), now())"
                ),
                {
                    "t": ctx.tenant_id,
                    "p": json.dumps(
                        {
                            "installation_id": ctx.installation_id,
                            "actor_type": "system",
                            "actor_id": ctx.installation_id,
                            "grace_period_days": settings.deletion_grace_period_days,
                            "trace_id": get_trace_id(),
                            "request_id": get_request_id(),
                        }
                    ),
                },
            )
            enqueued = True
            _audit.record(
                conn,
                tenant_id=ctx.tenant_id,
                actor_type="system",
                actor_id=ctx.installation_id,
                action="lifecycle.pre_uninstall_enqueued",
                target_type="tenant_installation",
                target_id=ctx.installation_id,
                outcome="success",
                trace_id=get_trace_id(),
                request_id=get_request_id(),
                payload={"grace_period_days": settings.deletion_grace_period_days},
            )
    return {
        "status": "enqueued" if enqueued else "already_enqueued",
        "tenant_id": str(ctx.tenant_id),
        "installation_id": ctx.installation_id,
    }


# ── Admin Overview, Data Deletion & Onboarding Sample Data ───────────────────


@router.get("/v1/admin/overview")
def admin_overview(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    _require_human_principal(ctx)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        t_row = (
            conn.execute(
                text(
                    "SELECT id, cloud_id, site_url, environment, status, created_at, updated_at "
                    "FROM tenant WHERE id = :t"
                ),
                {"t": ctx.tenant_id},
            )
            .mappings()
            .one()
        )
        installs = (
            conn.execute(
                text(
                    "SELECT installation_id, product, status, uninstalled_at, updated_at "
                    "FROM tenant_installation ORDER BY created_at ASC"
                )
            )
            .mappings()
            .all()
        )
        hb = conn.execute(
            text("SELECT MAX(last_seen_at) FROM worker_heartbeat")
        ).scalar_one_or_none()
        hb_ok = (
            hb is not None
            and (datetime.now(UTC) - hb).total_seconds()
            <= settings.worker_heartbeat_max_age_seconds
        )
        health_rows = (
            conn.execute(
                text(
                    "SELECT source_type, last_event_received_at, last_successful_refresh_at, "
                    "last_error, last_error_at FROM connector_health ORDER BY source_type ASC"
                )
            )
            .mappings()
            .all()
        )

        counts: dict[str, int] = {}
        for label, table in (
            ("changes", "change"),
            ("evidence", "evidence"),
            ("decisions", "decision"),
            ("agents", "agent"),
            ("active_leases", "lease"),
            ("audit_events", "audit_event"),
        ):
            where = "WHERE status = 'active'" if label == "active_leases" else ""
            counts[label] = int(
                conn.execute(text(f"SELECT COUNT(*) FROM {table} {where}")).scalar_one()  # noqa: S608
            )

        sample_count = int(
            conn.execute(
                text("SELECT COUNT(*) FROM change WHERE title LIKE :pat"),
                {"pat": f"%{SAMPLE_TAG}%"},
            ).scalar_one()
        )

    last_event = max(
        (r["last_event_received_at"] for r in health_rows if r["last_event_received_at"]),
        default=None,
    )
    last_refresh = max(
        (r["last_successful_refresh_at"] for r in health_rows if r["last_successful_refresh_at"]),
        default=None,
    )

    return {
        "app_version": "0.5.0",
        "forge_app_version": ctx.app_version,
        "connection": {
            "api_reachable": True,
            "worker_heartbeat_ok": hb_ok,
            "worker_last_seen_at": hb.isoformat() if hb else None,
            "last_event_received_at": last_event.isoformat() if last_event else None,
            "last_successful_refresh_at": last_refresh.isoformat() if last_refresh else None,
            "connectors": [
                {
                    "source_type": r["source_type"],
                    "last_event_received_at": (
                        r["last_event_received_at"].isoformat()
                        if r["last_event_received_at"]
                        else None
                    ),
                    "last_successful_refresh_at": (
                        r["last_successful_refresh_at"].isoformat()
                        if r["last_successful_refresh_at"]
                        else None
                    ),
                    "last_error": r["last_error"],
                }
                for r in health_rows
            ],
        },
        "tenant": {
            "id": str(t_row["id"]),
            "cloud_id": t_row["cloud_id"],
            "site_url": t_row["site_url"],
            "expected_confirm_site": _expected_confirm_site(t_row["site_url"], t_row["cloud_id"]),
            "environment": t_row["environment"],
            "status": t_row["status"],
            "installations": [
                {
                    "installation_id": i["installation_id"],
                    "product": i["product"],
                    "status": i["status"],
                    "uninstalled_at": (
                        i["uninstalled_at"].isoformat() if i["uninstalled_at"] else None
                    ),
                    "updated_at": i["updated_at"].isoformat() if i["updated_at"] else None,
                }
                for i in installs
            ],
        },
        "stored_data_counts": counts,
        "retention": {
            "grace_period_days": settings.deletion_grace_period_days,
            "deletion_strategy": "tombstone_and_purge",
            "stores_full_documents": False,
        },
        "self_service_delete_enabled": (
            (not settings.is_production) or settings.allow_self_service_delete_in_prod
        ),
        "sample_data_loaded": sample_count > 0,
        "admin_verification": {
            "method": "fit_module_type_plus_jira_mypermissions_administer",
            "todo_verify": (
                "Confirm x-forge-oauth-user forwarding when jira:adminPage is wired directly "
                "to an endpoint module; self-service delete is disabled in production by default."
            ),
        },
    }


class DeleteMyDataRequest(BaseModel):
    confirm_site: str = Field(min_length=1, max_length=255)
    confirm_phrase: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="admin_requested", min_length=1, max_length=200)


def _audit_admin_denial(
    engine: Engine, ctx: ForgeAuth, *, reason: str, details: dict[str, Any] | None = None
) -> None:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="admin.delete_my_data_denied",
            target_type="tenant",
            target_id=str(ctx.tenant_id),
            outcome="denied",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"reason": reason, **(details or {})},
        )


@router.post("/v1/admin/delete-my-data", status_code=200)
async def delete_my_data(
    payload: DeleteMyDataRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
    client: Annotated[AtlassianClient, Depends(get_admin_atlassian_client)],
) -> dict[str, Any]:
    principal = _require_human_principal(ctx)

    # 1. Disabled in production by default unless explicitly opted in.
    if settings.is_production and not settings.allow_self_service_delete_in_prod:
        _audit_admin_denial(engine, ctx, reason="disabled_in_production")
        raise ApiError(
            ErrorCode.PERMISSION_DENIED,
            "Self-service immediate deletion is disabled in production; uninstall ContextGuard "
            "from all products in Atlassian Manage Apps or contact support.",
        )

    # 2. Module gate: reject tokens issued for non-admin modules (e.g. jira:issuePanel).
    if ctx.module_type not in ALLOWED_ADMIN_MODULE_TYPES:
        _audit_admin_denial(
            engine,
            ctx,
            reason="invalid_module_type",
            details={"module_type": ctx.module_type, "module_key": ctx.module_key},
        )
        raise ApiError(
            ErrorCode.PERMISSION_DENIED,
            "This action may only be invoked from the Forge jira:adminPage module",
        )

    # 3. Authoritative server-side Jira ADMINISTER check using caller's OAuth user token
    #    (`GET /rest/api/3/mypermissions?permissions=ADMINISTER`, covered by `read:jira-work`).
    user_token = request.headers.get("x-forge-oauth-user") or ""
    jira_base, _ = api_base_urls_from_ctx(ctx)
    is_admin = await client.check_jira_admin(jira_base_url=jira_base, token=user_token)
    if not is_admin:
        _audit_admin_denial(
            engine,
            ctx,
            reason="not_jira_admin",
            details={"has_user_token": bool(user_token)},
        )
        raise ApiError(
            ErrorCode.PERMISSION_DENIED,
            "Jira ADMINISTER permission is required for permanent tenant data deletion",
        )

    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="admin.delete_my_data"
    )
    fp = compute_request_fingerprint(
        request.method, request.url.path, payload.model_dump(mode="json")
    )

    if payload.confirm_phrase.strip() != "DELETE MY DATA":
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "Confirmation phrase must be exactly 'DELETE MY DATA'",
        )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="admin.delete_my_data",
        )
        if replay is not None:
            return replay[1]

        t_row = (
            conn.execute(
                text("SELECT site_url, cloud_id FROM tenant WHERE id = :t"),
                {"t": ctx.tenant_id},
            )
            .mappings()
            .one()
        )
        expected_site = _expected_confirm_site(t_row["site_url"], t_row["cloud_id"])
        if payload.confirm_site.strip().lower() != expected_site:
            raise ApiError(
                ErrorCode.VALIDATION_ERROR,
                f"confirm_site must match '{expected_site}'",
            )

        _revoke_tenant_agent_access(conn, tenant_id=ctx.tenant_id, reason="admin_delete_my_data")
        result = purge_tenant_data(
            conn,
            tenant_id=ctx.tenant_id,
            requested_by=principal,
            reason=payload.reason,
        )
    return result


@router.post("/v1/admin/sample-data", status_code=200)
def load_sample_data(
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    """Idempotently load clearly labelled `[SAMPLE]` onboarding records for this tenant."""
    principal = _require_human_principal(ctx)
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="onboarding.sample_data_load"
    )
    fp = compute_request_fingerprint(request.method, request.url.path, {"action": "load_sample"})
    now = datetime.now(UTC)

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="onboarding.sample_data_load",
        )
        if replay is not None:
            return replay[1]

        chg_id = conn.execute(
            text(
                "INSERT INTO change (tenant_id, source_type, source_external_id, source_verified, "
                "title, status, created_by, sync_status) "
                "VALUES (:t, 'jira_issue', 'SAMPLE-1', false, :title, 'open', :by, 'unknown') "
                "ON CONFLICT (tenant_id, source_type, source_external_id) "
                "DO UPDATE SET updated_at = now() RETURNING id"
            ),
            {
                "t": ctx.tenant_id,
                "title": f"Sample Token Refresh Change {SAMPLE_TAG}",
                "by": principal,
            },
        ).scalar_one()

        ev_exists = conn.execute(
            text(
                "SELECT id FROM evidence WHERE source_type = 'sample_doc' "
                "AND source_external_id = 'SAMPLE-DOC-1' LIMIT 1"
            )
        ).scalar_one_or_none()
        if ev_exists is None:
            ev_id = conn.execute(
                text(
                    "INSERT INTO evidence (tenant_id, source_type, source_external_id, "
                    "source_version, content_hash, excerpt, observed_at, valid_from, "
                    "evidence_type, confidence, provenance, access_scope, sync_status) "
                    "VALUES (:t, 'sample_doc', 'SAMPLE-DOC-1', '1', 'sha256:sample-doc-1', "
                    ":ex, :now, :now, 'direct_observation', 1.0, '{\"sample\": true}'::jsonb, "
                    "'tenant', 'fresh') RETURNING id"
                ),
                {
                    "t": ctx.tenant_id,
                    "ex": f"Sample architecture specification excerpt {SAMPLE_TAG}",
                    "now": now,
                },
            ).scalar_one()
            conn.execute(
                text(
                    "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                    "VALUES (:t, :c, :e) ON CONFLICT DO NOTHING"
                ),
                {"t": ctx.tenant_id, "c": chg_id, "e": ev_id},
            )

        agent_exists = conn.execute(
            text("SELECT id FROM agent WHERE name = :n LIMIT 1"),
            {"n": f"sample-agent {SAMPLE_TAG}"},
        ).scalar_one_or_none()
        if agent_exists is None:
            conn.execute(
                text(
                    "INSERT INTO agent (tenant_id, name, owner, provider, model, environment, "
                    "status, trust_state) VALUES "
                    "(:t, :n, :by, 'sample', 'sample-v1', 'development', 'active', 'unrated')"
                ),
                {"t": ctx.tenant_id, "n": f"sample-agent {SAMPLE_TAG}", "by": principal},
            )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="onboarding.sample_data_loaded",
            target_type="change",
            target_id=str(chg_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"sample_tag": SAMPLE_TAG},
        )
        body = {"loaded": True, "sample_change_id": str(chg_id), "label": SAMPLE_TAG}
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=body,
        )
        return body


@router.delete("/v1/admin/sample-data", status_code=200)
def remove_sample_data(
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    """Idempotently remove ONLY `[SAMPLE]` onboarding records for this tenant."""
    _require_human_principal(ctx)
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="onboarding.sample_data_remove"
    )
    fp = compute_request_fingerprint(request.method, request.url.path, {"action": "remove_sample"})

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="onboarding.sample_data_remove",
        )
        if replay is not None:
            return replay[1]

        # Note: odin_app has no DELETE on agent/change; mark sample rows archived/revoked
        # so removal is clean, idempotent, and least-privilege without needing owner DELETE.
        chg_res = conn.execute(
            text(
                "UPDATE change SET status = 'archived', title = 'Archived', updated_at = now() "
                "WHERE source_external_id = 'SAMPLE-1' AND title LIKE :pat"
            ),
            {"pat": f"%{SAMPLE_TAG}%"},
        )
        ev_res = conn.execute(
            text(
                "UPDATE evidence "
                "SET valid_until = COALESCE(valid_until, now()), updated_at = now() "
                "WHERE source_type = 'sample_doc' AND valid_until IS NULL"
            )
        )
        ag_res = conn.execute(
            text(
                "UPDATE agent SET status = 'revoked', updated_at = now() "
                "WHERE name = :n AND status <> 'revoked'"
            ),
            {"n": f"sample-agent {SAMPLE_TAG}"},
        )
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="onboarding.sample_data_removed",
            target_type="tenant",
            target_id=str(ctx.tenant_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "changes_removed": chg_res.rowcount,
                "evidence_expired": ev_res.rowcount,
                "agents_revoked": ag_res.rowcount,
            },
        )
        body = {
            "removed": True,
            "changes_removed": chg_res.rowcount,
            "evidence_expired": ev_res.rowcount,
            "agents_revoked": ag_res.rowcount,
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=body,
        )
        return body
