"""Human & Ingest API endpoints for repositories, ingest tokens, graph snapshots, and impact."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request
from odin_dependency_analysis import SnapshotIngestPayload, diff_snapshots
from odin_evidence.audit import AuditWriter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, text

from services.api.auth import ForgeAuth, get_db_engine
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.graph_service import (
    IngestAuthContext,
    authenticate_ingest_token,
    compute_and_store_change_impact,
    generate_ingest_token,
    ingest_snapshot,
    load_snapshot_model,
)
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    require_idempotency_key,
    store_idempotency,
)
from services.api.log import get_request_id, get_trace_id
from services.api.security import enforce_tenant_rate_limit

router = APIRouter()
_audit = AuditWriter()


def _require_human(ctx: ForgeAuth) -> str:
    if not ctx.principal:
        raise ApiError(ErrorCode.PERMISSION_DENIED, "Human Atlassian principal required")
    return ctx.principal


def require_ingest_auth(
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header()] = None,
) -> IngestAuthContext:
    """Authenticate `Authorization: Bearer odin_ing_...` ONLY (rejects FIT & agent tokens)."""
    if not authorization:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Missing Authorization header")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Authorization header must be 'Bearer <token>'")
    ctx = authenticate_ingest_token(engine, token.strip())
    enforce_tenant_rate_limit(
        ctx.tenant_id,
        bucket="ingest",
        limit=settings.rate_limit_mutation_per_tenant_per_minute,
        window_seconds=60.0,
        enabled=settings.rate_limit_enabled,
    )
    return ctx


IngestAuth = Annotated[IngestAuthContext, Depends(require_ingest_auth)]


class RepositoryCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    provider: Literal["local", "bitbucket", "github"] = "local"
    url: str | None = Field(default=None, max_length=500)


class IngestTokenCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(default="ci-indexer", min_length=1, max_length=100)
    ttl_days: int = Field(default=30, ge=1, le=365)


class ImpactRecomputeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    head_snapshot_id: UUID | None = None
    base_snapshot_id: UUID | None = None
    max_depth: int = Field(default=4, ge=1, le=8)


# ── Human Endpoints (FIT-authenticated) ──────────────────────────────────────


@router.post("/v1/repositories", status_code=201)
def register_repository(
    payload: RepositoryCreateRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    principal = _require_human(ctx)
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="repo.create")
    fp = compute_request_fingerprint(
        request.method, request.url.path, payload.model_dump(mode="json")
    )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="repo.create",
        )
        if replay is not None:
            return replay[1]

        slug = payload.name.strip().lower().replace(" ", "-")
        row = (
            conn.execute(
                text(
                    """
                    INSERT INTO repository (
                        tenant_id, source_type, external_id, slug, name, url
                    ) VALUES (
                        :t, :prov, :ext, :slug, :name, :url
                    )
                    ON CONFLICT (tenant_id, source_type, external_id)
                    DO UPDATE SET
                        name = EXCLUDED.name,
                        url = COALESCE(EXCLUDED.url, repository.url),
                        updated_at = now()
                    RETURNING id, source_type, external_id, slug, name, url, created_at
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "prov": payload.provider,
                    "ext": slug,
                    "slug": slug,
                    "name": payload.name.strip(),
                    "url": payload.url,
                },
            )
            .mappings()
            .one()
        )
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=principal,
            action="repository.registered",
            target_type="repository",
            target_id=str(row["id"]),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"name": row["name"], "provider": row["source_type"]},
        )
        body = {
            "id": str(row["id"]),
            "name": row["name"],
            "slug": row["slug"],
            "provider": row["source_type"],
            "url": row["url"],
            "created_at": row["created_at"].isoformat(),
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=body,
        )
        return body


@router.get("/v1/repositories")
def list_repositories(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    _require_human(ctx)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id, source_type, slug, name, url, created_at "
                    "FROM repository ORDER BY created_at DESC LIMIT 100"
                )
            )
            .mappings()
            .all()
        )
    return {
        "items": [
            {
                "id": str(r["id"]),
                "name": r["name"],
                "slug": r["slug"],
                "provider": r["source_type"],
                "url": r["url"],
                "created_at": r["created_at"].isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/v1/repositories/{repo_id}/ingest-tokens", status_code=201)
def create_ingest_token(
    repo_id: UUID,
    payload: IngestTokenCreateRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    principal = _require_human(ctx)
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="ingest_token.create"
    )
    fp = compute_request_fingerprint(
        request.method, request.url.path, payload.model_dump(mode="json")
    )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="ingest_token.create",
        )
        if replay is not None:
            return replay[1]

        exists = conn.execute(
            text("SELECT 1 FROM repository WHERE id = :r"), {"r": repo_id}
        ).scalar_one_or_none()
        if exists is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Repository not found")

        raw_token, token_hash = generate_ingest_token()
        expires_at = datetime.now(UTC) + timedelta(days=payload.ttl_days)
        tok_id = conn.execute(
            text(
                """
                INSERT INTO ingest_token (
                    tenant_id, repository_id, token_hash, scope, label, expires_at, created_by
                ) VALUES (
                    :t, :r, :th, 'graph:write', :label, :exp, :by
                ) RETURNING id
                """
            ),
            {
                "t": ctx.tenant_id,
                "r": repo_id,
                "th": token_hash,
                "label": payload.label,
                "exp": expires_at,
                "by": principal,
            },
        ).scalar_one()

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=principal,
            action="ingest_token.created",
            target_type="ingest_token",
            target_id=str(tok_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "repository_id": str(repo_id),
                "label": payload.label,
                "scope": "graph:write",
                "expires_at": expires_at.isoformat(),
            },
        )
        # Never store the raw token in idempotency_key (store metadata only on replay).
        stored_body = {
            "id": str(tok_id),
            "repository_id": str(repo_id),
            "label": payload.label,
            "scope": "graph:write",
            "expires_at": expires_at.isoformat(),
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=stored_body,
        )
        return {**stored_body, "token": raw_token}


@router.post("/v1/ingest-tokens/{token_id}/revoke", status_code=200)
def revoke_ingest_token(
    token_id: UUID,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    principal = _require_human(ctx)
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="ingest_token.revoke"
    )
    fp = compute_request_fingerprint(request.method, request.url.path, {"token_id": str(token_id)})

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="ingest_token.revoke",
        )
        if replay is not None:
            return replay[1]

        row = (
            conn.execute(
                text(
                    "UPDATE ingest_token SET revoked_at = COALESCE(revoked_at, now()), "
                    "updated_at = now() WHERE id = :id RETURNING id, repository_id, revoked_at"
                ),
                {"id": token_id},
            )
            .mappings()
            .first()
        )
        if row is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Ingest token not found")

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=principal,
            action="ingest_token.revoked",
            target_type="ingest_token",
            target_id=str(token_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"repository_id": str(row["repository_id"])},
        )
        body = {
            "id": str(row["id"]),
            "repository_id": str(row["repository_id"]),
            "revoked_at": row["revoked_at"].isoformat(),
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


@router.get("/v1/changes/{change_id}/impact")
def get_change_impact(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    _require_human(ctx)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        chg = (
            conn.execute(
                text("SELECT id, repository_id FROM change WHERE id = :c"), {"c": change_id}
            )
            .mappings()
            .first()
        )
        if chg is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Change not found")

        row = (
            conn.execute(
                text(
                    "SELECT id, repository_id, base_snapshot_id, head_snapshot_id, "
                    "computed_at, summary "
                    "FROM change_impact WHERE change_id = :c "
                    "ORDER BY computed_at DESC LIMIT 1"
                ),
                {"c": change_id},
            )
            .mappings()
            .first()
        )
        if row is None:
            return {"change_id": str(change_id), "impact": None}

        return {
            "change_id": str(change_id),
            "impact": {
                "impact_id": str(row["id"]),
                "repository_id": str(row["repository_id"]),
                "base_snapshot_id": str(row["base_snapshot_id"])
                if row["base_snapshot_id"]
                else None,
                "head_snapshot_id": str(row["head_snapshot_id"]),
                "computed_at": row["computed_at"].isoformat(),
                **(dict(row["summary"] or {})),
            },
        }


@router.post("/v1/changes/{change_id}/impact/recompute", status_code=200)
def recompute_change_impact(
    change_id: UUID,
    payload: ImpactRecomputeRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    _require_human(ctx)
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="change.impact.recompute"
    )
    fp = compute_request_fingerprint(
        request.method, request.url.path, payload.model_dump(mode="json")
    )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="change.impact.recompute",
        )
        if replay is not None:
            return replay[1]

        head_id = payload.head_snapshot_id
        if head_id is None:
            latest = conn.execute(
                text(
                    "SELECT gs.id FROM graph_snapshot gs "
                    "JOIN change c ON c.repository_id = gs.repository_id "
                    "WHERE c.id = :c ORDER BY gs.created_at DESC LIMIT 1"
                ),
                {"c": change_id},
            ).scalar_one_or_none()
            if latest is None:
                raise ApiError(ErrorCode.NOT_FOUND, "No graph snapshot found for this Change")
            head_id = UUID(str(latest))

        result = compute_and_store_change_impact(
            conn,
            tenant_id=ctx.tenant_id,
            change_id=change_id,
            head_snapshot_id=head_id,
            base_snapshot_id=payload.base_snapshot_id,
            max_depth=payload.max_depth,
            trace_id=get_trace_id(),
            request_id=get_request_id(),
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=result,
        )
        return result


@router.get("/v1/repositories/{repo_id}/graph")
def get_repository_graph(
    repo_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    commit: str | None = None,
    node: str | None = None,
    depth: Annotated[int, Query(ge=1, le=4)] = 2,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    _require_human(ctx)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        if commit:
            snap = (
                conn.execute(
                    text(
                        "SELECT id, commit_sha, parent_sha, node_count, edge_count, truncated, "
                        "created_at FROM graph_snapshot "
                        "WHERE repository_id = :r AND commit_sha = :sha LIMIT 1"
                    ),
                    {"r": repo_id, "sha": commit.lower()},
                )
                .mappings()
                .first()
            )
        else:
            snap = (
                conn.execute(
                    text(
                        "SELECT id, commit_sha, parent_sha, node_count, edge_count, truncated, "
                        "created_at FROM graph_snapshot "
                        "WHERE repository_id = :r ORDER BY created_at DESC LIMIT 1"
                    ),
                    {"r": repo_id},
                )
                .mappings()
                .first()
            )
        if snap is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Graph snapshot not found")

        sid = UUID(str(snap["id"]))
        if node:
            # Paged neighborhood around `node` up to `depth`.
            edge_rows = (
                conn.execute(
                    text(
                        "SELECT src_key, dst_key, relation, resolution, file, line_start, line_end "
                        "FROM graph_edge WHERE snapshot_id = :sid "
                        "AND (src_key = :n OR dst_key = :n) "
                        "ORDER BY file ASC, line_start ASC LIMIT :lim OFFSET :off"
                    ),
                    {"sid": sid, "n": node, "lim": limit, "off": offset},
                )
                .mappings()
                .all()
            )
            keys = {node}
            for e in edge_rows:
                keys.add(str(e["src_key"]))
                keys.add(str(e["dst_key"]))
            node_rows = (
                conn.execute(
                    text(
                        "SELECT node_key, kind, path, symbol, language, component, "
                        "line_start, line_end "
                        "FROM graph_node WHERE snapshot_id = :sid AND node_key = ANY(:ks) "
                        "ORDER BY node_key ASC LIMIT :lim"
                    ),
                    {"sid": sid, "ks": list(keys), "lim": limit},
                )
                .mappings()
                .all()
            )
        else:
            node_rows = (
                conn.execute(
                    text(
                        "SELECT node_key, kind, path, symbol, language, component, "
                        "line_start, line_end "
                        "FROM graph_node WHERE snapshot_id = :sid "
                        "ORDER BY node_key ASC LIMIT :lim OFFSET :off"
                    ),
                    {"sid": sid, "lim": limit, "off": offset},
                )
                .mappings()
                .all()
            )
            edge_rows = (
                conn.execute(
                    text(
                        "SELECT src_key, dst_key, relation, resolution, file, line_start, line_end "
                        "FROM graph_edge WHERE snapshot_id = :sid "
                        "ORDER BY file ASC, line_start ASC LIMIT :lim OFFSET :off"
                    ),
                    {"sid": sid, "lim": limit, "off": offset},
                )
                .mappings()
                .all()
            )

    return {
        "snapshot_id": str(snap["id"]),
        "repository_id": str(repo_id),
        "commit_sha": snap["commit_sha"],
        "parent_sha": snap["parent_sha"],
        "node_count": int(snap["node_count"]),
        "edge_count": int(snap["edge_count"]),
        "truncated": bool(snap["truncated"]),
        "created_at": snap["created_at"].isoformat(),
        "depth": depth,
        "limit": limit,
        "offset": offset,
        "nodes": [dict(r) for r in node_rows],
        "edges": [dict(r) for r in edge_rows],
    }


@router.get("/v1/repositories/{repo_id}/graph/diff")
def get_repository_graph_diff(
    repo_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    base: str = Query(min_length=7, max_length=64),
    head: str = Query(min_length=7, max_length=64),
) -> dict[str, Any]:
    _require_human(ctx)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        base_id = conn.execute(
            text(
                "SELECT id FROM graph_snapshot "
                "WHERE repository_id = :r AND commit_sha = :sha LIMIT 1"
            ),
            {"r": repo_id, "sha": base.lower()},
        ).scalar_one_or_none()
        head_id = conn.execute(
            text(
                "SELECT id FROM graph_snapshot "
                "WHERE repository_id = :r AND commit_sha = :sha LIMIT 1"
            ),
            {"r": repo_id, "sha": head.lower()},
        ).scalar_one_or_none()
        if base_id is None or head_id is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Base or head snapshot not found")
        base_model = load_snapshot_model(conn, UUID(str(base_id)))
        head_model = load_snapshot_model(conn, UUID(str(head_id)))
    return diff_snapshots(base_model, head_model)


# ── Ingest Endpoint (Ingest-Token Auth ONLY; rejects FIT & agent tokens) ─────


@router.post("/v1/ingest/snapshots", status_code=201)
def post_ingest_snapshot(
    payload: SnapshotIngestPayload,
    ctx: IngestAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict[str, Any]:
    """Ingest a structural dependency graph snapshot (NO source code, ingest-token auth only)."""
    if payload.repository_id != ctx.repository_id:
        raise ApiError(
            ErrorCode.INVALID_SCOPE,
            "Ingest token is scoped to a different repository",
        )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return ingest_snapshot(
            conn,
            tenant_id=ctx.tenant_id,
            repository_id=ctx.repository_id,
            payload=payload,
            actor_id=f"ingest-token:{ctx.token_id}",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
        )
