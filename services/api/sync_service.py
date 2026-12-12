"""Evidence refresh, connector health tracking, and Forge event ingestion."""

import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from odin_evidence.audit import AuditWriter, canonical_json
from odin_evidence.models import (
    ChangeRecord,
    ConnectorHealthRecord,
    EvidenceType,
    RefreshResult,
    SyncStatusCounts,
    SyncStatusResponse,
)
from odin_evidence.redaction import redact_string
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

from services.api.adf import normalize_and_hash
from services.api.atlassian import (
    AtlassianClient,
    ConfluencePageData,
    JiraIssueData,
    api_base_urls_from_ctx,
)
from services.api.auth import ForgeContext
from services.api.config import Settings
from services.api.db import tenant_transaction
from services.api.decisions import record_observation, reevaluate_decisions_for_change
from services.api.errors import ApiError, ErrorCode
from services.api.log import get_request_id, get_trace_id

log = logging.getLogger("odin.api.sync")
_audit = AuditWriter()
MAX_LINKED_CONFLUENCE_PAGES = 10


def upsert_connector_health(
    conn: Connection,
    *,
    tenant_id: UUID,
    source_type: str,
    event_received_at: datetime | None = None,
    successful_refresh_at: datetime | None = None,
    error: str | None = None,
) -> None:
    now = datetime.now(UTC)
    redacted_err = redact_string(error)[:500] if error else None
    err_at = now if redacted_err else None
    conn.execute(
        text(
            """
            INSERT INTO connector_health (
                tenant_id, source_type, last_event_received_at,
                last_successful_refresh_at, last_error, last_error_at, updated_at
            ) VALUES (
                :tenant_id, :source_type, :event_received_at,
                :successful_refresh_at, :last_error, :last_error_at, :now
            )
            ON CONFLICT (tenant_id, source_type) DO UPDATE SET
                last_event_received_at = COALESCE(
                    EXCLUDED.last_event_received_at, connector_health.last_event_received_at
                ),
                last_successful_refresh_at = COALESCE(
                    EXCLUDED.last_successful_refresh_at,
                    connector_health.last_successful_refresh_at
                ),
                last_error = CASE
                    WHEN EXCLUDED.last_successful_refresh_at IS NOT NULL THEN NULL
                    ELSE COALESCE(EXCLUDED.last_error, connector_health.last_error)
                END,
                last_error_at = CASE
                    WHEN EXCLUDED.last_successful_refresh_at IS NOT NULL THEN NULL
                    ELSE COALESCE(EXCLUDED.last_error_at, connector_health.last_error_at)
                END,
                updated_at = EXCLUDED.updated_at
            """
        ),
        {
            "tenant_id": tenant_id,
            "source_type": source_type,
            "event_received_at": event_received_at,
            "successful_refresh_at": successful_refresh_at,
            "last_error": redacted_err,
            "last_error_at": err_at,
            "now": now,
        },
    )


def _truncate_excerpt(text_val: str, max_chars: int) -> str:
    if len(text_val) <= max_chars:
        return text_val
    return text_val[: max(1, max_chars - 1)].rstrip() + "…"


def _format_jira_text(issue: JiraIssueData) -> str:
    parts = [f"Summary: {issue.summary}"]
    if issue.status:
        parts.append(f"Status: {issue.status}")
    if issue.labels:
        parts.append(f"Labels: {', '.join(issue.labels)}")
    if issue.description_text:
        parts.append(f"Description:\n{issue.description_text}")
    if issue.comments:
        comment_lines = [f"- {c.body_text}" for c in issue.comments[:5] if c.body_text]
        if comment_lines:
            parts.append("Comments:\n" + "\n".join(comment_lines))
    return "\n\n".join(parts)


def _format_confluence_text(page: ConfluencePageData) -> str:
    parts = [f"Title: {page.title}"]
    if page.body_text:
        parts.append(page.body_text)
    return "\n\n".join(parts)


def _upsert_versioned_evidence(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    source_type: str,
    source_external_id: str,
    source_url: str | None,
    source_version: str | None,
    content_hash: str,
    excerpt: str,
    provenance: dict[str, Any],
    now: datetime,
) -> tuple[UUID, bool]:
    """Return (evidence_id, created_new).

    If the latest active Evidence for this Change+source has the same content_hash and
    source_version, refreshes `last_verified_at` and `sync_status='fresh'` without creating
    a duplicate. Otherwise expires the previous row (`valid_until = now`) and inserts a
    new versioned Evidence row.
    """
    latest = (
        conn.execute(
            text(
                """
                SELECT e.id, e.content_hash, e.source_version
                FROM evidence e
                JOIN change_evidence ce ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                WHERE ce.change_id = :change_id
                  AND e.source_type = :source_type
                  AND e.source_external_id = :source_external_id
                  AND e.valid_until IS NULL
                ORDER BY e.observed_at DESC, e.created_at DESC
                LIMIT 1
                """
            ),
            {
                "change_id": change_id,
                "source_type": source_type,
                "source_external_id": source_external_id,
            },
        )
        .mappings()
        .first()
    )

    if (
        latest is not None
        and latest["content_hash"] == content_hash
        and latest["source_version"] == source_version
    ):
        conn.execute(
            text(
                """
                UPDATE evidence
                SET last_verified_at = :now,
                    sync_status = 'fresh',
                    stale_reason = NULL,
                    stale_since = NULL,
                    updated_at = :now
                WHERE id = :id
                """
            ),
            {"id": latest["id"], "now": now},
        )
        return UUID(str(latest["id"])), False

    if latest is not None:
        conn.execute(
            text(
                """
                UPDATE evidence
                SET valid_until = :now,
                    updated_at = :now
                WHERE id = :id
                """
            ),
            {"id": latest["id"], "now": now},
        )

    new_id = conn.execute(
        text(
            """
            INSERT INTO evidence (
                tenant_id, source_type, source_external_id, source_url,
                source_version, content_hash, excerpt, observed_at, valid_from,
                evidence_type, confidence, provenance, access_scope,
                last_verified_at, sync_status
            ) VALUES (
                :tenant_id, :source_type, :source_external_id, :source_url,
                :source_version, :content_hash, :excerpt, :now, :now,
                CAST(:evidence_type AS evidence_type_enum), 1.0,
                CAST(:provenance AS jsonb), 'tenant', :now, 'fresh'
            )
            RETURNING id
            """
        ),
        {
            "tenant_id": tenant_id,
            "source_type": source_type,
            "source_external_id": source_external_id,
            "source_url": source_url,
            "source_version": source_version,
            "content_hash": content_hash,
            "excerpt": excerpt or "(empty)",
            "now": now,
            "evidence_type": EvidenceType.DIRECT_OBSERVATION.value,
            "provenance": json.dumps(provenance, ensure_ascii=False),
        },
    ).scalar_one()

    conn.execute(
        text(
            "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
            "VALUES (:tenant_id, :change_id, :evidence_id)"
        ),
        {"tenant_id": tenant_id, "change_id": change_id, "evidence_id": new_id},
    )
    return UUID(str(new_id)), True


async def refresh_change_sources(
    conn: Connection,
    *,
    engine: Engine,
    ctx: ForgeContext,
    change_id: UUID,
    user_token: str | None,
    client: AtlassianClient,
    settings: Settings,
) -> RefreshResult:
    """Fetch authorized Jira + linked Confluence pages (by ID) and write versioned Evidence."""
    change_row = (
        conn.execute(
            text(
                """
                SELECT id, tenant_id, project_id, repository_id, source_type,
                       source_external_id, source_verified, title, status,
                       created_by, version, last_verified_at, source_version,
                       sync_status, stale_reason, stale_since, created_at, updated_at
                FROM change
                WHERE id = :change_id
                """
            ),
            {"change_id": change_id},
        )
        .mappings()
        .first()
    )
    if change_row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Change not found")

    if not user_token:
        with tenant_transaction(engine, ctx.tenant_id) as err_conn:
            upsert_connector_health(
                err_conn,
                tenant_id=ctx.tenant_id,
                source_type=change_row["source_type"],
                error="missing_user_oauth_token",
            )
            _audit.record(
                err_conn,
                tenant_id=ctx.tenant_id,
                actor_type=ctx.actor_type,
                actor_id=ctx.actor_id,
                action="change.sources.refresh",
                target_type="change",
                target_id=str(change_id),
                outcome="denied",
                trace_id=get_trace_id(),
                request_id=get_request_id(),
                payload={"reason": "missing_user_oauth_token"},
            )
        raise ApiError(ErrorCode.PERMISSION_DENIED, "User OAuth token is required to refresh")

    jira_base_url, confluence_base_url = api_base_urls_from_ctx(ctx)
    if not jira_base_url:
        raise ApiError(ErrorCode.SOURCE_UNAVAILABLE, "Jira API base URL unavailable in FIT claims")

    deadline = time.monotonic() + settings.atlassian_refresh_budget_seconds
    issue_key = str(change_row["source_external_id"])

    try:
        issue = await client.fetch_jira_issue(
            api_base_url=jira_base_url,
            issue_key=issue_key,
            token=user_token,
            site_url=ctx.site_url,
            deadline=deadline,
        )
    except ApiError as exc:
        outcome = "denied" if exc.code is ErrorCode.PERMISSION_DENIED else "failed"
        with tenant_transaction(engine, ctx.tenant_id) as err_conn:
            upsert_connector_health(
                err_conn,
                tenant_id=ctx.tenant_id,
                source_type="jira_issue",
                error=exc.code.value,
            )
            _audit.record(
                err_conn,
                tenant_id=ctx.tenant_id,
                actor_type=ctx.actor_type,
                actor_id=ctx.actor_id,
                action="change.sources.refresh",
                target_type="change",
                target_id=str(change_id),
                outcome=outcome,
                trace_id=get_trace_id(),
                request_id=get_request_id(),
                payload={"source_external_id": issue_key, "error_code": exc.code.value},
            )
        raise

    # Best-effort fetch of Jira remote links (explicit Confluence links live here too).
    remote_page_ids: list[str] = []
    try:
        remote_page_ids = await client.fetch_jira_remote_links(
            api_base_url=jira_base_url,
            issue_key=issue.key,
            token=user_token,
            deadline=deadline,
        )
    except ApiError:
        remote_page_ids = []

    all_page_ids: list[str] = []
    for pid in (*issue.confluence_page_ids, *remote_page_ids):
        if pid not in all_page_ids:
            all_page_ids.append(pid)
    all_page_ids = all_page_ids[:MAX_LINKED_CONFLUENCE_PAGES]
    log.info(
        "refresh discovered linked sources",
        extra={
            "fields": {
                "issue_key": issue.key,
                "issue_links": issue.issue_links,
                "adf_confluence_page_ids": issue.confluence_page_ids,
                "remote_link_confluence_page_ids": remote_page_ids,
                "total_confluence_pages_to_fetch": len(all_page_ids),
            }
        },
    )

    now = datetime.now(UTC)
    created_count = 0
    unchanged_count = 0
    evidence_ids: list[UUID] = []

    jira_norm, jira_hash = normalize_and_hash(_format_jira_text(issue))
    jira_excerpt = _truncate_excerpt(jira_norm, settings.evidence_max_excerpt_chars)
    jira_ev_id, jira_created = _upsert_versioned_evidence(
        conn,
        tenant_id=ctx.tenant_id,
        change_id=change_id,
        source_type="jira_issue",
        source_external_id=issue.key,
        source_url=issue.source_url,
        source_version=issue.updated or None,
        content_hash=jira_hash,
        excerpt=jira_excerpt,
        provenance={
            "connector": "jira_v3",
            "issue_id": issue.id,
            "status": issue.status,
            "labels": issue.labels,
            "issue_links": issue.issue_links,
            "comment_count": len(issue.comments),
        },
        now=now,
    )
    evidence_ids.append(jira_ev_id)
    if jira_created:
        created_count += 1
    else:
        unchanged_count += 1

    # Record structured observations for decision-drift evaluators.
    if issue.status:
        record_observation(
            conn,
            tenant_id=ctx.tenant_id,
            source_type="jira_issue",
            source_external_id=issue.key,
            obs_key="jira_status",
            observed_value={"status": issue.status},
            source_origin="refresh",
            source_version=issue.updated or None,
            evidence_ids=[jira_ev_id],
            observed_at=now,
            recorded_by=ctx.actor_id,
        )
    record_observation(
        conn,
        tenant_id=ctx.tenant_id,
        source_type="jira_issue",
        source_external_id=issue.key,
        obs_key="source_version",
        observed_value={"source_version": issue.updated or None, "content_hash": jira_hash},
        source_origin="refresh",
        source_version=issue.updated or None,
        evidence_ids=[jira_ev_id],
        observed_at=now,
        recorded_by=ctx.actor_id,
    )

    upsert_connector_health(
        conn,
        tenant_id=ctx.tenant_id,
        source_type="jira_issue",
        successful_refresh_at=now,
    )

    conf_fetched = 0
    conf_denied = 0
    if all_page_ids and confluence_base_url:
        for page_id in all_page_ids:
            try:
                page = await client.fetch_confluence_page(
                    api_base_url=confluence_base_url,
                    page_id=page_id,
                    token=user_token,
                    site_url=ctx.site_url,
                    deadline=deadline,
                )
            except ApiError as exc:
                if exc.code is ErrorCode.PERMISSION_DENIED:
                    conf_denied += 1
                upsert_connector_health(
                    conn,
                    tenant_id=ctx.tenant_id,
                    source_type="confluence_page",
                    error=exc.code.value,
                )
                continue

            conf_fetched += 1
            page_norm, page_hash = normalize_and_hash(_format_confluence_text(page))
            page_excerpt = _truncate_excerpt(page_norm, settings.evidence_max_excerpt_chars)
            ev_id, ev_created = _upsert_versioned_evidence(
                conn,
                tenant_id=ctx.tenant_id,
                change_id=change_id,
                source_type="confluence_page",
                source_external_id=page.id,
                source_url=page.source_url,
                source_version=str(page.version_number),
                content_hash=page_hash,
                excerpt=page_excerpt,
                provenance={
                    "connector": "confluence_v2",
                    "title": page.title,
                    "version_number": page.version_number,
                    "last_modified": page.last_modified,
                },
                now=now,
            )
            evidence_ids.append(ev_id)
            if ev_created:
                created_count += 1
            else:
                unchanged_count += 1
            record_observation(
                conn,
                tenant_id=ctx.tenant_id,
                source_type="confluence_page",
                source_external_id=page.id,
                obs_key="source_version",
                observed_value={
                    "source_version": str(page.version_number),
                    "content_hash": page_hash,
                },
                source_origin="refresh",
                source_version=str(page.version_number),
                evidence_ids=[ev_id],
                observed_at=now,
                recorded_by=ctx.actor_id,
            )

        if conf_fetched > 0:
            upsert_connector_health(
                conn,
                tenant_id=ctx.tenant_id,
                source_type="confluence_page",
                successful_refresh_at=now,
            )

    updated_change = (
        conn.execute(
            text(
                """
                UPDATE change
                SET source_verified = true,
                    title = :title,
                    source_version = :source_version,
                    last_verified_at = :now,
                    sync_status = 'fresh',
                    stale_reason = NULL,
                    stale_since = NULL,
                    version = version + 1,
                    updated_at = :now
                WHERE id = :change_id
                RETURNING id, tenant_id, project_id, repository_id, source_type,
                          source_external_id, source_verified, title, status,
                          created_by, version, last_verified_at, source_version,
                          sync_status, stale_reason, stale_since, created_at, updated_at
                """
            ),
            {
                "change_id": change_id,
                "title": issue.summary or change_row["title"],
                "source_version": issue.updated or None,
                "now": now,
            },
        )
        .mappings()
        .one()
    )

    _audit.record(
        conn,
        tenant_id=ctx.tenant_id,
        actor_type=ctx.actor_type,
        actor_id=ctx.actor_id,
        action="change.sources.refresh",
        target_type="change",
        target_id=str(change_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        evidence_ids=evidence_ids,
        payload={
            "source_external_id": issue.key,
            "source_version": issue.updated,
            "evidence_created": created_count,
            "evidence_unchanged": unchanged_count,
            "linked_confluence_pages_fetched": conf_fetched,
            "linked_confluence_pages_denied": conf_denied,
        },
    )

    # Refresh status of any additional Jira issues referenced by current decision conditions.
    extra_keys = [
        str(k)
        for k in conn.execute(
            text(
                """
                SELECT DISTINCT dc.params->>'issue_key' AS k
                FROM decision d
                JOIN decision_condition dc
                  ON dc.decision_id = d.id AND dc.tenant_id = d.tenant_id
                WHERE d.change_id = :chg AND d.status = 'current'
                  AND dc.type = 'jira_issue_status'
                  AND dc.params->>'issue_key' IS NOT NULL
                """
            ),
            {"chg": change_id},
        ).scalars()
        if k and str(k) != issue.key
    ]
    for dep_key in extra_keys[:5]:
        try:
            dep_issue = await client.fetch_jira_issue(
                api_base_url=jira_base_url,
                issue_key=dep_key,
                token=user_token,
                site_url=ctx.site_url,
                deadline=deadline,
            )
            if dep_issue.status:
                record_observation(
                    conn,
                    tenant_id=ctx.tenant_id,
                    source_type="jira_issue",
                    source_external_id=dep_issue.key,
                    obs_key="jira_status",
                    observed_value={"status": dep_issue.status},
                    source_origin="refresh",
                    source_version=dep_issue.updated or None,
                    observed_at=now,
                    recorded_by=ctx.actor_id,
                )
        except ApiError:
            pass

    reevaluate_decisions_for_change(
        conn, tenant_id=ctx.tenant_id, change_id=change_id, trigger_source="refresh"
    )

    return RefreshResult(
        change=ChangeRecord.model_validate(dict(updated_change)),
        evidence_created=created_count,
        evidence_unchanged=unchanged_count,
        linked_confluence_pages_fetched=conf_fetched,
        linked_confluence_pages_denied=conf_denied,
        evidence_ids=evidence_ids,
    )


def extract_event_metadata(body: dict[str, Any]) -> tuple[str, str, str, dict[str, Any]] | None:
    """Extract (event_type, source_type, source_external_id, metadata_ref) from a Forge event.

    Stores ONLY identifiers, timestamps, and version metadata — never raw descriptions,
    page bodies, or tokens.
    """
    event_type = str(body.get("eventType") or "")
    if event_type == "avi:jira:updated:issue":
        issue = body.get("issue") if isinstance(body.get("issue"), dict) else {}
        key = issue.get("key")
        if not isinstance(key, str) or not key:
            return None
        fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
        status_to: str | None = None
        changelog = body.get("changelog")
        if isinstance(changelog, dict) and isinstance(changelog.get("items"), list):
            for ch_item in changelog["items"]:
                if isinstance(ch_item, dict) and ch_item.get("field") == "status":
                    to_str = ch_item.get("toString")
                    if isinstance(to_str, str) and to_str.strip():
                        status_to = to_str.strip()
        meta = {
            "event_type": event_type,
            "issue_key": key,
            "issue_id": str(issue.get("id") or ""),
            "timestamp": str(body.get("timestamp") or ""),
            "updated": str(fields.get("updated") or ""),
            "jira_event_type_name": str(body.get("jiraEventTypeName") or ""),
            "status_to": status_to,
        }
        return event_type, "jira_issue", key, meta

    if event_type == "avi:confluence:updated:page":
        content = body.get("content") if isinstance(body.get("content"), dict) else {}
        page_id = content.get("id")
        if not page_id:
            return None
        ver = content.get("version") if isinstance(content.get("version"), dict) else {}
        meta = {
            "event_type": event_type,
            "page_id": str(page_id),
            "version": str(ver.get("number") or ""),
            "event_created_date": str(body.get("eventCreatedDate") or ""),
            "update_trigger": str(body.get("updateTrigger") or ""),
        }
        return event_type, "confluence_page", str(page_id), meta

    return None


def compute_event_dedupe_key(
    body: dict[str, Any],
    *,
    event_type: str,
    source_external_id: str,
    meta: dict[str, Any],
) -> str:
    explicit = body.get("eventId") or body.get("id")
    if isinstance(explicit, str) and explicit.strip():
        return f"event:{explicit.strip()}"
    material = canonical_json(
        {
            "event_type": event_type,
            "source_external_id": source_external_id,
            "timestamp": meta.get("timestamp") or meta.get("event_created_date") or "",
            "version": meta.get("updated") or meta.get("version") or "",
        }
    )
    return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def ingest_forge_event(
    conn: Connection,
    *,
    ctx: ForgeContext,
    body: dict[str, Any],
) -> dict[str, Any]:
    """Verify-fast event ingestion: dedupe in event_inbox + enqueue job_queue; zero API calls."""
    if body.get("selfGenerated") is True:
        return {"status": "ignored", "reason": "self_generated"}

    extracted = extract_event_metadata(body)
    if extracted is None:
        return {"status": "ignored", "reason": "unsupported_event"}

    event_type, source_type, source_external_id, meta = extracted
    dedupe_key = compute_event_dedupe_key(
        body,
        event_type=event_type,
        source_external_id=source_external_id,
        meta=meta,
    )
    now = datetime.now(UTC)

    inbox_id = conn.execute(
        text(
            """
            INSERT INTO event_inbox (
                tenant_id, dedupe_key, event_type, source_type,
                source_external_id, received_at, status, payload_ref
            ) VALUES (
                :tenant_id, :dedupe_key, :event_type, :source_type,
                :source_external_id, :now, 'pending', CAST(:payload_ref AS jsonb)
            )
            ON CONFLICT (tenant_id, dedupe_key) DO NOTHING
            RETURNING id
            """
        ),
        {
            "tenant_id": ctx.tenant_id,
            "dedupe_key": dedupe_key,
            "event_type": event_type,
            "source_type": source_type,
            "source_external_id": source_external_id,
            "now": now,
            "payload_ref": json.dumps(meta, ensure_ascii=False),
        },
    ).scalar_one_or_none()

    upsert_connector_health(
        conn,
        tenant_id=ctx.tenant_id,
        source_type=source_type,
        event_received_at=now,
    )

    if inbox_id is None:
        return {"status": "duplicate", "dedupe_key": dedupe_key}

    job_payload = {
        "inbox_id": str(inbox_id),
        "event_type": event_type,
        "source_type": source_type,
        "source_external_id": source_external_id,
        "status_to": meta.get("status_to"),
        "source_version": meta.get("version") or meta.get("updated") or None,
        "trace_id": get_trace_id(),
        "request_id": get_request_id(),
    }
    job_id = conn.execute(
        text(
            """
            INSERT INTO job_queue (tenant_id, job_type, status, payload)
            VALUES (:tenant_id, 'process_source_event', 'queued', CAST(:payload AS jsonb))
            RETURNING id
            """
        ),
        {
            "tenant_id": ctx.tenant_id,
            "payload": json.dumps(job_payload, ensure_ascii=False),
        },
    ).scalar_one()

    return {
        "status": "enqueued",
        "event_id": str(inbox_id),
        "job_id": str(job_id),
        "dedupe_key": dedupe_key,
    }


def get_sync_status(conn: Connection, *, change_id: UUID | None = None) -> SyncStatusResponse:
    health_rows = conn.execute(
        text(
            """
            SELECT source_type, last_event_received_at, last_successful_refresh_at,
                   last_error, last_error_at
            FROM connector_health
            ORDER BY source_type ASC
            """
        )
    ).mappings()
    connectors = [ConnectorHealthRecord.model_validate(dict(r)) for r in health_rows]

    def _collect(sql: str, params: dict[str, Any] | None = None) -> SyncStatusCounts:
        rows = conn.execute(text(sql), params or {}).mappings()
        counts = {"fresh": 0, "stale": 0, "unknown": 0, "error": 0}
        for r in rows:
            if r["s"] in counts:
                counts[r["s"]] = int(r["c"])
        return SyncStatusCounts(**counts)

    if change_id is not None:
        return SyncStatusResponse(
            connectors=connectors,
            changes=_collect(
                "SELECT sync_status::text AS s, COUNT(*) AS c FROM change "
                "WHERE id = :chg GROUP BY sync_status",
                {"chg": change_id},
            ),
            evidence=_collect(
                "SELECT e.sync_status::text AS s, COUNT(*) AS c "
                "FROM evidence e "
                "JOIN change_evidence ce ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id "
                "WHERE ce.change_id = :chg AND e.valid_until IS NULL "
                "GROUP BY e.sync_status",
                {"chg": change_id},
            ),
        )

    return SyncStatusResponse(
        connectors=connectors,
        changes=_collect(
            "SELECT sync_status::text AS s, COUNT(*) AS c FROM change GROUP BY sync_status"
        ),
        evidence=_collect(
            "SELECT sync_status::text AS s, COUNT(*) AS c FROM evidence "
            "WHERE valid_until IS NULL GROUP BY sync_status"
        ),
    )
