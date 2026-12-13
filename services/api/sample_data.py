"""Full `[SAMPLE]` first-run onboarding scenario loader & cleaner (Step 8).

Creates clearly labelled `[SAMPLE]` records for a Change (or standalone `SAMPLE-1`) covering
every section: agent collision & blocked stale write, drifting Go decision, graph snapshot pair
from a committed fixture (no indexer needed), requirements (1 traced, 1 gap, 1 ambiguous)
derived from sample text (never written into Jira), and a release with 1 irreversible migration.
Removal calls `odin_remove_sample_data(...)` (`SECURITY DEFINER`) and NEVER touches non-sample
rows or deletes append-only `audit_event` rows.
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from odin_dependency_analysis import SnapshotIngestPayload
from odin_evidence.audit import AuditWriter
from odin_intent import detect_ambiguities, parse_issue_intent
from sqlalchemy import text
from sqlalchemy.engine import Connection

from services.api.decisions import evaluate_decision, run_rollback_analysis
from services.api.graph_service import compute_and_store_change_impact, ingest_snapshot
from services.api.log import get_request_id, get_trace_id
from services.api.requirements_service import sync_requirement_findings

SAMPLE_TAG = "[SAMPLE]"
_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "sample_graph_fixture.json"
_audit = AuditWriter()

SAMPLE_ISSUE_TEXT = """Goal
[SAMPLE] Add token refresh to the auth service without breaking API gateway claims.

Acceptance criteria
1. Refresh tokens expire after 7 days.
2. A revoked refresh token must be rejected within 60 seconds.
3. Token refresh should be fast.

Constraints
- [SAMPLE] Must not change the claims format consumed by the API gateway.
"""


def _load_graph_fixture(
    issue_key: str, repo_id: UUID
) -> tuple[SnapshotIngestPayload, SnapshotIngestPayload]:
    raw = _FIXTURE_PATH.read_text(encoding="utf-8").replace("__ISSUE_KEY__", issue_key.upper())
    data = json.loads(raw)
    base_d = dict(data["base"], repository_id=str(repo_id))
    head_d = dict(data["head"], repository_id=str(repo_id))
    return (
        SnapshotIngestPayload.model_validate(base_d),
        SnapshotIngestPayload.model_validate(head_d),
    )


def load_full_sample_scenario(
    conn: Connection,
    *,
    tenant_id: UUID,
    principal: str,
    actor_type: str,
    actor_id: str,
    change_id: UUID | None = None,
) -> dict[str, Any]:
    """Idempotently load the complete `[SAMPLE]` scenario for `change_id` (or `SAMPLE-1`)."""
    now = datetime.now(UTC)

    # 1. Resolve target Change (current issue's Change if provided, else standalone SAMPLE-1).
    if change_id is not None:
        chg = (
            conn.execute(
                text("SELECT id, source_external_id FROM change WHERE id = :cid"),
                {"cid": change_id},
            )
            .mappings()
            .first()
        )
        if chg is None:
            raise ValueError("Change not found")
        target_change_id = UUID(str(chg["id"]))
        issue_key = str(chg["source_external_id"]).upper()
    else:
        target_change_id = UUID(
            str(
                conn.execute(
                    text(
                        "INSERT INTO change (tenant_id, source_type, source_external_id, "
                        "source_verified, title, status, created_by, sync_status) "
                        "VALUES (:t, 'jira_issue', 'SAMPLE-1', false, :title, "
                        "'open', :by, 'unknown') "
                        "ON CONFLICT (tenant_id, source_type, source_external_id) "
                        "DO UPDATE SET updated_at = now() RETURNING id"
                    ),
                    {
                        "t": tenant_id,
                        "title": f"Sample Token Refresh Change {SAMPLE_TAG}",
                        "by": principal,
                    },
                ).scalar_one()
            )
        )
        issue_key = "SAMPLE-1"

    # Idempotence check: if sample scenario already loaded for this Change, return cleanly.
    already_loaded = conn.execute(
        text(
            "SELECT 1 FROM intent_snapshot "
            "WHERE change_id = :cid AND created_by = 'sample-loader' LIMIT 1"
        ),
        {"cid": target_change_id},
    ).scalar_one_or_none()
    if already_loaded is not None:
        return {
            "loaded": True,
            "already_loaded": True,
            "sample_change_id": str(target_change_id),
            "label": SAMPLE_TAG,
        }

    # 2. Sample evidence: spec doc + passing test_result (so AC1 becomes plain `traced`).
    spec_ev_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO evidence (tenant_id, source_type, source_external_id, "
                    "source_version, content_hash, excerpt, observed_at, valid_from, "
                    "evidence_type, confidence, provenance, access_scope, last_verified_at, "
                    "sync_status) VALUES (:t, 'sample_doc', :se, '1', :ch, :ex, :now, :now, "
                    "'direct_observation', 1.0, CAST(:prov AS jsonb), 'tenant', :now, 'fresh') "
                    "RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "se": f"SAMPLE-DOC-{issue_key}",
                    "ch": hashlib.sha256(SAMPLE_ISSUE_TEXT.encode("utf-8")).hexdigest(),
                    "ex": f"Sample architecture spec excerpt {SAMPLE_TAG}",
                    "now": now,
                    "prov": json.dumps({"sample": True, "seeded": True}),
                },
            ).scalar_one()
        )
    )
    test_ev_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO evidence (tenant_id, source_type, source_external_id, "
                    "source_version, content_hash, excerpt, observed_at, valid_from, "
                    "evidence_type, confidence, provenance, access_scope, last_verified_at, "
                    "sync_status) VALUES (:t, 'sample_ci', :se, 'run-1', :ch, :ex, :now, :now, "
                    "'test_result', 1.0, CAST(:prov AS jsonb), 'tenant', :now, 'fresh') "
                    "RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "se": f"SAMPLE-CI-{issue_key}",
                    "ch": hashlib.sha256(b"sample-ci-pass").hexdigest(),
                    "ex": f"Sample pytest run passed for {issue_key}#AC1 {SAMPLE_TAG}",
                    "now": now,
                    "prov": json.dumps({"passed": True, "sample": True, "seeded": True}),
                },
            ).scalar_one()
        )
    )
    for eid in (spec_ev_id, test_ev_id):
        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e) ON CONFLICT DO NOTHING"
            ),
            {"t": tenant_id, "c": target_change_id, "e": eid},
        )

    # 3. Two [SAMPLE] agents + contract + collision & blocked stale write.
    agent_a = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO agent (tenant_id, name, owner, provider, model, environment, "
                    "status, trust_state) VALUES (:t, :n, :by, 'sample', 'sample-v1', "
                    "'development', 'active', 'unrated') RETURNING id"
                ),
                {"t": tenant_id, "n": f"sample-agent-a {SAMPLE_TAG}", "by": principal},
            ).scalar_one()
        )
    )
    agent_b = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO agent (tenant_id, name, owner, provider, model, environment, "
                    "status, trust_state) VALUES (:t, :n, :by, 'sample', 'sample-v1', "
                    "'development', 'active', 'unrated') RETURNING id"
                ),
                {"t": tenant_id, "n": f"sample-agent-b {SAMPLE_TAG}", "by": principal},
            ).scalar_one()
        )
    )
    contract_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO task_contract (tenant_id, change_id, contract_key, version, "
                    "repo, allowed_paths, prohibited_paths, allowed_tools, max_tool_calls, "
                    "max_files_touched, requires_approval_paths, expires_at, created_by) "
                    "VALUES (:t, :cid, :ck, 1, 'sample-repo', '[\"sample/**\"]'::jsonb, "
                    "'[]'::jsonb, "
                    '\'["acquire_resource_lease","validate_resource_write"]\'::jsonb, '
                    "20, 10, '[]'::jsonb, :exp, :by) RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "cid": target_change_id,
                    "ck": target_change_id,
                    "exp": now + timedelta(hours=2),
                    "by": principal,
                },
            ).scalar_one()
        )
    )
    exec_a = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO agent_execution (tenant_id, agent_id, change_id, contract_id, "
                    "contract_version, status, started_at, last_heartbeat_at) VALUES "
                    "(:t, :a, :cid, :ct, 1, 'running', :now, :now) RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "a": agent_a,
                    "cid": target_change_id,
                    "ct": contract_id,
                    "now": now,
                },
            ).scalar_one()
        )
    )
    exec_b = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO agent_execution (tenant_id, agent_id, change_id, contract_id, "
                    "contract_version, status, started_at, last_heartbeat_at) VALUES "
                    "(:t, :a, :cid, :ct, 1, 'running', :now, :now) RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "a": agent_b,
                    "cid": target_change_id,
                    "ct": contract_id,
                    "now": now,
                },
            ).scalar_one()
        )
    )
    # Expired lease for A (token 1) + active lease for B (token 2) + recorded denials.
    conn.execute(
        text(
            "INSERT INTO lease (tenant_id, change_id, repo, resource_path, mode, "
            "owner_execution_id, status, fencing_token, expires_at, acquired_at) VALUES "
            "(:t, :cid, 'sample-repo', 'sample/auth_service/claims.py', 'exclusive', :ea, "
            "'expired', 1, :past, :past), "
            "(:t, :cid, 'sample-repo', 'sample/auth_service/claims.py', 'exclusive', :eb, "
            "'active', 2, :fut, :now)"
        ),
        {
            "t": tenant_id,
            "cid": target_change_id,
            "ea": exec_a,
            "eb": exec_b,
            "past": now - timedelta(minutes=10),
            "fut": now + timedelta(minutes=30),
            "now": now,
        },
    )
    conn.execute(
        text(
            "INSERT INTO policy_decision (tenant_id, change_id, execution_id, tool, target, "
            "decision, code, rule_id, reason, trace_id) VALUES "
            "(:t, :cid, :eb, 'acquire_resource_lease', 'sample/auth_service/claims.py', "
            "'deny', 'lease_conflict', 'lease.exclusive_overlap', "
            "'[SAMPLE] Overlapping exclusive lease held by sample-agent-a', :tr), "
            "(:t, :cid, :ea, 'validate_resource_write', 'sample/auth_service/claims.py', "
            "'deny', 'stale_fencing_token', 'lease.expired_or_inactive', "
            "'[SAMPLE] lease expired or superseded by fencing token 2', :tr)"
        ),
        {"t": tenant_id, "cid": target_change_id, "ea": exec_a, "eb": exec_b, "tr": get_trace_id()},
    )

    # 4. Graph snapshot pair from committed fixture (hidden dep + attributed rule violation).
    repo_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO repository (tenant_id, source_type, external_id, name) "
                    "VALUES (:t, 'local', :ext, :name) "
                    "ON CONFLICT (tenant_id, source_type, external_id) "
                    "DO UPDATE SET name = EXCLUDED.name RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "ext": f"sample-repo-{str(target_change_id)[:8]}",
                    "name": f"sample-auth-repo {SAMPLE_TAG}",
                },
            ).scalar_one()
        )
    )
    base_payload, head_payload = _load_graph_fixture(issue_key, repo_id)
    base_snap = ingest_snapshot(
        conn, tenant_id=tenant_id, repository_id=repo_id, payload=base_payload, actor_id=principal
    )
    head_snap = ingest_snapshot(
        conn, tenant_id=tenant_id, repository_id=repo_id, payload=head_payload, actor_id=principal
    )
    compute_and_store_change_impact(
        conn,
        tenant_id=tenant_id,
        change_id=target_change_id,
        head_snapshot_id=UUID(head_snap["snapshot_id"]),
        base_snapshot_id=UUID(base_snap["snapshot_id"]),
    )

    # 5. Sample requirements (1 traced, 1 gap, 1 ambiguous) from SAMPLE_ISSUE_TEXT (not in Jira).
    parsed = parse_issue_intent(
        issue_key=issue_key,
        normalized_text=SAMPLE_ISSUE_TEXT,
        evidence_id=str(spec_ev_id),
        source_version="sample-v1",
    )
    next_snap_ver = int(
        conn.execute(
            text("SELECT COALESCE(MAX(version), 0) + 1 FROM intent_snapshot WHERE change_id = :c"),
            {"c": target_change_id},
        ).scalar_one()
    )
    snap_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO intent_snapshot (tenant_id, change_id, version, "
                    "source_evidence_id, source_version, normalized_text_hash, goal, non_goals, "
                    "constraints, requirements, criteria_diff, status, created_by) VALUES "
                    "(:t, :cid, :ver, :evid, 'sample-v1', :nhash, :goal, '[]'::jsonb, "
                    "CAST(:cons AS jsonb), CAST(:reqs AS jsonb), '{}'::jsonb, 'draft', "
                    "'sample-loader') RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "cid": target_change_id,
                    "ver": next_snap_ver,
                    "evid": spec_ev_id,
                    "nhash": parsed.normalized_text_hash,
                    "goal": parsed.goal,
                    "cons": json.dumps(parsed.constraints),
                    "reqs": json.dumps([c.model_dump() for c in parsed.acceptance_criteria]),
                },
            ).scalar_one()
        )
    )
    for amb in detect_ambiguities(parsed.acceptance_criteria):
        conn.execute(
            text(
                "INSERT INTO clarification_question (tenant_id, snapshot_id, change_id, req_id, "
                "rule_id, severity, passage, span_start, span_end, question, suggested_wording, "
                "status) VALUES (:t, :sid, :cid, :rid, :rule, :sev, :passage, :ss, :se, :q, :sug, "
                "'open') ON CONFLICT DO NOTHING"
            ),
            {
                "t": tenant_id,
                "sid": snap_id,
                "cid": target_change_id,
                "rid": amb.req_id,
                "rule": amb.rule_id,
                "sev": amb.severity,
                "passage": amb.passage,
                "ss": amb.span_start,
                "se": amb.span_end,
                "q": amb.question,
                "sug": amb.suggested_wording,
            },
        )
    # Confirm AC1 impl (covers + test_result -> plain `traced`); infer AC2 impl (no test -> `gap`).
    conn.execute(
        text(
            "INSERT INTO requirement_trace_link (tenant_id, change_id, req_id, target_type, "
            "target_key, status, evidence_file, line_start, line_end, confirmed_by, confirmed_at) "
            "VALUES "
            "(:t, :cid, :ac1, 'code', 'sample/auth_service/claims.py::build_claims', 'confirmed', "
            "'sample/auth_service/claims.py', 3, 10, 'sample-loader', :now), "
            "(:t, :cid, :ac2, 'code', 'sample/auth_service/revocation.py::is_revoked', 'inferred', "
            "'sample/auth_service/revocation.py', 3, 5, 'sample-loader', NULL) "
            "ON CONFLICT DO NOTHING"
        ),
        {
            "t": tenant_id,
            "cid": target_change_id,
            "ac1": f"{issue_key}#AC1",
            "ac2": f"{issue_key}#AC2",
            "now": now,
        },
    )
    sync_requirement_findings(
        conn,
        tenant_id=tenant_id,
        change_id=target_change_id,
        snapshot_id=snap_id,
        evidence_id=spec_ev_id,
    )

    # 6. Sample Go decision that drifts to invalid with exact explanation.
    next_dec_ver = int(
        conn.execute(
            text("SELECT COALESCE(MAX(version), 0) + 1 FROM decision WHERE change_id = :c"),
            {"c": target_change_id},
        ).scalar_one()
    )
    dec_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO decision (tenant_id, change_id, version, verdict, rationale, "
                    "decided_by, status) VALUES (:t, :cid, :v, 'go', :rat, :by, 'current') "
                    "RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "cid": target_change_id,
                    "v": next_dec_ver,
                    "rat": (
                        "Go on token refresh if requirements traced & no high findings "
                        f"{SAMPLE_TAG}"
                    ),
                    "by": principal,
                },
            ).scalar_one()
        )
    )
    conn.execute(
        text(
            "INSERT INTO decision_condition (tenant_id, decision_id, key, type, params, required, "
            "baseline) VALUES "
            "(:t, :d, 'sample_requirements_traced', 'requirements_traced', "
            "'{\"allowed_states\": [\"traced\"]}'::jsonb, true, '{}'::jsonb), "
            "(:t, :d, 'sample_no_high_findings', 'no_open_findings', "
            "'{\"max_severity\": \"high\"}'::jsonb, true, '{}'::jsonb)"
        ),
        {"t": tenant_id, "d": dec_id},
    )
    evaluate_decision(conn, tenant_id=tenant_id, decision_id=dec_id, trigger_source="manual")

    # 7. Sample release with 1 irreversible migration item.
    rel_id = UUID(
        str(
            conn.execute(
                text(
                    "INSERT INTO release (tenant_id, change_id, version_label, status, created_by) "
                    "VALUES (:t, :cid, :lbl, 'draft', :by) RETURNING id"
                ),
                {
                    "t": tenant_id,
                    "cid": target_change_id,
                    "lbl": f"v1.0.0-rc1 {SAMPLE_TAG}",
                    "by": principal,
                },
            ).scalar_one()
        )
    )
    run_rollback_analysis(
        conn,
        tenant_id=tenant_id,
        release_id=rel_id,
        sql_text="ALTER TABLE auth_sessions DROP COLUMN legacy_token;",
        items=None,
        actor_id=principal,
        actor_type=actor_type,
    )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="onboarding.sample_data_loaded",
        target_type="change",
        target_id=str(target_change_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={"sample": True, "sample_tag": SAMPLE_TAG, "change_id": str(target_change_id)},
    )
    return {
        "loaded": True,
        "already_loaded": False,
        "sample_change_id": str(target_change_id),
        "label": SAMPLE_TAG,
        "sample_text_preview": SAMPLE_ISSUE_TEXT,
    }


def remove_full_sample_scenario(
    conn: Connection,
    *,
    tenant_id: UUID,
    actor_type: str,
    actor_id: str,
    change_id: UUID | None = None,
) -> dict[str, Any]:
    """Remove ONLY `[SAMPLE]` records via `odin_remove_sample_data` (append-only audit intact)."""
    counts = conn.execute(
        text("SELECT odin_remove_sample_data(:t, :cid)"),
        {"t": tenant_id, "cid": change_id},
    ).scalar_one()
    counts_dict = dict(counts or {})
    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="onboarding.sample_data_removed",
        target_type="change" if change_id else "tenant",
        target_id=str(change_id or tenant_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={"sample": True, "tombstoned": True, "deleted_counts": counts_dict},
    )
    return {
        "removed": True,
        "deleted_counts": counts_dict,
        "changes_removed": int(counts_dict.get("changes", 0)),
        "evidence_expired": int(counts_dict.get("evidence", 0)),
        "agents_revoked": int(counts_dict.get("agents", 0)),
    }
