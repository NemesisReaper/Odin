"""Integration tests: audit hash chain, tamper detection, append-only enforcement, concurrency."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from odin_evidence.audit import AuditWriter, verify_chain
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from services.api.db import provision_tenant, tenant_transaction
from tests.conftest import unique_tenant_claims


def test_audit_chain_verify_tamper_and_append_only(
    app_engine: Engine,
    owner_engine: Engine,
    maint_engine: Engine,
) -> None:
    """Group 4: Chain verifies after N inserts; tampering breaks exact seq; UPDATE/DELETE denied."""
    cloud_id, inst_id = unique_tenant_claims("audit-tamper")
    tenant_id = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_id,
        site_url=None,
        environment="DEVELOPMENT",
    )
    writer = AuditWriter()

    for idx in range(10):
        with tenant_transaction(app_engine, tenant_id) as conn:
            writer.record(
                conn,
                tenant_id=tenant_id,
                actor_type="user",
                actor_id="557058:tester",
                action="change.updated",
                target_type="change",
                target_id=f"chg-{idx}",
                outcome="success",
                payload={"step": idx},
            )

    with tenant_transaction(app_engine, tenant_id) as conn:
        ok_result = verify_chain(conn, tenant_id)
        assert ok_result.ok is True
        assert ok_result.checked_events == 10
        assert ok_result.broken_seq is None

    # UPDATE via odin_app must be rejected.
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_id) as conn:
            conn.execute(
                text("UPDATE audit_event SET outcome = 'tampered' WHERE seq = 5"),
            )

    # DELETE via odin_app must be rejected.
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_id) as conn:
            conn.execute(text("DELETE FROM audit_event WHERE seq = 5"))

    # Even the owner role is blocked by the append-only trigger.
    with pytest.raises(ProgrammingError):
        with tenant_transaction(owner_engine, tenant_id) as conn:
            conn.execute(
                text("UPDATE audit_event SET outcome = 'owner-tamper' WHERE seq = 5"),
            )

    # Simulate tampering via the dedicated maintenance role (exempt from trigger).
    with tenant_transaction(maint_engine, tenant_id) as conn:
        updated = conn.execute(
            text(
                "UPDATE audit_event SET payload = '{\"step\": 999}'::jsonb "
                "WHERE tenant_id = :t AND seq = 5"
            ),
            {"t": tenant_id},
        )
        assert updated.rowcount == 1

    # verify_chain must pinpoint the exact tampered seq (5).
    with tenant_transaction(app_engine, tenant_id) as conn:
        tampered = verify_chain(conn, tenant_id)
        assert tampered.ok is False
        assert tampered.broken_seq == 5
        assert tampered.reason == "hash mismatch"


def test_concurrent_audit_appends_50_parallel_writers(app_engine: Engine) -> None:
    """Group 5: 50 parallel writers for one tenant produce a gap-free, valid hash chain."""
    cloud_id, inst_id = unique_tenant_claims("audit-concurrent")
    tenant_id = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_id,
        site_url=None,
        environment="DEVELOPMENT",
    )
    writer = AuditWriter()

    def append_one(i: int) -> int:
        with tenant_transaction(app_engine, tenant_id) as conn:
            ev = writer.record(
                conn,
                tenant_id=tenant_id,
                actor_type="user",
                actor_id=f"worker-{i}",
                action="concurrent.write",
                target_type="change",
                target_id=str(uuid4()),
                outcome="success",
                payload={"worker": i},
            )
            return ev.seq

    with ThreadPoolExecutor(max_workers=16) as pool:
        seqs = list(pool.map(append_one, range(50)))

    assert sorted(seqs) == list(range(1, 51))

    with tenant_transaction(app_engine, tenant_id) as conn:
        result = verify_chain(conn, tenant_id)
        assert result.ok is True
        assert result.checked_events == 50
        assert result.broken_seq is None
