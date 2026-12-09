"""Unit tests: tri-state matrix for all 7 evaluators, validity rules, rollback classifier."""

from datetime import UTC, datetime, timedelta

from odin_decision_drift import (
    EVALUATOR_REGISTRY,
    ConditionResult,
    DecisionValidity,
    ObservationBundle,
    RollbackClass,
    classify_rollback,
    compute_decision_validity,
)


def test_validity_aggregation_all_combinations() -> None:
    assert compute_decision_validity([]) is DecisionValidity.UNKNOWN
    assert compute_decision_validity([(True, ConditionResult.SATISFIED)]) is DecisionValidity.VALID
    assert (
        compute_decision_validity(
            [(True, ConditionResult.SATISFIED), (True, ConditionResult.UNKNOWN)]
        )
        is DecisionValidity.POTENTIALLY_STALE
    )
    assert (
        compute_decision_validity(
            [
                (True, ConditionResult.SATISFIED),
                (True, ConditionResult.UNKNOWN),
                (True, ConditionResult.VIOLATED),
            ]
        )
        is DecisionValidity.INVALID
    )
    assert (
        compute_decision_validity(
            [(True, ConditionResult.SATISFIED), (False, ConditionResult.VIOLATED)]
        )
        is DecisionValidity.VALID
    )


def test_tristate_matrix_for_all_evaluators() -> None:
    now = datetime.now(UTC)
    missing = ObservationBundle(available=False)
    stale = ObservationBundle(available=True, stale=True, observed_at=now)
    denied = ObservationBundle(available=True, unreachable_or_denied=True, observed_at=now)

    # 1. jira_issue_status
    ev = EVALUATOR_REGISTRY["jira_issue_status"].evaluate
    p = {"issue_key": "KAN-2", "allowed_statuses": ["Done"], "max_age_hours": 24}
    assert ev(p, {}, missing, now).result is ConditionResult.UNKNOWN
    assert ev(p, {}, stale, now).result is ConditionResult.UNKNOWN
    assert ev(p, {}, denied, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            p,
            {},
            ObservationBundle(available=True, observed={"status": "Done"}, observed_at=now),
            now,
        ).result
        is ConditionResult.SATISFIED
    )
    assert (
        ev(
            p,
            {},
            ObservationBundle(available=True, observed={"status": "In Progress"}, observed_at=now),
            now,
        ).result
        is ConditionResult.VIOLATED
    )

    # 2. source_version_unchanged
    ev = EVALUATOR_REGISTRY["source_version_unchanged"].evaluate
    p = {"source_type": "confluence_page", "source_external_id": "123"}
    base = {"source_version": "1", "content_hash": "h1"}
    assert ev(p, base, missing, now).result is ConditionResult.UNKNOWN
    assert ev(p, base, stale, now).result is ConditionResult.UNKNOWN
    assert ev(p, base, denied, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            p,
            base,
            ObservationBundle(
                available=True, source_version="1", observed={"content_hash": "h1"}, observed_at=now
            ),
            now,
        ).result
        is ConditionResult.SATISFIED
    )
    assert (
        ev(
            p,
            base,
            ObservationBundle(
                available=True, source_version="2", observed={"content_hash": "h2"}, observed_at=now
            ),
            now,
        ).result
        is ConditionResult.VIOLATED
    )

    # 3. evidence_fresh
    ev = EVALUATOR_REGISTRY["evidence_fresh"].evaluate
    p = {"max_age_hours": 24}
    assert ev(p, {}, missing, now).result is ConditionResult.UNKNOWN
    assert ev(p, {}, stale, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            p, {}, ObservationBundle(available=True, observed_at=now - timedelta(hours=30)), now
        ).result
        is ConditionResult.UNKNOWN
    )
    assert (
        ev(
            p, {}, ObservationBundle(available=True, observed_at=now - timedelta(hours=1)), now
        ).result
        is ConditionResult.SATISFIED
    )

    # 4. test_result_pass
    ev = EVALUATOR_REGISTRY["test_result_pass"].evaluate
    assert ev({}, {}, missing, now).result is ConditionResult.UNKNOWN
    assert ev({}, {}, stale, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            {},
            {},
            ObservationBundle(available=True, observed={"passed": True}, observed_at=now),
            now,
        ).result
        is ConditionResult.SATISFIED
    )
    assert (
        ev(
            {},
            {},
            ObservationBundle(available=True, observed={"passed": False}, observed_at=now),
            now,
        ).result
        is ConditionResult.VIOLATED
    )

    # 5. no_open_findings
    ev = EVALUATOR_REGISTRY["no_open_findings"].evaluate
    p = {"max_severity": "high"}
    assert ev(p, {}, missing, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            p,
            {},
            ObservationBundle(available=True, observed={"open_findings": [{"severity": "low"}]}),
            now,
        ).result
        is ConditionResult.SATISFIED
    )
    assert (
        ev(
            p,
            {},
            ObservationBundle(
                available=True, observed={"open_findings": [{"severity": "critical"}]}
            ),
            now,
        ).result
        is ConditionResult.VIOLATED
    )

    # 6. approval_recorded (never satisfied by non-human!)
    ev = EVALUATOR_REGISTRY["approval_recorded"].evaluate
    p = {"role_or_user": "release-lead"}
    assert ev(p, {}, missing, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            p,
            {},
            ObservationBundle(
                available=True, observed={"status": "approved", "decided_by_human": False}
            ),
            now,
        ).result
        is ConditionResult.UNKNOWN
    )
    assert (
        ev(
            p,
            {},
            ObservationBundle(
                available=True,
                observed={"status": "approved", "decided_by_human": True, "decided_by": "human"},
            ),
            now,
        ).result
        is ConditionResult.SATISFIED
    )
    assert (
        ev(
            p,
            {},
            ObservationBundle(
                available=True,
                observed={"status": "rejected", "decided_by_human": True, "decided_by": "human"},
            ),
            now,
        ).result
        is ConditionResult.VIOLATED
    )

    # 7. manual_attestation (expires to unknown)
    ev = EVALUATOR_REGISTRY["manual_attestation"].evaluate
    assert ev({}, {}, missing, now).result is ConditionResult.UNKNOWN
    assert (
        ev(
            {},
            {},
            ObservationBundle(
                available=True, observed={"attested": True}, expires_at=now + timedelta(hours=1)
            ),
            now,
        ).result
        is ConditionResult.SATISFIED
    )
    assert (
        ev(
            {},
            {},
            ObservationBundle(
                available=True, observed={"attested": True}, expires_at=now - timedelta(minutes=1)
            ),
            now,
        ).result
        is ConditionResult.UNKNOWN
    )


def test_rollback_classifier_rules() -> None:
    rev = classify_rollback(
        sql_text="CREATE INDEX ix_foo ON bar (id); ALTER TABLE bar ADD COLUMN note text;"
    )
    assert rev.classification is RollbackClass.REVERSIBLE
    assert rev.requires_rollback_exception is False
    assert rev.reversible_count == 2

    irr = classify_rollback(
        sql_text="ALTER TABLE bar ADD COLUMN note text; DROP TABLE legacy_sessions; TRUNCATE tmp;"
    )
    assert irr.classification is RollbackClass.IRREVERSIBLE
    assert irr.requires_rollback_exception is True
    assert irr.irreversible_count == 2
    assert irr.reversible_count == 1

    unk = classify_rollback(items=["mysterious custom script step"])
    assert unk.classification is RollbackClass.UNKNOWN
    assert unk.requires_rollback_exception is False
    assert unk.unknown_count == 1

    empty = classify_rollback(sql_text="-- just a comment")
    assert empty.classification is RollbackClass.UNKNOWN
