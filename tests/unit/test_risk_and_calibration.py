"""Unit tests for Step 10: heuristic risk prediction, calibration anti-leakage,
evidence confidence, change-set review priority, and debt propagation.
"""

from datetime import UTC, datetime, timedelta

from odin_calibration import evaluate_calibration, generate_lesson_candidates
from odin_risk import (
    HEURISTIC_LABEL,
    compute_debt_propagation,
    derive_evidence_confidence,
    predict_release_risk,
    rank_change_set_review_priority,
)


def test_prediction_rules_unknown_on_missing_and_no_probabilities() -> None:
    # Missing required inputs -> unknown (never low).
    p_miss = predict_release_risk({"evidence_count": 0})
    assert p_miss.risk_band == "unknown"
    assert p_miss.label == HEURISTIC_LABEL
    assert p_miss.missing_inputs
    dumped = p_miss.model_dump()
    assert "probability" not in dumped
    assert "score" not in dumped

    # High risk on irreversible rollback without exception.
    p_high = predict_release_risk(
        {
            "decision_validity": "valid",
            "evidence_count": 2,
            "stale_evidence_count": 0,
            "irreversible_rollback_count": 1,
            "rollback_exception_approved": False,
        }
    )
    assert p_high.risk_band == "high"
    assert any(f.factor_key == "irreversible_rollback" for f in p_high.contributing_factors)

    # Low risk when all required inputs present and zero risk factors.
    p_low = predict_release_risk(
        {
            "decision_validity": "valid",
            "evidence_count": 3,
            "stale_evidence_count": 0,
            "irreversible_rollback_count": 0,
            "new_rule_violation_count": 0,
            "hidden_dependency_count": 0,
            "untested_criteria_count": 0,
            "ambiguous_criteria_count": 0,
            "changed_symbol_count": 1,
            "max_changed_in_degree": 0,
        }
    )
    assert p_low.risk_band == "low"


def test_calibration_anti_leakage_sample_gating_and_seeded_exclusion() -> None:
    now = datetime.now(UTC)
    pairs = []
    # 10 valid real high-risk pairs (pred BEFORE outcome, verified).
    for i in range(10):
        pairs.append(
            {
                "policy_version": "risk-heuristic-v1",
                "risk_band": "high",
                "prediction_created_at": now - timedelta(days=20 - i),
                "outcome_occurred_at": now - timedelta(days=20 - i) + timedelta(hours=4),
                "outcome_type": "incident" if i < 6 else "success",
                "outcome_status": "verified",
                "is_seeded": False,
            }
        )
    # 1 leakage pair (prediction AFTER outcome -> MUST be excluded).
    pairs.append(
        {
            "policy_version": "risk-heuristic-v1",
            "risk_band": "low",
            "prediction_created_at": now,
            "outcome_occurred_at": now - timedelta(hours=1),
            "outcome_type": "incident",
            "outcome_status": "verified",
            "is_seeded": False,
        }
    )
    # 1 unverified outcome -> MUST be excluded.
    pairs.append(
        {
            "policy_version": "risk-heuristic-v1",
            "risk_band": "low",
            "prediction_created_at": now - timedelta(hours=5),
            "outcome_occurred_at": now - timedelta(hours=1),
            "outcome_type": "defect",
            "outcome_status": "reported",
            "is_seeded": False,
        }
    )
    # 5 seeded pairs -> MUST be excluded when include_seeded=False.
    for _ in range(5):
        pairs.append(
            {
                "policy_version": "risk-heuristic-v1",
                "risk_band": "low",
                "prediction_created_at": now - timedelta(days=5),
                "outcome_occurred_at": now - timedelta(days=4),
                "outcome_type": "success",
                "outcome_status": "verified",
                "is_seeded": True,
            }
        )

    rep = evaluate_calibration(pairs, min_calibration_n=10, include_seeded=False)
    assert rep["total_verified_pairs"] == 10
    assert rep["excluded"]["leakage_prediction_after_outcome"] == 1
    assert rep["excluded"]["unverified"] == 1
    assert rep["excluded"]["seeded_or_sample"] == 5

    bands = {b["predicted_band"]: b for b in rep["policies"][0]["bands"]}
    assert bands["high"]["status"] == "calibrated"
    assert bands["high"]["adverse_rate"] == 0.6
    assert bands["low"]["status"] == "insufficient data"
    assert bands["low"]["adverse_rate"] is None

    # Combined seeded + real rows MUST NEVER contain a rate or "calibrated" status.
    mixed = evaluate_calibration(pairs, min_calibration_n=10, include_seeded=True)
    assert mixed["seeded_disclaimer"] == "illustrative, seeded; not evidence of predictive accuracy"
    assert mixed["real_verified_pairs"] == 10
    assert mixed["seeded_verified_pairs"] == 5
    for pol in mixed["policies"]:
        for band in pol["bands"]:
            assert band["adverse_rate"] is None
            assert band["status"] != "calibrated"
            assert band["status"] == "illustrative, seeded; not evidence of predictive accuracy"

    # Seeded-only rows (even with N >= 10) MUST NEVER contain a rate or "calibrated" status.
    seeded_only = [
        {
            "policy_version": "risk-heuristic-v1",
            "risk_band": "high",
            "prediction_created_at": now - timedelta(days=15 - i),
            "outcome_occurred_at": now - timedelta(days=15 - i) + timedelta(hours=3),
            "outcome_type": "incident" if i < 8 else "success",
            "outcome_status": "verified",
            "is_seeded": True,
        }
        for i in range(12)
    ]
    seeded_rep = evaluate_calibration(seeded_only, min_calibration_n=10, include_seeded=True)
    assert seeded_rep["total_verified_pairs"] == 12
    for pol in seeded_rep["policies"]:
        for band in pol["bands"]:
            assert band["adverse_rate"] is None
            assert band["status"] != "calibrated"
            assert band["status"] == "illustrative, seeded; not evidence of predictive accuracy"

    # Lesson templates.
    cands = generate_lesson_candidates(
        predicted_band="low",
        outcome_type="incident",
        factors=[{"factor_key": "untested_criteria"}],
    )
    assert cands[0]["record_type"] == "failure"
    assert "untested_criteria" in cands[0]["body"]


def test_confidence_hierarchy_review_priority_and_debt_propagation() -> None:
    assert derive_evidence_confidence(["test_result", "agent_inference"]) == "direct_test_result"
    assert (
        derive_evidence_confidence(["code_derived_fact"], ["static"]) == "code_derived_static_fact"
    )
    assert derive_evidence_confidence(["explicit_human_statement"]) == "human_statement"
    assert derive_evidence_confidence(["agent_inference"]) == "inferred"
    assert derive_evidence_confidence([]) == "unknown"

    areas = rank_change_set_review_priority(
        changed_nodes=[
            {"node_key": "a.py::fn", "path": "a.py", "component": "auth"},
            {"node_key": "b.py::fn", "path": "b.py", "component": "util"},
        ],
        graph_edges=[
            {
                "src_key": "c.py",
                "dst_key": "a.py",
                "relation": "imports",
                "resolution": "static",
                "file": "c.py",
            }
        ],
        new_violations=[{"rule_id": "r1", "edge": {"file": "a.py", "line_start": 2}}],
        untested_req_ids=["KAN-1#AC2"],
        orphan_node_keys={"b.py::fn"},
        overrides={"b.py": "Refactor only"},
    )
    assert areas[0].path == "a.py"
    assert areas[0].priority_band == "high"
    assert "never means safe" in areas[0].caution_note
    assert areas[1].overridden is True

    debt = compute_debt_propagation(
        debt_items=[
            {
                "id": "d1",
                "title": "Baseline violation",
                "source_node": "core.py",
                "source_component": "core",
            }
        ],
        nodes=[
            {"node_key": "core.py", "component": "core"},
            {"node_key": "auth.py", "component": "auth"},
            {"node_key": "gw.py", "component": "gateway"},
        ],
        edges=[
            {
                "src_key": "auth.py",
                "dst_key": "core.py",
                "relation": "imports",
                "resolution": "static",
                "file": "auth.py",
                "line_start": 1,
            },
            {
                "src_key": "gw.py",
                "dst_key": "auth.py",
                "relation": "imports",
                "resolution": "static",
                "file": "gw.py",
                "line_start": 1,
            },
        ],
    )
    assert debt[0].leverage_count == 2
    assert set(debt[0].downstream_components) == {"auth", "gateway"}
    assert "uncertainty" in debt[0].estimate_label.lower()
