"""Unit tests for Step 7: requirements parser, ambiguity detector, covers markers, traceability."""

import re
from pathlib import Path
from uuid import uuid4

from odin_dependency_analysis import index_repository
from odin_intent import (
    compute_criteria_diff,
    compute_traceability_matrix,
    detect_ambiguities,
    parse_issue_intent,
)

KAN1_NORMALIZED = """Goal
Add token refresh to the auth service so users stay signed in without re-entering credentials.

Acceptance criteria
1. Refresh tokens expire after 7 days.
2. A revoked refresh token must be rejected within 60 seconds.
3. Token refresh should be fast.
4. Existing access tokens continue to work until they expire.

Constraints
- Must not change the claims format consumed by the API gateway (see KAN-4).
- Session storage is being migrated separately (see KAN-2).
"""


def test_parse_numbered_bulleted_nested_and_exact_spans() -> None:
    parsed = parse_issue_intent(
        issue_key="KAN-1",
        normalized_text=KAN1_NORMALIZED,
        evidence_id="ev-1",
        source_version="2026-12-13T00:00:00Z",
    )
    assert parsed.goal is not None and "token refresh" in parsed.goal
    assert len(parsed.constraints) == 2
    assert [c.req_id for c in parsed.acceptance_criteria] == [
        "KAN-1#AC1",
        "KAN-1#AC2",
        "KAN-1#AC3",
        "KAN-1#AC4",
    ]
    for c in parsed.acceptance_criteria:
        assert KAN1_NORMALIZED[c.span_start : c.span_end] == c.text

    # Bulleted + nested sub-items with markdown heading.
    bulleted = (
        "## Acceptance Criteria\n"
        "- First bullet returns 200 within 100 ms.\n"
        "  - Includes nested detail.\n"
        "* Second bullet rejects invalid input with 400.\n"
    )
    p2 = parse_issue_intent(issue_key="KAN-9", normalized_text=bulleted)
    assert len(p2.acceptance_criteria) == 2
    assert "nested detail" in p2.acceptance_criteria[0].text
    for c in p2.acceptance_criteria:
        assert bulleted[c.span_start : c.span_end] == c.text


def test_missing_acceptance_criteria_heading_never_invents_criteria() -> None:
    text = "Goal\nRefactor the cache layer.\n\nConstraints\n- Keep latency under 50 ms.\n"
    parsed = parse_issue_intent(issue_key="KAN-5", normalized_text=text)
    assert parsed.acceptance_criteria == []
    assert parsed.goal == "Refactor the cache layer."


def test_ambiguity_lexicon_positives_negatives_and_no_invented_numbers() -> None:
    parsed = parse_issue_intent(issue_key="KAN-1", normalized_text=KAN1_NORMALIZED)
    findings = detect_ambiguities(parsed.acceptance_criteria)

    # AC1 ("after 7 days"), AC2 ("rejected within 60 seconds"), AC4 ("continue to work") clean!
    flagged_ids = {f.req_id for f in findings}
    assert flagged_ids == {"KAN-1#AC3"}

    ac3 = findings[0]
    assert ac3.rule_id == "untestable_no_threshold"
    assert ac3.passage.lower() == "fast"
    assert KAN1_NORMALIZED[ac3.span_start : ac3.span_end] == ac3.passage
    assert "'fast'" in ac3.question
    # Suggested wording uses placeholders only, never a guessed number.
    assert ac3.suggested_wording is not None
    assert "<N>" in ac3.suggested_wording
    assert not re.search(r"\b\d+\b", ac3.suggested_wording)


def test_ambiguity_security_missing_failure_and_conflicting_numbers() -> None:
    text = (
        "Acceptance criteria\n"
        "1. Refresh tokens expire after 7 days.\n"
        "2. Refresh tokens expire after 30 days.\n"
        "3. Handle revoked tokens appropriately.\n"
        "4. Dashboard must be user-friendly.\n"
    )
    parsed = parse_issue_intent(issue_key="KAN-7", normalized_text=text)
    findings = detect_ambiguities(parsed.acceptance_criteria)
    rules_by_req: dict[str, set[str]] = {}
    for f in findings:
        assert text[f.span_start : f.span_end] == f.passage
        rules_by_req.setdefault(f.req_id, set()).add(f.rule_id)

    assert "conflicting_numeric_thresholds" in rules_by_req.get("KAN-7#AC2", set())
    assert "security_missing_failure_behavior" in rules_by_req.get("KAN-7#AC3", set())
    assert "vague_term" in rules_by_req.get("KAN-7#AC4", set())


def test_criteria_diff_detects_added_removed_modified() -> None:
    p1 = parse_issue_intent(issue_key="KAN-1", normalized_text=KAN1_NORMALIZED)
    updated = KAN1_NORMALIZED.replace(
        "3. Token refresh should be fast.",
        "3. Token refresh must complete within 200 ms at p95.",
    ).replace(
        "4. Existing access tokens continue to work until they expire.",
        "4. Existing access tokens continue to work until they expire.\n"
        "5. Audit logs record every refresh.",
    )
    p2 = parse_issue_intent(issue_key="KAN-1", normalized_text=updated)
    diff = compute_criteria_diff(p1.acceptance_criteria, p2.acceptance_criteria)
    assert diff.added == ["KAN-1#AC5"]
    assert diff.removed == []
    assert len(diff.modified) == 1
    assert diff.modified[0]["req_id"] == "KAN-1#AC3"


def test_indexer_covers_markers_python_ts_ignores_comments_and_non_matching(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_auth.py").write_text(
        "import pytest\n\n"
        '# @pytest.mark.covers("KAN-1#AC99")\n'
        'NOT_A_MARKER = "KAN-1#AC88"\n\n'
        '@pytest.mark.covers("KAN-1#AC1")\n'
        '@pytest.mark.covers("not-a-valid-req-id")\n'
        "def test_expiry() -> None:\n"
        "    assert True\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "auth.spec.ts").write_text(
        '// covers("KAN-1#AC77")\n'
        'const s = "KAN-1#AC66";\n'
        'covers("KAN-1#AC2");\n'
        'covers("invalid-string");\n',
        encoding="utf-8",
    )

    snap = index_repository(tmp_path, repository_id=uuid4())
    covers_edges = [e for e in snap.edges if e.relation == "covers"]
    dsts = {e.dst_key for e in covers_edges}
    assert dsts == {"KAN-1#AC1", "KAN-1#AC2"}
    assert all(e.resolution == "static" for e in covers_edges)


def test_traceability_matrix_states_and_orphans() -> None:
    parsed = parse_issue_intent(issue_key="KAN-1", normalized_text=KAN1_NORMALIZED)
    matrix = compute_traceability_matrix(
        issue_key="KAN-1",
        criteria=parsed.acceptance_criteria,
        open_clarification_req_ids={"KAN-1#AC3"},
        covers_edges=[
            {
                "src_key": "tests/test_claims.py::test_ac1",
                "dst_key": "KAN-1#AC1",
                "file": "tests/test_claims.py",
                "line_start": 4,
                "line_end": 4,
            },
            {
                "src_key": "tests/test_other.py::test_ac4",
                "dst_key": "KAN-1#AC4",
                "file": "tests/test_other.py",
                "line_start": 2,
                "line_end": 2,
            },
        ],
        changed_nodes=[
            {
                "node_key": "services/auth/claims.py::build_claims",
                "kind": "function",
                "path": "services/auth/claims.py",
                "symbol": "build_claims",
                "component": "auth-service",
                "line_start": 3,
            },
            {
                "node_key": "services/gateway/middleware.py::mint_fallback",
                "kind": "function",
                "path": "services/gateway/middleware.py",
                "symbol": "mint_fallback",
                "component": "api-gateway",
                "line_start": 10,
            },
        ],
        graph_edges=[
            {
                "src_key": "tests/test_claims.py",
                "dst_key": "services/auth/claims.py",
                "relation": "imports",
                "resolution": "static",
                "file": "tests/test_claims.py",
            }
        ],
    )
    by_id = {r.req_id: r for r in matrix.rows}
    assert by_id["KAN-1#AC1"].state == "traced_inferred"
    assert by_id["KAN-1#AC1"].display_state == "traced (inferred, declared coverage)"
    assert by_id["KAN-1#AC1"].implementation == "inferred"
    assert by_id["KAN-1#AC2"].state == "gap"
    assert by_id["KAN-1#AC3"].state == "ambiguous"
    assert by_id["KAN-1#AC4"].state == "partial"
    assert [o.node_key for o in matrix.orphan_changes] == [
        "services/gateway/middleware.py::mint_fallback"
    ]
