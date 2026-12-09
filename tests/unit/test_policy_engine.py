"""Unit & Hypothesis property-based tests for packages/policy."""

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st
from odin_policy import (
    InvalidResourcePathError,
    PolicyAction,
    TaskContractSpec,
    evaluate_task_contract,
    normalize_relative_path,
    normalize_resource_path,
    paths_overlap,
)

SAFE_SEGMENT = st.text(
    alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd"), whitelist_characters="_-"),
    min_size=1,
    max_size=12,
).filter(lambda s: s not in (".", ".."))

SAFE_PATH = st.lists(SAFE_SEGMENT, min_size=1, max_size=5).map(lambda segs: "/".join(segs))


@given(SAFE_PATH)
def test_property_normalization_is_idempotent(rel_path: str) -> None:
    once = normalize_relative_path(rel_path)
    twice = normalize_relative_path(once)
    assert once == twice
    canon1 = normalize_resource_path("odin", rel_path)
    canon2 = normalize_resource_path("odin", once)
    assert canon1 == canon2


@given(SAFE_PATH, SAFE_PATH)
def test_property_overlap_is_symmetric(a: str, b: str) -> None:
    ca = normalize_resource_path("odin", a)
    cb = normalize_resource_path("odin", b)
    assert paths_overlap(ca, cb) == paths_overlap(cb, ca)


@given(SAFE_SEGMENT, SAFE_SEGMENT)
def test_property_sibling_prefix_never_overlaps(prefix: str, suffix: str) -> None:
    # e.g. services/auth vs services/authz
    a = normalize_resource_path("odin", f"services/{prefix}")
    b = normalize_resource_path("odin", f"services/{prefix}{suffix}")
    assert paths_overlap(a, b) is False
    assert paths_overlap(b, a) is False


@given(
    st.lists(SAFE_SEGMENT, min_size=0, max_size=3), st.lists(SAFE_SEGMENT, min_size=0, max_size=3)
)
def test_property_dotdot_always_rejected(before: list[str], after: list[str]) -> None:
    bad = "/".join([*before, "..", *after])
    with pytest.raises(InvalidResourcePathError):
        normalize_resource_path("odin", bad)


def test_normalization_rejects_bad_inputs_and_handles_case() -> None:
    for bad in (
        "/etc/passwd",
        "C:\\foo",
        "a\\b",
        "a\x00b",
        "../a",
        "a/../b",
        "",
        "   ",
        "a/ /b",
        "a" * 600,
    ):
        with pytest.raises(InvalidResourcePathError):
            normalize_resource_path("odin", bad)

    # Case-insensitive by default: Auth/ and auth/ normalize identically.
    assert (
        normalize_resource_path("Odin", "Services//Auth/./Login.py/")
        == "odin:services/auth/login.py"
    )
    assert paths_overlap("odin:Auth/", "odin:auth/login.py") is True
    assert paths_overlap("odin:services/auth", "odin:services/authz") is False
    assert paths_overlap("odin:services/auth/**", "odin:services/auth/sub/file.py") is True
    assert paths_overlap("repoA:services/auth", "repoB:services/auth") is False


def test_contract_evaluation_rules() -> None:
    now = datetime.now(UTC)
    contract = TaskContractSpec(
        repo="odin",
        allowed_paths=["services/auth/**", "infra/migrations/**"],
        prohibited_paths=["services/auth/secrets/**"],
        allowed_tools=["acquire_resource_lease", "validate_resource_write"],
        max_tool_calls=5,
        max_files_touched=3,
        expires_at=now + timedelta(hours=1),
    )

    # Allowed path
    ok = evaluate_task_contract(
        contract,
        PolicyAction(repo="odin", tool="validate_resource_write", paths=["services/auth/jwt.py"]),
        now=now,
    )
    assert ok.allow is True and ok.code == "ok"

    # Prohibited wins over allowed
    prohibited = evaluate_task_contract(
        contract,
        PolicyAction(
            repo="odin", tool="validate_resource_write", paths=["services/auth/secrets/key.py"]
        ),
        now=now,
    )
    assert prohibited.allow is False and prohibited.code == "invalid_scope"

    # Protected path requires approval unless approved=True
    need_app = evaluate_task_contract(
        contract,
        PolicyAction(
            repo="odin", tool="validate_resource_write", paths=["infra/migrations/0005.py"]
        ),
        now=now,
    )
    assert (
        need_app.allow is False
        and need_app.code == "approval_required"
        and need_app.requires_approval
    )

    approved = evaluate_task_contract(
        contract,
        PolicyAction(
            repo="odin",
            tool="validate_resource_write",
            paths=["infra/migrations/0005.py"],
            approved=True,
        ),
        now=now,
    )
    assert approved.allow is True

    # Budget exceeded
    budget = evaluate_task_contract(
        contract,
        PolicyAction(
            repo="odin",
            tool="validate_resource_write",
            paths=["services/auth/a.py"],
            tool_calls_used=5,
        ),
        now=now,
    )
    assert budget.allow is False and budget.code == "budget_exceeded"

    # Contract expired
    expired = evaluate_task_contract(
        contract,
        PolicyAction(repo="odin", tool="validate_resource_write", paths=["services/auth/a.py"]),
        now=now + timedelta(hours=2),
    )
    assert expired.allow is False and expired.code == "contract_expired"
