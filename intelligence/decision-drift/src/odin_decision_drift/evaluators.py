"""Pure deterministic tri-state condition evaluators and decision validity aggregation."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class ConditionResult(StrEnum):
    SATISFIED = "satisfied"
    VIOLATED = "violated"
    UNKNOWN = "unknown"


class DecisionValidity(StrEnum):
    VALID = "valid"
    POTENTIALLY_STALE = "potentially_stale"
    INVALID = "invalid"
    UNKNOWN = "unknown"


SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "blocker": 5,
}


class ObservationBundle(BaseModel):
    """Structured observation passed to an evaluator by the DB layer (pure data, no I/O)."""

    available: bool = False
    stale: bool = False
    unreachable_or_denied: bool = False
    observed: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[UUID] = Field(default_factory=list)
    source: str | None = None
    source_version: str | None = None
    observed_at: datetime | None = None
    expires_at: datetime | None = None


class EvaluationOutput(BaseModel):
    result: ConditionResult
    observed: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[UUID] = Field(default_factory=list)
    source: str | None = None
    source_version: str | None = None
    observed_at: datetime | None = None
    reason: str


def compute_decision_validity(
    condition_results: Sequence[tuple[bool, ConditionResult]],
) -> DecisionValidity:
    """Compute tri-state decision validity from (required, result) pairs.

    Rules:
      * No conditions => `unknown`.
      * Any required condition `violated` => `invalid`.
      * Otherwise, any required condition `unknown` => `potentially_stale`.
      * Otherwise, all required conditions `satisfied` => `valid`.
      * (If all conditions are optional, evaluate across all of them.)
    """
    if not condition_results:
        return DecisionValidity.UNKNOWN

    scoped = [r for req, r in condition_results if req]
    if not scoped:
        scoped = [r for _, r in condition_results]

    if any(r is ConditionResult.VIOLATED for r in scoped):
        return DecisionValidity.INVALID
    if any(r is ConditionResult.UNKNOWN for r in scoped):
        return DecisionValidity.POTENTIALLY_STALE
    return DecisionValidity.VALID


def _is_too_old(observed_at: datetime | None, max_age_hours: float | None, now: datetime) -> bool:
    if max_age_hours is None or observed_at is None:
        return False
    obs_utc = observed_at if observed_at.tzinfo else observed_at.replace(tzinfo=UTC)
    return (now - obs_utc) > timedelta(hours=max_age_hours)


def _eval_jira_issue_status(
    params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    now: datetime,
) -> EvaluationOutput:
    issue_key = str(params.get("issue_key") or "")
    allowed = [str(s).strip().lower() for s in (params.get("allowed_statuses") or [])]
    max_age = params.get("max_age_hours", 24.0)

    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or f"jira_issue:{issue_key}",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"No fresh status observation available for {issue_key}",
        )
    if obs.stale or _is_too_old(obs.observed_at, float(max_age) if max_age else None, now):
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or f"jira_issue:{issue_key}",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"Status observation for {issue_key} is stale or past freshness limit",
        )

    status_val = obs.observed.get("status")
    if not isinstance(status_val, str) or not status_val.strip():
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or f"jira_issue:{issue_key}",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"Status field missing in observation for {issue_key}",
        )

    if status_val.strip().lower() in allowed:
        return EvaluationOutput(
            result=ConditionResult.SATISFIED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or f"jira_issue:{issue_key}",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"{issue_key} status '{status_val}' is in allowed statuses",
        )
    return EvaluationOutput(
        result=ConditionResult.VIOLATED,
        observed=obs.observed,
        evidence_ids=obs.evidence_ids,
        source=obs.source or f"jira_issue:{issue_key}",
        source_version=obs.source_version,
        observed_at=obs.observed_at,
        reason=f"{issue_key} status '{status_val}' is not in {params.get('allowed_statuses')}",
    )


def _eval_source_version_unchanged(
    params: dict[str, Any],
    baseline: dict[str, Any],
    obs: ObservationBundle,
    now: datetime,
) -> EvaluationOutput:
    src = f"{params.get('source_type', '')}:{params.get('source_external_id', '')}"
    base_ver = baseline.get("source_version")
    base_hash = baseline.get("content_hash")
    max_age = params.get("max_age_hours", 24.0)

    if not base_ver and not base_hash:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or src,
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"No baseline version/hash captured for {src}",
        )
    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or src,
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"Current version/hash for {src} is unavailable",
        )

    cur_ver = obs.source_version or obs.observed.get("source_version")
    cur_hash = obs.observed.get("content_hash")

    # An explicitly observed DIFFERENT version or hash is a concrete violation even if event-driven.
    ver_changed = bool(base_ver and cur_ver and str(cur_ver) != str(base_ver))
    hash_changed = bool(base_hash and cur_hash and str(cur_hash) != str(base_hash))
    if ver_changed or hash_changed:
        return EvaluationOutput(
            result=ConditionResult.VIOLATED,
            observed={"baseline_version": base_ver, "current_version": cur_ver, **obs.observed},
            evidence_ids=obs.evidence_ids,
            source=obs.source or src,
            source_version=str(cur_ver) if cur_ver else None,
            observed_at=obs.observed_at,
            reason=(
                f"Source {src} changed since decision baseline (version {base_ver} -> {cur_ver})"
            ),
        )

    if obs.stale or _is_too_old(obs.observed_at, float(max_age) if max_age else None, now):
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or src,
            source_version=str(cur_ver) if cur_ver else None,
            observed_at=obs.observed_at,
            reason=f"Evidence for {src} is stale or past freshness limit",
        )

    return EvaluationOutput(
        result=ConditionResult.SATISFIED,
        observed={"baseline_version": base_ver, "current_version": cur_ver, **obs.observed},
        evidence_ids=obs.evidence_ids,
        source=obs.source or src,
        source_version=str(cur_ver) if cur_ver else None,
        observed_at=obs.observed_at,
        reason=f"Source {src} matches decision baseline",
    )


def _eval_evidence_fresh(
    params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    now: datetime,
) -> EvaluationOutput:
    max_age = float(params.get("max_age_hours", 24.0))
    if obs.unreachable_or_denied or not obs.available or obs.observed_at is None:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "evidence",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="No matching evidence available to verify freshness",
        )
    if obs.stale or _is_too_old(obs.observed_at, max_age, now):
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "evidence",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=f"Evidence is stale or older than {max_age}h",
        )
    return EvaluationOutput(
        result=ConditionResult.SATISFIED,
        observed=obs.observed,
        evidence_ids=obs.evidence_ids,
        source=obs.source or "evidence",
        source_version=obs.source_version,
        observed_at=obs.observed_at,
        reason=f"Evidence verified fresh within {max_age}h",
    )


def _eval_test_result_pass(
    params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    now: datetime,
) -> EvaluationOutput:
    max_age = params.get("max_age_hours", 24.0)
    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "test_result",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="No test_result evidence recorded on Change",
        )
    if obs.stale or _is_too_old(obs.observed_at, float(max_age) if max_age else None, now):
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "test_result",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="Latest test_result evidence is stale",
        )

    passed = obs.observed.get("passed")
    status = str(obs.observed.get("status") or "").lower()
    if passed is True or status in ("pass", "passed"):
        return EvaluationOutput(
            result=ConditionResult.SATISFIED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "test_result",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="Latest test_result evidence passed",
        )
    if passed is False or status in ("fail", "failed"):
        return EvaluationOutput(
            result=ConditionResult.VIOLATED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "test_result",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="Latest test_result evidence failed",
        )
    return EvaluationOutput(
        result=ConditionResult.UNKNOWN,
        observed=obs.observed,
        evidence_ids=obs.evidence_ids,
        source=obs.source or "test_result",
        source_version=obs.source_version,
        observed_at=obs.observed_at,
        reason="test_result evidence lacks explicit pass/fail status",
    )


def _eval_no_open_findings(
    params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    _now: datetime,
) -> EvaluationOutput:
    max_sev = str(params.get("max_severity") or "high").lower()
    threshold = SEVERITY_ORDER.get(max_sev, SEVERITY_ORDER["high"])

    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="finding",
            observed_at=obs.observed_at,
            reason="Findings state could not be observed",
        )

    open_findings = obs.observed.get("open_findings")
    if not isinstance(open_findings, list):
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="finding",
            observed_at=obs.observed_at,
            reason="Malformed findings observation",
        )

    blocking = [
        f
        for f in open_findings
        if SEVERITY_ORDER.get(str(f.get("severity", "")).lower(), -1) >= threshold
    ]
    if blocking:
        return EvaluationOutput(
            result=ConditionResult.VIOLATED,
            observed={"blocking_count": len(blocking), "max_severity": max_sev},
            evidence_ids=obs.evidence_ids,
            source="finding",
            observed_at=obs.observed_at,
            reason=f"{len(blocking)} open finding(s) at or above severity '{max_sev}'",
        )
    return EvaluationOutput(
        result=ConditionResult.SATISFIED,
        observed={"blocking_count": 0, "max_severity": max_sev},
        evidence_ids=obs.evidence_ids,
        source="finding",
        observed_at=obs.observed_at,
        reason=f"No open findings at or above severity '{max_sev}'",
    )


def _eval_approval_recorded(
    params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    _now: datetime,
) -> EvaluationOutput:
    required_approver = str(params.get("role_or_user") or "human")
    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="approval_request",
            observed_at=obs.observed_at,
            reason=f"Human approval from '{required_approver}' not yet recorded",
        )
    status = str(obs.observed.get("status") or "").lower()
    is_human = bool(obs.observed.get("decided_by_human", False))
    if status == "approved" and is_human:
        return EvaluationOutput(
            result=ConditionResult.SATISFIED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="approval_request",
            observed_at=obs.observed_at,
            reason=f"Human approval recorded by {obs.observed.get('decided_by')}",
        )
    if status == "rejected" and is_human:
        return EvaluationOutput(
            result=ConditionResult.VIOLATED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="approval_request",
            observed_at=obs.observed_at,
            reason=f"Approval rejected by {obs.observed.get('decided_by')}",
        )
    return EvaluationOutput(
        result=ConditionResult.UNKNOWN,
        observed=obs.observed,
        evidence_ids=obs.evidence_ids,
        source="approval_request",
        observed_at=obs.observed_at,
        reason=f"No valid human approval recorded for '{required_approver}'",
    )


def _eval_manual_attestation(
    _params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    now: datetime,
) -> EvaluationOutput:
    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="manual_attestation",
            observed_at=obs.observed_at,
            reason="Manual attestation not recorded",
        )
    if obs.expires_at is None:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="manual_attestation",
            observed_at=obs.observed_at,
            reason="Manual attestation missing expiry timestamp",
        )
    exp = obs.expires_at if obs.expires_at.tzinfo else obs.expires_at.replace(tzinfo=UTC)
    if now >= exp:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="manual_attestation",
            observed_at=obs.observed_at,
            reason="Manual attestation has expired",
        )
    attested = obs.observed.get("attested")
    if attested is True:
        return EvaluationOutput(
            result=ConditionResult.SATISFIED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="manual_attestation",
            observed_at=obs.observed_at,
            reason=f"Manual attestation active until {exp.isoformat()}",
        )
    if attested is False:
        return EvaluationOutput(
            result=ConditionResult.VIOLATED,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source="manual_attestation",
            observed_at=obs.observed_at,
            reason="Manual attestation explicitly marked false",
        )
    return EvaluationOutput(
        result=ConditionResult.UNKNOWN,
        observed=obs.observed,
        evidence_ids=obs.evidence_ids,
        source="manual_attestation",
        observed_at=obs.observed_at,
        reason="Manual attestation value missing",
    )


def _eval_requirements_traced(
    params: dict[str, Any],
    _baseline: dict[str, Any],
    obs: ObservationBundle,
    _now: datetime,
) -> EvaluationOutput:
    allowed_raw = params.get("allowed_states")
    allowed = (
        {str(s).lower() for s in allowed_raw}
        if isinstance(allowed_raw, list) and allowed_raw
        else {"traced"}
    )
    ignore_raw = params.get("ignore_list") or params.get("ignore_ids") or []
    ignored = {str(x).upper() for x in ignore_raw} if isinstance(ignore_raw, list) else set()

    if obs.unreachable_or_denied or not obs.available:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "requirements_traceability",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="No requirements snapshot or traceability observation available",
        )

    rows = obs.observed.get("rows")
    if not isinstance(rows, list) or not rows:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "requirements_traceability",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="Requirements snapshot has no acceptance criteria to trace",
        )

    checked = [r for r in rows if str(r.get("req_id", "")).upper() not in ignored]
    if not checked:
        return EvaluationOutput(
            result=ConditionResult.UNKNOWN,
            observed=obs.observed,
            evidence_ids=obs.evidence_ids,
            source=obs.source or "requirements_traceability",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason="All requirements are in ignore_list",
        )

    failing = [r for r in checked if str(r.get("state", "")).lower() not in allowed]
    if failing:
        summary_parts = [f"{r.get('req_id')} ({r.get('state')})" for r in failing]
        return EvaluationOutput(
            result=ConditionResult.VIOLATED,
            observed={
                "failing_requirements": [
                    {"req_id": r.get("req_id"), "state": r.get("state")} for r in failing
                ],
                "allowed_states": sorted(allowed),
                "total_checked": len(checked),
            },
            evidence_ids=obs.evidence_ids,
            source=obs.source or "requirements_traceability",
            source_version=obs.source_version,
            observed_at=obs.observed_at,
            reason=(
                f"{len(failing)} requirement(s) not in allowed states "
                f"{sorted(allowed)}: {', '.join(summary_parts)}"
            ),
        )

    return EvaluationOutput(
        result=ConditionResult.SATISFIED,
        observed={
            "failing_requirements": [],
            "allowed_states": sorted(allowed),
            "total_checked": len(checked),
        },
        evidence_ids=obs.evidence_ids,
        source=obs.source or "requirements_traceability",
        source_version=obs.source_version,
        observed_at=obs.observed_at,
        reason=f"All {len(checked)} requirement(s) satisfy allowed states {sorted(allowed)}",
    )


EvaluatorFn = Callable[
    [dict[str, Any], dict[str, Any], ObservationBundle, datetime],
    EvaluationOutput,
]


@dataclass(frozen=True)
class ConditionEvaluatorSpec:
    name: str
    observation_kind: str
    default_max_age_hours: float | None
    evaluate: EvaluatorFn


EVALUATOR_REGISTRY: dict[str, ConditionEvaluatorSpec] = {
    "jira_issue_status": ConditionEvaluatorSpec(
        name="jira_issue_status",
        observation_kind="jira_status",
        default_max_age_hours=24.0,
        evaluate=_eval_jira_issue_status,
    ),
    "source_version_unchanged": ConditionEvaluatorSpec(
        name="source_version_unchanged",
        observation_kind="source_version",
        default_max_age_hours=24.0,
        evaluate=_eval_source_version_unchanged,
    ),
    "evidence_fresh": ConditionEvaluatorSpec(
        name="evidence_fresh",
        observation_kind="evidence_freshness",
        default_max_age_hours=24.0,
        evaluate=_eval_evidence_fresh,
    ),
    "test_result_pass": ConditionEvaluatorSpec(
        name="test_result_pass",
        observation_kind="test_result",
        default_max_age_hours=24.0,
        evaluate=_eval_test_result_pass,
    ),
    "no_open_findings": ConditionEvaluatorSpec(
        name="no_open_findings",
        observation_kind="open_findings",
        default_max_age_hours=None,
        evaluate=_eval_no_open_findings,
    ),
    "approval_recorded": ConditionEvaluatorSpec(
        name="approval_recorded",
        observation_kind="human_approval",
        default_max_age_hours=None,
        evaluate=_eval_approval_recorded,
    ),
    "manual_attestation": ConditionEvaluatorSpec(
        name="manual_attestation",
        observation_kind="manual_attestation",
        default_max_age_hours=None,
        evaluate=_eval_manual_attestation,
    ),
    "requirements_traced": ConditionEvaluatorSpec(
        name="requirements_traced",
        observation_kind="requirements_traceability",
        default_max_age_hours=None,
        evaluate=_eval_requirements_traced,
    ),
}
