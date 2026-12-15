"""Table-driven, deterministic release risk predictor (zero LLM, zero probabilities).

Produces a categorical `risk_band` (`low`, `medium`, `high`, `unknown`) with explicit
contributing factors linking to evidence/finding IDs. Missing required inputs always produce
`unknown`, never `low`.
"""

from typing import Any

from odin_risk.models import (
    HEURISTIC_LABEL,
    PredictionFactorModel,
    ReleasePredictionModel,
    RiskBand,
)

POLICY_VERSION = "risk-heuristic-v1"

_REQUIRED_KEYS = (
    "decision_validity",
    "stale_evidence_count",
    "evidence_count",
)


def predict_release_risk(
    features: dict[str, Any],
    *,
    policy_version: str = POLICY_VERSION,
) -> ReleasePredictionModel:
    """Evaluate table-driven heuristic rules over a release's feature snapshot."""
    missing: list[str] = []
    for k in _REQUIRED_KEYS:
        if k not in features or features[k] is None:
            missing.append(k)

    # Also treat explicit `decision_validity == "unknown"` with zero evidence as missing inputs.
    ev_count = int(features.get("evidence_count") or 0)
    if ev_count == 0 and "evidence_count" not in missing:
        missing.append("no_evidence_observed")

    if missing:
        return ReleasePredictionModel(
            policy_version=policy_version,
            label=HEURISTIC_LABEL,
            risk_band="unknown",
            missing_inputs=missing,
            feature_snapshot=dict(features),
            contributing_factors=[
                PredictionFactorModel(
                    factor_key="missing_required_inputs",
                    band_contribution="unknown",
                    reason=(
                        f"Cannot assess risk band; missing required inputs: {', '.join(missing)}"
                    ),
                )
            ],
        )

    factors: list[PredictionFactorModel] = []
    has_high = False
    has_medium = False

    def _add(
        key: str,
        band: str,
        reason: str,
        *,
        eids: list[str] | None = None,
        fids: list[str] | None = None,
    ) -> None:
        nonlocal has_high, has_medium
        if band == "high":
            has_high = True
        elif band == "medium":
            has_medium = True
        factors.append(
            PredictionFactorModel(
                factor_key=key,
                band_contribution=band,  # type: ignore[arg-type]
                reason=reason,
                evidence_ids=list(eids or []),
                finding_ids=list(fids or []),
            )
        )

    ev_ids = [str(x) for x in (features.get("evidence_ids") or [])]
    finding_ids = [str(x) for x in (features.get("finding_ids") or [])]

    # 1. Irreversible rollback items without exception.
    irrev = int(features.get("irreversible_rollback_count") or 0)
    if irrev > 0 and not bool(features.get("rollback_exception_approved", False)):
        _add(
            "irreversible_rollback",
            "high",
            f"{irrev} irreversible rollback item(s) without approved rollback exception",
            eids=ev_ids[:3],
        )

    # 2. New architecture rule violations.
    new_viols = int(features.get("new_rule_violation_count") or 0)
    if new_viols > 0:
        _add(
            "new_rule_violations",
            "high",
            f"{new_viols} new architecture rule violation(s) introduced",
            fids=finding_ids[:5],
        )

    # 3. Decision validity (violated -> high; potentially_stale/unknown -> medium).
    dec_val = str(features.get("decision_validity") or "unknown").lower()
    if dec_val == "invalid":
        _add(
            "decision_invalid",
            "high",
            "Current release decision validity is invalid (violated condition)",
            fids=finding_ids[:3],
        )
    elif dec_val in ("potentially_stale", "unknown"):
        _add(
            "decision_uncertain",
            "medium",
            f"Current release decision validity is {dec_val}",
        )

    # 4. Hidden dependencies.
    hidden_deps = int(features.get("hidden_dependency_count") or 0)
    if hidden_deps > 0:
        _add(
            "hidden_dependencies",
            "medium",
            f"{hidden_deps} undeclared cross-component dependency edge(s) discovered",
            eids=ev_ids[:3],
        )

    # 5. Untested or ambiguous requirements criteria.
    untested = int(features.get("untested_criteria_count") or 0)
    ambiguous = int(features.get("ambiguous_criteria_count") or 0)
    max_in_deg = int(features.get("max_changed_in_degree") or 0)
    if untested > 0:
        band = "high" if max_in_deg >= 5 else "medium"
        _add(
            "untested_criteria",
            band,
            f"{untested} acceptance criterion/criteria lack test coverage markers",
            fids=finding_ids[:5],
        )
    if ambiguous > 0:
        _add(
            "ambiguous_criteria",
            "medium",
            f"{ambiguous} acceptance criterion/criteria have open ambiguity clarifications",
            fids=finding_ids[:5],
        )

    # 6. Stale evidence.
    stale_ev = int(features.get("stale_evidence_count") or 0)
    if stale_ev >= 3:
        _add(
            "stale_evidence",
            "high",
            f"{stale_ev} stale or unverified evidence item(s)",
            eids=ev_ids[:3],
        )
    elif stale_ev > 0:
        _add(
            "stale_evidence",
            "medium",
            f"{stale_ev} stale evidence item(s)",
            eids=ev_ids[:3],
        )

    # 7. Changed symbol count & dependency in-degree.
    changed_syms = int(features.get("changed_symbol_count") or 0)
    if changed_syms >= 5 or max_in_deg >= 2:
        _add(
            "blast_surface",
            "medium",
            f"{changed_syms} changed symbol(s) with max reverse in-degree {max_in_deg}",
        )

    risk_band: RiskBand = "high" if has_high else ("medium" if has_medium else "low")
    return ReleasePredictionModel(
        policy_version=policy_version,
        label=HEURISTIC_LABEL,
        risk_band=risk_band,
        missing_inputs=[],
        feature_snapshot=dict(features),
        contributing_factors=factors,
    )
