"""Time-ordered categorical calibration and deterministic lesson candidate templates.

Principles enforced:
- Only VERIFIED outcomes count.
- Strict time-ordering: predictions created AT OR AFTER `outcome.occurred_at` are excluded
  (anti-leakage invariant).
- Sample-size gating: bands with `n < min_calibration_n` return `"insufficient data"` and
  `hit_rate = None` (never fake precision).
- Seeded/sample rows are NEVER mixed with real calibration rows.
"""

from datetime import datetime
from typing import Any

ADVERSE_OUTCOMES = frozenset({"defect", "incident", "rollback", "hotfix"})
CLEAN_OUTCOMES = frozenset({"success"})
SEEDED_CALIBRATION_LABEL = "illustrative, seeded; not evidence of predictive accuracy"


def evaluate_calibration(
    pairs: list[dict[str, Any]],
    *,
    min_calibration_n: int = 10,
    include_seeded: bool = False,
) -> dict[str, Any]:
    """Compute per-policy-version, per-band categorical calibration with leakage & sample gating.

    When `include_seeded=True` (or if any included pair is seeded), counts-only rows are returned
    with `adverse_rate=None` and status `SEEDED_CALIBRATION_LABEL`.
    Real calibration (`include_seeded=False`) uses real verified outcomes only and returns
    `"insufficient data"` below `min_calibration_n`.
    """
    excluded_unverified = 0
    excluded_leakage = 0
    excluded_seeded = 0
    valid_pairs: list[dict[str, Any]] = []
    real_pairs_count = 0
    seeded_pairs_count = 0

    earliest: datetime | None = None
    latest: datetime | None = None

    for p in pairs:
        is_seeded_row = bool(p.get("is_seeded", False))
        if is_seeded_row and not include_seeded:
            excluded_seeded += 1
            continue
        if str(p.get("outcome_status") or "").lower() != "verified":
            excluded_unverified += 1
            continue
        pred_ts: datetime = p["prediction_created_at"]
        occ_ts: datetime = p["outcome_occurred_at"]
        if pred_ts >= occ_ts:
            excluded_leakage += 1
            continue
        valid_pairs.append(p)
        if is_seeded_row:
            seeded_pairs_count += 1
        else:
            real_pairs_count += 1
        if earliest is None or pred_ts < earliest:
            earliest = pred_ts
        if latest is None or occ_ts > latest:
            latest = occ_ts

    # Any view that includes seeded data (even combined with real rows) MUST return counts only
    # and NEVER a rate or a "calibrated" status.
    contains_or_allows_seeded = include_seeded or seeded_pairs_count > 0

    by_policy: dict[str, dict[str, dict[str, int]]] = {}
    for p in valid_pairs:
        pv = str(p.get("policy_version") or "unknown")
        band = str(p.get("risk_band") or "unknown").lower()
        otype = str(p.get("outcome_type") or "").lower()
        cls = "adverse" if otype in ADVERSE_OUTCOMES else "clean"
        b_map = by_policy.setdefault(pv, {})
        counts = b_map.setdefault(band, {"adverse": 0, "clean": 0, "total": 0})
        counts[cls] += 1
        counts["total"] += 1

    policy_tables: list[dict[str, Any]] = []
    for pv, bands in sorted(by_policy.items()):
        rows: list[dict[str, Any]] = []
        for band in ("low", "medium", "high", "unknown"):
            c = bands.get(band, {"adverse": 0, "clean": 0, "total": 0})
            n = c["total"]
            if contains_or_allows_seeded:
                rows.append(
                    {
                        "predicted_band": band,
                        "n": n,
                        "adverse_count": c["adverse"],
                        "clean_count": c["clean"],
                        "adverse_rate": None,
                        "status": SEEDED_CALIBRATION_LABEL,
                    }
                )
            elif n < min_calibration_n:
                rows.append(
                    {
                        "predicted_band": band,
                        "n": n,
                        "adverse_count": c["adverse"],
                        "clean_count": c["clean"],
                        "adverse_rate": None,
                        "status": "insufficient data",
                    }
                )
            else:
                rows.append(
                    {
                        "predicted_band": band,
                        "n": n,
                        "adverse_count": c["adverse"],
                        "clean_count": c["clean"],
                        "adverse_rate": round(c["adverse"] / n, 4),
                        "status": "calibrated",
                    }
                )
        policy_tables.append({"policy_version": pv, "bands": rows})

    return {
        "min_calibration_n": min_calibration_n,
        "scoring_mode": "categorical_bands_no_brier",
        "scoring_note": (
            "Bands are categorical (low/medium/high/unknown); Brier score is omitted because "
            "no probabilistic model is used."
        ),
        "include_seeded": include_seeded,
        "seeded_disclaimer": SEEDED_CALIBRATION_LABEL if contains_or_allows_seeded else None,
        "total_verified_pairs": len(valid_pairs),
        "real_verified_pairs": real_pairs_count,
        "seeded_verified_pairs": seeded_pairs_count,
        "excluded": {
            "unverified": excluded_unverified,
            "leakage_prediction_after_outcome": excluded_leakage,
            "seeded_or_sample": excluded_seeded,
        },
        "date_range": {
            "from": earliest.isoformat() if earliest else None,
            "to": latest.isoformat() if latest else None,
        },
        "policies": policy_tables,
    }


def generate_lesson_candidates(
    *,
    predicted_band: str,
    outcome_type: str,
    factors: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Build deterministic lesson candidates from a verified outcome and earlier prediction."""
    band = predicted_band.lower()
    otype = outcome_type.lower()
    factor_keys = [str(f.get("factor_key") or "unknown") for f in factors[:5]]
    factors_str = ", ".join(factor_keys) if factor_keys else "none recorded"

    candidates: list[dict[str, str]] = []
    if otype in ADVERSE_OUTCOMES and band in ("low", "unknown"):
        candidates.append(
            {
                "record_type": "failure",
                "title": f"Under-predicted risk ({band}) before {otype}",
                "body": (
                    f"Predicted {band} risk, but {otype} occurred. "
                    f"Factors present at prediction time: {factors_str}. "
                    "Review whether a missing heuristic rule or coverage gap allowed this release."
                ),
            }
        )
    elif otype in ADVERSE_OUTCOMES and band in ("medium", "high"):
        candidates.append(
            {
                "record_type": "failure",
                "title": f"Predicted {band} risk materialized as {otype}",
                "body": (
                    f"Predicted {band} risk and {otype} occurred. "
                    f"Contributing factors: {factors_str}. "
                    "Consider requiring stricter pre-release gating on these factors."
                ),
            }
        )
    elif otype in CLEAN_OUTCOMES and band == "high":
        candidates.append(
            {
                "record_type": "lesson",
                "title": "Predicted high risk; release succeeded without incident",
                "body": (
                    f"Predicted high risk, but verified outcome was {otype}. "
                    f"Factors present: {factors_str}. "
                    "Evaluate whether one of these heuristic rules is overly noisy."
                ),
            }
        )
    else:
        candidates.append(
            {
                "record_type": "lesson",
                "title": f"Predicted {band} risk matched {otype} outcome",
                "body": (
                    f"Predicted {band} risk and verified outcome was {otype}. "
                    f"Factors present: {factors_str}."
                ),
            }
        )
    return candidates
