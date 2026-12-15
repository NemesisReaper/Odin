# Outcomes, Calibration, Risk Radar, Review Priority & Debt Propagation (Step 10)

## Principles
- **Zero LLMs, zero statistical/ML models, zero fake precision**: Predictions are categorical risk bands (`low`, `medium`, `high`, `unknown`) produced by versioned, table-driven heuristic rules (`risk-heuristic-v1`), labelled everywhere *"rule-based heuristic, not a statistical model"*.
- **No combined numeric score**: Severity, likelihood band, evidence confidence, and freshness are strictly separate fields across every API and UI view.
- **Unknown stays unknown**: Missing required inputs (`decision_validity`, `evidence_count == 0`, etc.) always yield `risk_band = "unknown"` — never `"low"`.
- **Anti-leakage & sample-size gating**: Only **verified** human outcomes count; predictions created at or after `outcome.occurred_at` are strictly excluded; any band with `n < MIN_CALIBRATION_N` (default `10`) reports `"insufficient data"` with `adverse_rate = null`.
- **Strict seeded isolation**: Seeded/sample rows (`is_seeded = true`) are NEVER mixed into real calibration (`GET /v1/calibration` defaults to `include_seeded=false`).

## Components
1. **Release Predictions (`release_prediction`, immutable)**: Recorded automatically whenever `compute_readiness(...)` runs, capturing feature snapshots and contributing factors with evidence/finding links.
2. **Release Outcomes (`release_outcome`)**: Reported by a human (`POST /v1/releases/{id}/outcomes`) as `reported`, and verified by a **different** human (or the same human after `OUTCOME_SELF_VERIFY_COOLOFF_SECONDS`, default 300s) via `POST /v1/outcomes/{id}/verify`.
3. **Calibration (`GET /v1/calibration`)**: Time-ordered categorical band vs. outcome class (`adverse` = `defect`/`incident`/`rollback`/`hotfix`; `clean` = `success`). States `categorical_bands_no_brier` (Brier score only applies if a probabilistic model is ever introduced).
4. **Risk Radar (`risk_item`, `GET /v1/changes/{id}/risk`, `GET /v1/risk-items`)**: Fingerprint-deduplicated items normalized from open findings, stale evidence, irreversible rollback items, and open reassessment tasks. Supports human accepted-risk (`POST /v1/risk-items/{id}/accept`) with mandatory expiry that automatically reopens expired acceptances.
5. **Learning Loop (`lesson_candidate` -> `memory_record`)**: Verified outcomes generate deterministic template candidates; humans explicitly approve them (`POST /v1/lessons/{id}/approve`) into `memory_record` rows retrievable by component and rule ID.
6. **Change-Set Review Priority (`GET /v1/changes/{id}/review-priority`, C50)**: Ranks change-set areas (never called "pull request") by dependency in-degree, new violations, orphan changes, unresolved edges, and untested criteria, with reviewer overrides (`not_relevant`) and usefulness counts. Never auto-approves or labels low priority "safe".
7. **Debt Propagation (`GET /v1/debt-propagation`, C32 lite)**: Reverse-BFS propagation of open debt/architecture findings to downstream components, ranked by component leverage count, explicitly labelled as a static estimate with uncertainty.
