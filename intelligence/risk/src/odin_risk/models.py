"""Strict Pydantic models for deterministic risk prediction, radar, review priority, and debt.

Invariant: NO combined numeric risk score and NO fake probability fields anywhere.
Severity, likelihood band, evidence confidence, and freshness are strictly separate fields.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RiskBand = Literal["low", "medium", "high", "unknown"]
SeverityBand = Literal["critical", "high", "medium", "low"]
ConfidenceTier = Literal[
    "direct_test_result",
    "code_derived_static_fact",
    "human_statement",
    "inferred",
    "unknown",
]
PriorityBand = Literal["high", "medium", "low"]

HEURISTIC_LABEL = "rule-based heuristic, not a statistical model"


class PredictionFactorModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    factor_key: str
    band_contribution: Literal["high", "medium", "low", "unknown"]
    reason: str
    evidence_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)


class ReleasePredictionModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_version: str = "risk-heuristic-v1"
    label: str = HEURISTIC_LABEL
    risk_band: RiskBand
    missing_inputs: list[str] = Field(default_factory=list)
    feature_snapshot: dict[str, Any] = Field(default_factory=dict)
    contributing_factors: list[PredictionFactorModel] = Field(default_factory=list)


class ReviewAreaModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    area_key: str
    path: str
    component: str | None = None
    priority_band: PriorityBand
    factors: list[dict[str, Any]] = Field(default_factory=list)
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    overridden: bool = False
    override_reason: str | None = None
    caution_note: str = "Priority ranking is an aid only; low priority never means safe."


class DebtPropagationItemModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    debt_id: str
    title: str
    rule_id: str | None = None
    source_component: str | None = None
    source_node: str | None = None
    downstream_components: list[str] = Field(default_factory=list)
    leverage_count: int = 0
    paths: list[dict[str, Any]] = Field(default_factory=list)
    why_high_leverage: str
    estimate_label: str = (
        "Static reverse-dependency estimate; carries uncertainty from unresolved edges "
        "and dynamic runtime paths."
    )
