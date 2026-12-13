"""Pydantic models for deterministic requirements extraction, ambiguity, and traceability."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TraceState = Literal["traced", "traced_inferred", "partial", "gap", "ambiguous"]
ImplState = Literal["none", "inferred", "confirmed"]
TestState = Literal["none", "covers_present"]
SnapshotStatus = Literal["draft", "confirmed", "needs_reconfirmation"]
ClarificationStatus = Literal["open", "clarified", "dismissed"]
SeverityLevel = Literal["critical", "high", "medium", "low"]


class RequirementItemModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    req_id: str = Field(min_length=1, max_length=64)
    index: int = Field(ge=1)
    text: str = Field(min_length=1)
    span_start: int = Field(ge=0)
    span_end: int = Field(ge=0)
    evidence_id: str | None = None
    source_version: str | None = None


class ParsedIntentModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issue_key: str = Field(min_length=1, max_length=32)
    goal: str | None = None
    non_goals: list[str] = Field(default_factory=list)
    constraints: list[str] = Field(default_factory=list)
    acceptance_criteria: list[RequirementItemModel] = Field(default_factory=list)
    normalized_text_hash: str = Field(min_length=16, max_length=128)
    evidence_id: str | None = None
    source_version: str | None = None


class AmbiguityFindingModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    req_id: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=64)
    severity: SeverityLevel
    passage: str = Field(min_length=1)
    span_start: int = Field(ge=0)
    span_end: int = Field(ge=0)
    question: str = Field(min_length=1)
    suggested_wording: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class CriteriaDiffModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    modified: list[dict[str, Any]] = Field(default_factory=list)


class TraceabilityRowModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    req_id: str
    text: str
    implementation: ImplState
    implementation_symbols: list[dict[str, Any]] = Field(default_factory=list)
    tests: TestState
    test_links: list[dict[str, Any]] = Field(default_factory=list)
    open_clarifications: int = 0
    has_test_result_evidence: bool = False
    state: TraceState
    display_state: str = ""


class OrphanChangeModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_key: str
    path: str
    symbol: str | None = None
    component: str | None = None
    commit_sha: str | None = None


class TraceabilityMatrixModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issue_key: str
    snapshot_id: str | None = None
    snapshot_version: int | None = None
    rows: list[TraceabilityRowModel] = Field(default_factory=list)
    orphan_changes: list[OrphanChangeModel] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
