"""Shared Pydantic contracts for Evidence, Change, AuditEvent, and RunProvenance."""

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class EvidenceType(StrEnum):
    DIRECT_OBSERVATION = "direct_observation"
    EXPLICIT_HUMAN_STATEMENT = "explicit_human_statement"
    APPROVED_DECISION = "approved_decision"
    CODE_DERIVED_FACT = "code_derived_fact"
    TEST_RESULT = "test_result"
    AGENT_INFERENCE = "agent_inference"
    HISTORICAL_OUTCOME = "historical_outcome"


class SyncStatus(StrEnum):
    FRESH = "fresh"
    STALE = "stale"
    UNKNOWN = "unknown"
    ERROR = "error"


class ChangeCreate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    source_type: str = Field(min_length=1, max_length=64)
    source_external_id: str = Field(min_length=1, max_length=256)
    title: str | None = Field(default=None, max_length=512)
    project_id: UUID | None = None
    repository_id: UUID | None = None


class ChangeRecord(BaseModel):
    id: UUID
    tenant_id: UUID
    project_id: UUID | None = None
    repository_id: UUID | None = None
    source_type: str
    source_external_id: str
    source_verified: bool
    title: str | None = None
    status: str
    created_by: str | None = None
    version: int
    last_verified_at: datetime | None = None
    source_version: str | None = None
    sync_status: SyncStatus = SyncStatus.UNKNOWN
    stale_reason: str | None = None
    stale_since: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ChangeListResponse(BaseModel):
    items: list[ChangeRecord]


class EvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    project_id: UUID | None = None
    source_type: str = Field(min_length=1, max_length=64)
    source_external_id: str = Field(min_length=1, max_length=256)
    source_url: str | None = Field(default=None, max_length=2048)
    source_version: str | None = Field(default=None, max_length=256)
    content_hash: str = Field(min_length=1, max_length=128)
    excerpt: str = Field(min_length=1)
    observed_at: datetime
    valid_from: datetime
    valid_until: datetime | None = None
    evidence_type: EvidenceType
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    provenance: dict[str, Any] = Field(default_factory=dict)
    access_scope: str = Field(default="tenant", min_length=1, max_length=128)


class EvidenceRecord(BaseModel):
    id: UUID
    tenant_id: UUID
    project_id: UUID | None = None
    source_type: str
    source_external_id: str
    source_url: str | None = None
    source_version: str | None = None
    content_hash: str
    excerpt: str | None = None
    observed_at: datetime
    valid_from: datetime
    valid_until: datetime | None = None
    evidence_type: EvidenceType
    confidence: float | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)
    access_scope: str
    last_verified_at: datetime | None = None
    sync_status: SyncStatus = SyncStatus.FRESH
    stale_reason: str | None = None
    stale_since: datetime | None = None
    access_verified: bool = True
    created_at: datetime
    updated_at: datetime


class ChangeEvidenceListResponse(BaseModel):
    items: list[EvidenceRecord]


class RefreshResult(BaseModel):
    change: ChangeRecord
    evidence_created: int
    evidence_unchanged: int
    linked_confluence_pages_fetched: int
    linked_confluence_pages_denied: int
    evidence_ids: list[UUID] = Field(default_factory=list)


class ConnectorHealthRecord(BaseModel):
    source_type: str
    last_event_received_at: datetime | None = None
    last_successful_refresh_at: datetime | None = None
    last_error: str | None = None
    last_error_at: datetime | None = None


class SyncStatusCounts(BaseModel):
    fresh: int = 0
    stale: int = 0
    unknown: int = 0
    error: int = 0


class SyncStatusResponse(BaseModel):
    connectors: list[ConnectorHealthRecord]
    changes: SyncStatusCounts
    evidence: SyncStatusCounts


class AuditEventRecord(BaseModel):
    id: UUID
    tenant_id: UUID
    seq: int
    actor_type: str
    actor_id: str
    action: str
    target_type: str
    target_id: str
    outcome: str
    trace_id: str | None = None
    request_id: str | None = None
    evidence_ids: list[UUID] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    hash: str
    created_at: datetime


class AuditTimelinePage(BaseModel):
    items: list[AuditEventRecord]
    total: int
    limit: int
    offset: int


class ChainVerifyResult(BaseModel):
    ok: bool
    tenant_id: UUID
    checked_events: int
    broken_seq: int | None = None
    reason: str | None = None


class RunProvenanceRecord(BaseModel):
    id: UUID
    tenant_id: UUID
    agent_ref: str
    task_id: UUID | None = None
    model_id: str | None = None
    prompt_template_version: str | None = None
    context_snapshot_ids: list[UUID] = Field(default_factory=list)
    tool_schema_hashes: dict[str, Any] = Field(default_factory=dict)
    patch_hashes: dict[str, Any] = Field(default_factory=dict)
    environment: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
