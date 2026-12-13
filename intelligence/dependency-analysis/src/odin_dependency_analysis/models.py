"""Strict Pydantic models for dependency graph snapshots, architecture declarations, and impact.

Security invariant: snapshots carry ONLY identifiers, normalized paths, line numbers,
and metadata — NEVER source code, file contents, or comments. Unknown fields and
code-like strings are rejected at validation time (`extra="forbid"`).
"""

import re
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

EdgeResolution = Literal["static", "external", "unresolved"]
EdgeRelation = Literal["imports", "reexports", "calls", "references", "contains", "covers"]
NodeKind = Literal["file", "function", "class", "constant", "external_package", "requirement"]
LanguageKind = Literal["python", "typescript", "javascript", "unknown"]
RuleKind = Literal["forbidden_import", "layer_order", "no_component_cycles"]
SeverityKind = Literal["critical", "high", "medium", "low"]

_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_JIRA_KEY_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[0-9]{1,8}$")
_CODE_LIKE_RE = re.compile(r"[\r\n\x00]|;\s*\w|\{\s*\w|\bdef\s+\w+\s*\(|\bfunction\s+\w+\s*\(")


def _reject_code_like(value: str, field_name: str) -> str:
    if _CODE_LIKE_RE.search(value):
        raise ValueError(f"{field_name} contains disallowed source-code or control characters")
    return value


class GraphNodeModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_key: str = Field(min_length=1, max_length=300)
    kind: NodeKind
    path: str = Field(min_length=1, max_length=256)
    symbol: str | None = Field(default=None, max_length=128)
    language: LanguageKind = "unknown"
    component: str | None = Field(default=None, max_length=64)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)

    @field_validator("node_key", "path")
    @classmethod
    def _validate_text(cls, v: str, info: Any) -> str:
        return _reject_code_like(v, info.field_name)

    @field_validator("symbol", "component")
    @classmethod
    def _validate_opt_text(cls, v: str | None, info: Any) -> str | None:
        if v is None:
            return None
        return _reject_code_like(v, info.field_name)


class GraphEdgeModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_key: str = Field(min_length=1, max_length=300)
    dst_key: str = Field(min_length=1, max_length=300)
    relation: EdgeRelation
    resolution: EdgeResolution
    file: str = Field(min_length=1, max_length=256)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)

    @field_validator("src_key", "dst_key", "file")
    @classmethod
    def _validate_edge_text(cls, v: str, info: Any) -> str:
        return _reject_code_like(v, info.field_name)

    @model_validator(mode="after")
    def _validate_lines(self) -> "GraphEdgeModel":
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class ArchitectureComponentModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    paths: list[str] = Field(default_factory=list, max_length=64)
    owner: str | None = Field(default=None, max_length=128)


class ArchitectureRuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    kind: RuleKind
    severity: SeverityKind = "high"
    from_component: str | None = Field(default=None, max_length=64)
    to_component: str | None = Field(default=None, max_length=64)
    layers: list[str] = Field(default_factory=list, max_length=32)
    description: str = Field(default="", max_length=300)


class ArchitectureDeclarationModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    components: list[ArchitectureComponentModel] = Field(default_factory=list, max_length=128)
    allowed_deps: dict[str, list[str]] = Field(default_factory=dict)
    rules: list[ArchitectureRuleModel] = Field(default_factory=list, max_length=128)


class SkippedFileModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=128)


class SnapshotIngestPayload(BaseModel):
    """Strict wire contract for `POST /v1/ingest/snapshots` (no source code, extra forbidden)."""

    model_config = ConfigDict(extra="forbid")

    repository_id: UUID
    commit_sha: str = Field(min_length=7, max_length=64)
    parent_sha: str | None = Field(default=None, min_length=7, max_length=64)
    indexer_version: str = Field(min_length=1, max_length=32)
    nodes: list[GraphNodeModel] = Field(default_factory=list)
    edges: list[GraphEdgeModel] = Field(default_factory=list)
    changed_nodes: list[str] = Field(default_factory=list)
    jira_keys: list[str] = Field(default_factory=list, max_length=64)
    architecture: ArchitectureDeclarationModel | None = None
    truncated: bool = False
    skipped_files: list[SkippedFileModel] = Field(default_factory=list, max_length=500)

    @field_validator("commit_sha", "parent_sha")
    @classmethod
    def _validate_sha(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not _SHA_RE.match(v):
            raise ValueError("SHA must be 7-64 hex characters")
        return v.lower()

    @field_validator("jira_keys")
    @classmethod
    def _validate_jira_keys(cls, keys: list[str]) -> list[str]:
        out: list[str] = []
        for k in keys:
            ku = k.strip().upper()
            if not _JIRA_KEY_RE.match(ku):
                raise ValueError(f"Invalid Jira key: {k!r}")
            if ku not in out:
                out.append(ku)
        return out

    @field_validator("changed_nodes")
    @classmethod
    def _validate_changed_nodes(cls, nodes: list[str]) -> list[str]:
        return [_reject_code_like(n, "changed_nodes") for n in nodes]
