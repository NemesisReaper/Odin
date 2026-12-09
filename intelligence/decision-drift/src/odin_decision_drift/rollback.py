"""Deterministic, rule-based rollback classifier for SQL migrations and change items."""

import re
from enum import StrEnum

from pydantic import BaseModel, Field


class RollbackClass(StrEnum):
    REVERSIBLE = "reversible"
    IRREVERSIBLE = "irreversible"
    UNKNOWN = "unknown"


class RollbackItemResult(BaseModel):
    item: str
    classification: RollbackClass
    rule_id: str
    reason: str


class RollbackAnalysis(BaseModel):
    classification: RollbackClass
    requires_rollback_exception: bool
    items: list[RollbackItemResult] = Field(default_factory=list)
    irreversible_count: int = 0
    reversible_count: int = 0
    unknown_count: int = 0


_COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", flags=re.DOTALL)
_COMMENT_LINE_RE = re.compile(r"--[^\n]*")

# Ordered rule tables: irreversible rules are evaluated BEFORE reversible rules.
_IRREVERSIBLE_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "sql.drop_table",
        re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE),
        "DROP TABLE permanently destroys table data",
    ),
    (
        "sql.drop_column",
        re.compile(r"\bDROP\s+COLUMN\b", re.IGNORECASE),
        "DROP COLUMN permanently removes column data",
    ),
    (
        "sql.drop_schema_or_db",
        re.compile(r"\bDROP\s+(?:SCHEMA|DATABASE|TYPE)\b", re.IGNORECASE),
        "DROP SCHEMA/DATABASE/TYPE is destructive",
    ),
    (
        "sql.truncate",
        re.compile(r"\bTRUNCATE\b", re.IGNORECASE),
        "TRUNCATE permanently deletes all rows",
    ),
    (
        "sql.delete_from",
        re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE),
        "DELETE FROM removes rows without a backup step",
    ),
    (
        "sql.alter_column_type",
        re.compile(r"\bALTER\s+COLUMN\s+\S+\s+(?:SET\s+DATA\s+)?TYPE\b", re.IGNORECASE),
        "Destructive column type rewrite cannot be safely reversed automatically",
    ),
    (
        "sql.data_rewrite_update",
        re.compile(r"\bUPDATE\s+\S+\s+SET\b", re.IGNORECASE),
        "In-place UPDATE data rewrite without a backup step is irreversible",
    ),
    (
        "item.explicit_irreversible",
        re.compile(r"\b(irreversible|drop_table|drop_column|destructive_rewrite)\b", re.IGNORECASE),
        "Explicitly flagged as an irreversible change",
    ),
)

_REVERSIBLE_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "sql.create_table",
        re.compile(r"^\s*CREATE\s+TABLE\b", re.IGNORECASE),
        "Additive CREATE TABLE can be reversed by dropping the new table",
    ),
    (
        "sql.create_index",
        re.compile(r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b", re.IGNORECASE),
        "Additive index creation is reversible",
    ),
    (
        "sql.add_nullable_or_default_column",
        re.compile(
            r"^\s*ALTER\s+TABLE\s+\S+\s+ADD\s+(?:COLUMN\s+)?(?!.*NOT\s+NULL(?!.*DEFAULT))",
            re.IGNORECASE,
        ),
        "Additive nullable (or defaulted) column is reversible",
    ),
    (
        "sql.create_view_or_function",
        re.compile(
            r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:VIEW|FUNCTION|TRIGGER|TYPE)\b", re.IGNORECASE
        ),
        "View/function/trigger/type definition is reversible",
    ),
    (
        "sql.policy_or_grant",
        re.compile(
            r"^\s*(?:GRANT|REVOKE|CREATE\s+POLICY|ALTER\s+TABLE\s+\S+\s+(?:ENABLE|FORCE)\s+ROW)\b",
            re.IGNORECASE,
        ),
        "Permission or RLS policy change is reversible",
    ),
    (
        "item.explicit_reversible",
        re.compile(r"\b(reversible|additive_column|add_index|feature_flag)\b", re.IGNORECASE),
        "Explicitly classified as additive/reversible",
    ),
)


def _strip_sql_comments(sql: str) -> str:
    no_block = _COMMENT_BLOCK_RE.sub(" ", sql)
    return _COMMENT_LINE_RE.sub(" ", no_block)


def classify_single_item(raw: str) -> RollbackItemResult:
    cleaned = " ".join(raw.strip().split())
    if not cleaned:
        return RollbackItemResult(
            item=raw,
            classification=RollbackClass.UNKNOWN,
            rule_id="rollback.empty",
            reason="Empty or whitespace-only item cannot be classified",
        )

    for rule_id, pat, reason in _IRREVERSIBLE_RULES:
        if pat.search(cleaned):
            return RollbackItemResult(
                item=cleaned[:300],
                classification=RollbackClass.IRREVERSIBLE,
                rule_id=rule_id,
                reason=reason,
            )

    for rule_id, pat, reason in _REVERSIBLE_RULES:
        if pat.search(cleaned):
            return RollbackItemResult(
                item=cleaned[:300],
                classification=RollbackClass.REVERSIBLE,
                rule_id=rule_id,
                reason=reason,
            )

    return RollbackItemResult(
        item=cleaned[:300],
        classification=RollbackClass.UNKNOWN,
        rule_id="rollback.unparsed",
        reason="Statement/item did not match any known reversible or irreversible rule",
    )


def classify_rollback(
    *,
    sql_text: str | None = None,
    items: list[str] | None = None,
) -> RollbackAnalysis:
    candidates: list[str] = []
    if sql_text:
        stripped = _strip_sql_comments(sql_text)
        for stmt in stripped.split(";"):
            s = stmt.strip()
            if s:
                candidates.append(s)
    if items:
        for it in items:
            if isinstance(it, str) and it.strip():
                candidates.append(it.strip())

    if not candidates:
        return RollbackAnalysis(
            classification=RollbackClass.UNKNOWN,
            requires_rollback_exception=False,
            items=[],
            unknown_count=0,
        )

    results = [classify_single_item(c) for c in candidates]
    irr = sum(1 for r in results if r.classification is RollbackClass.IRREVERSIBLE)
    rev = sum(1 for r in results if r.classification is RollbackClass.REVERSIBLE)
    unk = sum(1 for r in results if r.classification is RollbackClass.UNKNOWN)

    if irr > 0:
        overall = RollbackClass.IRREVERSIBLE
    elif unk > 0:
        overall = RollbackClass.UNKNOWN
    else:
        overall = RollbackClass.REVERSIBLE

    return RollbackAnalysis(
        classification=overall,
        requires_rollback_exception=irr > 0,
        items=results,
        irreversible_count=irr,
        reversible_count=rev,
        unknown_count=unk,
    )
