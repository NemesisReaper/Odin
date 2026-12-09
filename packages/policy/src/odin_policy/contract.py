"""Pure, deterministic, table-driven task contract evaluation (no I/O)."""

from datetime import UTC, datetime
from fnmatch import fnmatchcase

from pydantic import BaseModel, Field

from odin_policy.paths import InvalidResourcePathError, normalize_relative_path

# Built-in protected path patterns that require explicit human approval by default.
DEFAULT_PROTECTED_PATTERNS: tuple[str, ...] = (
    "infra/migrations/**",
    "pyproject.toml",
    "uv.lock",
    "package.json",
    "package-lock.json",
    "compose.yaml",
    "docker-compose.yml",
    "**/Dockerfile",
    "**/*.dockerfile",
    "apps/forge/manifest.yml",
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*secret*",
)


class TaskContractSpec(BaseModel):
    """Immutable task contract specification evaluated by the policy engine."""

    repo: str
    allowed_paths: list[str] = Field(default_factory=list)
    prohibited_paths: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    requires_approval_paths: list[str] = Field(default_factory=list)
    max_tool_calls: int | None = Field(default=None, ge=1)
    max_files_touched: int | None = Field(default=None, ge=1)
    expires_at: datetime | None = None
    case_insensitive: bool = True


class PolicyAction(BaseModel):
    """An agent action to evaluate against a TaskContractSpec."""

    repo: str
    tool: str
    paths: list[str] = Field(default_factory=list)
    tool_calls_used: int = Field(default=0, ge=0)
    files_touched_count: int = Field(default=0, ge=0)
    approved: bool = False


class PolicyDecision(BaseModel):
    """Deterministic policy evaluation result."""

    allow: bool
    code: str
    reason: str
    rule_id: str
    requires_approval: bool = False


def _glob_matches(path: str, pattern: str, *, case_insensitive: bool) -> bool:
    """Match a normalized relative path against a glob pattern supporting `**` and `*`."""
    norm_pat = normalize_relative_path(pattern, case_insensitive=case_insensitive)
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3]
        if path == prefix or path.startswith(prefix + "/"):
            return True
    if norm_pat.startswith("**/"):
        suffix = norm_pat[3:]
        if fnmatchcase(path, suffix) or fnmatchcase(path, "*/" + suffix):
            return True
        if any(fnmatchcase(seg, suffix) for seg in path.split("/")):
            return True
    return fnmatchcase(path, norm_pat)


def _matches_any(
    path: str, patterns: list[str] | tuple[str, ...], *, case_insensitive: bool
) -> bool:
    for pat in patterns:
        try:
            if _glob_matches(path, pat, case_insensitive=case_insensitive):
                return True
        except InvalidResourcePathError:
            continue
    return False


def evaluate_task_contract(
    contract: TaskContractSpec,
    action: PolicyAction,
    *,
    now: datetime | None = None,
) -> PolicyDecision:
    """Evaluate an action against a TaskContractSpec. Pure and deterministic."""
    current = now or datetime.now(UTC)

    # 1. Expiry check.
    if contract.expires_at is not None:
        exp = (
            contract.expires_at
            if contract.expires_at.tzinfo is not None
            else contract.expires_at.replace(tzinfo=UTC)
        )
        if current >= exp:
            return PolicyDecision(
                allow=False,
                code="contract_expired",
                reason="Task contract has expired",
                rule_id="contract.expired",
            )

    # 2. Repository match check.
    repo_a = contract.repo.casefold() if contract.case_insensitive else contract.repo
    repo_b = action.repo.casefold() if contract.case_insensitive else action.repo
    if repo_a != repo_b:
        return PolicyDecision(
            allow=False,
            code="invalid_scope",
            reason=f"Action repo '{action.repo}' is outside contract repo '{contract.repo}'",
            rule_id="contract.repo_mismatch",
        )

    # 3. Allowed tools check.
    if contract.allowed_tools and action.tool not in contract.allowed_tools:
        return PolicyDecision(
            allow=False,
            code="permission_denied",
            reason=f"Tool '{action.tool}' is not permitted by task contract",
            rule_id="contract.tool_not_allowed",
        )

    # 4. Budget checks.
    if contract.max_tool_calls is not None and action.tool_calls_used >= contract.max_tool_calls:
        return PolicyDecision(
            allow=False,
            code="budget_exceeded",
            reason=(
                f"Tool call budget exceeded ({action.tool_calls_used}/{contract.max_tool_calls})"
            ),
            rule_id="contract.max_tool_calls",
        )
    if (
        contract.max_files_touched is not None
        and action.files_touched_count > contract.max_files_touched
    ):
        return PolicyDecision(
            allow=False,
            code="budget_exceeded",
            reason=(
                f"Files-touched budget exceeded "
                f"({action.files_touched_count}/{contract.max_files_touched})"
            ),
            rule_id="contract.max_files_touched",
        )

    # 5. Path normalization, prohibited globs (prohibited wins), allowed globs, approval gates.
    normalized_paths: list[str] = []
    for raw_path in action.paths:
        try:
            normalized_paths.append(
                normalize_relative_path(raw_path, case_insensitive=contract.case_insensitive)
            )
        except InvalidResourcePathError as exc:
            return PolicyDecision(
                allow=False,
                code="invalid_scope",
                reason=f"Invalid resource path: {exc}",
                rule_id="path.invalid",
            )

    for norm_path in normalized_paths:
        if _matches_any(
            norm_path, contract.prohibited_paths, case_insensitive=contract.case_insensitive
        ):
            return PolicyDecision(
                allow=False,
                code="invalid_scope",
                reason=f"Path '{norm_path}' matches prohibited contract scope",
                rule_id="contract.prohibited_path",
            )

    if contract.allowed_paths:
        for norm_path in normalized_paths:
            if not _matches_any(
                norm_path, contract.allowed_paths, case_insensitive=contract.case_insensitive
            ):
                return PolicyDecision(
                    allow=False,
                    code="invalid_scope",
                    reason=f"Path '{norm_path}' is outside allowed contract scope",
                    rule_id="contract.outside_allowed_paths",
                )

    approval_patterns = [*DEFAULT_PROTECTED_PATTERNS, *contract.requires_approval_paths]
    for norm_path in normalized_paths:
        if _matches_any(norm_path, approval_patterns, case_insensitive=contract.case_insensitive):
            if not action.approved:
                return PolicyDecision(
                    allow=False,
                    code="approval_required",
                    reason=f"Protected path '{norm_path}' requires human approval",
                    rule_id="contract.approval_required",
                    requires_approval=True,
                )

    return PolicyDecision(
        allow=True,
        code="ok",
        reason="Action permitted by task contract",
        rule_id="contract.allow",
        requires_approval=False,
    )
