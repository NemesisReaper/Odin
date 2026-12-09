"""Pure deterministic policy engine for ContextGuard (odin)."""

from odin_policy.contract import (
    DEFAULT_PROTECTED_PATTERNS,
    PolicyAction,
    PolicyDecision,
    TaskContractSpec,
    evaluate_task_contract,
)
from odin_policy.paths import (
    InvalidResourcePathError,
    normalize_relative_path,
    normalize_resource_path,
    paths_overlap,
)

__all__ = [
    "DEFAULT_PROTECTED_PATTERNS",
    "InvalidResourcePathError",
    "PolicyAction",
    "PolicyDecision",
    "TaskContractSpec",
    "evaluate_task_contract",
    "normalize_relative_path",
    "normalize_resource_path",
    "paths_overlap",
]
