"""Deterministic requirements parsing, ambiguity detection, and traceability for odin."""

from odin_intent.lexicon import DEFAULT_LEXICON, AmbiguityLexicon, detect_ambiguities
from odin_intent.models import (
    AmbiguityFindingModel,
    CriteriaDiffModel,
    OrphanChangeModel,
    ParsedIntentModel,
    RequirementItemModel,
    TraceabilityMatrixModel,
    TraceabilityRowModel,
)
from odin_intent.parser import compute_criteria_diff, parse_issue_intent
from odin_intent.traceability import (
    REQUIREMENT_ID_RE,
    compute_traceability_matrix,
    is_test_path,
)

__all__ = [
    "AmbiguityFindingModel",
    "AmbiguityLexicon",
    "CriteriaDiffModel",
    "DEFAULT_LEXICON",
    "OrphanChangeModel",
    "ParsedIntentModel",
    "REQUIREMENT_ID_RE",
    "RequirementItemModel",
    "TraceabilityMatrixModel",
    "TraceabilityRowModel",
    "compute_criteria_diff",
    "compute_traceability_matrix",
    "detect_ambiguities",
    "is_test_path",
    "parse_issue_intent",
]
