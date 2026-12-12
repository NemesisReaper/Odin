"""ContextGuard deterministic static dependency graph, blast radius, and architecture rules."""

from odin_dependency_analysis.analyzer import (
    assign_component,
    compute_blast_radius,
    detect_hidden_dependencies,
    diff_snapshots,
    evaluate_architecture_rules,
    match_component_glob,
)
from odin_dependency_analysis.indexer import (
    INDEXER_VERSION,
    IndexerLimits,
    index_diff,
    index_repository,
    map_diff_hunks_to_changed_nodes,
)
from odin_dependency_analysis.models import (
    ArchitectureComponentModel,
    ArchitectureDeclarationModel,
    ArchitectureRuleModel,
    GraphEdgeModel,
    GraphNodeModel,
    SkippedFileModel,
    SnapshotIngestPayload,
)

__all__ = [
    "INDEXER_VERSION",
    "ArchitectureComponentModel",
    "ArchitectureDeclarationModel",
    "ArchitectureRuleModel",
    "GraphEdgeModel",
    "GraphNodeModel",
    "IndexerLimits",
    "SkippedFileModel",
    "SnapshotIngestPayload",
    "assign_component",
    "compute_blast_radius",
    "detect_hidden_dependencies",
    "diff_snapshots",
    "evaluate_architecture_rules",
    "index_diff",
    "index_repository",
    "map_diff_hunks_to_changed_nodes",
    "match_component_glob",
]
