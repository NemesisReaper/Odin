"""Deterministic dependency graph analysis: blast radius, hidden deps, rules, and diff.

Zero LLM calls, zero I/O, zero single-number scores. Every claim is traceable to an
explicit edge (`file`, `line_start`, `line_end`) and resolution state.
"""

import hashlib
from collections import deque
from fnmatch import fnmatchcase
from typing import Any

from odin_dependency_analysis.models import (
    ArchitectureDeclarationModel,
    GraphEdgeModel,
    GraphNodeModel,
    SnapshotIngestPayload,
)

# Resolution strength ranking: static > external > unresolved.
_RES_RANK = {"static": 2, "external": 1, "unresolved": 0}
_DEPENDENCY_RELATIONS = frozenset({"imports", "reexports", "calls", "references"})


def match_component_glob(path: str, pattern: str) -> bool:
    """Segment-aware glob matching so `services/auth/**` NEVER matches `services/authz/a.py`."""
    norm_path = path.strip("/").replace("\\", "/")
    norm_pat = pattern.strip("/").replace("\\", "/")
    if not norm_pat:
        return False
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        return norm_path == prefix or norm_path.startswith(prefix + "/")
    if norm_pat.endswith("/*"):
        prefix = norm_pat[:-2].rstrip("/")
        if not norm_path.startswith(prefix + "/"):
            return False
        rest = norm_path[len(prefix) + 1 :]
        return "/" not in rest
    if "*" not in norm_pat and "?" not in norm_pat:
        return norm_path == norm_pat or norm_path.startswith(norm_pat + "/")
    return fnmatchcase(norm_path, norm_pat)


def assign_component(path: str, architecture: ArchitectureDeclarationModel | None) -> str | None:
    if architecture is None:
        return None
    for comp in architecture.components:
        for pat in comp.paths:
            if match_component_glob(path, pat):
                return comp.name
    return None


def _weakest_resolution(a: str, b: str) -> str:
    return a if _RES_RANK.get(a, 0) <= _RES_RANK.get(b, 0) else b


def _edge_dict(edge: GraphEdgeModel) -> dict[str, Any]:
    return {
        "src_key": edge.src_key,
        "dst_key": edge.dst_key,
        "relation": edge.relation,
        "resolution": edge.resolution,
        "file": edge.file,
        "line_start": edge.line_start,
        "line_end": edge.line_end,
    }


def compute_blast_radius(
    snapshot: SnapshotIngestPayload,
    changed_nodes: list[str] | None = None,
    *,
    max_depth: int = 4,
) -> dict[str, Any]:
    """Traverse REVERSE dependency edges from changed nodes with cycle safety and depth cap."""
    node_map: dict[str, GraphNodeModel] = {n.node_key: n for n in snapshot.nodes}
    arch = snapshot.architecture
    owners_by_comp: dict[str, str | None] = {
        c.name: c.owner for c in (arch.components if arch else [])
    }

    # Build reverse adjacency: dst_key -> list[(src_key, edge)] for dependency relations.
    rev_adj: dict[str, list[tuple[str, GraphEdgeModel]]] = {}
    for edge in snapshot.edges:
        if edge.relation in _DEPENDENCY_RELATIONS:
            rev_adj.setdefault(edge.dst_key, []).append((edge.src_key, edge))

    # Expand seeds: include changed nodes + their containing file nodes (so file-level imports
    # pointing at `file.py` are traversed when `file.py::func` changed).
    raw_seeds = changed_nodes if changed_nodes is not None else snapshot.changed_nodes
    seeds: list[str] = []
    seed_set: set[str] = set()
    for s in raw_seeds:
        if s not in seed_set:
            seeds.append(s)
            seed_set.add(s)
        node = node_map.get(s)
        if node is not None and node.kind != "file" and node.path not in seed_set:
            seeds.append(node.path)
            seed_set.add(node.path)

    # BFS on reverse edges up to `max_depth`. Track best (lowest depth, strongest resolution).
    best: dict[str, tuple[int, str, list[GraphEdgeModel]]] = {}
    queue: deque[tuple[str, int, str, list[GraphEdgeModel]]] = deque()
    for s in seeds:
        queue.append((s, 0, "static", []))

    while queue:
        curr, depth, weakest, path_edges = queue.popleft()
        if depth >= max_depth:
            continue
        for dependent, edge in rev_adj.get(curr, []):
            if dependent in seed_set:
                continue
            # Cycle prevention on current path.
            if any(e.src_key == dependent or e.dst_key == dependent for e in path_edges):
                continue
            next_depth = depth + 1
            next_weakest = _weakest_resolution(weakest, edge.resolution)
            next_path = [*path_edges, edge]

            prev = best.get(dependent)
            is_better = prev is None or (
                next_depth < prev[0]
                or (next_depth == prev[0] and _RES_RANK[next_weakest] > _RES_RANK[prev[1]])
            )
            if is_better:
                best[dependent] = (next_depth, next_weakest, next_path)
                queue.append((dependent, next_depth, next_weakest, next_path))

    impacted_items: list[dict[str, Any]] = []
    affected_components: dict[str, dict[str, Any]] = {}

    # Include changed nodes' own components in changed_components for transparency.
    changed_components: set[str] = set()
    for s in seeds:
        n = node_map.get(s)
        comp = n.component if n else assign_component(s, arch)
        if comp:
            changed_components.add(comp)

    for node_key, (depth, weakest, path_edges) in sorted(
        best.items(), key=lambda kv: (kv[1][0], kv[0])
    ):
        node = node_map.get(node_key)
        path_str = node.path if node else node_key
        comp = (node.component if node else None) or assign_component(path_str, arch)
        if weakest != "static":
            category = "inferred"
        elif depth == 1:
            category = "direct"
        else:
            category = "indirect"

        impacted_items.append(
            {
                "node_key": node_key,
                "kind": node.kind if node else "file",
                "path": path_str,
                "symbol": node.symbol if node else None,
                "component": comp,
                "owner": owners_by_comp.get(comp) if comp else None,
                "depth": depth,
                "weakest_resolution": weakest,
                "category": category,
                "path_edges": [_edge_dict(e) for e in path_edges],
            }
        )
        if comp:
            entry = affected_components.setdefault(
                comp,
                {
                    "component": comp,
                    "owner": owners_by_comp.get(comp),
                    "direct_count": 0,
                    "indirect_count": 0,
                    "inferred_count": 0,
                    "paths": [],
                },
            )
            entry[f"{category}_count"] += 1
            if path_str not in entry["paths"]:
                entry["paths"].append(path_str)

    # Always report analysis gaps: unresolved edges touching changed/impacted nodes + skipped files.
    touched = seed_set | set(best.keys())
    unresolved_edges = [
        _edge_dict(e)
        for e in snapshot.edges
        if e.resolution == "unresolved" and (e.src_key in touched or e.dst_key in touched)
    ]
    unsupported_langs = [
        {"path": s.path, "reason": s.reason}
        for s in snapshot.skipped_files
        if "unsupported" in s.reason.lower() or "language" in s.reason.lower()
    ]
    skipped_other = [
        {"path": s.path, "reason": s.reason}
        for s in snapshot.skipped_files
        if {"path": s.path, "reason": s.reason} not in unsupported_langs
    ]

    return {
        "changed_nodes": list(raw_seeds),
        "changed_components": sorted(changed_components),
        "max_depth": max_depth,
        "counts": {
            "direct": sum(1 for i in impacted_items if i["category"] == "direct"),
            "indirect": sum(1 for i in impacted_items if i["category"] == "indirect"),
            "inferred": sum(1 for i in impacted_items if i["category"] == "inferred"),
            "total_impacted": len(impacted_items),
        },
        "affected_components": sorted(affected_components.values(), key=lambda x: x["component"]),
        "impacts": impacted_items,
        "analysis_gaps": {
            "truncated": snapshot.truncated,
            "unresolved_edges": unresolved_edges,
            "skipped_files": skipped_other,
            "unsupported_languages": unsupported_langs,
            "static_analysis_only": True,
        },
    }


def detect_hidden_dependencies(snapshot: SnapshotIngestPayload) -> dict[str, Any]:
    """Compare discovered cross-component static edges against declared `allowed_deps`."""
    arch = snapshot.architecture
    if arch is None:
        return {"discovered_not_declared": [], "declared_not_observed": []}

    node_map = {n.node_key: n for n in snapshot.nodes}
    observed_pairs: set[tuple[str, str]] = set()
    discovered_not_declared: list[dict[str, Any]] = []
    seen_hidden: set[tuple[str, str, str, str, int]] = set()

    for edge in snapshot.edges:
        if edge.resolution != "static" or edge.relation not in _DEPENDENCY_RELATIONS:
            continue
        src_node = node_map.get(edge.src_key)
        dst_node = node_map.get(edge.dst_key)
        src_comp = (src_node.component if src_node else None) or assign_component(
            src_node.path if src_node else edge.src_key, arch
        )
        dst_comp = (dst_node.component if dst_node else None) or assign_component(
            dst_node.path if dst_node else edge.dst_key, arch
        )
        if not src_comp or not dst_comp or src_comp == dst_comp:
            continue
        observed_pairs.add((src_comp, dst_comp))
        allowed = set(arch.allowed_deps.get(src_comp, []))
        if dst_comp not in allowed:
            dedupe = (src_comp, dst_comp, edge.src_key, edge.dst_key, edge.line_start)
            if dedupe not in seen_hidden:
                seen_hidden.add(dedupe)
                discovered_not_declared.append(
                    {
                        "from_component": src_comp,
                        "to_component": dst_comp,
                        "src_key": edge.src_key,
                        "dst_key": edge.dst_key,
                        "relation": edge.relation,
                        "resolution": edge.resolution,
                        "file": edge.file,
                        "line_start": edge.line_start,
                        "line_end": edge.line_end,
                    }
                )

    declared_not_observed: list[dict[str, str]] = []
    for src_comp, targets in sorted(arch.allowed_deps.items()):
        for dst_comp in sorted(set(targets)):
            if (src_comp, dst_comp) not in observed_pairs:
                declared_not_observed.append({"from_component": src_comp, "to_component": dst_comp})

    return {
        "discovered_not_declared": discovered_not_declared,
        "declared_not_observed": declared_not_observed,
    }


def _violation_fingerprint(
    rule_id: str, from_comp: str, to_comp: str, src_key: str, dst_key: str
) -> str:
    raw = f"{rule_id}|{from_comp}|{to_comp}|{src_key}|{dst_key}".encode()
    return hashlib.sha256(raw).hexdigest()[:24]


def _evaluate_rules_single(snapshot: SnapshotIngestPayload) -> list[dict[str, Any]]:
    arch = snapshot.architecture
    if arch is None or not arch.rules:
        return []

    node_map = {n.node_key: n for n in snapshot.nodes}
    comp_edges: list[tuple[str, str, GraphEdgeModel]] = []
    for edge in snapshot.edges:
        if edge.resolution != "static" or edge.relation not in _DEPENDENCY_RELATIONS:
            continue
        src_node = node_map.get(edge.src_key)
        dst_node = node_map.get(edge.dst_key)
        src_comp = (src_node.component if src_node else None) or assign_component(
            src_node.path if src_node else edge.src_key, arch
        )
        dst_comp = (dst_node.component if dst_node else None) or assign_component(
            dst_node.path if dst_node else edge.dst_key, arch
        )
        if src_comp and dst_comp and src_comp != dst_comp:
            comp_edges.append((src_comp, dst_comp, edge))

    violations: list[dict[str, Any]] = []
    seen_fps: set[str] = set()

    for rule in arch.rules:
        if rule.kind == "forbidden_import":
            for src_comp, dst_comp, edge in comp_edges:
                if src_comp == rule.from_component and dst_comp == rule.to_component:
                    fp = _violation_fingerprint(
                        rule.id, src_comp, dst_comp, edge.src_key, edge.dst_key
                    )
                    if fp not in seen_fps:
                        seen_fps.add(fp)
                        violations.append(
                            {
                                "fingerprint": fp,
                                "rule_id": rule.id,
                                "rule_kind": rule.kind,
                                "severity": rule.severity,
                                "description": rule.description
                                or f"Forbidden import from {src_comp} to {dst_comp}",
                                "from_component": src_comp,
                                "to_component": dst_comp,
                                "edge": _edge_dict(edge),
                            }
                        )
        elif rule.kind == "layer_order" and rule.layers:
            # Earlier in `layers` = higher layer (may depend on lower layers).
            # A lower layer (higher index) depending on a higher layer (lower index) is forbidden.
            rank = {name: idx for idx, name in enumerate(rule.layers)}
            for src_comp, dst_comp, edge in comp_edges:
                if src_comp in rank and dst_comp in rank and rank[src_comp] > rank[dst_comp]:
                    fp = _violation_fingerprint(
                        rule.id, src_comp, dst_comp, edge.src_key, edge.dst_key
                    )
                    if fp not in seen_fps:
                        seen_fps.add(fp)
                        violations.append(
                            {
                                "fingerprint": fp,
                                "rule_id": rule.id,
                                "rule_kind": rule.kind,
                                "severity": rule.severity,
                                "description": rule.description
                                or f"Layer violation: {src_comp} must not depend on {dst_comp}",
                                "from_component": src_comp,
                                "to_component": dst_comp,
                                "edge": _edge_dict(edge),
                            }
                        )
        elif rule.kind == "no_component_cycles":
            adj: dict[str, dict[str, GraphEdgeModel]] = {}
            for src_comp, dst_comp, edge in comp_edges:
                adj.setdefault(src_comp, {}).setdefault(dst_comp, edge)
            for start in sorted(adj):
                # Simple BFS to detect shortest cycle returning to `start`.
                q: deque[tuple[str, list[str]]] = deque([(start, [start])])
                visited: set[str] = set()
                while q:
                    curr, path = q.popleft()
                    for nxt, edge in sorted(adj.get(curr, {}).items()):
                        if nxt == start and len(path) >= 2:
                            cycle_key = "->".join(sorted(set(path)))
                            fp = _violation_fingerprint(
                                rule.id, cycle_key, cycle_key, edge.src_key, edge.dst_key
                            )
                            if fp not in seen_fps:
                                seen_fps.add(fp)
                                violations.append(
                                    {
                                        "fingerprint": fp,
                                        "rule_id": rule.id,
                                        "rule_kind": rule.kind,
                                        "severity": rule.severity,
                                        "description": rule.description
                                        or (
                                            f"Component dependency cycle: "
                                            f"{' -> '.join([*path, start])}"
                                        ),
                                        "from_component": curr,
                                        "to_component": start,
                                        "edge": _edge_dict(edge),
                                    }
                                )
                        elif nxt not in visited and nxt not in path:
                            visited.add(nxt)
                            q.append((nxt, [*path, nxt]))

    return violations


def evaluate_architecture_rules(
    head_snapshot: SnapshotIngestPayload,
    base_snapshot: SnapshotIngestPayload | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Evaluate rules on head and attribute NEW violations (absent from base) to head commit."""
    head_violations = _evaluate_rules_single(head_snapshot)
    base_fps = (
        {v["fingerprint"] for v in _evaluate_rules_single(base_snapshot)}
        if base_snapshot is not None
        else set()
    )

    new_violations: list[dict[str, Any]] = []
    baseline_violations: list[dict[str, Any]] = []
    for v in head_violations:
        if v["fingerprint"] in base_fps:
            baseline_violations.append({**v, "attribution": "baseline"})
        else:
            new_violations.append(
                {
                    **v,
                    "attribution": "new",
                    "introduced_by_commit": head_snapshot.commit_sha,
                }
            )
    return {
        "new_violations": new_violations,
        "baseline_violations": baseline_violations,
    }


def diff_snapshots(
    base_snapshot: SnapshotIngestPayload,
    head_snapshot: SnapshotIngestPayload,
) -> dict[str, Any]:
    """Return edges added, removed, and changed between base and head snapshots."""
    base_map = {(e.src_key, e.dst_key, e.relation): e for e in base_snapshot.edges}
    head_map = {(e.src_key, e.dst_key, e.relation): e for e in head_snapshot.edges}

    added = [_edge_dict(head_map[k]) for k in sorted(head_map.keys() - base_map.keys())]
    removed = [_edge_dict(base_map[k]) for k in sorted(base_map.keys() - head_map.keys())]
    changed: list[dict[str, Any]] = []
    for k in sorted(base_map.keys() & head_map.keys()):
        b, h = base_map[k], head_map[k]
        if (b.resolution, b.file, b.line_start, b.line_end) != (
            h.resolution,
            h.file,
            h.line_start,
            h.line_end,
        ):
            changed.append({"before": _edge_dict(b), "after": _edge_dict(h)})

    return {
        "base_commit": base_snapshot.commit_sha,
        "head_commit": head_snapshot.commit_sha,
        "edges_added": added,
        "edges_removed": removed,
        "edges_changed": changed,
    }
