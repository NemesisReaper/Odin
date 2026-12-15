"""Deterministic evidence confidence, review priority (C50), and debt propagation (C32)."""

from collections import deque
from typing import Any

from odin_risk.models import (
    ConfidenceTier,
    DebtPropagationItemModel,
    PriorityBand,
    ReviewAreaModel,
)


def derive_evidence_confidence(
    evidence_types: list[str],
    edge_resolutions: list[str] | None = None,
) -> ConfidenceTier:
    """Rank evidence confidence strictly:
    direct_test_result > code_derived_static_fact > human_statement > inferred > unknown.
    """
    types = {str(t).lower() for t in evidence_types}
    resolutions = {str(r).lower() for r in (edge_resolutions or [])}

    if "test_result" in types:
        return "direct_test_result"
    if "code_derived_fact" in types and "unresolved" not in resolutions:
        return "code_derived_static_fact"
    if "explicit_human_statement" in types or "approved_decision" in types:
        return "human_statement"
    if "direct_observation" in types:
        return "human_statement"
    if "agent_inference" in types or "unresolved" in resolutions or "inferred" in types:
        return "inferred"
    return "unknown"


def rank_change_set_review_priority(
    *,
    changed_nodes: list[dict[str, Any]],
    graph_edges: list[dict[str, Any]],
    new_violations: list[dict[str, Any]],
    untested_req_ids: list[str],
    orphan_node_keys: set[str],
    overrides: dict[str, str] | None = None,
) -> list[ReviewAreaModel]:
    """Rank change-set review areas by explainable structural factors (never auto-approve)."""
    override_map = overrides or {}
    # Reverse dependency in-degree per path/node_key.
    in_degree: dict[str, int] = {}
    unresolved_by_file: dict[str, list[dict[str, Any]]] = {}
    for e in graph_edges:
        rel = str(e.get("relation") or "")
        res = str(e.get("resolution") or "")
        dst = str(e.get("dst_key") or "")
        f = str(e.get("file") or "")
        if rel in ("imports", "reexports", "calls", "references"):
            in_degree[dst] = in_degree.get(dst, 0) + 1
            if res == "unresolved" and f:
                unresolved_by_file.setdefault(f, []).append(e)

    viols_by_file: dict[str, list[dict[str, Any]]] = {}
    for v in new_violations:
        edge = v.get("edge") or {}
        f = str(edge.get("file") or "")
        if f:
            viols_by_file.setdefault(f, []).append(v)

    by_path: dict[str, dict[str, Any]] = {}
    for n in changed_nodes:
        path = str(n.get("path") or "")
        if not path:
            continue
        entry = by_path.setdefault(
            path,
            {
                "path": path,
                "component": n.get("component"),
                "node_keys": [],
            },
        )
        nk = str(n.get("node_key") or "")
        if nk and nk not in entry["node_keys"]:
            entry["node_keys"].append(nk)

    areas: list[ReviewAreaModel] = []
    for path, info in sorted(by_path.items()):
        factors: list[dict[str, Any]] = []
        ev_refs: list[dict[str, Any]] = []
        nkeys = info["node_keys"]

        deg = max([in_degree.get(path, 0), *(in_degree.get(k, 0) for k in nkeys)], default=0)
        if deg > 0:
            factors.append({"factor": "dependency_in_degree", "value": deg})

        f_viols = viols_by_file.get(path, [])
        if f_viols:
            factors.append({"factor": "new_architecture_violations", "value": len(f_viols)})
            for v in f_viols[:3]:
                ev_refs.append(
                    {
                        "kind": "architecture_violation",
                        "rule_id": v.get("rule_id"),
                        "file": path,
                        "line_start": (v.get("edge") or {}).get("line_start"),
                    }
                )

        is_orphan = any(k in orphan_node_keys for k in nkeys)
        if is_orphan:
            factors.append({"factor": "orphan_change", "value": True})

        unres = unresolved_by_file.get(path, [])
        if unres:
            factors.append({"factor": "unresolved_edges", "value": len(unres)})
            for u in unres[:3]:
                ev_refs.append(
                    {
                        "kind": "unresolved_edge",
                        "file": path,
                        "line_start": u.get("line_start"),
                        "dst_key": u.get("dst_key"),
                    }
                )

        if untested_req_ids and not is_orphan:
            factors.append({"factor": "untested_criteria_present", "value": len(untested_req_ids)})

        if f_viols or deg >= 3 or (is_orphan and unres):
            band: PriorityBand = "high"
        elif deg >= 1 or is_orphan or unres or untested_req_ids:
            band = "medium"
        else:
            band = "low"

        ov_reason = override_map.get(path)
        areas.append(
            ReviewAreaModel(
                area_key=path,
                path=path,
                component=info["component"],
                priority_band=band,
                factors=factors,
                evidence_refs=ev_refs,
                overridden=ov_reason is not None,
                override_reason=ov_reason,
            )
        )

    rank_order = {"high": 0, "medium": 1, "low": 2}
    areas.sort(key=lambda a: (a.overridden, rank_order[a.priority_band], a.path))
    return areas


def compute_debt_propagation(
    *,
    debt_items: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    max_depth: int = 4,
) -> list[DebtPropagationItemModel]:
    """Propagate debt findings / baseline violations along REVERSE dependency edges."""
    node_comp: dict[str, str | None] = {
        str(n["node_key"]): n.get("component") for n in nodes if n.get("node_key")
    }
    rev_adj: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for e in edges:
        if e.get("relation") in ("imports", "reexports", "calls", "references"):
            dst = str(e.get("dst_key") or "")
            src = str(e.get("src_key") or "")
            if dst and src:
                rev_adj.setdefault(dst, []).append((src, e))

    results: list[DebtPropagationItemModel] = []
    for item in debt_items:
        src_node = str(item.get("source_node") or "")
        src_comp = item.get("source_component") or node_comp.get(src_node)
        downstream_comps: list[str] = []
        paths: list[dict[str, Any]] = []

        if src_node:
            visited = {src_node}
            q: deque[tuple[str, int, list[str]]] = deque([(src_node, 0, [src_node])])
            while q:
                curr, depth, trail = q.popleft()
                if depth >= max_depth:
                    continue
                for dep_node, edge in rev_adj.get(curr, []):
                    if dep_node in visited:
                        continue
                    visited.add(dep_node)
                    new_trail = [*trail, dep_node]
                    comp = node_comp.get(dep_node)
                    if comp and comp != src_comp and comp not in downstream_comps:
                        downstream_comps.append(comp)
                    paths.append(
                        {
                            "target_node": dep_node,
                            "target_component": comp,
                            "depth": depth + 1,
                            "path": new_trail,
                            "resolution": edge.get("resolution"),
                            "file": edge.get("file"),
                            "line_start": edge.get("line_start"),
                        }
                    )
                    q.append((dep_node, depth + 1, new_trail))

        lev = len(downstream_comps)
        why = (
            f"Propagates to {lev} downstream component(s): {', '.join(downstream_comps)}"
            if lev > 0
            else "Localized debt item (0 downstream components observed via static edges)"
        )
        results.append(
            DebtPropagationItemModel(
                debt_id=str(item["id"]),
                title=str(item["title"]),
                rule_id=item.get("rule_id"),
                source_component=src_comp,
                source_node=src_node or None,
                downstream_components=downstream_comps,
                leverage_count=lev,
                paths=paths[:20],
                why_high_leverage=why,
            )
        )

    results.sort(key=lambda d: (-d.leverage_count, d.debt_id))
    return results
