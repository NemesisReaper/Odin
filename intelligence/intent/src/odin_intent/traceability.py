"""Deterministic traceability matrix computation from criteria, covers markers, and diffs."""

import re
from typing import Any

from odin_intent.models import (
    ImplState,
    OrphanChangeModel,
    RequirementItemModel,
    TestState,
    TraceabilityMatrixModel,
    TraceabilityRowModel,
    TraceState,
)

# Strict requirement ID regex shared with the indexer's `covers` marker extractor.
REQUIREMENT_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[0-9]{1,8}#AC[1-9][0-9]*$")

_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec)/|(?:_test|\.test|\.spec)\.[a-z]+$|(?:^|/)test_[^/]+\.py$",
    re.I,
)


def is_test_path(path: str) -> bool:
    return bool(_TEST_PATH_RE.search(path))


def compute_traceability_matrix(
    *,
    issue_key: str,
    criteria: list[RequirementItemModel],
    open_clarification_req_ids: set[str],
    covers_edges: list[dict[str, Any]],
    changed_nodes: list[dict[str, Any]],
    graph_edges: list[dict[str, Any]] | None = None,
    explicit_code_links: list[dict[str, Any]] | None = None,
    has_test_result_evidence: bool = False,
    snapshot_id: str | None = None,
    snapshot_version: int | None = None,
) -> TraceabilityMatrixModel:
    """Compute per-criterion traceability state and orphan code changes.

    State rules (deterministic, non-overclaiming):
    - `ambiguous`: criterion has >= 1 open (unclarified/undismissed) clarification question.
    - `traced`: NO open clarifications AND human-confirmed implementation (`confirmed`)
      AND `covers` marker present AND `test_result` evidence tied to the Change.
    - `traced_inferred` (`display_state = "traced (inferred, declared coverage)"`):
      NO open clarifications AND `covers` marker present AND implementation present
      (`inferred` or missing `test_result` evidence). Never displayed as plain `traced`.
    - `partial`: NO open clarifications AND `covers` marker present AND no mapped impl.
    - `gap`: NO open clarifications AND no `covers` test marker (even if code changed).
    """
    # Index covers edges by requirement ID.
    covers_by_req: dict[str, list[dict[str, Any]]] = {}
    for edge in covers_edges:
        req_id = str(edge.get("dst_key") or "").upper()
        if not REQUIREMENT_ID_RE.match(req_id):
            continue
        covers_by_req.setdefault(req_id, []).append(
            {
                "test_node": edge.get("src_key"),
                "file": edge.get("file"),
                "line_start": edge.get("line_start"),
                "line_end": edge.get("line_end"),
            }
        )

    # Index non-test changed code nodes by node_key and by file path.
    code_nodes: dict[str, dict[str, Any]] = {}
    code_nodes_by_path: dict[str, list[dict[str, Any]]] = {}
    for node in changed_nodes:
        path = str(node.get("path") or "")
        nk = str(node.get("node_key") or "")
        if not nk or is_test_path(path):
            continue
        # Prefer symbol nodes over bare file nodes when symbols exist, but keep all non-test nodes.
        code_nodes[nk] = node
        code_nodes_by_path.setdefault(path, []).append(node)

    # Build file-to-target adjacency from graph_edges so tests covering req X infer the changed
    # code symbols they import or call.
    test_file_targets: dict[str, set[str]] = {}
    for edge in graph_edges or []:
        if edge.get("relation") not in ("imports", "calls", "references"):
            continue
        if edge.get("resolution") != "static":
            continue
        src_file = str(edge.get("file") or "")
        dst_key = str(edge.get("dst_key") or "")
        if src_file and dst_key:
            test_file_targets.setdefault(src_file, set()).add(dst_key)

    # Index explicit code links (confirmed or inferred from `requirement_trace_link`).
    explicit_by_req: dict[str, list[dict[str, Any]]] = {}
    for link in explicit_code_links or []:
        if link.get("target_type") != "code":
            continue
        req_id = str(link.get("req_id") or "").upper()
        explicit_by_req.setdefault(req_id, []).append(link)

    mapped_code_keys: set[str] = set()
    rows: list[TraceabilityRowModel] = []
    counts: dict[str, int] = {
        "traced": 0,
        "traced_inferred": 0,
        "partial": 0,
        "gap": 0,
        "ambiguous": 0,
    }

    for item in criteria:
        req_id = item.req_id.upper()
        test_links = covers_by_req.get(req_id, [])
        test_state: TestState = "covers_present" if test_links else "none"

        impl_symbols: list[dict[str, Any]] = []
        seen_impl: set[str] = set()
        has_confirmed_impl = False

        # 1. Explicit code links from `requirement_trace_link`.
        for link in explicit_by_req.get(req_id, []):
            tk = str(link.get("target_key") or "")
            if not tk or tk in seen_impl:
                continue
            seen_impl.add(tk)
            mapped_code_keys.add(tk)
            st = str(link.get("status") or "inferred")
            if st == "confirmed":
                has_confirmed_impl = True
            impl_symbols.append(
                {
                    "node_key": tk,
                    "status": st,
                    "file": link.get("evidence_file"),
                    "line_start": link.get("line_start"),
                }
            )

        # 2. Inferred code links via test `covers` -> test file imports/calls -> changed code node.
        for tl in test_links:
            tfile = str(tl.get("file") or "")
            for target_key in test_file_targets.get(tfile, set()):
                # Match either exact node_key or any changed symbol inside that target file path.
                matched_nodes: list[dict[str, Any]] = []
                if target_key in code_nodes:
                    matched_nodes.append(code_nodes[target_key])
                elif target_key in code_nodes_by_path:
                    matched_nodes.extend(code_nodes_by_path[target_key])
                for mn in matched_nodes:
                    mk = str(mn["node_key"])
                    if mk in seen_impl:
                        continue
                    seen_impl.add(mk)
                    mapped_code_keys.add(mk)
                    impl_symbols.append(
                        {
                            "node_key": mk,
                            "status": "inferred",
                            "file": mn.get("path"),
                            "line_start": mn.get("line_start"),
                        }
                    )

        if has_confirmed_impl:
            impl_state: ImplState = "confirmed"
        elif impl_symbols:
            impl_state = "inferred"
        else:
            impl_state = "none"

        open_clar = 1 if req_id in open_clarification_req_ids else 0
        if open_clar > 0:
            state: TraceState = "ambiguous"
            display_state = "ambiguous"
        elif (
            test_state == "covers_present"
            and impl_state == "confirmed"
            and has_test_result_evidence
        ):
            state = "traced"
            display_state = "traced"
        elif test_state == "covers_present" and impl_state in ("inferred", "confirmed"):
            state = "traced_inferred"
            display_state = "traced (inferred, declared coverage)"
        elif test_state == "covers_present":
            state = "partial"
            display_state = "partial"
        else:
            state = "gap"
            display_state = "gap"

        counts[state] += 1
        rows.append(
            TraceabilityRowModel(
                req_id=req_id,
                text=item.text,
                implementation=impl_state,
                implementation_symbols=impl_symbols,
                tests=test_state,
                test_links=test_links,
                open_clarifications=open_clar,
                has_test_result_evidence=has_test_result_evidence,
                state=state,
                display_state=display_state,
            )
        )

    # Orphan changes: changed non-test code symbols not mapped to any criterion.
    orphans: list[OrphanChangeModel] = []
    for nk, node in sorted(code_nodes.items()):
        if nk in mapped_code_keys:
            continue
        # If a file node has mapped symbols inside it, don't report the bare file node as orphan.
        path = str(node.get("path") or "")
        if node.get("kind") == "file" and any(
            str(n.get("node_key")) in mapped_code_keys for n in code_nodes_by_path.get(path, [])
        ):
            continue
        orphans.append(
            OrphanChangeModel(
                node_key=nk,
                path=path,
                symbol=node.get("symbol"),
                component=node.get("component"),
                commit_sha=node.get("commit_sha"),
            )
        )

    return TraceabilityMatrixModel(
        issue_key=issue_key.upper(),
        snapshot_id=snapshot_id,
        snapshot_version=snapshot_version,
        rows=rows,
        orphan_changes=orphans,
        counts=counts,
    )
