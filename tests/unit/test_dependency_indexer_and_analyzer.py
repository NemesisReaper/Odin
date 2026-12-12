"""Unit tests for Tree-sitter indexer (Python & TS/JS), diff mapping, blast radius, and rules."""

import subprocess
from pathlib import Path
from uuid import uuid4

from odin_dependency_analysis import (
    ArchitectureComponentModel,
    ArchitectureDeclarationModel,
    ArchitectureRuleModel,
    GraphEdgeModel,
    GraphNodeModel,
    IndexerLimits,
    SnapshotIngestPayload,
    compute_blast_radius,
    detect_hidden_dependencies,
    diff_snapshots,
    evaluate_architecture_rules,
    index_diff,
    index_repository,
    match_component_glob,
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=str(repo),
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()


# ── Group 1: Python & TS/JS parser unit tests ────────────────────────────────


def test_python_parser_imports_relative_dynamic_external_and_syntax_resilience(
    tmp_path: Path,
) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("from .core import helper\n", encoding="utf-8")
    (tmp_path / "pkg" / "core.py").write_text(
        "MAX_RETRIES = 3\n\ndef helper():\n    return 1\n", encoding="utf-8"
    )
    (tmp_path / "pkg" / "sub.py").write_text(
        "import importlib\n"
        "import requests as req\n"
        "from pkg.core import *\n"
        "from . import core as c\n"
        "def run():\n"
        "    importlib.import_module('dynamic_mod')\n"
        "    return helper()\n",
        encoding="utf-8",
    )
    # Deliberate syntax error in one file must NOT abort the snapshot!
    (tmp_path / "broken.py").write_text("def oops(:\n    pass\n", encoding="utf-8")

    snap = index_repository(tmp_path, repository_id=uuid4())
    node_keys = {n.node_key for n in snap.nodes}
    assert "pkg/core.py" in node_keys
    assert "pkg/core.py::helper" in node_keys
    assert "pkg/core.py::MAX_RETRIES" in node_keys
    assert "pkg/sub.py::run" in node_keys

    edges_by_src = {}
    for e in snap.edges:
        edges_by_src.setdefault(e.src_key, []).append(e)

    sub_edges = edges_by_src["pkg/sub.py"]
    assert any(e.dst_key == "pkg/core.py" and e.resolution == "static" for e in sub_edges)
    assert any(e.dst_key == "pkg/__init__.py" and e.resolution == "static" for e in sub_edges)
    assert any(e.dst_key == "external:requests" and e.resolution == "external" for e in sub_edges)
    assert any(e.resolution == "unresolved" for e in sub_edges)

    # Syntax error recorded in skipped_files without aborting snapshot.
    assert any(s.path == "broken.py" and "syntax_error" in s.reason for s in snap.skipped_files)


def test_ts_js_parser_aliases_index_reexports_dynamic_and_external(tmp_path: Path) -> None:
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": ".", "paths": {"@auth/*": ["src/auth/*"]}}}\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "auth").mkdir(parents=True)
    (tmp_path / "src" / "auth" / "index.ts").write_text(
        'export { verify } from "./verify";\n', encoding="utf-8"
    )
    (tmp_path / "src" / "auth" / "verify.ts").write_text(
        "export const DEFAULT_TTL = 60;\nexport function verify(tok: string) { return tok; }\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "app.ts").write_text(
        'import axios from "axios";\n'
        'import { verify } from "@auth/verify";\n'
        'import * as authPkg from "./auth";\n'
        "const dyn = require(someVar);\n"
        'const lazy = import("./lazy");\n'
        "export const handler = () => verify('x');\n",
        encoding="utf-8",
    )

    snap = index_repository(tmp_path, repository_id=uuid4())
    node_keys = {n.node_key for n in snap.nodes}
    assert "src/auth/verify.ts::verify" in node_keys
    assert "src/auth/verify.ts::DEFAULT_TTL" in node_keys
    assert "src/app.ts::handler" in node_keys

    # Re-export edge from index.ts -> verify.ts
    assert any(
        e.src_key == "src/auth/index.ts"
        and e.dst_key == "src/auth/verify.ts"
        and e.relation == "reexports"
        and e.resolution == "static"
        for e in snap.edges
    )
    app_edges = [e for e in snap.edges if e.src_key == "src/app.ts"]
    assert any(e.dst_key == "src/auth/verify.ts" and e.resolution == "static" for e in app_edges)
    assert any(e.dst_key == "src/auth/index.ts" and e.resolution == "static" for e in app_edges)
    assert any(e.dst_key == "external:axios" and e.resolution == "external" for e in app_edges)
    assert sum(1 for e in app_edges if e.resolution == "unresolved") == 2


# ── Group 2: Symbol-to-diff mapping & whitespace-only diff ───────────────────


def test_diff_maps_hunk_to_symbol_and_ignores_whitespace_only(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@odin.local")
    _git(tmp_path, "config", "user.name", "Test")

    (tmp_path / "calc.py").write_text(
        "def alpha():\n    return 1\n\ndef beta():\n    return 2\n", encoding="utf-8"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")
    sha1 = _git(tmp_path, "rev-parse", "HEAD")

    # Whitespace-only edit -> zero changed nodes!
    (tmp_path / "calc.py").write_text(
        "def alpha():\n    return   1\n\ndef beta():\n    return 2\n", encoding="utf-8"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "style: whitespace only")
    sha2 = _git(tmp_path, "rev-parse", "HEAD")

    ws_snap = index_diff(tmp_path, repository_id=uuid4(), base_sha=sha1, head_sha=sha2)
    assert ws_snap.changed_nodes == []

    # Real change inside `beta` + Jira key KAN-9 -> marks `calc.py::beta` only!
    (tmp_path / "calc.py").write_text(
        "def alpha():\n    return   1\n\ndef beta():\n    return 42\n", encoding="utf-8"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "KAN-9: update beta return value")
    sha3 = _git(tmp_path, "rev-parse", "HEAD")

    real_snap = index_diff(tmp_path, repository_id=uuid4(), base_sha=sha2, head_sha=sha3)
    assert real_snap.changed_nodes == ["calc.py::beta"]
    assert real_snap.jira_keys == ["KAN-9"]


# ── Group 3: Blast radius correctness (reverse, depth, cycles, diamonds, gaps)


def test_blast_radius_reverse_cycles_diamonds_sibling_prefix_and_gaps() -> None:
    # Sibling-prefix check: `services/auth/**` NEVER matches `services/authz/x.py`.
    assert match_component_glob("services/auth/claims.py", "services/auth/**") is True
    assert match_component_glob("services/authz/claims.py", "services/auth/**") is False

    arch = ArchitectureDeclarationModel(
        components=[
            ArchitectureComponentModel(name="auth", paths=["services/auth/**"], owner="auth-team"),
            ArchitectureComponentModel(
                name="authz", paths=["services/authz/**"], owner="authz-team"
            ),
            ArchitectureComponentModel(name="gw", paths=["services/gw/**"], owner="edge-team"),
        ],
        allowed_deps={"gw": ["auth"]},
        rules=[],
    )
    # Graph:
    #   b -> a (static), c -> a (static), d -> b & d -> c (diamond),
    #   a -> d (cycle!), e -> d (depth 3), f -> e (depth 4, static),
    #   g -> a (unresolved -> inferred!)
    nodes = [
        GraphNodeModel(node_key=k, kind="file", path=k, language="python", component=comp)
        for k, comp in (
            ("services/auth/a.py", "auth"),
            ("services/gw/b.py", "gw"),
            ("services/gw/c.py", "gw"),
            ("services/gw/d.py", "gw"),
            ("services/gw/e.py", "gw"),
            ("services/gw/f.py", "gw"),
            ("services/authz/g.py", "authz"),
        )
    ]
    edges = [
        GraphEdgeModel(
            src_key="services/gw/b.py",
            dst_key="services/auth/a.py",
            relation="imports",
            resolution="static",
            file="services/gw/b.py",
            line_start=1,
            line_end=1,
        ),
        GraphEdgeModel(
            src_key="services/gw/c.py",
            dst_key="services/auth/a.py",
            relation="imports",
            resolution="static",
            file="services/gw/c.py",
            line_start=1,
            line_end=1,
        ),
        GraphEdgeModel(
            src_key="services/gw/d.py",
            dst_key="services/gw/b.py",
            relation="imports",
            resolution="static",
            file="services/gw/d.py",
            line_start=1,
            line_end=1,
        ),
        GraphEdgeModel(
            src_key="services/gw/d.py",
            dst_key="services/gw/c.py",
            relation="imports",
            resolution="static",
            file="services/gw/d.py",
            line_start=2,
            line_end=2,
        ),
        # Cycle edge back from a -> d (must terminate cleanly!).
        GraphEdgeModel(
            src_key="services/auth/a.py",
            dst_key="services/gw/d.py",
            relation="imports",
            resolution="static",
            file="services/auth/a.py",
            line_start=5,
            line_end=5,
        ),
        GraphEdgeModel(
            src_key="services/gw/e.py",
            dst_key="services/gw/d.py",
            relation="imports",
            resolution="static",
            file="services/gw/e.py",
            line_start=1,
            line_end=1,
        ),
        GraphEdgeModel(
            src_key="services/gw/f.py",
            dst_key="services/gw/e.py",
            relation="imports",
            resolution="static",
            file="services/gw/f.py",
            line_start=1,
            line_end=1,
        ),
        # Unresolved edge -> inferred & appears in analysis_gaps.
        GraphEdgeModel(
            src_key="services/authz/g.py",
            dst_key="services/auth/a.py",
            relation="imports",
            resolution="unresolved",
            file="services/authz/g.py",
            line_start=10,
            line_end=10,
        ),
    ]
    snap = SnapshotIngestPayload(
        repository_id=uuid4(),
        commit_sha="a" * 40,
        indexer_version="0.1.0",
        nodes=nodes,
        edges=edges,
        changed_nodes=["services/auth/a.py"],
        architecture=arch,
    )

    blast = compute_blast_radius(snap, max_depth=3)
    by_key = {i["node_key"]: i for i in blast["impacts"]}
    assert by_key["services/gw/b.py"]["category"] == "direct"
    assert by_key["services/gw/b.py"]["depth"] == 1
    assert by_key["services/gw/d.py"]["category"] == "indirect"
    assert by_key["services/gw/d.py"]["depth"] == 2
    assert by_key["services/gw/e.py"]["depth"] == 3
    # Depth cap = 3 excludes f.py (depth 4)!
    assert "services/gw/f.py" not in by_key
    # Unresolved edge -> inferred + weakest_resolution = unresolved + in analysis_gaps!
    assert by_key["services/authz/g.py"]["category"] == "inferred"
    assert by_key["services/authz/g.py"]["weakest_resolution"] == "unresolved"
    assert len(blast["analysis_gaps"]["unresolved_edges"]) == 1


# ── Group 4: Hidden deps, declared_not_observed, baseline vs new violations ──


def test_hidden_deps_declared_not_observed_and_baseline_vs_new_attribution() -> None:
    repo_id = uuid4()
    arch = ArchitectureDeclarationModel(
        components=[
            ArchitectureComponentModel(name="gw", paths=["gw/**"]),
            ArchitectureComponentModel(name="auth", paths=["auth/**"]),
            ArchitectureComponentModel(name="contracts", paths=["contracts/**"]),
        ],
        allowed_deps={"gw": ["contracts"]},
        rules=[
            ArchitectureRuleModel(
                id="no-gw-auth",
                kind="forbidden_import",
                severity="high",
                from_component="gw",
                to_component="auth",
            )
        ],
    )
    nodes = [
        GraphNodeModel(node_key="gw/a.py", kind="file", path="gw/a.py", component="gw"),
        GraphNodeModel(node_key="gw/b.py", kind="file", path="gw/b.py", component="gw"),
        GraphNodeModel(node_key="auth/c.py", kind="file", path="auth/c.py", component="auth"),
    ]
    base_edge = GraphEdgeModel(
        src_key="gw/a.py",
        dst_key="auth/c.py",
        relation="imports",
        resolution="static",
        file="gw/a.py",
        line_start=1,
        line_end=1,
    )
    new_edge = GraphEdgeModel(
        src_key="gw/b.py",
        dst_key="auth/c.py",
        relation="imports",
        resolution="static",
        file="gw/b.py",
        line_start=3,
        line_end=3,
    )
    base = SnapshotIngestPayload(
        repository_id=repo_id,
        commit_sha="1" * 40,
        indexer_version="0.1.0",
        nodes=nodes,
        edges=[base_edge],
        architecture=arch,
    )
    head = SnapshotIngestPayload(
        repository_id=repo_id,
        commit_sha="2" * 40,
        parent_sha="1" * 40,
        indexer_version="0.1.0",
        nodes=nodes,
        edges=[base_edge, new_edge],
        architecture=arch,
    )

    hidden = detect_hidden_dependencies(head)
    assert len(hidden["discovered_not_declared"]) == 2
    # gw -> contracts was declared but never observed: reported separately, NOT a violation!
    assert hidden["declared_not_observed"] == [
        {"from_component": "gw", "to_component": "contracts"}
    ]

    rules = evaluate_architecture_rules(head, base)
    assert len(rules["baseline_violations"]) == 1
    assert rules["baseline_violations"][0]["edge"]["src_key"] == "gw/a.py"
    assert len(rules["new_violations"]) == 1
    assert rules["new_violations"][0]["edge"]["src_key"] == "gw/b.py"
    assert rules["new_violations"][0]["introduced_by_commit"] == "2" * 40

    gdiff = diff_snapshots(base, head)
    assert len(gdiff["edges_added"]) == 1
    assert gdiff["edges_added"][0]["src_key"] == "gw/b.py"


def test_indexer_hard_limits_set_truncated_flag(tmp_path: Path) -> None:
    for idx in range(5):
        (tmp_path / f"f{idx}.py").write_text(
            f"def fn_{idx}():\n    return {idx}\n", encoding="utf-8"
        )
    snap = index_repository(
        tmp_path,
        repository_id=uuid4(),
        limits=IndexerLimits(max_files=2),
    )
    assert snap.truncated is True
    assert any(s.reason == "max_files_limit_exceeded" for s in snap.skipped_files)
