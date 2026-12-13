"""Local Tree-sitter static indexer for Python and TypeScript/JavaScript repositories.

Extracts ONLY structural metadata (identifiers, normalized paths, line numbers, edge
resolutions, and declared architecture) — NEVER source code, file contents, or comments.
"""

import json
import os
import posixpath
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

import tree_sitter_javascript as ts_js
import tree_sitter_python as ts_py
import tree_sitter_typescript as ts_ts
import yaml
from tree_sitter import Language, Node, Parser

from odin_dependency_analysis.analyzer import assign_component
from odin_dependency_analysis.models import (
    ArchitectureDeclarationModel,
    GraphEdgeModel,
    GraphNodeModel,
    LanguageKind,
    SkippedFileModel,
    SnapshotIngestPayload,
)

INDEXER_VERSION = "0.1.0"

_PY_LANG = Language(ts_py.language())
_JS_LANG = Language(ts_js.language())
_TS_LANG = Language(ts_ts.language_typescript())
_TSX_LANG = Language(ts_ts.language_tsx())

_EXT_TO_LANG: dict[str, tuple[LanguageKind, Language]] = {
    ".py": ("python", _PY_LANG),
    ".ts": ("typescript", _TS_LANG),
    ".tsx": ("typescript", _TSX_LANG),
    ".js": ("javascript", _JS_LANG),
    ".jsx": ("javascript", _JS_LANG),
    ".mjs": ("javascript", _JS_LANG),
    ".cjs": ("javascript", _JS_LANG),
}

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
    }
)

_JIRA_KEY_RE = re.compile(r"\b([A-Z][A-Z0-9]{1,15}-[0-9]{1,8})\b")
_REQUIREMENT_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[0-9]{1,8}#AC[1-9][0-9]*$")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _extract_strict_req_ids(args_node: Node | None, src: bytes) -> list[str]:
    """Extract requirement IDs ONLY from direct string-literal AST arguments matching strict regex.

    Never reads comments, identifiers, or non-matching strings.
    """
    if args_node is None:
        return []
    found: list[str] = []
    for child in args_node.children:
        if child.type != "string":
            continue
        raw = _node_text(child, src)
        # Strip single/double quotes (never triple-quoted or prefixed strings).
        if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
            candidate = raw[1:-1]
            if _REQUIREMENT_ID_RE.match(candidate) and candidate not in found:
                found.append(candidate)
    return found


@dataclass(frozen=True)
class IndexerLimits:
    max_files: int = 2000
    max_nodes: int = 20000
    max_edges: int = 50000
    max_file_bytes: int = 512 * 1024


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _load_architecture(repo_root: Path) -> ArchitectureDeclarationModel | None:
    arch_file = repo_root / "odin-architecture.yml"
    if not arch_file.is_file():
        return None
    raw = yaml.safe_load(arch_file.read_text(encoding="utf-8")) or {}
    return ArchitectureDeclarationModel.model_validate(raw)


def _load_tsconfig_paths(repo_root: Path) -> tuple[str, dict[str, list[str]]]:
    tsconfig = repo_root / "tsconfig.json"
    if not tsconfig.is_file():
        return "", {}
    try:
        # Strip simple // comments before JSON parse.
        raw = re.sub(r"(?m)^\s*//.*$", "", tsconfig.read_text(encoding="utf-8"))
        data = json.loads(raw)
    except (OSError, ValueError):
        return "", {}
    opts = data.get("compilerOptions") if isinstance(data.get("compilerOptions"), dict) else {}
    base_url = str(opts.get("baseUrl") or "").strip("./")
    paths = opts.get("paths") if isinstance(opts.get("paths"), dict) else {}
    clean_paths: dict[str, list[str]] = {}
    for k, v in paths.items():
        if isinstance(k, str) and isinstance(v, list):
            clean_paths[k] = [str(item) for item in v if isinstance(item, str)]
    return base_url, clean_paths


def _resolve_python_import(
    importer_path: str,
    module_name: str,
    *,
    relative_dots: int,
    all_files: set[str],
) -> tuple[str, str]:
    """Return (target_key, resolution) for a Python import."""
    importer_dir = posixpath.dirname(importer_path)
    candidates: list[str] = []

    if relative_dots > 0:
        base_dir = importer_dir
        for _ in range(relative_dots - 1):
            base_dir = posixpath.dirname(base_dir)
        rel_parts = module_name.replace(".", "/") if module_name else ""
        joined = posixpath.normpath(posixpath.join(base_dir, rel_parts)) if rel_parts else base_dir
        if joined.startswith(".."):
            return f"unresolved:{'.' * relative_dots}{module_name}", "unresolved"
        candidates.extend([f"{joined}.py", f"{joined}/__init__.py"])
    else:
        mod_path = module_name.replace(".", "/")
        candidates.extend([f"{mod_path}.py", f"{mod_path}/__init__.py"])
        # Also support `src/<mod>` and `<pkg>/src/<mod>` and `services/<mod>` layouts.
        for f in all_files:
            if f.endswith(f"/{mod_path}.py") or f.endswith(f"/{mod_path}/__init__.py"):
                candidates.append(f)

    for cand in candidates:
        norm = cand.lstrip("./")
        if norm in all_files:
            return norm, "static"

    if relative_dots > 0:
        return f"unresolved:{'.' * relative_dots}{module_name}", "unresolved"
    top_pkg = module_name.split(".")[0]
    return f"external:{top_pkg}", "external"


def _resolve_ts_import(
    importer_path: str,
    specifier: str,
    *,
    all_files: set[str],
    ts_base_url: str,
    ts_paths: dict[str, list[str]],
) -> tuple[str, str]:
    """Return (target_key, resolution) for a TS/JS import or re-export."""
    exts = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

    def _probe(base: str) -> str | None:
        norm = posixpath.normpath(base).lstrip("./")
        if norm.startswith(".."):
            return None
        if norm in all_files:
            return norm
        for ext in exts:
            if f"{norm}{ext}" in all_files:
                return f"{norm}{ext}"
        for ext in exts:
            if f"{norm}/index{ext}" in all_files:
                return f"{norm}/index{ext}"
        return None

    # 1. Relative import (`./...`, `../...`).
    if specifier.startswith("."):
        importer_dir = posixpath.dirname(importer_path)
        hit = _probe(posixpath.join(importer_dir, specifier))
        if hit:
            return hit, "static"
        return f"unresolved:{specifier}", "unresolved"

    # 2. tsconfig.json path aliases (e.g. `@auth/*` -> `services/auth/*`).
    for alias, targets in ts_paths.items():
        if alias.endswith("/*"):
            prefix = alias[:-2]
            if specifier.startswith(prefix + "/"):
                rest = specifier[len(prefix) + 1 :]
                for t in targets:
                    t_prefix = t[:-2] if t.endswith("/*") else t
                    base = (
                        posixpath.join(ts_base_url, t_prefix, rest)
                        if ts_base_url
                        else posixpath.join(t_prefix, rest)
                    )
                    hit = _probe(base)
                    if hit:
                        return hit, "static"
                return f"unresolved:{specifier}", "unresolved"
        elif specifier == alias:
            for t in targets:
                base = posixpath.join(ts_base_url, t) if ts_base_url else t
                hit = _probe(base)
                if hit:
                    return hit, "static"
            return f"unresolved:{specifier}", "unresolved"

    # 3. Unknown alias-like prefix (`@/...`, `~/...`).
    if specifier.startswith("@/") or specifier.startswith("~/"):
        return f"unresolved:{specifier}", "unresolved"

    # 4. Bare specifier -> external third-party package.
    pkg = specifier.split("/")[0]
    if pkg.startswith("@") and "/" in specifier:
        pkg = "/".join(specifier.split("/")[:2])
    return f"external:{pkg}", "external"


def _parse_python_file(
    rel_path: str,
    src: bytes,
    *,
    component: str | None,
    all_files: set[str],
) -> tuple[list[GraphNodeModel], list[GraphEdgeModel], bool]:
    parser = Parser(_PY_LANG)
    tree = parser.parse(src)
    root = tree.root_node
    has_error = bool(root.has_error)

    nodes: list[GraphNodeModel] = [
        GraphNodeModel(
            node_key=rel_path,
            kind="file",
            path=rel_path,
            language="python",
            component=component,
            line_start=1,
            line_end=max(1, root.end_point[0] + 1),
        )
    ]
    edges: list[GraphEdgeModel] = []
    imported_symbols: dict[str, tuple[str, str]] = {}  # local_name -> (target_file, resolution)

    def _add_symbol(sym_name: str, kind: str, node: Node) -> None:
        key = f"{rel_path}::{sym_name}"
        nodes.append(
            GraphNodeModel(
                node_key=key,
                kind=kind,  # type: ignore[arg-type]
                path=rel_path,
                symbol=sym_name,
                language="python",
                component=component,
                line_start=node.start_point[0] + 1,
                line_end=node.end_point[0] + 1,
            )
        )

    for child in root.children:
        target = child
        decorators: list[Node] = []
        if child.type == "decorated_definition":
            for sub in child.children:
                if sub.type == "decorator":
                    decorators.append(sub)
                elif sub.type in ("function_definition", "class_definition"):
                    target = sub
        sym_key: str | None = None
        if target.type == "function_definition":
            name_node = target.child_by_field_name("name")
            if name_node:
                sym_name = _node_text(name_node, src)
                _add_symbol(sym_name, "function", child)
                sym_key = f"{rel_path}::{sym_name}"
        elif target.type == "class_definition":
            name_node = target.child_by_field_name("name")
            if name_node:
                sym_name = _node_text(name_node, src)
                _add_symbol(sym_name, "class", child)
                sym_key = f"{rel_path}::{sym_name}"
        elif target.type == "expression_statement" and target.children:
            expr = target.children[0]
            if expr.type == "assignment":
                left = expr.child_by_field_name("left")
                if left and left.type == "identifier":
                    name = _node_text(left, src)
                    if name.isupper() and len(name) >= 2:
                        _add_symbol(name, "constant", target)

        if decorators and sym_key:
            for dec in decorators:
                for sub in dec.children:
                    if sub.type == "call":
                        fn_n = sub.child_by_field_name("function")
                        args_n = sub.child_by_field_name("arguments")
                        if fn_n is not None and _node_text(fn_n, src) in (
                            "pytest.mark.covers",
                            "mark.covers",
                            "covers",
                        ):
                            for req_id in _extract_strict_req_ids(args_n, src):
                                edges.append(
                                    GraphEdgeModel(
                                        src_key=sym_key,
                                        dst_key=req_id,
                                        relation="covers",
                                        resolution="static",
                                        file=rel_path,
                                        line_start=dec.start_point[0] + 1,
                                        line_end=dec.end_point[0] + 1,
                                    )
                                )

    # Walk tree for imports and dynamic imports.
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "import_statement":
            line_s, line_e = n.start_point[0] + 1, n.end_point[0] + 1
            for sub in n.children:
                if sub.type == "dotted_name":
                    mod = _node_text(sub, src)
                    dst, res = _resolve_python_import(
                        rel_path, mod, relative_dots=0, all_files=all_files
                    )
                    edges.append(
                        GraphEdgeModel(
                            src_key=rel_path,
                            dst_key=dst,
                            relation="imports",
                            resolution=res,  # type: ignore[arg-type]
                            file=rel_path,
                            line_start=line_s,
                            line_end=line_e,
                        )
                    )
                    imported_symbols[mod.split(".")[0]] = (dst, res)
                elif sub.type == "aliased_import":
                    name_n = sub.child_by_field_name("name")
                    alias_n = sub.child_by_field_name("alias")
                    if name_n:
                        mod = _node_text(name_n, src)
                        local = _node_text(alias_n, src) if alias_n else mod.split(".")[0]
                        dst, res = _resolve_python_import(
                            rel_path, mod, relative_dots=0, all_files=all_files
                        )
                        edges.append(
                            GraphEdgeModel(
                                src_key=rel_path,
                                dst_key=dst,
                                relation="imports",
                                resolution=res,  # type: ignore[arg-type]
                                file=rel_path,
                                line_start=line_s,
                                line_end=line_e,
                            )
                        )
                        imported_symbols[local] = (dst, res)
        elif n.type == "import_from_statement":
            line_s, line_e = n.start_point[0] + 1, n.end_point[0] + 1
            mod_name = ""
            rel_dots = 0
            mod_field = n.child_by_field_name("module_name")
            if mod_field is not None:
                if mod_field.type == "relative_import":
                    for sub in mod_field.children:
                        if sub.type == "import_prefix":
                            rel_dots = len(_node_text(sub, src))
                        elif sub.type == "dotted_name":
                            mod_name = _node_text(sub, src)
                else:
                    mod_name = _node_text(mod_field, src)
            dst, res = _resolve_python_import(
                rel_path, mod_name, relative_dots=rel_dots, all_files=all_files
            )
            edges.append(
                GraphEdgeModel(
                    src_key=rel_path,
                    dst_key=dst,
                    relation="imports",
                    resolution=res,  # type: ignore[arg-type]
                    file=rel_path,
                    line_start=line_s,
                    line_end=line_e,
                )
            )
            # Also record imported local names for intra-repo call resolution.
            for sub in n.children:
                if sub is mod_field:
                    continue
                if sub.type == "dotted_name":
                    sym = _node_text(sub, src)
                    imported_symbols[sym] = (f"{dst}::{sym}" if res == "static" else dst, res)
                elif sub.type == "aliased_import":
                    name_n = sub.child_by_field_name("name")
                    alias_n = sub.child_by_field_name("alias")
                    if name_n:
                        sym = _node_text(name_n, src)
                        local = _node_text(alias_n, src) if alias_n else sym
                        imported_symbols[local] = (f"{dst}::{sym}" if res == "static" else dst, res)
        elif n.type == "call":
            fn_node = n.child_by_field_name("function")
            if fn_node is not None:
                fn_text = _node_text(fn_node, src)
                if fn_text in ("__import__", "importlib.import_module", "import_module"):
                    edges.append(
                        GraphEdgeModel(
                            src_key=rel_path,
                            dst_key=f"unresolved:dynamic:{fn_text}",
                            relation="imports",
                            resolution="unresolved",
                            file=rel_path,
                            line_start=n.start_point[0] + 1,
                            line_end=n.end_point[0] + 1,
                        )
                    )
                elif fn_text in imported_symbols and imported_symbols[fn_text][1] == "static":
                    target_sym, _ = imported_symbols[fn_text]
                    edges.append(
                        GraphEdgeModel(
                            src_key=rel_path,
                            dst_key=target_sym,
                            relation="calls",
                            resolution="static",
                            file=rel_path,
                            line_start=n.start_point[0] + 1,
                            line_end=n.end_point[0] + 1,
                        )
                    )
        stack.extend(reversed(n.children))

    return nodes, edges, has_error


def _parse_ts_js_file(
    rel_path: str,
    src: bytes,
    *,
    lang_kind: LanguageKind,
    lang: Language,
    component: str | None,
    all_files: set[str],
    ts_base_url: str,
    ts_paths: dict[str, list[str]],
) -> tuple[list[GraphNodeModel], list[GraphEdgeModel], bool]:
    parser = Parser(lang)
    tree = parser.parse(src)
    root = tree.root_node
    has_error = bool(root.has_error)

    nodes: list[GraphNodeModel] = [
        GraphNodeModel(
            node_key=rel_path,
            kind="file",
            path=rel_path,
            language=lang_kind,
            component=component,
            line_start=1,
            line_end=max(1, root.end_point[0] + 1),
        )
    ]
    edges: list[GraphEdgeModel] = []

    def _add_symbol(sym_name: str, kind: str, node: Node) -> None:
        nodes.append(
            GraphNodeModel(
                node_key=f"{rel_path}::{sym_name}",
                kind=kind,  # type: ignore[arg-type]
                path=rel_path,
                symbol=sym_name,
                language=lang_kind,
                component=component,
                line_start=node.start_point[0] + 1,
                line_end=node.end_point[0] + 1,
            )
        )

    def _extract_top_decl(stmt: Node, wrapper: Node) -> None:
        if stmt.type == "function_declaration":
            name_n = stmt.child_by_field_name("name")
            if name_n:
                _add_symbol(_node_text(name_n, src), "function", wrapper)
        elif stmt.type == "class_declaration":
            name_n = stmt.child_by_field_name("name")
            if name_n:
                _add_symbol(_node_text(name_n, src), "class", wrapper)
        elif stmt.type in ("lexical_declaration", "variable_declaration"):
            for sub in stmt.children:
                if sub.type == "variable_declarator":
                    name_n = sub.child_by_field_name("name")
                    val_n = sub.child_by_field_name("value")
                    if name_n and name_n.type == "identifier":
                        kind = (
                            "function"
                            if val_n and val_n.type in ("arrow_function", "function_expression")
                            else "constant"
                        )
                        _add_symbol(_node_text(name_n, src), kind, wrapper)

    for child in root.children:
        if child.type == "export_statement":
            decl = child.child_by_field_name("declaration")
            if decl is not None:
                _extract_top_decl(decl, child)
        else:
            _extract_top_decl(child, child)

    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in ("import_statement", "export_statement"):
            source_n = n.child_by_field_name("source")
            if source_n is not None:
                spec = _node_text(source_n, src).strip("'\"")
                dst, res = _resolve_ts_import(
                    rel_path,
                    spec,
                    all_files=all_files,
                    ts_base_url=ts_base_url,
                    ts_paths=ts_paths,
                )
                rel_kind = "reexports" if n.type == "export_statement" else "imports"
                edges.append(
                    GraphEdgeModel(
                        src_key=rel_path,
                        dst_key=dst,
                        relation=rel_kind,  # type: ignore[arg-type]
                        resolution=res,  # type: ignore[arg-type]
                        file=rel_path,
                        line_start=n.start_point[0] + 1,
                        line_end=n.end_point[0] + 1,
                    )
                )
        elif n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is not None and args_n is not None:
                fn_text = _node_text(fn_n, src)
                if fn_text == "covers":
                    for req_id in _extract_strict_req_ids(args_n, src):
                        edges.append(
                            GraphEdgeModel(
                                src_key=rel_path,
                                dst_key=req_id,
                                relation="covers",
                                resolution="static",
                                file=rel_path,
                                line_start=n.start_point[0] + 1,
                                line_end=n.end_point[0] + 1,
                            )
                        )
                elif fn_text in ("require", "import"):
                    arg_nodes = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                    if arg_nodes and arg_nodes[0].type == "string":
                        spec = _node_text(arg_nodes[0], src).strip("'\"")
                        if fn_text == "import":
                            # Dynamic import() stays unresolved per spec!
                            edges.append(
                                GraphEdgeModel(
                                    src_key=rel_path,
                                    dst_key=f"unresolved:dynamic:{spec}",
                                    relation="imports",
                                    resolution="unresolved",
                                    file=rel_path,
                                    line_start=n.start_point[0] + 1,
                                    line_end=n.end_point[0] + 1,
                                )
                            )
                        else:
                            dst, res = _resolve_ts_import(
                                rel_path,
                                spec,
                                all_files=all_files,
                                ts_base_url=ts_base_url,
                                ts_paths=ts_paths,
                            )
                            edges.append(
                                GraphEdgeModel(
                                    src_key=rel_path,
                                    dst_key=dst,
                                    relation="imports",
                                    resolution=res,  # type: ignore[arg-type]
                                    file=rel_path,
                                    line_start=n.start_point[0] + 1,
                                    line_end=n.end_point[0] + 1,
                                )
                            )
                    else:
                        edges.append(
                            GraphEdgeModel(
                                src_key=rel_path,
                                dst_key=f"unresolved:dynamic:{fn_text}",
                                relation="imports",
                                resolution="unresolved",
                                file=rel_path,
                                line_start=n.start_point[0] + 1,
                                line_end=n.end_point[0] + 1,
                            )
                        )
        stack.extend(reversed(n.children))

    return nodes, edges, has_error


def _git(repo_path: Path, *args: str) -> str:
    return subprocess.check_output(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=str(repo_path),
        text=True,
        stderr=subprocess.STDOUT,
    )


def _git_bytes(repo_path: Path, *args: str) -> bytes:
    return subprocess.check_output(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=str(repo_path),
    )


def _list_repo_files(repo_path: Path, commit_sha: str | None) -> list[str]:
    if commit_sha:
        out = _git(repo_path, "ls-tree", "-r", "--name-only", commit_sha)
        files = [line.strip() for line in out.splitlines() if line.strip()]
    else:
        files = []
        for root, dirs, filenames in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            for fn in filenames:
                rel = Path(root, fn).relative_to(repo_path).as_posix()
                files.append(rel)
    return sorted(f for f in files if not any(part in _SKIP_DIRS for part in f.split("/")))


def _read_repo_file(repo_path: Path, rel_path: str, commit_sha: str | None) -> bytes:
    if commit_sha:
        return _git_bytes(repo_path, "show", f"{commit_sha}:{rel_path}")
    return (repo_path / rel_path).read_bytes()


def index_repository(
    repo_path: Path,
    *,
    repository_id: UUID,
    commit_sha: str | None = None,
    parent_sha: str | None = None,
    limits: IndexerLimits = IndexerLimits(),
    changed_nodes: list[str] | None = None,
    jira_keys: list[str] | None = None,
) -> SnapshotIngestPayload:
    """Index a git repository at `commit_sha` (or working tree) into a structural JSON snapshot."""
    resolved_sha = commit_sha
    resolved_parent = parent_sha
    if (repo_path / ".git").exists():
        resolved_sha = _git(repo_path, "rev-parse", commit_sha or "HEAD").strip()
        if resolved_parent is None:
            try:
                resolved_parent = _git(repo_path, "rev-parse", f"{resolved_sha}^").strip()
            except subprocess.CalledProcessError:
                resolved_parent = None
    elif not resolved_sha:
        resolved_sha = "0000000"

    all_paths = _list_repo_files(repo_path, resolved_sha if (repo_path / ".git").exists() else None)
    all_files_set = set(all_paths)

    # Load optional odin-architecture.yml and tsconfig.json from the target commit if git repo.
    arch: ArchitectureDeclarationModel | None = None
    if "odin-architecture.yml" in all_files_set:
        raw_arch = _read_repo_file(
            repo_path,
            "odin-architecture.yml",
            resolved_sha if (repo_path / ".git").exists() else None,
        )
        arch = ArchitectureDeclarationModel.model_validate(yaml.safe_load(raw_arch) or {})
    else:
        arch = _load_architecture(repo_path)

    ts_base_url, ts_paths = "", {}
    if "tsconfig.json" in all_files_set:
        try:
            raw_ts = _read_repo_file(
                repo_path,
                "tsconfig.json",
                resolved_sha if (repo_path / ".git").exists() else None,
            ).decode("utf-8", errors="replace")
            raw_ts = re.sub(r"(?m)^\s*//.*$", "", raw_ts)
            data = json.loads(raw_ts)
            opts = data.get("compilerOptions") or {}
            ts_base_url = str(opts.get("baseUrl") or "").strip("./")
            ts_paths = {
                str(k): [str(x) for x in v]
                for k, v in (opts.get("paths") or {}).items()
                if isinstance(v, list)
            }
        except (ValueError, subprocess.CalledProcessError):
            pass
    else:
        ts_base_url, ts_paths = _load_tsconfig_paths(repo_path)

    nodes: list[GraphNodeModel] = []
    edges: list[GraphEdgeModel] = []
    skipped: list[SkippedFileModel] = []
    truncated = False
    parsed_count = 0

    for rel_path in all_paths:
        ext = posixpath.splitext(rel_path)[1].lower()
        if ext not in _EXT_TO_LANG:
            if ext in (".go", ".java", ".rs", ".rb", ".cs", ".cpp", ".c", ".php", ".kt", ".swift"):
                skipped.append(
                    SkippedFileModel(path=rel_path, reason=f"unsupported_language:{ext}")
                )
            continue

        if parsed_count >= limits.max_files:
            truncated = True
            skipped.append(SkippedFileModel(path=rel_path, reason="max_files_limit_exceeded"))
            continue

        try:
            raw_bytes = _read_repo_file(
                repo_path, rel_path, resolved_sha if (repo_path / ".git").exists() else None
            )
        except (OSError, subprocess.CalledProcessError):
            skipped.append(SkippedFileModel(path=rel_path, reason="unreadable_file"))
            continue

        if len(raw_bytes) > limits.max_file_bytes:
            truncated = True
            skipped.append(SkippedFileModel(path=rel_path, reason="max_file_bytes_exceeded"))
            continue

        lang_kind, lang = _EXT_TO_LANG[ext]
        comp = assign_component(rel_path, arch)

        if lang_kind == "python":
            f_nodes, f_edges, has_err = _parse_python_file(
                rel_path, raw_bytes, component=comp, all_files=all_files_set
            )
        else:
            f_nodes, f_edges, has_err = _parse_ts_js_file(
                rel_path,
                raw_bytes,
                lang_kind=lang_kind,
                lang=lang,
                component=comp,
                all_files=all_files_set,
                ts_base_url=ts_base_url,
                ts_paths=ts_paths,
            )

        parsed_count += 1
        if has_err:
            skipped.append(SkippedFileModel(path=rel_path, reason="syntax_error_partial_parse"))

        if len(nodes) + len(f_nodes) > limits.max_nodes:
            truncated = True
            skipped.append(SkippedFileModel(path=rel_path, reason="max_nodes_limit_exceeded"))
            continue
        nodes.extend(f_nodes)

        if len(edges) + len(f_edges) > limits.max_edges:
            truncated = True
            remaining = max(0, limits.max_edges - len(edges))
            edges.extend(f_edges[:remaining])
            skipped.append(SkippedFileModel(path=rel_path, reason="max_edges_limit_exceeded"))
            continue
        edges.extend(f_edges)

    # Deduplicate edges deterministically.
    seen_edges: set[tuple[str, str, str, str, str, int, int]] = set()
    unique_edges: list[GraphEdgeModel] = []
    for e in edges:
        k = (e.src_key, e.dst_key, e.relation, e.resolution, e.file, e.line_start, e.line_end)
        if k not in seen_edges:
            seen_edges.add(k)
            unique_edges.append(e)

    # Extract Jira keys from the target commit message if none explicitly passed.
    found_keys = list(jira_keys or [])
    if not found_keys and (repo_path / ".git").exists():
        msg = _git(repo_path, "log", "-1", "--format=%s%n%b", resolved_sha)
        for m in _JIRA_KEY_RE.findall(msg):
            if m not in found_keys:
                found_keys.append(m)

    return SnapshotIngestPayload(
        repository_id=repository_id,
        commit_sha=resolved_sha,
        parent_sha=resolved_parent,
        indexer_version=INDEXER_VERSION,
        nodes=nodes,
        edges=unique_edges,
        changed_nodes=list(changed_nodes or []),
        jira_keys=found_keys,
        architecture=arch,
        truncated=truncated,
        skipped_files=skipped[:500],
    )


def map_diff_hunks_to_changed_nodes(
    repo_path: Path,
    *,
    base_sha: str,
    head_sha: str,
    head_nodes: list[GraphNodeModel],
) -> tuple[list[str], list[str]]:
    """Map non-whitespace git diff hunks (`-w -U0`) to overlapping AST symbol ranges.

    Returns (changed_nodes, jira_keys_from_commits).
    Whitespace-only changes produce zero changed nodes.
    """
    diff_out = _git(repo_path, "diff", "-w", "-U0", f"{base_sha}..{head_sha}")
    changed_ranges: dict[str, list[tuple[int, int]]] = {}
    current_file: str | None = None

    for line in diff_out.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            changed_ranges.setdefault(current_file, [])
        elif line.startswith("@@") and current_file:
            m = _HUNK_RE.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                end = start + max(0, count - 1)
                changed_ranges[current_file].append((start, end))

    nodes_by_file: dict[str, list[GraphNodeModel]] = {}
    for n in head_nodes:
        nodes_by_file.setdefault(n.path, []).append(n)

    changed_nodes: list[str] = []
    for rel_path, ranges in sorted(changed_ranges.items()):
        if not ranges:
            continue
        file_nodes = nodes_by_file.get(rel_path, [])
        sym_hits: list[str] = []
        for n in file_nodes:
            if n.kind == "file":
                continue
            if n.line_start is None or n.line_end is None:
                continue
            for r_start, r_end in ranges:
                if n.line_start <= r_end and n.line_end >= r_start:
                    sym_hits.append(n.node_key)
                    break
        if sym_hits:
            for k in sym_hits:
                if k not in changed_nodes:
                    changed_nodes.append(k)
        elif any(n.kind == "file" for n in file_nodes):
            # Non-whitespace change outside any top-level symbol (e.g. module-level import/code).
            if rel_path not in changed_nodes:
                changed_nodes.append(rel_path)

    log_text = _git(repo_path, "log", "--format=%s%n%b", f"{base_sha}..{head_sha}")
    jira_keys: list[str] = []
    for k in _JIRA_KEY_RE.findall(log_text):
        if k not in jira_keys:
            jira_keys.append(k)

    return changed_nodes, jira_keys


def index_diff(
    repo_path: Path,
    *,
    repository_id: UUID,
    base_sha: str,
    head_sha: str,
    limits: IndexerLimits = IndexerLimits(),
) -> SnapshotIngestPayload:
    """Build a head snapshot enriched with diff-mapped changed_nodes and commit Jira keys."""
    resolved_base = _git(repo_path, "rev-parse", base_sha).strip()
    resolved_head = _git(repo_path, "rev-parse", head_sha).strip()
    snap = index_repository(
        repo_path,
        repository_id=repository_id,
        commit_sha=resolved_head,
        parent_sha=resolved_base,
        limits=limits,
    )
    changed_nodes, jira_keys = map_diff_hunks_to_changed_nodes(
        repo_path,
        base_sha=resolved_base,
        head_sha=resolved_head,
        head_nodes=snap.nodes,
    )
    return snap.model_copy(update={"changed_nodes": changed_nodes, "jira_keys": jira_keys})
