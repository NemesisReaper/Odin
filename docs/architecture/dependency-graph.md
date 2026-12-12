# Dependency Graph & Blast Radius Architecture — ContextGuard (`odin`)

## 1. Design Principle: Structural Metadata Only (Zero Source Code)
The local indexer (`tools/odin-index/odin_index.py`) runs on the developer machine or in CI and uploads **only structural graph metadata**:
- Normalized file paths, top-level symbol identifiers (functions, classes, exported constants), line ranges, dependency edges, resolution status, and the declared `odin-architecture.yml` rules.
- **Zero source code, zero file contents, zero comments** ever leave the developer machine or CI runner. The ingest schema (`SnapshotIngestPayload`, `extra="forbid"`) rejects unknown fields and code-like strings, and no database table stores a code or content column.

## 2. Edge Model & Resolution States
Every edge records `{src_key, dst_key, relation, resolution, file, line_start, line_end}`:
- **Relations**: `imports`, `reexports`, `calls`, `references`, `contains`.
- **Resolution states** (never fabricated):
  - `static`: resolved cleanly to a file or symbol inside the repository (relative imports, package imports, `__init__.py`, index files, `tsconfig.json` path aliases).
  - `external`: third-party package specifier (recorded by package name only).
  - `unresolved`: dynamic imports (`importlib.import_module`, `__import__`, `require(variable)`, `import(expr)`), unknown aliases, or broken relative imports. **`unresolved` is never upgraded to `static`.**

## 3. Blast Radius Algorithm (`intelligence/dependency-analysis`)
1. **Seeds**: Changed symbols (mapped from non-whitespace git diff hunks `-w -U0` to overlapping AST symbol ranges) plus their containing file nodes.
2. **Reverse traversal**: BFS over **reverse** dependency edges (`who depends on me`) up to `max_depth` (default 4) with per-path cycle safety.
3. **Weakest-resolution classification**:
   - `direct`: depth == 1 and every edge on the path is `static`.
   - `indirect`: depth > 1 and every edge on the path is `static`.
   - `inferred`: any edge on the path is non-`static`.
4. **Analysis gaps**: Always reports `unresolved` edges touching changed/impacted nodes, files skipped by indexer limits or syntax errors, unsupported languages, and `truncated` flag.

## 4. Hidden Dependencies & Architecture Rules
- **Hidden dependencies (`discovered_not_declared`)**: Static cross-component edges not present in `odin-architecture.yml` `allowed_deps`, with exact `file:line_start`.
- **Declared but not observed (`declared_not_observed`)**: Reported separately — never called a violation.
- **Rules (`forbidden_import`, `layer_order`, `no_component_cycles`)**: Evaluated on the head snapshot and diffed against the base snapshot by deterministic fingerprint. Violations already in base are tagged `baseline`; **new** violations are attributed to `head.commit_sha`, persisted idempotently as `finding` rows (with `code_derived_fact` Evidence), and immediately trigger decision re-evaluation (flipping `no_open_findings` decisions to `invalid` with the exact explanation).

## 5. Honest Limits
- **Static analysis only**: No runtime tracing, reflection, monkey-patching, or dynamic DI container resolution.
- **Two language ecosystems**: Python and TypeScript/JavaScript only (other languages are explicitly listed under `analysis_gaps.unsupported_languages`).
- **Graph freshness**: Freshness equals the timestamp of the most recent `odin-index` run; ContextGuard does not poll git remotes directly in this milestone.
