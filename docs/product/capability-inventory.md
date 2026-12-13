# ContextGuard (`odin`) — Honest Capability Inventory

> Generated from `docs/product/capability-inventory.json` and verified by `scripts/check_inventory.py`.

## Summary Counts

| Status | Count |
| :--- | ---: |
| `working` (verified by tests/demos) | 29 |
| `partial` (implemented with documented limits) | 2 |
| `roadmap` (not yet implemented) | 8 |
| **Total tracked capabilities** | **39** |

### Merged Duplicates
- Capabilities 23 & 48 (decision re-evaluation & drift explanation) merged into C23.
- Agent registry & policy engine duplicates merged into C16 and C17.

### Modules
- M1: Foundation & Tenancy
- M2: Connectors, Events & Sync
- M3: Requirements, Ambiguity & Traceability
- M4: Agent Governance & Coordination
- M5: Dependency Graph & Blast Radius
- M6: Semantic Change & Verification
- M7: Organizational Memory
- M8: Risk & Calibration
- M9: Decision Drift & Release Readiness
- M10: Productionization & Operations

### Honest Limits
- Static dependency analysis covers Python and TypeScript/JavaScript only (no runtime tracing).
- Ambiguity detection uses deterministic English-only lexicon and heuristic rules (no LLM).
- All intelligence engines are deterministic and non-LLM.
- Backend runs externally via Forge Remote (not Runs on Atlassian).
- Graph freshness equals the timestamp of the last local/CI odin-index snapshot upload.
- Ingest-token uploads represent the uploader's claims and are scoped to one registered repository.

## Capability Matrix

| ID | Module | Capability | Status | What Actually Exists | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| C01 | M1: Foundation & Tenancy | Site-level multi-tenancy (cloud_id + environment) | `working` | Site tenant provisioning via SECURITY DEFINER function with per-product tenant_installation rows. | `tests/security/test_site_tenancy.py::test_jira_and_confluence_installations_resolve_to_one_site_tenant`; `make migrate`; `docs/architecture/data-model.md` |
| C02 | M1: Foundation & Tenancy | Forced PostgreSQL Row-Level Security (RLS) | `working` | ENABLE + FORCE RLS on every tenant table; runtime role odin_app has NOBYPASSRLS. | `tests/security/test_tenant_isolation.py::test_cross_tenant_isolation_every_table`; `tests/integration/test_requirements_traceability.py::test_catalog_all_tenant_tables_have_forced_rls_and_purge_coverage`; `make test`; `docs/architecture/data-model.md` |
| C03 | M1: Foundation & Tenancy | Forge Invocation Token (FIT) verification | `working` | RS256 JWKS signature, issuer, audience, and app.id verification with key rotation. | `tests/unit/test_auth.py::test_valid_token`; `tests/unit/test_auth.py::test_wrong_audience`; `make test`; `docs/architecture/forge-constraints.md` |
| C04 | M1: Foundation & Tenancy | Versioned Evidence contract | `working` | Excerpts, SHA-256 hashes, temporal validity, typed evidence_type_enum; never full documents. | `tests/integration/test_api_foundation.py::test_changes_evidence_audit_and_verify_end_to_end`; `make test`; `docs/architecture/data-model.md` |
| C05 | M1: Foundation & Tenancy | Tamper-evident hash-chained audit trail | `working` | Per-tenant monotonic seq + SHA-256 chain, append-only DB trigger, and verify_chain. | `tests/integration/test_audit_chain.py::test_audit_chain_verify_tamper_and_append_only`; `tests/integration/test_audit_chain.py::test_concurrent_audit_appends_50_parallel_writers`; `make test`; `docs/architecture/data-model.md` |
| C06 | M1: Foundation & Tenancy | Pre-persistence secret & token redaction | `working` | Redacts bearer tokens, JWTs, x-forge-oauth-* values, and API keys before audit/log writes. | `tests/unit/test_redaction.py::test_redacts_bearer_jwt_oauth_and_api_keys`; `tests/security/test_redaction_and_auth.py::test_redaction_prevents_secrets_in_audit_event_db`; `make test`; `docs/architecture/data-model.md` |
| C07 | M1: Foundation & Tenancy | Per-tenant request idempotency & stable errors | `working` | Idempotency-Key replay and conflict detection with stable error envelope and trace_id. | `tests/integration/test_api_foundation.py::test_idempotent_replay_and_conflict`; `make test`; `docs/architecture/data-model.md` |
| C08 | M1: Foundation & Tenancy | Run provenance schema record | `partial` | run_provenance table with forced RLS exists; populated by tests only (no agent LLM writer yet). | `tests/security/test_tenant_isolation.py::test_cross_tenant_isolation_every_table`; `docs/architecture/data-model.md` |
| C09 | M2: Connectors, Events & Sync | Jira issue & ADF-to-text connector | `working` | User-token Jira fetch, deterministic ADF-to-text conversion, 429 Retry-After backoff, and source verification. | `tests/unit/test_adf_and_backoff.py::test_adf_headings_lists_and_links`; `tests/integration/test_connectors_sync.py::test_refresh_403_permission_denied_and_429_retry_then_succeed`; `make test`; `docs/architecture/connector-scopes.md` |
| C10 | M2: Connectors, Events & Sync | Confluence page connector (by linked page ID) | `working` | Fetches linked Confluence pages by ID using user token, storing version, hash, and excerpt only. | `tests/integration/test_connectors_sync.py::test_refresh_versioning_idempotency_and_retrieval_access`; `make test`; `docs/architecture/connector-scopes.md` |
| C11 | M2: Connectors, Events & Sync | Forge event inbox & Postgres job queue | `working` | Fast-ack event ingestion, dedupe inbox, FOR UPDATE SKIP LOCKED worker, retries, and dead-letter. | `tests/integration/test_connectors_sync.py::test_events_dedupe_stale_cascade_dead_letter_and_reconcile`; `make test`; `docs/architecture/connector-scopes.md` |
| C12 | M2: Connectors, Events & Sync | Freshness tracking & periodic reconcile | `working` | Per-Change sync health, stale marking on source events, and reconcile marking expired items unknown. | `tests/integration/test_connectors_sync.py::test_sync_status_change_id_reconciles_with_change_evidence_count`; `make test`; `docs/architecture/connector-scopes.md` |
| C13 | M2: Connectors, Events & Sync | Bitbucket Cloud PR & repo connector | `roadmap` | Not implemented; requires workspace-level tenancy verification and Bitbucket Forge scopes. | `docs/architecture/scope-plan.md` |
| C14 | M3: Requirements, Ambiguity & Traceability | Versioned requirements parser & intent snapshots | `working` | Deterministic extraction of Goal, Constraints, and Acceptance Criteria with exact spans and needs_reconfirmation. | `tests/unit/test_requirements_and_ambiguity.py::test_parse_numbered_bulleted_nested_and_exact_spans`; `tests/integration/test_requirements_traceability.py::test_requirements_lifecycle_reconfirmation_decision_flip_and_findings`; `make demo-trace`; `docs/architecture/requirements-traceability.md` |
| C15 | M3: Requirements, Ambiguity & Traceability | Deterministic ambiguity detector & clarifications | `working` | English lexicon/heuristic rules flagging vague/untestable passages with placeholder-only suggestions and human resolution. | `tests/unit/test_requirements_and_ambiguity.py::test_ambiguity_lexicon_positives_negatives_and_no_invented_numbers`; `make demo-trace`; `docs/architecture/requirements-traceability.md` |
| C15b | M3: Requirements, Ambiguity & Traceability | Traceability matrix, covers markers & orphan detection | `working` | Strict AST covers marker extraction, human impl confirmation, non-overclaiming states, and orphan changes. | `tests/unit/test_requirements_and_ambiguity.py::test_indexer_covers_markers_python_ts_ignores_comments_and_non_matching`; `tests/unit/test_requirements_and_ambiguity.py::test_traceability_matrix_states_and_orphans`; `make demo-trace`; `docs/architecture/requirements-traceability.md`; `docs/product/indexer-guide.md` |
| C16 | M4: Agent Governance & Coordination | Agent identity registry & short-lived credentials (merged) | `working` | Human-registered agents (trust_state=unrated), SHA-256 hashed execution tokens, revocation, and human/agent auth separation. | `tests/security/test_governance_security.py::test_token_boundary_agent_rejected_on_human_and_fit_rejected_on_agent`; `make demo-collision`; `docs/architecture/agent-governance.md` |
| C17 | M4: Agent Governance & Coordination | Versioned task contracts & deterministic policy engine (merged) | `working` | Insert-only contracts, canonical path normalization, segment-aware overlap, budgets, and protected-path approval gates. | `tests/unit/test_policy_engine.py::test_property_normalization_is_idempotent`; `tests/unit/test_policy_engine.py::test_contract_evaluation_rules`; `make test`; `docs/architecture/agent-governance.md` |
| C18 | M4: Agent Governance & Coordination | Exclusive resource leases & monotonic fencing tokens | `working` | SERIALIZABLE + advisory-locked lease acquisition, lazy + worker expiry, and strictly increasing per-repo fencing tokens. | `tests/integration/test_agent_governance.py::test_50_parallel_acquires_same_resource_exactly_one_wins`; `tests/integration/test_demo_collision.py::test_demo_collision_shows_both_denial_codes_and_reset_is_idempotent`; `make demo-collision`; `docs/architecture/agent-governance.md` |
| C19 | M4: Agent Governance & Coordination | Enforced write gate CLI & controlled patcher (odin-gate) | `working` | Pre-commit/CI validator and controlled patcher rejecting out-of-scope, unapproved, or stale-fencing-token writes. | `tests/integration/test_odin_gate.py::test_odin_gate_precommit_hook_blocks_prohibited_and_protected_and_allows_valid`; `make test`; `docs/architecture/agent-governance.md` |
| C20 | M4: Agent Governance & Coordination | Typed MCP server (Streamable HTTP, mcp==2.3.0) | `working` | 10 typed MCP tools with server-side path normalization, untrusted-data tagging, and full policy/audit logging. | `tests/integration/test_mcp_contracts.py::test_mcp_sdk_client_all_tools_and_contracts`; `make test`; `docs/architecture/agent-governance.md` |
| C21 | M4: Agent Governance & Coordination | Heartbeat timeout recovery & frozen-lease protection | `working` | Worker sweeps abandoned executions and enforces revoked_frozen lease protection until TTL or human override. | `tests/integration/test_agent_governance.py::test_revoke_freezes_leases_and_human_override_unblocks`; `make test`; `docs/architecture/agent-governance.md` |
| C22 | M5: Dependency Graph & Blast Radius | Local Tree-sitter static indexer (odin-index) | `working` | Python & TS/JS AST indexer extracting structural identifiers/edges only (zero source code/comments) with hard limits. | `tests/unit/test_dependency_indexer_and_analyzer.py::test_python_parser_imports_relative_dynamic_external_and_syntax_resilience`; `make demo-graph`; `docs/product/indexer-guide.md` |
| C22b | M5: Dependency Graph & Blast Radius | Reverse blast radius, hidden deps & attributed rule violations | `working` | Depth-capped reverse BFS, discovered_not_declared edges, commit-attributed architecture violations, and analysis gaps. | `tests/unit/test_dependency_indexer_and_analyzer.py::test_blast_radius_reverse_cycles_diamonds_sibling_prefix_and_gaps`; `tests/integration/test_dependency_graph.py::test_end_to_end_ingest_worker_finding_decision_flip_and_mcp_untrusted`; `make demo-graph`; `docs/architecture/dependency-graph.md` |
| C22c | M5: Dependency Graph & Blast Radius | Multi-language & runtime call-graph tracing | `roadmap` | Planned beyond Python and TS/JS static analysis. | `docs/architecture/dependency-graph.md` |
| C23 | M9: Decision Drift & Release Readiness | Continuous decision re-evaluation & drift explanation (merged 23/48) | `working` | Tri-state conditions (8 evaluators), immutable versioned verdicts, structured drift explanations, and reassessment tasks. | `tests/unit/test_decision_evaluators.py::test_tristate_matrix_for_all_evaluators`; `tests/integration/test_decision_drift.py::test_drift_scenarios_idempotent_reeval_and_deduplicated_tasks`; `make demo-drift`; `docs/architecture/decision-drift.md` |
| C24 | M9: Decision Drift & Release Readiness | Multi-dimensional release readiness (no single score) | `working` | Aggregates ready bool, blockers, unknowns, oldest observation age, and labelled evidence confidence. | `tests/integration/test_decision_drift.py::test_release_readiness_dimensions_and_irreversible_rollback_exception`; `make demo-drift`; `docs/architecture/release-readiness.md` |
| C25 | M9: Decision Drift & Release Readiness | Deterministic SQL/migration rollback classifier | `working` | Rule-based reversible/irreversible/unknown SQL classifier requiring explicit human rollback_exception approval. | `tests/unit/test_decision_evaluators.py::test_rollback_classifier_rules`; `tests/integration/test_decision_drift.py::test_release_readiness_dimensions_and_irreversible_rollback_exception`; `make demo-drift`; `docs/architecture/release-readiness.md` |
| C26 | M6: Semantic Change & Verification | Semantic diff & behavior-preserving refactor detection | `roadmap` | Not implemented; out of scope for hackathon MVP. | — |
| C27 | M6: Semantic Change & Verification | Automated test-impact selection & execution runner | `roadmap` | Not implemented; currently relies on explicit covers markers and submitted test_result evidence. | — |
| C28 | M7: Organizational Memory | Historical ADR/incident retrieval & pgvector similarity | `roadmap` | pgvector extension is enabled in Postgres, but no embedding/retrieval pipeline is built yet. | — |
| C29 | M7: Organizational Memory | Cross-change ownership & tribal-knowledge graph | `roadmap` | Not implemented; component owners are currently declared statically in odin-architecture.yml. | — |
| C30 | M8: Risk & Calibration | Historical outcome calibration & false-positive feedback loop | `roadmap` | Not implemented; no ML or outcome scoring is performed. | — |
| C31 | M8: Risk & Calibration | Agent trust-score progression | `roadmap` | Intentionally held at trust_state='unrated' for MVP; automated trust scoring is roadmap. | `docs/architecture/agent-governance.md` |
| C32 | M10: Productionization & Operations | Hardened multi-stage Docker images & Caddy TLS compose | `working` | Non-root pinned Dockerfiles, compose.prod.yaml with Caddy-only ports, and production startup guardrails. | `tests/security/test_production_readiness.py::test_production_mode_refuses_insecure_defaults_and_accepts_hardened_config`; `make prod-check`; `docs/deploy/runbook.md` |
| C33 | M10: Productionization & Operations | Tenant/principal rate limiting & trusted proxy headers | `working` | Per-tenant/principal buckets for authenticated Forge traffic and trusted X-Forwarded-For handling. | `tests/security/test_production_readiness.py::test_rate_limiting_and_security_headers`; `make test`; `docs/deploy/runbook.md` |
| C34 | M10: Productionization & Operations | Uninstall lifecycle & tenant data purge | `working` | Fast-ack preUninstall job, credential/lease revocation, grace-period purge, and cross-tenant safe deletion. | `tests/security/test_production_readiness.py::test_uninstall_and_purge_is_cross_tenant_safe`; `make test`; `docs/legal/data-processing.md` |
| C35 | M10: Productionization & Operations | Encrypted backup & verified restore drill | `partial` | backup.sh and restore_test.sh implemented and documented; production off-VM target configured at deploy time. | `docs/deploy/runbook.md` |
| C36 | M10: Productionization & Operations | First-run onboarding, sample scenario & aggregated overview | `working` | Admin onboarding page, removable [SAMPLE] scenario for any Jira issue, and GET /v1/changes/{id}/overview. | `tests/security/test_production_readiness.py::test_sample_data_load_and_remove_are_idempotent`; `make test`; `docs/product/first-run.md`; `docs/product/user-guide.md` |
