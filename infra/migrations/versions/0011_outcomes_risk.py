"""Outcomes, calibration, risk radar, lessons, and review-priority feedback (Step 10).

Revision ID: 0011_outcomes_risk
Revises: 0010_sample_cleanup
Create Date: 2026-12-15 07:05:00
"""

from alembic import op

revision = "0011_outcomes_risk"
down_revision = "0010_sample_cleanup"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Immutable release predictions (written BEFORE outcomes).
    op.execute(
        """
        CREATE TABLE release_prediction (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            release_id uuid NOT NULL REFERENCES release(id),
            change_id uuid NOT NULL REFERENCES change(id),
            policy_version text NOT NULL,
            risk_band text NOT NULL CHECK (risk_band IN ('low', 'medium', 'high', 'unknown')),
            label text NOT NULL,
            missing_inputs jsonb NOT NULL DEFAULT '[]'::jsonb,
            feature_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
            contributing_factors jsonb NOT NULL DEFAULT '[]'::jsonb,
            is_seeded boolean NOT NULL DEFAULT false,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_release_prediction_tenant_rel
            ON release_prediction (tenant_id, release_id, created_at DESC);
        CREATE INDEX idx_release_prediction_tenant_policy
            ON release_prediction (tenant_id, policy_version, created_at ASC);
        CREATE TRIGGER trg_release_prediction_immutable
            BEFORE UPDATE OR DELETE ON release_prediction
            FOR EACH ROW EXECUTE FUNCTION odin_history_immutable();
        """
    )

    # 2. Release outcomes (reported -> verified by human; supersession supported).
    op.execute(
        """
        CREATE TABLE release_outcome (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            release_id uuid NOT NULL REFERENCES release(id),
            change_id uuid NOT NULL REFERENCES change(id),
            outcome_type text NOT NULL
                CHECK (outcome_type IN ('success', 'defect', 'incident', 'rollback', 'hotfix')),
            severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
            jira_key text,
            occurred_at timestamptz NOT NULL,
            notes text NOT NULL DEFAULT '',
            source text NOT NULL DEFAULT 'human_reported',
            status text NOT NULL DEFAULT 'reported'
                CHECK (status IN ('reported', 'verified', 'superseded')),
            reported_by text NOT NULL,
            reported_at timestamptz NOT NULL DEFAULT now(),
            verified_by text,
            verified_at timestamptz,
            supersedes_id uuid REFERENCES release_outcome(id),
            is_seeded boolean NOT NULL DEFAULT false,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_release_outcome_tenant_rel
            ON release_outcome (tenant_id, release_id, occurred_at DESC);
        CREATE INDEX idx_release_outcome_tenant_status
            ON release_outcome (tenant_id, status, occurred_at DESC);
        """
    )

    # 3. Normalized risk radar items (separate dimensions; never a combined numeric score).
    op.execute(
        """
        CREATE TABLE risk_item (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            release_id uuid REFERENCES release(id),
            component text,
            fingerprint text NOT NULL,
            shared_cause_group text NOT NULL,
            source_kind text NOT NULL,
            source_ref_id text,
            title text NOT NULL,
            severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
            likelihood_band text NOT NULL DEFAULT 'n/a'
                CHECK (likelihood_band IN ('low', 'medium', 'high', 'n/a')),
            evidence_confidence text NOT NULL DEFAULT 'unknown',
            freshness text NOT NULL DEFAULT 'unknown',
            owner text,
            mitigation_note text,
            status text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'accepted', 'mitigated', 'resolved')),
            accepted_by text,
            accepted_at timestamptz,
            accepted_rationale text,
            accepted_expires_at timestamptz,
            is_seeded boolean NOT NULL DEFAULT false,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, change_id, fingerprint)
        );
        CREATE INDEX idx_risk_item_tenant_change
            ON risk_item (tenant_id, change_id, status, severity);
        CREATE INDEX idx_risk_item_tenant_component
            ON risk_item (tenant_id, component, status);
        """
    )

    # 4. Learning loop: lesson candidates -> human-approved memory records.
    op.execute(
        """
        CREATE TABLE lesson_candidate (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            release_id uuid NOT NULL REFERENCES release(id),
            outcome_id uuid NOT NULL REFERENCES release_outcome(id),
            prediction_id uuid REFERENCES release_prediction(id),
            component text,
            rule_id text,
            record_type text NOT NULL CHECK (record_type IN ('lesson', 'failure')),
            title text NOT NULL,
            body text NOT NULL,
            status text NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'dismissed')),
            approved_by text,
            approved_at timestamptz,
            is_seeded boolean NOT NULL DEFAULT false,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_lesson_candidate_tenant_change
            ON lesson_candidate (tenant_id, change_id, status);
        """
    )

    op.execute(
        """
        CREATE TABLE memory_record (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            candidate_id uuid REFERENCES lesson_candidate(id),
            change_id uuid REFERENCES change(id),
            component text,
            rule_id text,
            record_type text NOT NULL CHECK (record_type IN ('lesson', 'failure')),
            title text NOT NULL,
            body text NOT NULL,
            provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
            source_links jsonb NOT NULL DEFAULT '[]'::jsonb,
            supersedes_id uuid REFERENCES memory_record(id),
            status text NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'superseded')),
            approved_by text NOT NULL,
            approved_at timestamptz NOT NULL DEFAULT now(),
            is_seeded boolean NOT NULL DEFAULT false,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_memory_record_tenant_comp_rule
            ON memory_record (tenant_id, component, rule_id, status);
        """
    )

    # 5. Change-set review priority overrides & usefulness feedback (C50).
    op.execute(
        """
        CREATE TABLE review_priority_feedback (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            area_key text NOT NULL,
            action text NOT NULL CHECK (action IN ('not_relevant', 'useful', 'not_useful')),
            reason text NOT NULL DEFAULT '',
            actor_id text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_review_priority_feedback_tenant_change
            ON review_priority_feedback (tenant_id, change_id, area_key);
        """
    )

    # 6. Forced RLS + least-privilege grants for odin_app (NO DELETE on any table).
    for tbl in (
        "release_prediction",
        "release_outcome",
        "risk_item",
        "lesson_candidate",
        "memory_record",
        "review_priority_feedback",
    ):
        perms = "SELECT, INSERT" if tbl == "release_prediction" else "SELECT, INSERT, UPDATE"
        op.execute(
            f"""
            ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON {tbl}
                USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
            GRANT {perms} ON {tbl} TO odin_app;
            """
        )

    # 7. Update odin_purge_tenant_data to cover all 6 new Step 10 tables.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_purge_tenant_data(
            p_tenant_id uuid,
            p_requested_by text,
            p_reason text
        ) RETURNS jsonb
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_ctx_tenant_id uuid;
            v_cloud_id text;
            v_env text;
            v_cloud_hash text;
            v_counts jsonb := '{}'::jsonb;
            v_n integer;
            v_tbl text;
            v_tables text[] := ARRAY[
                'review_priority_feedback',
                'memory_record',
                'lesson_candidate',
                'risk_item',
                'release_outcome',
                'release_prediction',
                'requirement_trace_link',
                'clarification_question',
                'intent_snapshot',
                'change_impact',
                'architecture_declaration',
                'graph_edge',
                'graph_node',
                'graph_snapshot',
                'ingest_token',
                'reassessment_task',
                'decision_validity',
                'condition_evaluation',
                'decision_condition',
                'readiness_assessment',
                'release_condition',
                'approval_request',
                'release',
                'decision',
                'finding',
                'source_observation',
                'policy_decision',
                'lease',
                'fencing_counter',
                'agent_credential',
                'agent_execution',
                'task_contract',
                'agent_capability',
                'agent',
                'job_queue',
                'event_inbox',
                'connector_health',
                'change_evidence',
                'run_provenance',
                'assessment',
                'task',
                'evidence',
                'change',
                'idempotency_key',
                'repository',
                'project',
                'app_user',
                'audit_event'
            ];
        BEGIN
            v_ctx_tenant_id := NULLIF(current_setting('odin.tenant_id', true), '')::uuid;
            IF v_ctx_tenant_id IS NULL OR v_ctx_tenant_id <> p_tenant_id THEN
                RAISE EXCEPTION 'tenant context mismatch for purge'
                    USING ERRCODE = '42501';
            END IF;

            SELECT cloud_id, environment
            INTO v_cloud_id, v_env
            FROM tenant
            WHERE id = p_tenant_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'tenant % not found', p_tenant_id USING ERRCODE = 'P0002';
            END IF;

            PERFORM set_config('odin.purge_active', 'on', true);

            FOREACH v_tbl IN ARRAY v_tables LOOP
                EXECUTE format('DELETE FROM %I WHERE tenant_id = $1', v_tbl) USING p_tenant_id;
                GET DIAGNOSTICS v_n = ROW_COUNT;
                v_counts := v_counts || jsonb_build_object(v_tbl, v_n);
            END LOOP;

            UPDATE tenant_installation
            SET status = 'uninstalled',
                uninstalled_at = COALESCE(uninstalled_at, now()),
                api_base_url = NULL,
                updated_at = now()
            WHERE tenant_id = p_tenant_id;

            UPDATE tenant
            SET status = 'uninstalled',
                site_url = NULL,
                updated_at = now()
            WHERE id = p_tenant_id;

            v_cloud_hash := encode(sha256(convert_to(v_cloud_id, 'UTF8')), 'hex');

            INSERT INTO tenant_deletion_record (
                tenant_id, cloud_id_hash, environment, requested_by, reason,
                status, completed_at, rows_purged
            ) VALUES (
                p_tenant_id, v_cloud_hash, v_env, p_requested_by, p_reason,
                'completed', now(), v_counts
            );

            RETURN jsonb_build_object(
                'tenant_id', p_tenant_id::text,
                'cloud_id_hash', v_cloud_hash,
                'environment', v_env,
                'status', 'completed',
                'rows_purged', v_counts
            );
        END;
        $$;
        REVOKE ALL ON FUNCTION odin_purge_tenant_data(uuid, text, text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION odin_purge_tenant_data(uuid, text, text) TO odin_app;
        """
    )

    # 8. Update odin_remove_sample_data so [SAMPLE] risk/outcome/lesson rows are cleanly removed.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_remove_sample_data(
            p_tenant_id uuid,
            p_change_id uuid DEFAULT NULL
        ) RETURNS jsonb
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_ctx_tenant_id uuid;
            v_tag text := '%[SAMPLE]%';
            v_counts jsonb := '{}'::jsonb;
            v_n integer;
        BEGIN
            v_ctx_tenant_id := NULLIF(current_setting('odin.tenant_id', true), '')::uuid;
            IF v_ctx_tenant_id IS NULL OR v_ctx_tenant_id <> p_tenant_id THEN
                RAISE EXCEPTION 'tenant context mismatch for sample cleanup'
                    USING ERRCODE = '42501';
            END IF;

            PERFORM set_config('odin.purge_active', 'on', true);

            -- 0. Sample Step 10 tables (outcomes, predictions, risk, lessons, memory)
            DELETE FROM memory_record
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (is_seeded = true OR title LIKE v_tag);
            DELETE FROM lesson_candidate
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (is_seeded = true OR title LIKE v_tag);
            DELETE FROM risk_item
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (is_seeded = true OR title LIKE v_tag);
            DELETE FROM release_outcome
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (
                  is_seeded = true
                  OR release_id IN (
                      SELECT id FROM release
                      WHERE tenant_id = p_tenant_id AND version_label LIKE v_tag
                  )
              );
            DELETE FROM release_prediction
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (
                  is_seeded = true
                  OR release_id IN (
                      SELECT id FROM release
                      WHERE tenant_id = p_tenant_id AND version_label LIKE v_tag
                  )
              );

            -- 1. Sample requirements & traceability
            DELETE FROM requirement_trace_link
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (confirmed_by = 'sample-loader' OR evidence_file LIKE 'sample/%');
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('requirement_trace_link', v_n);

            DELETE FROM clarification_question
            WHERE tenant_id = p_tenant_id
              AND snapshot_id IN (
                  SELECT id FROM intent_snapshot
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND created_by = 'sample-loader'
              );
            DELETE FROM intent_snapshot
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND created_by = 'sample-loader';
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('intent_snapshot', v_n);

            -- 2. Sample graph snapshots, impact & repository
            DELETE FROM change_impact
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND head_snapshot_id IN (
                  SELECT gs.id FROM graph_snapshot gs
                  JOIN repository r ON r.id = gs.repository_id
                  WHERE r.tenant_id = p_tenant_id AND r.name LIKE v_tag
              );
            DELETE FROM architecture_declaration
            WHERE tenant_id = p_tenant_id
              AND snapshot_id IN (
                  SELECT gs.id FROM graph_snapshot gs
                  JOIN repository r ON r.id = gs.repository_id
                  WHERE r.tenant_id = p_tenant_id AND r.name LIKE v_tag
              );
            DELETE FROM graph_edge
            WHERE tenant_id = p_tenant_id
              AND snapshot_id IN (
                  SELECT gs.id FROM graph_snapshot gs
                  JOIN repository r ON r.id = gs.repository_id
                  WHERE r.tenant_id = p_tenant_id AND r.name LIKE v_tag
              );
            DELETE FROM graph_node
            WHERE tenant_id = p_tenant_id
              AND snapshot_id IN (
                  SELECT gs.id FROM graph_snapshot gs
                  JOIN repository r ON r.id = gs.repository_id
                  WHERE r.tenant_id = p_tenant_id AND r.name LIKE v_tag
              );
            DELETE FROM graph_snapshot
            WHERE tenant_id = p_tenant_id
              AND repository_id IN (
                  SELECT id FROM repository WHERE tenant_id = p_tenant_id AND name LIKE v_tag
              );
            DELETE FROM ingest_token
            WHERE tenant_id = p_tenant_id
              AND repository_id IN (
                  SELECT id FROM repository WHERE tenant_id = p_tenant_id AND name LIKE v_tag
              );
            UPDATE change
            SET repository_id = NULL
            WHERE tenant_id = p_tenant_id
              AND repository_id IN (
                  SELECT id FROM repository WHERE tenant_id = p_tenant_id AND name LIKE v_tag
              );
            DELETE FROM repository
            WHERE tenant_id = p_tenant_id AND name LIKE v_tag;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('repositories', v_n);

            -- 3. Sample releases & decisions
            DELETE FROM approval_request
            WHERE tenant_id = p_tenant_id
              AND release_id IN (
                  SELECT id FROM release
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND version_label LIKE v_tag
              );
            DELETE FROM readiness_assessment
            WHERE tenant_id = p_tenant_id
              AND release_id IN (
                  SELECT id FROM release
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND version_label LIKE v_tag
              );
            DELETE FROM release_condition
            WHERE tenant_id = p_tenant_id
              AND release_id IN (
                  SELECT id FROM release
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND version_label LIKE v_tag
              );
            DELETE FROM release
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND version_label LIKE v_tag;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('releases', v_n);

            DELETE FROM reassessment_task
            WHERE tenant_id = p_tenant_id
              AND decision_id IN (
                  SELECT id FROM decision
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND rationale LIKE v_tag
              );
            DELETE FROM decision_validity
            WHERE tenant_id = p_tenant_id
              AND decision_id IN (
                  SELECT id FROM decision
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND rationale LIKE v_tag
              );
            DELETE FROM condition_evaluation
            WHERE tenant_id = p_tenant_id
              AND condition_id IN (
                  SELECT dc.id FROM decision_condition dc
                  JOIN decision d ON d.id = dc.decision_id
                  WHERE d.tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR d.change_id = p_change_id)
                    AND d.rationale LIKE v_tag
              );
            DELETE FROM decision_condition
            WHERE tenant_id = p_tenant_id
              AND decision_id IN (
                  SELECT id FROM decision
                  WHERE tenant_id = p_tenant_id
                    AND (p_change_id IS NULL OR change_id = p_change_id)
                    AND rationale LIKE v_tag
              );
            DELETE FROM decision
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND rationale LIKE v_tag;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('decisions', v_n);

            -- 4. Sample findings
            DELETE FROM finding
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND (
                  title LIKE v_tag
                  OR source = 'sample'
                  OR details->>'introduced_by_commit' = '2222222222222222222222222222222222222222'
                  OR change_id IN (
                      SELECT id FROM change
                      WHERE tenant_id = p_tenant_id
                        AND source_external_id = 'SAMPLE-1'
                        AND title LIKE v_tag
                  )
              );

            -- 5. Sample agents, executions, contracts, leases, policy decisions
            DELETE FROM policy_decision
            WHERE tenant_id = p_tenant_id
              AND execution_id IN (
                  SELECT ae.id FROM agent_execution ae
                  JOIN agent a ON a.id = ae.agent_id
                  WHERE a.tenant_id = p_tenant_id AND a.name LIKE v_tag
              );
            DELETE FROM lease
            WHERE tenant_id = p_tenant_id
              AND owner_execution_id IN (
                  SELECT ae.id FROM agent_execution ae
                  JOIN agent a ON a.id = ae.agent_id
                  WHERE a.tenant_id = p_tenant_id AND a.name LIKE v_tag
              );
            DELETE FROM agent_credential
            WHERE tenant_id = p_tenant_id
              AND execution_id IN (
                  SELECT ae.id FROM agent_execution ae
                  JOIN agent a ON a.id = ae.agent_id
                  WHERE a.tenant_id = p_tenant_id AND a.name LIKE v_tag
              );
            DELETE FROM agent_execution
            WHERE tenant_id = p_tenant_id
              AND agent_id IN (
                  SELECT id FROM agent WHERE tenant_id = p_tenant_id AND name LIKE v_tag
              );
            DELETE FROM task_contract
            WHERE tenant_id = p_tenant_id
              AND (p_change_id IS NULL OR change_id = p_change_id)
              AND repo = 'sample-repo';
            DELETE FROM agent
            WHERE tenant_id = p_tenant_id AND name LIKE v_tag;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('agents', v_n);

            -- 6. Sample evidence (NEVER touches non-sample evidence!)
            DELETE FROM change_evidence
            WHERE tenant_id = p_tenant_id
              AND (
                  evidence_id IN (
                      SELECT id FROM evidence
                      WHERE tenant_id = p_tenant_id
                        AND (
                            source_type LIKE 'sample_%'
                            OR excerpt LIKE v_tag
                            OR source_version IN (
                                '1111111111111111111111111111111111111111',
                                '2222222222222222222222222222222222222222'
                            )
                        )
                  )
                  OR change_id IN (
                      SELECT id FROM change
                      WHERE tenant_id = p_tenant_id
                        AND source_external_id = 'SAMPLE-1'
                        AND title LIKE v_tag
                  )
              );
            DELETE FROM evidence
            WHERE tenant_id = p_tenant_id
              AND (
                  source_type LIKE 'sample_%'
                  OR excerpt LIKE v_tag
                  OR source_version IN (
                      '1111111111111111111111111111111111111111',
                      '2222222222222222222222222222222222222222'
                  )
              );
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('evidence', v_n);

            -- 7. Standalone SAMPLE-1 Change
            DELETE FROM change
            WHERE tenant_id = p_tenant_id
              AND source_external_id = 'SAMPLE-1'
              AND title LIKE v_tag;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('changes', v_n);

            RETURN v_counts;
        END;
        $$;
        REVOKE ALL ON FUNCTION odin_remove_sample_data(uuid, uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION odin_remove_sample_data(uuid, uuid) TO odin_app;
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS review_priority_feedback CASCADE;")
    op.execute("DROP TABLE IF EXISTS memory_record CASCADE;")
    op.execute("DROP TABLE IF EXISTS lesson_candidate CASCADE;")
    op.execute("DROP TABLE IF EXISTS risk_item CASCADE;")
    op.execute("DROP TABLE IF EXISTS release_outcome CASCADE;")
    op.execute("DROP TRIGGER IF EXISTS trg_release_prediction_immutable ON release_prediction;")
    op.execute("DROP TABLE IF EXISTS release_prediction CASCADE;")
