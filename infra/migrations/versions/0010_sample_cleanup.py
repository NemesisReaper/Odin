"""SECURITY DEFINER sample-data cleanup function (Step 8).

Revision ID: 0010_sample_cleanup
Revises: 0009_requirements_traceability
Create Date: 2026-12-13 21:30:00
"""

from alembic import op

revision = "0010_sample_cleanup"
down_revision = "0009_requirements_traceability"
branch_labels = None
depends_on = None


def upgrade() -> None:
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

            -- 1. Sample requirements & traceability (created_by = 'sample-loader' or tagged)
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
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('clarification_question', v_n);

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
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('change_impact', v_n);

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
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('findings', v_n);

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

            -- 7. Standalone SAMPLE-1 Change (only if tagged; never touches real Jira issues)
            DELETE FROM change
            WHERE tenant_id = p_tenant_id
              AND source_external_id = 'SAMPLE-1'
              AND title LIKE v_tag;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_counts := v_counts || jsonb_build_object('changes', v_n);

            -- Note: audit_event is strictly append-only; sample audit rows are NOT deleted.
            RETURN v_counts;
        END;
        $$;
        REVOKE ALL ON FUNCTION odin_remove_sample_data(uuid, uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION odin_remove_sample_data(uuid, uuid) TO odin_app;
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS odin_remove_sample_data(uuid, uuid);")
