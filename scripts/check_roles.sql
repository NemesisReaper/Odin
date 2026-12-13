-- Verify least-privilege Postgres role invariants for `odin_app` (Step 9).
-- Fails with an exception if `odin_app` has elevated privileges, inherits BYPASSRLS/superuser
-- directly or transitively via `pg_auth_members`, or owns any table in `public`.

DO $$
DECLARE
    v_role record;
    v_priv_ancestor text;
    v_owned_count integer;
BEGIN
    SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolinherit
    INTO v_role
    FROM pg_roles
    WHERE rolname = 'odin_app';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Role odin_app does not exist';
    END IF;

    IF v_role.rolsuper THEN
        RAISE EXCEPTION 'SECURITY FAILURE: odin_app must NOT be superuser';
    END IF;
    IF v_role.rolbypassrls THEN
        RAISE EXCEPTION 'SECURITY FAILURE: odin_app must NOT have BYPASSRLS';
    END IF;
    IF v_role.rolcreaterole OR v_role.rolcreatedb THEN
        RAISE EXCEPTION 'SECURITY FAILURE: odin_app must NOT have CREATEROLE or CREATEDB';
    END IF;

    -- Recursive transitive membership check through pg_auth_members.
    WITH RECURSIVE role_tree AS (
        SELECT m.roleid
        FROM pg_auth_members m
        JOIN pg_roles r ON r.oid = m.member
        WHERE r.rolname = 'odin_app'
        UNION
        SELECT m.roleid
        FROM pg_auth_members m
        JOIN role_tree rt ON rt.roleid = m.member
    )
    SELECT r.rolname
    INTO v_priv_ancestor
    FROM role_tree rt
    JOIN pg_roles r ON r.oid = rt.roleid
    WHERE r.rolsuper OR r.rolbypassrls
    LIMIT 1;

    IF v_priv_ancestor IS NOT NULL THEN
        RAISE EXCEPTION 'SECURITY FAILURE: odin_app is a member of privileged role %', v_priv_ancestor;
    END IF;

    SELECT COUNT(*)
    INTO v_owned_count
    FROM pg_tables
    WHERE schemaname = 'public' AND tableowner = 'odin_app';

    IF v_owned_count > 0 THEN
        RAISE EXCEPTION 'SECURITY FAILURE: odin_app owns % table(s) in schema public', v_owned_count;
    END IF;
END
$$;
