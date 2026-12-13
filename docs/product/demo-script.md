# ContextGuard (`odin`) — Demo & Video Rehearsal Script

Run `make demo-all` before recording (or `make demo-all-reset` to clean all seeded demo records).

## Beat Sequence

1. **Beat 1 — Live Jira Evidence & Source Verification**
   - Open `KAN-1` on `odin-labs.atlassian.net` and click **Refresh sources**.
   - Point out `Source verified: yes`, fresh Jira evidence, and tenant isolation UUID.

2. **Beat 2 — Agent Collision & Stale Fencing Token Gate (`demo-collision`)**
   - Show **Agent Coordination & Leases**: `lease_conflict` when Agent B attempts to lease `services/auth/claims.py` held by Agent A, and `stale_fencing_token` (`lease expired or superseded by fencing token N`) when Agent A retries with its superseded token.

3. **Beat 3 — Dependency Graph, Hidden Dependency & Rule Violation (`demo-graph`)**
   - Expand **Impact & Dependency Graph**: show `router.py` indirect blast radius, hidden dependency `api-gateway -> auth-service`, and the commit-attributed `no-gateway-to-auth-internals` violation.

4. **Beat 4 — Requirements, Ambiguity & Traceability (`demo-trace`)**
   - Show **Requirements & Traceability**:
     - `KAN-1#AC3` highlighted on `'fast'` (`untestable_no_threshold`) with placeholder-only suggestion (`<N> ms at <percentile>`).
     - `KAN-1#AC2` marked `gap` (implemented, untested).
     - `KAN-1#AC1` & `KAN-1#AC4` marked `traced (inferred, declared coverage)` with the **Confirm impl** action.

5. **Beat 5 — Decision Drift, Irreversible Rollback & Verified Audit Chain (`demo-drift`)**
   - Show the **Go** decision flipped to `invalid` with exact condition explanation and open reassessment task.
   - Show **Release Readiness**: `Ready: no`, irreversible SQL migration flagged, and **Recent Audit Events** backed by a verified SHA-256 hash chain (`ok=True`).
