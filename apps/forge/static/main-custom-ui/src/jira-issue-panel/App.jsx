import React, { useCallback, useEffect, useState } from 'react';
import { invokeRemote, view } from '@forge/bridge';

function classifyThrownError(err) {
  const message = err instanceof Error ? err.message : String(err);
  if (message.includes('Forge Invocation Token')) {
    return { code: 'unauthenticated', message, traceId: null };
  }
  return { code: 'source_unavailable', message, traceId: null };
}

function extractResponseError(res) {
  const apiErr = res.body && res.body.error ? res.body.error : null;
  return {
    code: apiErr?.code || 'source_unavailable',
    message: apiErr?.message || `Remote returned HTTP ${res.status}`,
    traceId: apiErr?.trace_id || null,
  };
}

const BADGE_STYLES = {
  fresh: { background: '#DCFFF1', color: '#216E4E' },
  stale: { background: '#FFF7D6', color: '#974F0C' },
  unknown: { background: '#F1F2F4', color: '#44546F' },
  error: { background: '#FFECEB', color: '#AE2A19' },
};

function StatusBadge({ status }) {
  const key = (status || 'unknown').toLowerCase();
  const palette = BADGE_STYLES[key] || BADGE_STYLES.unknown;
  return (
    <span
      style={{
        display: 'inline-block',
        padding: '1px 6px',
        borderRadius: 3,
        fontSize: 11,
        fontWeight: 600,
        textTransform: 'uppercase',
        ...palette,
      }}
    >
      {key}
    </span>
  );
}

function App() {
  const [state, setState] = useState({
    status: 'loading',
    whoami: null,
    issueKey: null,
    change: null,
    evidence: [],
    auditEvents: [],
    syncStatus: null,
    coordination: null,
    error: null,
  });
  const [refreshing, setRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState(null);
  const [revokingId, setRevokingId] = useState(null);
  const [coordError, setCoordError] = useState(null);

  const fetchChangeDetails = useCallback(async (changeId) => {
    const [changeRes, evRes, auditRes, syncRes, coordRes] = await Promise.all([
      invokeRemote({ path: `/v1/changes/${changeId}`, method: 'GET' }),
      invokeRemote({ path: `/v1/changes/${changeId}/evidence`, method: 'GET' }),
      invokeRemote({ path: `/v1/changes/${changeId}/audit?limit=5&offset=0`, method: 'GET' }),
      invokeRemote({ path: '/v1/sync/status', method: 'GET' }),
      invokeRemote({ path: `/v1/changes/${changeId}/coordination`, method: 'GET' }),
    ]);

    return {
      change: changeRes.status >= 200 && changeRes.status < 300 ? changeRes.body : null,
      evidence: evRes.status >= 200 && evRes.status < 300 ? evRes.body?.items || [] : [],
      auditEvents: auditRes.status >= 200 && auditRes.status < 300 ? auditRes.body?.items || [] : [],
      syncStatus: syncRes.status >= 200 && syncRes.status < 300 ? syncRes.body : null,
      coordination: coordRes.status >= 200 && coordRes.status < 300 ? coordRes.body : null,
    };
  }, []);

  const loadPanel = useCallback(async () => {
    setState({
      status: 'loading',
      whoami: null,
      issueKey: null,
      change: null,
      evidence: [],
      auditEvents: [],
      syncStatus: null,
      error: null,
    });
    setRefreshError(null);

    try {
      const [forgeCtx, whoamiRes] = await Promise.all([
        view.getContext(),
        invokeRemote({ path: '/v1/whoami', method: 'GET' }),
      ]);

      if (whoamiRes.status < 200 || whoamiRes.status >= 300 || !whoamiRes.body) {
        setState((prev) => ({
          ...prev,
          status: 'error',
          error: extractResponseError(whoamiRes),
        }));
        return;
      }

      const whoami = whoamiRes.body;
      const issueKey = forgeCtx?.extension?.issue?.key || null;
      if (!issueKey) {
        setState((prev) => ({
          ...prev,
          status: 'error',
          whoami,
          error: {
            code: 'validation_error',
            message: 'Issue key not found in Forge view context (extension.issue.key)',
            traceId: null,
          },
        }));
        return;
      }

      const tenantKey = whoami.tenant?.id || whoami.tenant?.installation_id || 'unknown';
      const idempotencyKey = `issue-panel:v1:${tenantKey}:${issueKey}`;

      const changeRes = await invokeRemote({
        path: '/v1/changes',
        method: 'POST',
        headers: { 'Idempotency-Key': idempotencyKey },
        body: { source_type: 'jira_issue', source_external_id: issueKey },
      });

      if (changeRes.status < 200 || changeRes.status >= 300 || !changeRes.body) {
        setState((prev) => ({
          ...prev,
          status: 'error',
          whoami,
          issueKey,
          error: extractResponseError(changeRes),
        }));
        return;
      }

      const details = await fetchChangeDetails(changeRes.body.id);
      setState({
        status: 'ok',
        whoami,
        issueKey,
        change: details.change || changeRes.body,
        evidence: details.evidence,
        auditEvents: details.auditEvents,
        syncStatus: details.syncStatus,
        coordination: details.coordination,
        error: null,
      });
    } catch (err) {
      setState((prev) => ({
        ...prev,
        status: 'error',
        error: classifyThrownError(err),
      }));
    }
  }, [fetchChangeDetails]);

  const handleRefreshSources = useCallback(async () => {
    if (!state.change?.id || refreshing) return;
    setRefreshing(true);
    setRefreshError(null);
    try {
      const idemKey = `refresh:${state.change.id}:${Date.now()}`;
      const res = await invokeRemote({
        path: `/v1/changes/${state.change.id}/sources/refresh`,
        method: 'POST',
        headers: { 'Idempotency-Key': idemKey },
      });
      if (res.status < 200 || res.status >= 300) {
        setRefreshError(extractResponseError(res));
        const details = await fetchChangeDetails(state.change.id);
        setState((prev) => ({
          ...prev,
          change: details.change || prev.change,
          evidence: details.evidence,
          auditEvents: details.auditEvents,
          syncStatus: details.syncStatus,
        }));
        return;
      }
      const details = await fetchChangeDetails(state.change.id);
      setState((prev) => ({
        ...prev,
        change: details.change || res.body?.change || prev.change,
        evidence: details.evidence,
        auditEvents: details.auditEvents,
        syncStatus: details.syncStatus,
        coordination: details.coordination,
      }));
    } catch (err) {
      setRefreshError(classifyThrownError(err));
    } finally {
      setRefreshing(false);
    }
  }, [state.change, refreshing, fetchChangeDetails]);

  const handleRevokeExecution = useCallback(
    async (executionId) => {
      if (!state.change?.id || revokingId) return;
      setRevokingId(executionId);
      setCoordError(null);
      try {
        const res = await invokeRemote({
          path: `/v1/executions/${executionId}/revoke`,
          method: 'POST',
          headers: { 'Idempotency-Key': `revoke:${executionId}:${Date.now()}` },
          body: { reason: 'revoked_from_jira_issue_panel' },
        });
        if (res.status < 200 || res.status >= 300) {
          setCoordError(extractResponseError(res));
          return;
        }
        setConfirmRevokeId(null);
        const details = await fetchChangeDetails(state.change.id);
        setState((prev) => ({
          ...prev,
          auditEvents: details.auditEvents,
          coordination: details.coordination,
        }));
      } catch (err) {
        setCoordError(classifyThrownError(err));
      } finally {
        setRevokingId(null);
      }
    },
    [state.change, revokingId, fetchChangeDetails]
  );

  useEffect(() => {
    loadPanel();
  }, [loadPanel]);

  if (state.status === 'loading') {
    return <div style={{ padding: 12 }}>Loading ContextGuard change &amp; tenant context...</div>;
  }

  if (state.status === 'error') {
    const { code, message, traceId } = state.error;
    return (
      <div style={{ padding: 12 }}>
        <div style={{ fontWeight: 600, color: '#AE2A19' }}>
          Error: <code>{code}</code>
        </div>
        <div style={{ marginTop: 4 }}>{message}</div>
        {traceId && (
          <div style={{ marginTop: 4, fontSize: 12, color: '#626F86' }}>
            Trace ID: <code>{traceId}</code>
          </div>
        )}
        <button type="button" onClick={loadPanel} style={{ marginTop: 8 }}>
          Retry
        </button>
      </div>
    );
  }

  const { whoami, change, evidence, auditEvents, syncStatus, coordination } = state;
  const { tenant, app, principal } = whoami;

  return (
    <div style={{ padding: 12, fontFamily: 'inherit', fontSize: 13 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
        <div style={{ fontWeight: 600 }}>ContextGuard (odin) — Change Record</div>
        <button
          type="button"
          onClick={handleRefreshSources}
          disabled={refreshing}
          style={{
            padding: '4px 10px',
            borderRadius: 3,
            border: '1px solid #0C66E4',
            background: refreshing ? '#F1F2F4' : '#0C66E4',
            color: refreshing ? '#626F86' : '#FFFFFF',
            cursor: refreshing ? 'default' : 'pointer',
            fontWeight: 500,
          }}
        >
          {refreshing ? 'Refreshing…' : 'Refresh sources'}
        </button>
      </div>

      {refreshError && (
        <div
          style={{
            padding: 8,
            marginBottom: 10,
            borderRadius: 3,
            background: '#FFECEB',
            color: '#AE2A19',
          }}
        >
          <strong>
            {refreshError.code === 'permission_denied'
              ? 'Permission denied'
              : `Refresh error (${refreshError.code})`}
          </strong>
          : {refreshError.message}
          {refreshError.traceId && (
            <div style={{ fontSize: 11, marginTop: 2 }}>
              Trace ID: <code>{refreshError.traceId}</code>
            </div>
          )}
        </div>
      )}

      {change.sync_status === 'stale' && (
        <div
          style={{
            padding: 8,
            marginBottom: 10,
            borderRadius: 3,
            background: '#FFF7D6',
            color: '#974F0C',
          }}
        >
          <strong>Source changed since last refresh</strong>
          {change.stale_reason ? ` (${change.stale_reason})` : ''}. Click{' '}
          <strong>Refresh sources</strong> to re-verify.
        </div>
      )}

      <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: 4 }}>
        <dt style={{ color: '#626F86' }}>Change ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{change.id}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Source</dt>
        <dd style={{ margin: 0 }}>
          <code>{change.source_external_id}</code> ({change.source_type})
        </dd>
        {change.title && (
          <>
            <dt style={{ color: '#626F86' }}>Title</dt>
            <dd style={{ margin: 0 }}>{change.title}</dd>
          </>
        )}
        <dt style={{ color: '#626F86' }}>Status</dt>
        <dd style={{ margin: 0 }}>
          {change.status} · <StatusBadge status={change.sync_status} />
        </dd>
        <dt style={{ color: '#626F86' }}>Source verified</dt>
        <dd style={{ margin: 0, color: change.source_verified ? '#216E4E' : '#974F0C' }}>
          {change.source_verified ? 'yes' : 'no — source not yet verified'}
        </dd>
      </dl>

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Evidence ({evidence.length})
      </div>
      {evidence.length === 0 ? (
        <div style={{ color: '#626F86' }}>
          No evidence fetched yet. Click <strong>Refresh sources</strong> to fetch authorized Jira
          and linked Confluence pages.
        </div>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {evidence.map((ev) => (
            <li key={ev.id} style={{ marginBottom: 6 }}>
              <div>
                <strong>{ev.source_type}</strong>: <code>{ev.source_external_id}</code>{' '}
                <StatusBadge status={ev.sync_status} />{' '}
                <span style={{ color: '#626F86', fontSize: 12 }}>
                  v: <code>{ev.source_version || '—'}</code> · observed {ev.observed_at}
                </span>
              </div>
              {ev.access_verified && ev.excerpt ? (
                <div style={{ color: '#44546F', fontSize: 12, marginTop: 2 }}>
                  {ev.excerpt.slice(0, 180)}
                  {ev.excerpt.length > 180 ? '…' : ''}
                </div>
              ) : (
                <div style={{ color: '#974F0C', fontSize: 12, marginTop: 2 }}>
                  Excerpt withheld (caller access not confirmed; metadata only).
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>Sync Health</div>
      {!syncStatus ? (
        <div style={{ color: '#626F86' }}>Sync status unavailable.</div>
      ) : (
        <div style={{ fontSize: 12, color: '#44546F' }}>
          <div>
            Evidence: {syncStatus.evidence.fresh} fresh · {syncStatus.evidence.stale} stale ·{' '}
            {syncStatus.evidence.unknown} unknown · {syncStatus.evidence.error} error
          </div>
          {syncStatus.connectors.length > 0 && (
            <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
              {syncStatus.connectors.map((c) => (
                <li key={c.source_type}>
                  <code>{c.source_type}</code> — last refresh:{' '}
                  {c.last_successful_refresh_at || 'never'} · last event:{' '}
                  {c.last_event_received_at || 'never'}
                  {c.last_error ? ` · last error: ${c.last_error}` : ''}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Coordination (Leases &amp; Agent Executions)
      </div>
      {coordError && (
        <div
          style={{
            padding: 8,
            marginBottom: 8,
            borderRadius: 3,
            background: '#FFECEB',
            color: '#AE2A19',
          }}
        >
          <strong>Error ({coordError.code})</strong>: {coordError.message}
        </div>
      )}
      {!coordination ? (
        <div style={{ color: '#626F86', fontSize: 12 }}>Coordination data unavailable.</div>
      ) : (
        <div style={{ fontSize: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Active / Frozen Leases ({coordination.leases.length})
          </div>
          {coordination.leases.length === 0 ? (
            <div style={{ color: '#626F86', marginBottom: 6 }}>No leases on this Change.</div>
          ) : (
            <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>
              {coordination.leases.map((l) => (
                <li key={l.id} style={{ marginBottom: 3 }}>
                  <code>{l.resource_path}</code> · <strong>{l.agent_name}</strong> ·{' '}
                  <code>{l.status}</code> · fence <code>#{l.fencing_token}</code> · exp{' '}
                  {l.expires_at}
                </li>
              ))}
            </ul>
          )}

          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Executions ({coordination.executions.length})
          </div>
          {coordination.executions.length === 0 ? (
            <div style={{ color: '#626F86', marginBottom: 6 }}>No agent executions yet.</div>
          ) : (
            <ul style={{ margin: '0 0 8px', paddingLeft: 18 }}>
              {coordination.executions.map((ex) => (
                <li key={ex.id} style={{ marginBottom: 4 }}>
                  <strong>{ex.agent_name}</strong> (v{ex.contract_version}) ·{' '}
                  <code>{ex.status}</code>
                  {ex.status === 'running' && (
                    <>
                      {' '}
                      {confirmRevokeId === ex.id ? (
                        <span>
                          <button
                            type="button"
                            disabled={revokingId === ex.id}
                            onClick={() => handleRevokeExecution(ex.id)}
                            style={{
                              marginLeft: 4,
                              padding: '1px 6px',
                              background: '#AE2A19',
                              color: '#FFF',
                              border: 'none',
                              borderRadius: 3,
                              cursor: 'pointer',
                            }}
                          >
                            {revokingId === ex.id ? 'Revoking…' : 'Confirm Revoke'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(null)}
                            style={{ marginLeft: 4, padding: '1px 6px' }}
                          >
                            Cancel
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmRevokeId(ex.id)}
                          style={{
                            marginLeft: 4,
                            padding: '1px 6px',
                            border: '1px solid #AE2A19',
                            color: '#AE2A19',
                            background: '#FFF',
                            borderRadius: 3,
                            cursor: 'pointer',
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </>
                  )}
                </li>
              ))}
            </ul>
          )}

          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            Recent Denied Attempts ({coordination.denied_attempts.length})
          </div>
          {coordination.denied_attempts.length === 0 ? (
            <div style={{ color: '#626F86' }}>No denied attempts recorded.</div>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {coordination.denied_attempts.slice(0, 5).map((d) => (
                <li key={d.id} style={{ marginBottom: 3, color: '#AE2A19' }}>
                  <code>{d.code}</code> on <code>{d.target}</code> ({d.tool}) — {d.reason}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>
        Recent Audit Events (last {auditEvents.length})
      </div>
      {auditEvents.length === 0 ? (
        <div style={{ color: '#626F86' }}>No audit events recorded yet.</div>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {auditEvents.map((ev) => (
            <li key={ev.id} style={{ marginBottom: 4 }}>
              <code>#{ev.seq}</code> <strong>{ev.action}</strong> ({ev.outcome}) —{' '}
              <span style={{ color: '#626F86', fontSize: 12 }}>
                {ev.created_at} · trace <code>{ev.trace_id || '—'}</code>
              </span>
            </li>
          ))}
        </ul>
      )}

      <div style={{ fontWeight: 600, marginTop: 14, marginBottom: 6 }}>Tenant Context</div>
      <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: 4 }}>
        <dt style={{ color: '#626F86' }}>Tenant UUID</dt>
        <dd style={{ margin: 0 }}>
          <code>{tenant?.id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Installation ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{tenant?.installation_id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Cloud ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{tenant?.cloud_id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Site URL</dt>
        <dd style={{ margin: 0 }}>{tenant?.site_url || '—'}</dd>
        <dt style={{ color: '#626F86' }}>App ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{app?.id || '—'}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Environment</dt>
        <dd style={{ margin: 0 }}>{app?.environment?.type || '—'}</dd>
        <dt style={{ color: '#626F86' }}>Principal</dt>
        <dd style={{ margin: 0 }}>
          <code>{principal || '—'}</code>
        </dd>
      </dl>
    </div>
  );
}

export default App;
