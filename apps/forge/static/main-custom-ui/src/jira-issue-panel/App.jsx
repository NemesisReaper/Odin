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

function App() {
  const [state, setState] = useState({
    status: 'loading',
    whoami: null,
    issueKey: null,
    change: null,
    auditEvents: [],
    error: null,
  });

  const loadPanel = useCallback(async () => {
    setState({
      status: 'loading',
      whoami: null,
      issueKey: null,
      change: null,
      auditEvents: [],
      error: null,
    });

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
        setState({
          status: 'error',
          whoami,
          issueKey: null,
          change: null,
          auditEvents: [],
          error: {
            code: 'validation_error',
            message: 'Issue key not found in Forge view context (extension.issue.key)',
            traceId: null,
          },
        });
        return;
      }

      const tenantKey = whoami.tenant?.id || whoami.tenant?.installation_id || 'unknown';
      const idempotencyKey = `issue-panel:v1:${tenantKey}:${issueKey}`;

      const changeRes = await invokeRemote({
        path: '/v1/changes',
        method: 'POST',
        headers: {
          'Idempotency-Key': idempotencyKey,
        },
        body: {
          source_type: 'jira_issue',
          source_external_id: issueKey,
        },
      });

      if (changeRes.status < 200 || changeRes.status >= 300 || !changeRes.body) {
        setState({
          status: 'error',
          whoami,
          issueKey,
          change: null,
          auditEvents: [],
          error: extractResponseError(changeRes),
        });
        return;
      }

      const change = changeRes.body;
      const auditRes = await invokeRemote({
        path: `/v1/changes/${change.id}/audit?limit=5&offset=0`,
        method: 'GET',
      });

      if (auditRes.status < 200 || auditRes.status >= 300 || !auditRes.body) {
        setState({
          status: 'error',
          whoami,
          issueKey,
          change,
          auditEvents: [],
          error: extractResponseError(auditRes),
        });
        return;
      }

      setState({
        status: 'ok',
        whoami,
        issueKey,
        change,
        auditEvents: auditRes.body.items || [],
        error: null,
      });
    } catch (err) {
      setState((prev) => ({
        ...prev,
        status: 'error',
        error: classifyThrownError(err),
      }));
    }
  }, []);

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

  const { whoami, change, auditEvents } = state;
  const { tenant, app, principal } = whoami;

  return (
    <div style={{ padding: 12, fontFamily: 'inherit', fontSize: 13 }}>
      <div style={{ fontWeight: 600, marginBottom: 8 }}>ContextGuard (odin) — Change Record</div>
      <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: 4 }}>
        <dt style={{ color: '#626F86' }}>Change ID</dt>
        <dd style={{ margin: 0 }}>
          <code>{change.id}</code>
        </dd>
        <dt style={{ color: '#626F86' }}>Source</dt>
        <dd style={{ margin: 0 }}>
          <code>{change.source_external_id}</code> ({change.source_type})
        </dd>
        <dt style={{ color: '#626F86' }}>Status</dt>
        <dd style={{ margin: 0 }}>{change.status}</dd>
        <dt style={{ color: '#626F86' }}>Verification</dt>
        <dd style={{ margin: 0, color: change.source_verified ? '#216E4E' : '#974F0C' }}>
          {change.source_verified ? 'source verified' : 'source not yet verified'}
        </dd>
      </dl>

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
