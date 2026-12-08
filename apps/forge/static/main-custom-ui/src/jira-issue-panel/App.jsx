import React, { useCallback, useEffect, useState } from 'react';
import { invokeRemote } from '@forge/bridge';

function classifyThrownError(err) {
  const message = err instanceof Error ? err.message : String(err);
  if (message.includes('Forge Invocation Token')) {
    return { code: 'unauthenticated', message, traceId: null };
  }
  return { code: 'source_unavailable', message, traceId: null };
}

function App() {
  const [state, setState] = useState({ status: 'loading', data: null, error: null });

  const loadWhoami = useCallback(async () => {
    setState({ status: 'loading', data: null, error: null });
    try {
      const res = await invokeRemote({
        path: '/v1/whoami',
        method: 'GET',
      });
      if (res.status >= 200 && res.status < 300 && res.body) {
        setState({ status: 'ok', data: res.body, error: null });
        return;
      }
      const apiErr = res.body && res.body.error ? res.body.error : null;
      setState({
        status: 'error',
        data: null,
        error: {
          code: apiErr?.code || 'source_unavailable',
          message: apiErr?.message || `Remote returned HTTP ${res.status}`,
          traceId: apiErr?.trace_id || null,
        },
      });
    } catch (err) {
      setState({ status: 'error', data: null, error: classifyThrownError(err) });
    }
  }, []);

  useEffect(() => {
    loadWhoami();
  }, [loadWhoami]);

  if (state.status === 'loading') {
    return <div style={{ padding: 12 }}>Loading tenant context from odin backend...</div>;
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
        <button type="button" onClick={loadWhoami} style={{ marginTop: 8 }}>
          Retry
        </button>
      </div>
    );
  }

  const { tenant, app, principal } = state.data;
  return (
    <div style={{ padding: 12, fontFamily: 'inherit', fontSize: 13 }}>
      <div style={{ fontWeight: 600, marginBottom: 8 }}>ContextGuard (odin) — Tenant Context</div>
      <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: 4 }}>
        <dt style={{ color: '#626F86' }}>Installation ID</dt>
        <dd style={{ margin: 0 }}><code>{tenant?.installation_id || '—'}</code></dd>
        <dt style={{ color: '#626F86' }}>Cloud ID</dt>
        <dd style={{ margin: 0 }}><code>{tenant?.cloud_id || '—'}</code></dd>
        <dt style={{ color: '#626F86' }}>Site URL</dt>
        <dd style={{ margin: 0 }}>{tenant?.site_url || '—'}</dd>
        <dt style={{ color: '#626F86' }}>App ID</dt>
        <dd style={{ margin: 0 }}><code>{app?.id || '—'}</code></dd>
        <dt style={{ color: '#626F86' }}>Environment</dt>
        <dd style={{ margin: 0 }}>{app?.environment?.type || '—'}</dd>
        <dt style={{ color: '#626F86' }}>Principal</dt>
        <dd style={{ margin: 0 }}><code>{principal || '—'}</code></dd>
      </dl>
    </div>
  );
}

export default App;
