import React, { useCallback, useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';

const cardStyle = {
  border: '1px solid #dfe1e6',
  borderRadius: 6,
  padding: 16,
  marginBottom: 16,
  background: '#ffffff',
};

const badgeStyle = (tone) => {
  const palette = {
    ok: { bg: '#e3fcef', fg: '#006644' },
    warn: { bg: '#fffae6', fg: '#974f0c' },
    err: { bg: '#ffebe6', fg: '#bf2600' },
    neutral: { bg: '#f4f5f7', fg: '#42526e' },
  }[tone] || { bg: '#f4f5f7', fg: '#42526e' };
  return {
    display: 'inline-block',
    padding: '2px 8px',
    borderRadius: 4,
    fontSize: 12,
    fontWeight: 600,
    background: palette.bg,
    color: palette.fg,
  };
};

function App() {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [overview, setOverview] = useState(null);

  const [showDeleteForm, setShowDeleteForm] = useState(false);
  const [confirmSite, setConfirmSite] = useState('');
  const [confirmPhrase, setConfirmPhrase] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState(null);
  const [deleteReceipt, setDeleteReceipt] = useState(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await invoke('getAdminOverview');
      if (!res || !res.ok) {
        const code = res?.body?.error?.code || `http_${res?.status || 'error'}`;
        const message = res?.body?.error?.message || 'Unable to load admin overview';
        setError({ code, message });
        setOverview(null);
      } else {
        setOverview(res.body);
      }
    } catch (err) {
      setError({ code: 'bridge_error', message: err?.message || 'Unexpected bridge error' });
      setOverview(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  async function handleDeleteData(e) {
    e.preventDefault();
    setDeleting(true);
    setDeleteError(null);
    try {
      const res = await invoke('deleteMyData', {
        confirmSite,
        confirmPhrase,
        reason: 'site_admin_ui_request',
        idempotencyKey: `admin-delete-${overview?.tenant?.id || 'site'}-${Date.now()}`,
      });
      if (!res || !res.ok) {
        const code = res?.body?.error?.code || `http_${res?.status || 'error'}`;
        const message = res?.body?.error?.message || 'Deletion failed';
        setDeleteError({ code, message });
      } else {
        setDeleteReceipt(res.body);
        setShowDeleteForm(false);
        setConfirmSite('');
        setConfirmPhrase('');
        await loadOverview();
      }
    } catch (err) {
      setDeleteError({ code: 'bridge_error', message: err?.message || 'Deletion request failed' });
    } finally {
      setDeleting(false);
    }
  }

  if (loading) {
    return (
      <div style={{ padding: 24, fontFamily: 'system-ui, sans-serif' }}>
        <h2>ContextGuard (odin) — Administration</h2>
        <p>Loading site health, installations, and retention status...</p>
      </div>
    );
  }

  if (error) {
    const isPerm = error.code === 'permission_denied' || error.code === 'unauthenticated';
    return (
      <div style={{ padding: 24, fontFamily: 'system-ui, sans-serif', maxWidth: 820 }}>
        <h2>ContextGuard (odin) — Administration</h2>
        <div style={{ ...cardStyle, borderColor: '#ff5630', background: '#ffebe6' }}>
          <strong>{isPerm ? 'Permission denied' : 'Unable to reach ContextGuard backend'}</strong>
          <p style={{ margin: '8px 0' }}>
            Error code: <code>{error.code}</code> — {error.message}
          </p>
          <button type="button" onClick={loadOverview}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  const conn = overview?.connection || {};
  const tenant = overview?.tenant || {};
  const counts = overview?.stored_data_counts || {};
  const retention = overview?.retention || {};
  const expectedSite = tenant.expected_confirm_site || tenant.cloud_id || '';
  const hasConnectorErrors = (conn.connectors || []).some((c) => Boolean(c.last_error));

  return (
    <div style={{ padding: 24, fontFamily: 'system-ui, sans-serif', maxWidth: 900, color: '#172b4d' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <div>
          <h2 style={{ margin: 0 }}>ContextGuard (odin) — Site Administration</h2>
          <div style={{ fontSize: 13, color: '#5e6c84', marginTop: 4 }}>
            Backend v{overview?.app_version || '0.5.0'} · Forge v{overview?.forge_app_version || 'unknown'} ·
            External backend (not Runs on Atlassian)
          </div>
        </div>
        <button type="button" onClick={loadOverview}>
          Refresh
        </button>
      </div>

      {deleteReceipt && (
        <div style={{ ...cardStyle, borderColor: '#00875a', background: '#e3fcef' }}>
          <strong>Tenant data purged</strong>
          <p style={{ margin: '6px 0 0' }}>
            Status: <code>{deleteReceipt.status}</code> · Non-personal receipt hash:{' '}
            <code>{deleteReceipt.cloud_id_hash?.slice(0, 16)}…</code>
          </p>
        </div>
      )}

      {/* 1. Connection & Sync Health */}
      <div style={cardStyle}>
        <h3 style={{ marginTop: 0 }}>Connection &amp; Sync Health</h3>
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', marginBottom: 12 }}>
          <div>
            API:{' '}
            <span style={badgeStyle(conn.api_reachable ? 'ok' : 'err')}>
              {conn.api_reachable ? 'Reachable' : 'Unreachable'}
            </span>
          </div>
          <div>
            Worker heartbeat:{' '}
            <span style={badgeStyle(conn.worker_heartbeat_ok ? 'ok' : 'warn')}>
              {conn.worker_heartbeat_ok ? 'Healthy' : 'Stale / Not reporting'}
            </span>
          </div>
          <div>
            Sync state:{' '}
            <span style={badgeStyle(hasConnectorErrors ? 'warn' : 'ok')}>
              {hasConnectorErrors ? 'Partial sync (errors present)' : 'Healthy'}
            </span>
          </div>
        </div>
        <div style={{ fontSize: 13, color: '#42526e' }}>
          <div>Worker last seen: {conn.worker_last_seen_at || 'Not yet recorded'}</div>
          <div>Last event received: {conn.last_event_received_at || 'None yet'}</div>
          <div>Last successful refresh: {conn.last_successful_refresh_at || 'None yet'}</div>
        </div>
      </div>

      {/* 2. Tenant Status & Installations */}
      <div style={cardStyle}>
        <h3 style={{ marginTop: 0 }}>Tenant &amp; Product Installations</h3>
        <div style={{ fontSize: 13, marginBottom: 12 }}>
          <div>
            Site: <strong>{tenant.site_url || tenant.cloud_id}</strong> ({tenant.environment}) · Status:{' '}
            <span style={badgeStyle(tenant.status === 'active' ? 'ok' : 'warn')}>
              {tenant.status}
            </span>
          </div>
          <div style={{ color: '#5e6c84' }}>
            Tenant UUID: <code>{tenant.id}</code> · Cloud ID: <code>{tenant.cloud_id}</code>
          </div>
        </div>
        {(tenant.installations || []).length === 0 ? (
          <p style={{ color: '#5e6c84', fontSize: 13 }}>No product installations recorded yet.</p>
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #dfe1e6' }}>
                <th style={{ padding: '6px 4px' }}>Product</th>
                <th style={{ padding: '6px 4px' }}>Installation ID</th>
                <th style={{ padding: '6px 4px' }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {tenant.installations.map((inst) => (
                <tr key={inst.installation_id} style={{ borderBottom: '1px solid #f4f5f7' }}>
                  <td style={{ padding: '6px 4px' }}>{inst.product}</td>
                  <td style={{ padding: '6px 4px' }}>
                    <code>{inst.installation_id}</code>
                  </td>
                  <td style={{ padding: '6px 4px' }}>
                    <span style={badgeStyle(inst.status === 'active' ? 'ok' : 'neutral')}>
                      {inst.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* 3. Stored Data Summary (Counts Only, No Content) */}
      <div style={cardStyle}>
        <h3 style={{ marginTop: 0 }}>Stored Data Inventory (Counts Only)</h3>
        <p style={{ fontSize: 13, color: '#5e6c84', marginTop: 0 }}>
          ContextGuard stores bounded excerpts, SHA-256 hashes, decisions, and governance metadata — never full Jira/Confluence documents or Atlassian OAuth tokens.
        </p>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
          {[
            ['Changes', counts.changes ?? 0],
            ['Evidence items', counts.evidence ?? 0],
            ['Decisions', counts.decisions ?? 0],
            ['Registered agents', counts.agents ?? 0],
            ['Active leases', counts.active_leases ?? 0],
            ['Audit events', counts.audit_events ?? 0],
          ].map(([label, val]) => (
            <div key={label} style={{ background: '#f4f5f7', padding: 10, borderRadius: 4 }}>
              <div style={{ fontSize: 12, color: '#5e6c84' }}>{label}</div>
              <div style={{ fontSize: 20, fontWeight: 700 }}>{val}</div>
            </div>
          ))}
        </div>
      </div>

      {/* 4. Retention & Data Deletion */}
      <div style={{ ...cardStyle, borderColor: '#ffbdad' }}>
        <h3 style={{ marginTop: 0, color: '#bf2600' }}>Data Retention &amp; Deletion</h3>
        <p style={{ fontSize: 13 }}>
          Uninstalling all ContextGuard product installations schedules automatic data deletion after{' '}
          <strong>{retention.grace_period_days ?? 30} days</strong>. Strategy:{' '}
          <code>{retention.deletion_strategy || 'tombstone_and_purge'}</code> (purges all tenant data
          and audit payloads while keeping only a minimal non-personal deletion receipt).
        </p>
        {!overview?.self_service_delete_enabled ? (
          <div style={{ padding: 12, background: '#f4f5f7', borderRadius: 4, fontSize: 13 }}>
            <strong>How to delete your site&apos;s data:</strong>
            <ol style={{ margin: '6px 0 0', paddingLeft: 18, lineHeight: 1.7 }}>
              <li>
                Open <strong>Atlassian Administration / Manage Apps</strong> and uninstall{' '}
                <strong>odin</strong> from every product where it is installed (Jira and Confluence).
              </li>
              <li>
                Uninstalling the last active installation automatically revokes all agent credentials
                and leases and schedules permanent tenant data deletion after the{' '}
                {retention.grace_period_days ?? 30}-day grace period.
              </li>
              <li>
                For immediate erasure before the grace period ends, contact support (see{' '}
                <code>docs/product/support.md</code>) with your site Cloud ID:{' '}
                <code>{tenant.cloud_id}</code>.
              </li>
            </ol>
          </div>
        ) : !showDeleteForm ? (
          <button
            type="button"
            style={{ background: '#de350b', color: '#fff', border: 'none', padding: '8px 14px', borderRadius: 4, cursor: 'pointer' }}
            onClick={() => setShowDeleteForm(true)}
          >
            Delete my data immediately
          </button>
        ) : (
          <form onSubmit={handleDeleteData} style={{ marginTop: 12, padding: 12, background: '#ffebe6', borderRadius: 4 }}>
            <p style={{ fontSize: 13, marginTop: 0 }}>
              <strong>Destructive action:</strong> This permanently deletes all Changes, Evidence,
              Decisions, Agents, Leases, and Audit Events for this site. Type{' '}
              <code>{expectedSite}</code> and <code>DELETE MY DATA</code> to confirm.
            </p>
            <div style={{ marginBottom: 8 }}>
              <label style={{ display: 'block', fontSize: 12, fontWeight: 600 }}>Site hostname</label>
              <input
                type="text"
                value={confirmSite}
                onChange={(e) => setConfirmSite(e.target.value)}
                placeholder={expectedSite}
                style={{ width: '100%', padding: 6, boxSizing: 'border-box' }}
                required
              />
            </div>
            <div style={{ marginBottom: 8 }}>
              <label style={{ display: 'block', fontSize: 12, fontWeight: 600 }}>Confirmation phrase</label>
              <input
                type="text"
                value={confirmPhrase}
                onChange={(e) => setConfirmPhrase(e.target.value)}
                placeholder="DELETE MY DATA"
                style={{ width: '100%', padding: 6, boxSizing: 'border-box' }}
                required
              />
            </div>
            {deleteError && (
              <p style={{ color: '#bf2600', fontSize: 13 }}>
                Error <code>{deleteError.code}</code>: {deleteError.message}
              </p>
            )}
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="submit"
                disabled={deleting}
                style={{ background: '#bf2600', color: '#fff', border: 'none', padding: '6px 12px', borderRadius: 4, cursor: 'pointer' }}
              >
                {deleting ? 'Deleting...' : 'Confirm permanent deletion'}
              </button>
              <button type="button" onClick={() => setShowDeleteForm(false)} disabled={deleting}>
                Cancel
              </button>
            </div>
          </form>
        )}
      </div>

      {/* 5. Trust, Privacy & Documentation Links */}
      <div style={cardStyle}>
        <h3 style={{ marginTop: 0 }}>Trust, Privacy &amp; Documentation</h3>
        <ul style={{ fontSize: 13, margin: 0, paddingLeft: 18, lineHeight: 1.8 }}>
          <li>User Guide &amp; MCP Setup: <code>docs/product/user-guide.md</code></li>
          <li>Privacy Policy: <code>docs/legal/privacy-policy.md</code></li>
          <li>Data Processing &amp; Sub-processors: <code>docs/legal/data-processing.md</code></li>
          <li>Terms of Service: <code>docs/legal/terms.md</code></li>
          <li>Security Policy &amp; Contact: <code>SECURITY.md</code></li>
          <li>Support &amp; SLA: <code>docs/product/support.md</code></li>
        </ul>
      </div>
    </div>
  );
}

export default App;
