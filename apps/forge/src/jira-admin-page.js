import Resolver from '@forge/resolver';
import { invokeRemote } from '@forge/api';

const resolver = new Resolver();

async function forward(path, { method = 'GET', body = null, idempotencyKey = null } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
  }
  if (idempotencyKey) {
    headers['Idempotency-Key'] = idempotencyKey;
  }
  const res = await invokeRemote('odin-backend', {
    path,
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  let parsed = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }
  return { ok: res.ok, status: res.status, body: parsed };
}

resolver.define('getAdminOverview', async () => {
  return forward('/v1/admin/overview', { method: 'GET' });
});

resolver.define('deleteMyData', async ({ payload }) => {
  const { confirmSite, confirmPhrase, reason, idempotencyKey } = payload || {};
  return forward('/v1/admin/delete-my-data', {
    method: 'POST',
    idempotencyKey: idempotencyKey || `delete-${Date.now()}`,
    body: {
      confirm_site: confirmSite || '',
      confirm_phrase: confirmPhrase || '',
      reason: reason || 'admin_requested',
    },
  });
});

export const handler = resolver.getDefinitions();
