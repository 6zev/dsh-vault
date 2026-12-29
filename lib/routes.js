// Settings routes (0.2.1 guard). Plugin routes are not behind the
// host token gate in every version, so EVERY route (state included)
// requires all of:
//  - plugin enabled in config (disabled = routes dead);
//  - custom header `x-dsh-vault: 1` — a simple cross-site form/fetch
//    or DNS-rebinding page cannot set it without a CORS preflight the
//    route never grants;
//  - an Origin header present and matching Host (no-Origin curl/LAN
//    callers are rejected; sec-fetch-site: cross-site too).
// Residual: a LAN attacker who can set headers freely is equivalent
// to UI access — keep dsh itself behind its auth/reverse proxy.
// Secrets accepted on write, never returned; errors scrubbed.
import { toLosslessJson } from './json.js';
import { publicEntry } from './store.js';

const MAX_BODY_BYTES = 256 * 1024;

function headerValue(req, name) {
  const headers = req?.headers ?? {};
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase()) {
      return Array.isArray(value) ? value[0] : value;
    }
  }
  return undefined;
}

export function isSameOriginRequest(req) {
  const fetchSite = headerValue(req, 'sec-fetch-site');
  if (typeof fetchSite === 'string' && fetchSite.toLowerCase() === 'cross-site') return false;
  const host = headerValue(req, 'host');
  if (typeof host !== 'string' || host.length === 0) return false;
  // Origin is REQUIRED (0.2.1): absent Origin used to pass, letting
  // curl/LAN callers mutate the vault when routes sat outside the
  // host token gate. Referer is not a substitute.
  const origin = headerValue(req, 'origin');
  if (typeof origin !== 'string' || origin.length === 0 || origin === 'null') return false;
  let parsed;
  try { parsed = new URL(origin); } catch { return false; }
  return parsed.host.toLowerCase() === host.toLowerCase();
}

export function hasVaultHeader(req) {
  return headerValue(req, 'x-dsh-vault') === '1';
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(toLosslessJson(payload));
  if (typeof res.writeHead === 'function') {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  } else {
    res.statusCode = status;
    res.setHeader?.('content-type', 'application/json; charset=utf-8');
    res.setHeader?.('cache-control', 'no-store');
  }
  res.end(body);
}

async function readJsonBody(req) {
  if (req.body !== undefined && req.body !== null && typeof req.body === 'object') return req.body;
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) throw new Error('request body too large');
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text ? JSON.parse(text) : {};
}

export function createVaultRoutes({ store, service, logger, enabled } = {}) {
  const isEnabled = () => (typeof enabled === 'function' ? enabled() : enabled !== false);
  const guard = (req, res, method) => {
    if (req.method !== method) {
      sendJson(res, 405, { ok: false, error: `method not allowed; use ${method}` });
      return false;
    }
    if (!isEnabled()) {
      sendJson(res, 403, { ok: false, error: 'dsh-vault is disabled in plugin config' });
      return false;
    }
    if (!hasVaultHeader(req)) {
      sendJson(res, 403, { ok: false, error: 'missing x-dsh-vault header' });
      return false;
    }
    if (!isSameOriginRequest(req)) {
      sendJson(res, 403, { ok: false, error: 'cross-origin request rejected' });
      return false;
    }
    return true;
  };
  const fail = (res, error, status = 400) => {
    const message = service.scrubber.scrub(error?.message ?? String(error));
    logger?.warn?.(`dsh-vault: route failed (${message})`);
    sendJson(res, status, { ok: false, error: message });
  };
  const state = () => {
    const pending = store.pending();
    return {
      ok: true,
      entries: store.listEntries(),
      settings: store.settings(),
      keySource: store.keySource ?? (process.env.DSH_VAULT_KEY ? 'env' : 'keyfile'),
      requests: pending.requests.filter((r) => r.status === 'pending'),
      approvals: pending.approvals.filter((a) => a.status === 'pending'),
      audit: store.auditRecent(30),
    };
  };
  const post = (path, handler) => ({
    kind: 'exact',
    path,
    async handler(req, res) {
      if (!guard(req, res, 'POST')) return;
      try {
        const body = await readJsonBody(req);
        sendJson(res, 200, { ok: true, ...(await handler(body)), ...state() });
      } catch (error) {
        fail(res, error);
      }
    },
  });

  return [
    {
      kind: 'exact',
      path: '/dsh-vault/state',
      async handler(req, res) {
        if (!guard(req, res, 'GET')) return;
        try { sendJson(res, 200, state()); } catch (error) { fail(res, error); }
      },
    },
    post('/dsh-vault/entries', (body) => ({ entry: store.create(body) })),
    post('/dsh-vault/entries/update', (body) => ({ entry: store.update(body.id, body) })),
    post('/dsh-vault/entries/delete', (body) => ({ deleted: store.delete(body.id) })),
    post('/dsh-vault/requests/fill', (body) => ({ entry: service.fillRequest(body.requestId, body) })),
    post('/dsh-vault/requests/deny', (body) => ({ request: service.denyRequest(body.requestId) })),
    post('/dsh-vault/approvals/decide', (body) => ({
      approval: service.decideApproval(body.approvalId, body.approve === true),
    })),
    post('/dsh-vault/settings', (body) => ({ settings: store.saveSettings(body) })),
    post('/dsh-vault/rotate', () => ({ rotated: store.rotateKey() })),
  ];
}

export { publicEntry };
