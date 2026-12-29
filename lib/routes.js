// Settings routes (0.2.1 guard, proxy-aware since 0.2.4). Plugin
// routes are not behind the host token gate in every version, so
// EVERY route (state included) requires all of:
//  - plugin enabled in config (disabled = routes dead);
//  - custom header `x-dsh-vault: 1` — a simple cross-site form/fetch
//    cannot set it without a CORS preflight the route never grants;
//  - same-origin evidence (see guardDecision): Origin matching Host,
//    or — behind a reverse proxy, where Origin carries the public
//    domain and Host the internal one — Origin matching the proxy's
//    X-Forwarded-Host / Forwarded host= plus browser fetch metadata;
//    browsers omit Origin on same-origin GET, so absent Origin is
//    accepted only with sec-fetch-site: same-origin/none.
//    sec-fetch-site: cross-site is always rejected, and a caller
//    with neither Origin nor fetch metadata (curl/LAN) is rejected.
// Residual: a LAN attacker who can set headers freely (including
// spoofed forwarded/fetch-metadata headers) is equivalent to UI
// access, and a DNS-rebinding page is same-origin to itself — keep
// dsh itself behind its auth/reverse proxy, and have the proxy
// overwrite (not append-trust) X-Forwarded-Host.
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

/** Validate a Host / forwarded-host value: host[:port], no scheme/path/userinfo. */
function normalizeHostValue(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  if (!trimmed || /[\s/@\\]/.test(trimmed)) return null;
  let parsed;
  try { parsed = new URL(`http://${trimmed}`); } catch { return null; }
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
  return parsed.host.toLowerCase() === trimmed ? trimmed : null;
}

/**
 * Proxy-reported client-facing host: first X-Forwarded-Host value
 * and/or Forwarded host= of the first element. Returns
 * { host } | { error } | {} when no forwarded header is present.
 * Malformed values and XFH-vs-Forwarded conflicts are errors —
 * a proxy that reports two different public hosts is not trusted.
 */
function forwardedHost(req) {
  const candidates = [];
  const xfh = headerValue(req, 'x-forwarded-host');
  if (xfh !== undefined) {
    const first = String(xfh).split(',')[0];
    const normalized = normalizeHostValue(first);
    if (!normalized) return { error: 'malformed x-forwarded-host' };
    candidates.push(normalized);
  }
  const forwarded = headerValue(req, 'forwarded');
  if (forwarded !== undefined) {
    const firstElement = String(forwarded).split(',')[0];
    const match = /(?:^|;)\s*host\s*=\s*("[^"]*"|[^;]*)/i.exec(firstElement);
    if (match) {
      const raw = match[1].trim().replace(/^"|"$/g, '');
      const normalized = normalizeHostValue(raw);
      if (!normalized) return { error: 'malformed Forwarded host' };
      candidates.push(normalized);
    }
  }
  if (candidates.length === 2 && candidates[0] !== candidates[1]) {
    return { error: 'conflicting forwarded hosts' };
  }
  return candidates.length ? { host: candidates[0] } : {};
}

/**
 * Same-origin evidence decision (0.2.4). The custom x-dsh-vault
 * header is checked separately by the guard; this decides whether
 * Origin / fetch metadata prove the browser page is dsh itself:
 *  - sec-fetch-site: cross-site → always reject;
 *  - Origin present → its host must equal Host, or the proxy's
 *    forwarded host when browser fetch metadata (same-origin /
 *    same-site / none) corroborates a real browser behind a proxy
 *    (a bare curl spoofing X-Forwarded-Host has no fetch metadata);
 *  - Origin absent (browser same-origin GET) → require
 *    sec-fetch-site: same-origin/none; neither header (curl) rejects.
 */
export function guardDecision(req) {
  const fetchSiteRaw = headerValue(req, 'sec-fetch-site');
  const fetchSite = typeof fetchSiteRaw === 'string' ? fetchSiteRaw.trim().toLowerCase() : '';
  if (fetchSite === 'cross-site') return { ok: false, reason: 'sec-fetch-site cross-site' };
  const host = normalizeHostValue(headerValue(req, 'host'));
  if (!host) return { ok: false, reason: 'missing or malformed Host' };
  const forwarded = forwardedHost(req);
  if (forwarded.error) return { ok: false, reason: forwarded.error };
  const origin = headerValue(req, 'origin');
  if (origin === undefined || origin === '') {
    if (fetchSite === 'same-origin' || fetchSite === 'none') return { ok: true };
    return { ok: false, reason: 'missing Origin and fetch metadata' };
  }
  if (typeof origin !== 'string' || origin === 'null') {
    return { ok: false, reason: 'malformed Origin' };
  }
  let parsed;
  try { parsed = new URL(origin); } catch { return { ok: false, reason: 'malformed Origin' }; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: 'malformed Origin' };
  }
  const originHost = parsed.host.toLowerCase();
  if (originHost === host) return { ok: true };
  if (forwarded.host && originHost === forwarded.host) {
    if (fetchSite === 'same-origin' || fetchSite === 'same-site' || fetchSite === 'none') {
      return { ok: true };
    }
    return { ok: false, reason: 'forwarded host without fetch metadata' };
  }
  return { ok: false, reason: 'Origin host does not match Host or forwarded host' };
}

export function isSameOriginRequest(req) {
  return guardDecision(req).ok;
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
  // Guard rejections are logged with the evidence headers (never
  // secrets) so a proxy misconfiguration is diagnosable from the
  // dsh log instead of a generic Settings failure.
  const logRejection = (req, reason) => {
    const clean = (value) => String(value ?? '-').replace(/[^\x20-\x7e]/g, '?').slice(0, 200);
    logger?.warn?.(
      `dsh-vault: route guard rejected ${clean(req.method)} ${clean(req.url)}: ${reason} `
      + `(origin=${clean(headerValue(req, 'origin'))} host=${clean(headerValue(req, 'host'))} `
      + `x-forwarded-host=${clean(headerValue(req, 'x-forwarded-host'))} `
      + `forwarded=${clean(headerValue(req, 'forwarded'))} `
      + `sec-fetch-site=${clean(headerValue(req, 'sec-fetch-site'))})`,
    );
  };
  const guard = (req, res, method) => {
    if (req.method !== method) {
      sendJson(res, 405, { ok: false, error: `method not allowed; use ${method}` });
      return false;
    }
    if (!isEnabled()) {
      logRejection(req, 'plugin disabled');
      sendJson(res, 403, { ok: false, error: 'dsh-vault is disabled in plugin config' });
      return false;
    }
    if (!hasVaultHeader(req)) {
      logRejection(req, 'missing x-dsh-vault header');
      sendJson(res, 403, { ok: false, error: 'missing x-dsh-vault header' });
      return false;
    }
    const decision = guardDecision(req);
    if (!decision.ok) {
      logRejection(req, decision.reason);
      sendJson(res, 403, { ok: false, error: `cross-origin request rejected (${decision.reason})` });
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
