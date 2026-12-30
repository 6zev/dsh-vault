// Settings routes (0.2.1 guard, proxy-aware since 0.2.4, method-
// aware since 0.2.5). Plugin routes are not behind the host token
// gate in every version, so EVERY route (state included) requires:
//  - plugin enabled in config (disabled = routes dead);
//  - custom header `x-dsh-vault: 1` — a simple cross-site form/fetch
//    cannot set it without a CORS preflight the route never grants;
//  - same-origin evidence (see guardDecision): Origin matching Host,
//    or — behind a reverse proxy, where Origin carries the public
//    domain and Host the internal one — Origin matching the proxy's
//    X-Forwarded-Host / Forwarded host= corroborated by
//    sec-fetch-site: same-origin ONLY (same-site/none never
//    corroborate forwarded; the LAST forwarded value wins, since an
//    appending proxy puts the client-supplied value first);
//    browsers omit Origin on same-origin GET, so absent Origin is
//    accepted with sec-fetch-site: same-origin, plus none for GET
//    only (a real client fetch never sends none; mutate never does).
//    sec-fetch-site is allowlisted (absent = older browser, judged
//    by Origin), and a caller with neither Origin nor fetch
//    metadata (curl/LAN) is rejected.
// Residual: a LAN attacker who can set headers freely (including
// spoofed forwarded/fetch-metadata headers) is equivalent to UI
// access, and a DNS-rebinding page is same-origin to itself — keep
// dsh itself behind its auth/reverse proxy, and have the proxy
// overwrite (not append-trust) X-Forwarded-Host and Forwarded.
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

/**
 * Validate a Host / forwarded-host value: host[:port], no
 * scheme/path/userinfo. Canonical form drops a default port
 * (:80/:443 ≡ no port, matching how browsers serialize Origin),
 * so Host `vault.example.com:443` equals Origin
 * `https://vault.example.com`.
 */
function normalizeHostValue(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  if (!trimmed || /[\s/@\\]/.test(trimmed)) return null;
  let parsed;
  try { parsed = new URL(`http://${trimmed}`); } catch { return null; }
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
  const canonical = (parsed.port === '' || parsed.port === '80' || parsed.port === '443')
    ? parsed.hostname.toLowerCase()
    : `${parsed.hostname.toLowerCase()}:${parsed.port}`;
  // The input must already be the canonical host or canonical plus
  // an explicit default port — anything URL parsing rewrote (e.g.
  // 0x7f.0.0.1 → 127.0.0.1) is malformed here.
  if (trimmed !== canonical && trimmed !== `${canonical}:80` && trimmed !== `${canonical}:443`) {
    return null;
  }
  return canonical;
}

/** Split on a delimiter that appears outside quoted-strings. */
function splitOutsideQuotes(value, delimiter) {
  const parts = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (inQuotes && ch === '\\' && i + 1 < value.length) {
      current += ch + value[i + 1];
      i += 1;
    } else if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
    } else if (ch === delimiter && !inQuotes) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  parts.push(current);
  return parts;
}

/**
 * Proxy-reported client-facing host: LAST X-Forwarded-Host value
 * and/or Forwarded host= of the LAST element. An appending proxy
 * puts the client-supplied value first and its own last, so the
 * first value is attacker-controlled; the proxy should overwrite
 * these headers outright (README). Returns { host } | { error } |
 * {} when no forwarded header is present. Malformed values and
 * XFH-vs-Forwarded conflicts are errors — but only consulted when
 * Origin does not already match Host (see guardDecision).
 */
function forwardedHost(req) {
  const candidates = [];
  const xfh = headerValue(req, 'x-forwarded-host');
  if (xfh !== undefined && String(xfh).trim() !== '') {
    const values = String(xfh).split(',');
    const normalized = normalizeHostValue(values[values.length - 1]);
    if (!normalized) return { error: 'malformed x-forwarded-host' };
    candidates.push(normalized);
  }
  const forwarded = headerValue(req, 'forwarded');
  if (forwarded !== undefined && String(forwarded).trim() !== '') {
    const elements = splitOutsideQuotes(String(forwarded), ',');
    const lastElement = elements[elements.length - 1];
    for (const param of splitOutsideQuotes(lastElement, ';')) {
      const eq = param.indexOf('=');
      if (eq < 0 || param.slice(0, eq).trim().toLowerCase() !== 'host') continue;
      let raw = param.slice(eq + 1).trim();
      if (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2) {
        raw = raw.slice(1, -1).replace(/\\(.)/g, '$1');
      }
      const normalized = normalizeHostValue(raw);
      if (!normalized) return { error: 'malformed Forwarded host' };
      candidates.push(normalized);
      break;
    }
  }
  if (candidates.length === 2 && candidates[0] !== candidates[1]) {
    return { error: 'conflicting forwarded hosts' };
  }
  return candidates.length ? { host: candidates[0] } : {};
}

/**
 * Same-origin evidence decision (0.2.5, method-aware). The custom
 * x-dsh-vault header is checked separately by the guard; this
 * decides whether Origin / fetch metadata prove the browser page
 * is dsh itself:
 *  - sec-fetch-site allowlist: absent (older browser, judged by
 *    Origin), same-origin, or none for GET only. cross-site,
 *    same-site, duplicate-joined and garbage values reject — a
 *    sibling-subdomain page is same-site, never same-origin, and
 *    a real client fetch never sends none (user navigation does,
 *    and navigation cannot set the custom header or POST JSON);
 *  - Origin present → its host must equal Host (forwarded headers
 *    not consulted, so a malformed/conflicting one cannot veto a
 *    direct match), or the proxy's forwarded host corroborated by
 *    sec-fetch-site: same-origin only;
 *  - Origin absent (browser same-origin GET; POST always carries
 *    Origin in real browsers, but same-origin metadata is accepted
 *    for compat) → require sec-fetch-site: same-origin, or none
 *    for GET; neither header (curl) rejects.
 */
export function guardDecision(req) {
  const method = String(req?.method ?? 'GET').toUpperCase();
  const fetchSiteRaw = headerValue(req, 'sec-fetch-site');
  const fetchSite = typeof fetchSiteRaw === 'string' ? fetchSiteRaw.trim().toLowerCase() : '';
  if (fetchSite === 'cross-site') return { ok: false, reason: 'sec-fetch-site cross-site' };
  const fetchSiteAllowed = fetchSite === '' || fetchSite === 'same-origin'
    || (fetchSite === 'none' && method === 'GET');
  if (!fetchSiteAllowed) return { ok: false, reason: `sec-fetch-site ${fetchSite} not allowed` };
  const host = normalizeHostValue(headerValue(req, 'host'));
  if (!host) return { ok: false, reason: 'missing or malformed Host' };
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
  const originHost = normalizeHostValue(parsed.host);
  if (!originHost) return { ok: false, reason: 'malformed Origin' };
  if (originHost === host) return { ok: true };
  const forwarded = forwardedHost(req);
  if (forwarded.error) return { ok: false, reason: forwarded.error };
  if (forwarded.host && originHost === forwarded.host) {
    if (fetchSite === 'same-origin') return { ok: true };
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
  // Dedupe identical rejections for a minute: banner/Settings poll
  // every few seconds, so a misconfigured proxy otherwise floods
  // the log (~27 lines/min/client). Query string never logged.
  const recentRejections = new Map();
  const logRejection = (req, reason) => {
    const clean = (value) => String(value ?? '-').replace(/[^\x20-\x7e]/g, '?').slice(0, 200);
    const pathname = String(req.url ?? '-').split(/[?#]/)[0];
    const evidence = `(origin=${clean(headerValue(req, 'origin'))} host=${clean(headerValue(req, 'host'))} `
      + `x-forwarded-host=${clean(headerValue(req, 'x-forwarded-host'))} `
      + `forwarded=${clean(headerValue(req, 'forwarded'))} `
      + `sec-fetch-site=${clean(headerValue(req, 'sec-fetch-site'))})`;
    const key = `${req.method} ${pathname} ${reason} ${evidence}`;
    const now = Date.now();
    if (now - (recentRejections.get(key) ?? 0) < 60_000) return;
    if (recentRejections.size > 128) recentRejections.clear();
    recentRejections.set(key, now);
    logger?.warn?.(
      `dsh-vault: route guard rejected ${clean(req.method)} ${clean(pathname)}: ${reason} ${evidence}`,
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
