// Settings routes (0.2.1 guard, proxy-aware since 0.2.4, method-
// aware since 0.2.5, header-shape hardening since 0.2.6). Plugin
// routes are not behind the host token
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
import { domainToASCII } from 'node:url';
import { toLosslessJson } from './json.js';
import { publicEntry } from './store.js';

const MAX_BODY_BYTES = 256 * 1024;

/**
 * Header lookup mirroring Node's duplicate handling: repeated
 * headers (array values, or case-duplicate keys in a plain object)
 * are joined with ', ' — never first-element wins, which would let
 * a smuggled first value outrank the proxy's own last value.
 */
function headerValue(req, name) {
  const headers = req?.headers ?? {};
  const values = [];
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name.toLowerCase()) continue;
    if (Array.isArray(value)) values.push(...value.map(String));
    else if (value !== undefined) values.push(String(value));
  }
  return values.length ? values.join(', ') : undefined;
}

const defaultPort = (scheme) => (scheme === 'https' ? 443 : 80);

/**
 * Parse a Host / forwarded-host authority: host[:port], no
 * scheme/path/userinfo. Returns { hostname, port } with hostname
 * canonicalized (lowercase, IDN → punycode, one trailing FQDN dot
 * dropped, IPv6 bracket form canonical) and port explicit-or-null.
 * Numeric-obfuscated IPv4 (0x7f.0.0.1, 0177.0.0.1, 127.1),
 * percent-encoded hosts, empty labels and zero-padded ports are
 * malformed — canonicalization must not rewrite an attacker
 * spelling into a trusted one.
 */
function parseAuthority(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f/@\\?#,;%]/.test(trimmed)) return null;
  let hostnamePart;
  let portPart = null;
  if (trimmed.startsWith('[')) {
    const match = /^\[([0-9a-fA-F:.]+)\](?::([0-9]+))?$/.exec(trimmed);
    if (!match || !match[1].includes(':')) return null;
    let parsed;
    try { parsed = new URL(`http://[${match[1]}]`); } catch { return null; }
    hostnamePart = parsed.hostname.toLowerCase();
    portPart = match[2] ?? null;
  } else {
    const colon = trimmed.lastIndexOf(':');
    if (colon >= 0) {
      if (trimmed.indexOf(':') !== colon) return null; // bare IPv6
      hostnamePart = trimmed.slice(0, colon);
      portPart = trimmed.slice(colon + 1);
      if (!/^[0-9]+$/.test(portPart)) return null;
    } else {
      hostnamePart = trimmed;
    }
    if (hostnamePart.endsWith('..')) return null;
    if (hostnamePart.endsWith('.')) hostnamePart = hostnamePart.slice(0, -1);
    if (!hostnamePart || hostnamePart.split('.').some((label) => label === '')) return null;
    const labels = hostnamePart.split('.');
    const numericish = labels.every((label) => /^[0-9]+$/.test(label) || /^0[xX][0-9a-fA-F]+$/.test(label));
    if (numericish) {
      // Only canonical dotted-decimal IPv4 (or a bare number host
      // spelled exactly as itself is still an obfuscation — reject
      // anything but four decimal octets without leading zeros).
      if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(hostnamePart)
        || labels.some((label) => Number(label) > 255)) return null;
    } else {
      const ascii = domainToASCII(hostnamePart);
      if (!ascii || !/^[a-z0-9._-]+$/.test(ascii)) return null;
      hostnamePart = ascii;
    }
  }
  let port = null;
  if (portPart !== null) {
    if (portPart.length > 1 && portPart.startsWith('0')) return null;
    port = Number(portPart);
    if (port > 65535) return null;
  }
  return { hostname: hostnamePart, port };
}

/**
 * Scheme-aware authority comparison: a bare authority means the
 * Origin scheme's default port, an explicit port must equal the
 * Origin's effective port. http://public:443, https://public vs
 * Host public:80 and http://public vs Host public:443 are three
 * different authorities, not one.
 */
function authorityMatchesOrigin(origin, authority) {
  return authority.hostname === origin.hostname
    && (authority.port ?? defaultPort(origin.scheme)) === origin.effectivePort;
}
const authorityKey = (authority, scheme) => `${authority.hostname}:${authority.port ?? defaultPort(scheme)}`;

/**
 * Origin must be a canonical serialized origin
 * `scheme://host[:port]` — no userinfo/path/query/fragment,
 * backslash, whitespace or control characters (browsers never
 * send those; URL parsing would silently rewrite several).
 */
function parseOrigin(value) {
  if (typeof value !== 'string' || /[\s\x00-\x1f\x7f\\]/.test(value)) return null;
  const match = /^(https?):\/\/([^/?#@]+)$/i.exec(value);
  if (!match) return null;
  const authority = parseAuthority(match[2]);
  if (!authority) return null;
  const scheme = match[1].toLowerCase();
  return { scheme, ...authority, effectivePort: authority.port ?? defaultPort(scheme) };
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
function forwardedHost(req, scheme) {
  const candidates = [];
  const xfh = headerValue(req, 'x-forwarded-host');
  if (xfh !== undefined && String(xfh).trim() !== '') {
    const values = String(xfh).split(',');
    // A trailing comma is a legit proxy shape; the last non-empty
    // value still wins, so `public, evil,` cannot smuggle public.
    while (values.length && values[values.length - 1].trim() === '') values.pop();
    const parsed = values.length ? parseAuthority(values[values.length - 1]) : null;
    if (!parsed) return { error: 'malformed x-forwarded-host' };
    candidates.push(parsed);
  }
  const forwarded = headerValue(req, 'forwarded');
  if (forwarded !== undefined && String(forwarded).trim() !== '') {
    const elements = splitOutsideQuotes(String(forwarded), ',');
    while (elements.length && elements[elements.length - 1].trim() === '') elements.pop();
    if (!elements.length) return { error: 'malformed Forwarded host' };
    const lastElement = elements[elements.length - 1];
    const hostParams = [];
    for (const param of splitOutsideQuotes(lastElement, ';')) {
      const eq = param.indexOf('=');
      if (eq < 0 || param.slice(0, eq).trim().toLowerCase() !== 'host') continue;
      hostParams.push(param.slice(eq + 1).trim());
    }
    // Duplicate host= in one element is malformed — first-param
    // wins would let an appended `;host=public` bless an
    // attacker-supplied element (or vice versa).
    if (hostParams.length > 1) return { error: 'malformed Forwarded host' };
    if (hostParams.length === 1) {
      let raw = hostParams[0];
      if (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2) {
        raw = raw.slice(1, -1).replace(/\\(.)/g, '$1');
      }
      const parsed = parseAuthority(raw);
      if (!parsed) return { error: 'malformed Forwarded host' };
      candidates.push(parsed);
    }
  }
  if (candidates.length === 2
    && authorityKey(candidates[0], scheme) !== authorityKey(candidates[1], scheme)) {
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
  // Reason is a fixed string: never interpolate the raw header
  // value into logs / error bodies (log injection + flooding).
  if (!fetchSiteAllowed) return { ok: false, reason: 'sec-fetch-site not allowed' };
  const host = parseAuthority(headerValue(req, 'host'));
  if (!host) return { ok: false, reason: 'missing or malformed Host' };
  const origin = headerValue(req, 'origin');
  if (origin === undefined || origin === '') {
    if (fetchSite === 'same-origin' || fetchSite === 'none') return { ok: true };
    return { ok: false, reason: 'missing Origin and fetch metadata' };
  }
  const parsedOrigin = parseOrigin(origin);
  if (!parsedOrigin) return { ok: false, reason: 'malformed Origin' };
  if (authorityMatchesOrigin(parsedOrigin, host)) return { ok: true };
  const forwarded = forwardedHost(req, parsedOrigin.scheme);
  if (forwarded.error) return { ok: false, reason: forwarded.error };
  if (forwarded.host && authorityMatchesOrigin(parsedOrigin, forwarded.host)) {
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
    const pathname = clean(String(req.url ?? '-').split(/[?#]/)[0]);
    const cleanReason = clean(reason);
    const evidence = `(origin=${clean(headerValue(req, 'origin'))} host=${clean(headerValue(req, 'host'))} `
      + `x-forwarded-host=${clean(headerValue(req, 'x-forwarded-host'))} `
      + `forwarded=${clean(headerValue(req, 'forwarded'))} `
      + `sec-fetch-site=${clean(headerValue(req, 'sec-fetch-site'))})`;
    const key = `${clean(req.method)} ${pathname} ${cleanReason} ${evidence}`;
    const now = Date.now();
    if (now - (recentRejections.get(key) ?? 0) < 60_000) return;
    if (recentRejections.size > 128) recentRejections.clear();
    recentRejections.set(key, now);
    logger?.warn?.(
      `dsh-vault: route guard rejected ${clean(req.method)} ${pathname}: ${cleanReason} ${evidence}`,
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
      const reason = String(decision.reason).replace(/[^\x20-\x7e]/g, '?').slice(0, 200);
      sendJson(res, 403, { ok: false, error: `cross-origin request rejected (${reason})` });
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
