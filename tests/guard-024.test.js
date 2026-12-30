// 0.2.4: Settings load failure behind a reverse proxy. The 0.2.1
// guard required Origin host === Host and Origin always present;
// rig tests set Origin=Host by hand, so both real-browser shapes
// were missed: (a) proxy — Origin is the public domain, Host the
// internal one, X-Forwarded-Host carries the public domain;
// (b) same-origin GET — browsers omit Origin, sec-fetch-site proves
// it. Guard is now proxy-aware without reopening CSRF/rebinding:
// custom header still required, sec-fetch-site: cross-site always
// rejected, forwarded host trusted only with fetch metadata, and a
// caller with neither Origin nor fetch metadata (curl) rejected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { makeVault, mockReq, mockRes, SECRET } from './helpers.js';
import { createVaultRoutes, guardDecision } from '../lib/routes.js';

const PUBLIC = 'vault.example.test';
const INTERNAL = '127.0.0.1:3080';
const PROXY_HEADERS = {
  host: INTERNAL,
  origin: `https://${PUBLIC}`,
  'x-forwarded-host': PUBLIC,
  'sec-fetch-site': 'same-origin',
  'x-dsh-vault': '1',
};

function routesWithLog() {
  const { store, service } = makeVault();
  store.create({ name: 'Key', value: SECRET });
  const logs = [];
  const routes = createVaultRoutes({
    store, service, logger: { warn: (m) => logs.push(m) },
  });
  return { store, logs, byPath: Object.fromEntries(routes.map((r) => [r.path, r.handler])) };
}

test('proxy: Origin public + Host internal + X-Forwarded-Host public loads state and mutates', async () => {
  const { store, byPath } = routesWithLog();
  let res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, PROXY_HEADERS), res);
  assert.equal(res.statusCode, 200, 'state loads behind proxy');
  assert.equal(res.json().entries.length, 1);

  res = mockRes();
  await byPath['/dsh-vault/entries'](
    mockReq('POST', { name: 'Second', value: SECRET }, PROXY_HEADERS), res,
  );
  assert.equal(res.statusCode, 200, 'mutate works behind proxy');
  assert.equal(store.listEntries().length, 2);

  // Forwarded: host= form (RFC 7239) is equivalent evidence.
  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, origin: `https://${PUBLIC}`,
    forwarded: `for=203.0.113.7;proto=https;host="${PUBLIC}"`,
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 200, 'Forwarded host= accepted');

  // X-Forwarded-Host chain: LAST value wins (0.2.5) — an appending
  // proxy puts the client-supplied value first, its own last.
  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    ...PROXY_HEADERS, 'x-forwarded-host': `spoofed.example, ${PUBLIC}`,
  }), res);
  assert.equal(res.statusCode, 200, 'last forwarded host wins');
});

test('browser GET without Origin: sec-fetch-site same-origin/none + custom header accepted', async () => {
  const { byPath } = routesWithLog();
  for (const fetchSite of ['same-origin', 'none']) {
    const res = mockRes();
    await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
      host: INTERNAL, 'sec-fetch-site': fetchSite, 'x-dsh-vault': '1',
    }), res);
    assert.equal(res.statusCode, 200, `no-Origin GET with sec-fetch-site: ${fetchSite}`);
  }
  // Same evidence behind a proxy (no Origin, forwarded host present).
  const res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, 'x-forwarded-host': PUBLIC,
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 200, 'no-Origin GET behind proxy');
});

test('curl shape stays rejected: no Origin + no fetch metadata, state and mutate', async () => {
  const { store, byPath, logs } = routesWithLog();
  const id = store.listEntries()[0].id;
  let res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'state: header alone is not evidence');
  assert.match(res.json().error, /missing Origin and fetch metadata/);

  res = mockRes();
  await byPath['/dsh-vault/entries/delete'](mockReq('POST', { id }, {
    host: INTERNAL, 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'mutate rejected');
  assert.equal(store.listEntries().length, 1, 'entry not deleted');
  assert.ok(logs.some((l) => l.includes('route guard rejected')
    && l.includes('missing Origin and fetch metadata')
    && l.includes(`host=${INTERNAL}`)), 'rejection logged with evidence headers');
  assert.ok(!logs.join('\n').includes(SECRET), 'log carries no secret');
});

test('sec-fetch-site: cross-site always rejected, even Origin=Host with header', async () => {
  const { byPath } = routesWithLog();
  for (const headers of [
    { host: INTERNAL, origin: `http://${INTERNAL}`, 'sec-fetch-site': 'cross-site', 'x-dsh-vault': '1' },
    { ...PROXY_HEADERS, 'sec-fetch-site': 'cross-site' },
    // DNS-rebinding shape: Origin=Host=attacker name, browser still
    // reports cross-site when the page origin differs from target.
    { host: 'evil.example', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site', 'x-dsh-vault': '1' },
  ]) {
    const res = mockRes();
    await byPath['/dsh-vault/state'](mockReq('GET', undefined, headers), res);
    assert.equal(res.statusCode, 403, JSON.stringify(headers));
    assert.match(res.json().error, /sec-fetch-site cross-site/);
  }
});

test('forwarded host is not trusted without fetch metadata (spoofed XFH curl)', async () => {
  const { byPath } = routesWithLog();
  // Origin and X-Forwarded-Host agree with each other but not Host,
  // and no browser fetch metadata corroborates a proxy: rejected.
  // (A LAN caller faking fetch metadata too is the documented
  // residual — equivalent to UI access, dsh stays behind auth.)
  const res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, origin: 'https://evil.example',
    'x-forwarded-host': 'evil.example', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403);
  assert.match(res.json().error, /forwarded host without fetch metadata/);

  // Origin matching neither Host nor forwarded host: rejected even
  // with fetch metadata.
  const res2 = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    ...PROXY_HEADERS, origin: 'https://evil.example',
  }), res2);
  assert.equal(res2.statusCode, 403);
  assert.match(res2.json().error, /does not match Host or forwarded host/);
});

test('malformed or conflicting forwarded hosts rejected', async () => {
  const { byPath } = routesWithLog();
  const cases = [
    { ...PROXY_HEADERS, 'x-forwarded-host': 'https://evil.example/path' },
    { ...PROXY_HEADERS, 'x-forwarded-host': 'bad host' },
    {
      ...PROXY_HEADERS,
      forwarded: 'host=other.example.test', // conflicts with XFH
    },
    { ...PROXY_HEADERS, forwarded: 'host="bad host"' },
  ];
  for (const headers of cases) {
    const res = mockRes();
    await byPath['/dsh-vault/state'](mockReq('GET', undefined, headers), res);
    assert.equal(res.statusCode, 403, JSON.stringify(headers));
  }
  assert.equal(guardDecision({ headers: cases[2] }).reason, 'conflicting forwarded hosts');
});

test('client surfaces status + server error on load failure; banner logs poll failure', () => {
  const source = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8');
  assert.ok(source.includes('`${res.status}: ${detail}`'), 'api error carries status + reason');
  assert.ok(source.includes('text.trim().slice(0, 120)'), 'plain-text host forbidden kept');
  assert.ok(source.includes("`${t('loadFailed')} (${error})`"), 'load failure shows the real error');
  assert.ok(source.includes('banner state poll failed'), 'banner poll failure logged to console');
});
