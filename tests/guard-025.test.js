// 0.2.5 narrow guard fix (audit 0.2.4 TB1+TB2+small): guard was
// method-blind — sec-fetch-site:none / same-site + first forwarded
// value opened POST mutate; forwarded/default-port vetoed legit
// proxy shapes. TB2 approval-action binding + DNS rebind deferred.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { makeVault, mockReq, mockRes, SECRET } from './helpers.js';
import { createVaultRoutes } from '../lib/routes.js';

const PUBLIC = 'vault.example.test';
const INTERNAL = '127.0.0.1:3080';

function setup() {
  const { store, service } = makeVault();
  store.create({ name: 'Key', value: SECRET });
  const logs = [];
  const routes = createVaultRoutes({ store, service, logger: { warn: (m) => logs.push(m) } });
  return { store, logs, byPath: Object.fromEntries(routes.map((r) => [r.path, r.handler])) };
}
const id = (store) => store.listEntries()[0].id;

test('TB1: POST no Origin + sec-fetch-site none rejected, entry intact; GET none still loads', async () => {
  const { store, byPath } = setup();
  let res = mockRes();
  await byPath['/dsh-vault/entries/delete'](mockReq('POST', { id: id(store) }, {
    host: INTERNAL, 'sec-fetch-site': 'none', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'mutate with none rejected');
  assert.equal(store.listEntries().length, 1, 'entry intact');

  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, 'sec-fetch-site': 'none', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 200, 'GET none preserved (0.2.4 compat)');
});

test('TB1: sibling same-site + proxy-appended XFH rejected; last forwarded value wins', async () => {
  const { store, byPath } = setup();
  // Sibling subdomain page, proxy appends real host after attacker value.
  let res = mockRes();
  await byPath['/dsh-vault/entries/delete'](mockReq('POST', { id: id(store) }, {
    host: INTERNAL, origin: 'https://evil.example.test',
    'x-forwarded-host': `evil.example.test, ${PUBLIC}`,
    'sec-fetch-site': 'same-site', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'same-site never corroborates');
  assert.equal(store.listEntries().length, 1);

  // Even claiming same-origin, Origin must match LAST forwarded value.
  res = mockRes();
  await byPath['/dsh-vault/entries/delete'](mockReq('POST', { id: id(store) }, {
    host: INTERNAL, origin: 'https://evil.example.test',
    'x-forwarded-host': `evil.example.test, ${PUBLIC}`,
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'first (client-supplied) forwarded value ignored');
  assert.equal(store.listEntries().length, 1);

  // Forwarded chain same rule: last element host= wins.
  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, origin: 'https://evil.example.test',
    forwarded: `host=evil.example.test, host=${PUBLIC}`,
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'Forwarded last element wins');
});

test('TB1: legit POST same-origin without Origin, and legit proxy POST, still work', async () => {
  const { store, byPath } = setup();
  let res = mockRes();
  await byPath['/dsh-vault/entries'](mockReq('POST', { name: 'Second', value: SECRET }, {
    host: INTERNAL, 'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 200, 'POST same-origin no Origin');

  res = mockRes();
  await byPath['/dsh-vault/entries'](mockReq('POST', { name: 'Third', value: SECRET }, {
    host: INTERNAL, origin: `https://${PUBLIC}`, 'x-forwarded-host': PUBLIC,
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 200, 'proxy POST Origin/XFH public same-origin');
  assert.equal(store.listEntries().length, 3);
});

test('TB1: sec-fetch-site allowlist — duplicate-join and garbage rejected', async () => {
  const { byPath } = setup();
  for (const fetchSite of ['cross-site, same-origin', 'cross-site;', 'same-site', 'garbage']) {
    const res = mockRes();
    await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
      host: INTERNAL, origin: `http://${INTERNAL}`,
      'sec-fetch-site': fetchSite, 'x-dsh-vault': '1',
    }), res);
    assert.equal(res.statusCode, 403, fetchSite);
  }
});

test('TB2: forwarded/default-port shapes no longer veto legitimate requests', async () => {
  const { byPath } = setup();
  const ok = [
    // Proxy sets both, Forwarded carries :443, Origin=Host public.
    { host: PUBLIC, origin: `https://${PUBLIC}`, 'x-forwarded-host': PUBLIC,
      forwarded: `host="${PUBLIC}:443"`, 'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    // Malformed forwarded ignored when Origin=Host already proves it.
    { host: PUBLIC, origin: `https://${PUBLIC}`, 'x-forwarded-host': 'bad host',
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    { host: PUBLIC, origin: `https://${PUBLIC}`, 'x-forwarded-host': '',
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    // Host with default port vs Origin without.
    { host: `${PUBLIC}:443`, origin: `https://${PUBLIC}`,
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    { host: `${PUBLIC}:80`, origin: `http://${PUBLIC}`,
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    // XFH with :443 behind proxy, Origin https no port.
    { host: INTERNAL, origin: `https://${PUBLIC}`, 'x-forwarded-host': `${PUBLIC}:443`,
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    // Forwarded quoted-string containing comma/semicolon before host=.
    { host: INTERNAL, origin: `https://${PUBLIC}`,
      forwarded: `for="203.0.113.7, 10.0.0.1";host=${PUBLIC}`,
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
    { host: INTERNAL, origin: `https://${PUBLIC}`,
      forwarded: `for="x;host=evil.example.test";host=${PUBLIC}`,
      'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1' },
  ];
  for (const headers of ok) {
    const res = mockRes();
    await byPath['/dsh-vault/state'](mockReq('GET', undefined, headers), res);
    assert.equal(res.statusCode, 200, JSON.stringify(headers));
  }
  // Conflicting forwarded still rejects when Origin != Host (forwarded consulted).
  const res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, origin: `https://${PUBLIC}`, 'x-forwarded-host': PUBLIC,
    forwarded: 'host=other.example.test',
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'conflicting forwarded when Origin!=Host');
  assert.match(res.json().error, /conflicting forwarded hosts/);
});

test('small: rejection log strips query string and dedupes repeats', async () => {
  const { byPath, logs } = setup();
  for (let i = 0; i < 5; i += 1) {
    const req = mockReq('GET', undefined, { host: INTERNAL, 'x-dsh-vault': '1' });
    req.url = '/dsh-vault/state?token=should-not-log';
    const res = mockRes();
    await byPath['/dsh-vault/state'](req, res);
    assert.equal(res.statusCode, 403);
  }
  const rejections = logs.filter((l) => l.includes('route guard rejected'));
  assert.equal(rejections.length, 1, 'identical rejections deduped');
  assert.ok(!rejections[0].includes('should-not-log'), 'query string stripped');
  assert.ok(rejections[0].includes('/dsh-vault/state'), 'pathname kept');
});

test('small: client caps server error length and guards null data', () => {
  const source = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8');
  assert.ok(source.includes('slice(0, 200)'), 'data.error capped');
  assert.ok(/data && typeof data === 'object'/.test(source), 'null/non-object data guarded');
});
