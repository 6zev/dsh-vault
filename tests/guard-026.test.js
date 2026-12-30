// 0.2.6 narrow guard hardening (audit 0.2.5 N1-N6): array-form
// headers, scheme-blind default ports, non-canonical Origin,
// duplicate Forwarded host=, unsanitized log reason, and legit
// shapes that failed closed (trailing comma/dot, IDN, IPv6
// non-canonical). TB2 approval-action binding + DNS rebind deferred.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeVault, mockReq, mockRes, SECRET } from './helpers.js';
import { createVaultRoutes, guardDecision } from '../lib/routes.js';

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
const decide = (headers, method = 'POST') => guardDecision({ method, headers }).ok;

test('N1: array-form headers joined like Node, never first-element wins', async () => {
  const { store, byPath } = setup();
  // Audit repro: XFH array [evil, public] + Origin evil deleted entry.
  let res = mockRes();
  await byPath['/dsh-vault/entries/delete'](mockReq('POST', { id: id(store) }, {
    host: INTERNAL, origin: 'https://evil.example.test',
    'x-forwarded-host': ['evil.example.test', PUBLIC],
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403, 'XFH array last value wins');
  assert.equal(store.listEntries().length, 1, 'entry intact');

  assert.equal(decide({
    host: PUBLIC, origin: `https://${PUBLIC}`,
    'sec-fetch-site': ['same-origin', 'cross-site'],
  }), false, 'sec-fetch-site array joined -> not allowlisted');
  assert.equal(decide({
    host: PUBLIC, origin: [`https://${PUBLIC}`, 'https://evil.example.test'],
    'sec-fetch-site': 'same-origin',
  }), false, 'Origin array joined -> malformed');
  assert.equal(decide({
    host: [PUBLIC, 'evil.example.test'], origin: `https://${PUBLIC}`,
    'sec-fetch-site': 'same-origin',
  }), false, 'Host array joined -> malformed');
  assert.equal(decide({
    host: INTERNAL, origin: 'https://evil.example.test',
    forwarded: ['host=evil.example.test', `host=${PUBLIC}`],
    'sec-fetch-site': 'same-origin',
  }), false, 'Forwarded array joined -> last element wins');
  // Case-duplicate keys are the same smuggling shape.
  assert.equal(decide({
    host: PUBLIC, Origin: `https://${PUBLIC}`, origin: 'https://evil.example.test',
    'sec-fetch-site': 'same-origin',
  }), false, 'case-duplicate Origin keys joined');

  // Duplicate x-dsh-vault array fails closed; single-element arrays work.
  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: PUBLIC, origin: `https://${PUBLIC}`,
    'sec-fetch-site': 'same-origin', 'x-dsh-vault': ['1', '1'],
  }), res);
  assert.equal(res.statusCode, 403, 'duplicate x-dsh-vault array');
  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: [PUBLIC], origin: [`https://${PUBLIC}`],
    'sec-fetch-site': ['same-origin'], 'x-dsh-vault': ['1'],
  }), res);
  assert.equal(res.statusCode, 200, 'single-element arrays still work');
});

test('N2: default-port normalization is scheme-aware', () => {
  const base = { 'sec-fetch-site': 'same-origin' };
  // Audit repros: cross-scheme default ports are different authorities.
  assert.equal(decide({ ...base, host: PUBLIC, origin: `http://${PUBLIC}:443` }), false);
  assert.equal(decide({ ...base, host: `${PUBLIC}:80`, origin: `https://${PUBLIC}` }), false);
  assert.equal(decide({ ...base, host: `${PUBLIC}:443`, origin: `http://${PUBLIC}` }), false);
  // Forwarded authorities judged against the Origin scheme too.
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `http://${PUBLIC}`,
    'x-forwarded-host': `${PUBLIC}:443`,
  }), false, 'XFH :443 does not match http Origin');
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}:8443`,
    'x-forwarded-host': PUBLIC,
  }), false, 'bare XFH is https default port, not :8443');
  // Legit scheme-matching defaults still pass.
  assert.equal(decide({ ...base, host: `${PUBLIC}:443`, origin: `https://${PUBLIC}` }), true);
  assert.equal(decide({ ...base, host: `${PUBLIC}:80`, origin: `http://${PUBLIC}` }), true);
  assert.equal(decide({ ...base, host: PUBLIC, origin: `https://${PUBLIC}:443` }), true);
  assert.equal(decide({ ...base, host: PUBLIC, origin: `http://${PUBLIC}:80` }), true);
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}`,
    'x-forwarded-host': `${PUBLIC}:443`,
  }), true, 'XFH :443 + https Origin');
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `http://${PUBLIC}`,
    'x-forwarded-host': `${PUBLIC}:80`,
  }), true, 'XFH :80 + http Origin');
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}:8443`,
    'x-forwarded-host': `${PUBLIC}:8443`,
  }), true, 'explicit non-default port both sides');
  // XFH vs Forwarded conflict judged scheme-aware: bare == :443 under https.
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}`,
    'x-forwarded-host': PUBLIC, forwarded: `host="${PUBLIC}:443"`,
  }), true, 'bare XFH and :443 Forwarded agree under https');
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `http://${PUBLIC}`,
    'x-forwarded-host': PUBLIC, forwarded: `host="${PUBLIC}:443"`,
  }), false, 'bare XFH and :443 Forwarded conflict under http');
});

test('N3: Origin must be a canonical serialized origin', () => {
  const base = { host: PUBLIC, 'sec-fetch-site': 'same-origin' };
  for (const origin of [
    `https://user:pass@${PUBLIC}`,
    `https://${PUBLIC}/anything`,
    `https://${PUBLIC}/`,
    `https://${PUBLIC}?x=1`,
    `https://${PUBLIC}#frag`,
    `https://${PUBLIC}\\evil`,
    'https://vault.exa\tmple.test',
    ` https://${PUBLIC}`,
    `https://${PUBLIC} `,
    `https://${PUBLIC}\n`,
  ]) {
    assert.equal(decide({ ...base, origin }), false, JSON.stringify(origin));
  }
  assert.equal(decide({ ...base, origin: `https://${PUBLIC}` }), true);
  assert.equal(decide({
    host: PUBLIC.toUpperCase(), origin: `HTTPS://${PUBLIC.toUpperCase()}`,
    'sec-fetch-site': 'same-origin',
  }), true, 'uppercase scheme/host canonicalized');
});

test('N4: duplicate Forwarded host= in one element is malformed', () => {
  const base = { host: INTERNAL, 'sec-fetch-site': 'same-origin' };
  assert.equal(decide({
    ...base, origin: 'https://evil.example.test',
    forwarded: `host=evil.example.test;host=${PUBLIC}`,
  }), false, 'audit repro: first param must not win');
  assert.equal(decide({
    ...base, origin: `https://${PUBLIC}`,
    forwarded: `host=${PUBLIC};Host=evil.example.test`,
  }), false, 'duplicate rejected either order/case');
  assert.equal(decide({
    ...base, origin: `https://${PUBLIC}`, forwarded: `host=${PUBLIC}`,
  }), true, 'single host= still works');
});

test('N5: rejection log + error body sanitize and cap header evidence', async () => {
  const { byPath, logs } = setup();
  const evil = `garbage\nFAKE LOG LINE ${'x'.repeat(5000)}`;
  const res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, {
    host: INTERNAL, origin: `http://${INTERNAL}`,
    'sec-fetch-site': evil, 'x-dsh-vault': '1',
  }), res);
  assert.equal(res.statusCode, 403);
  assert.ok(res.body.length < 1000, `error body capped (${res.body.length})`);
  const rejections = logs.filter((l) => l.includes('route guard rejected'));
  assert.equal(rejections.length, 1);
  assert.ok(!rejections[0].includes('\n'), 'no log-line injection');
  assert.ok(rejections[0].includes('garbage?FAKE LOG LINE'), 'evidence sanitized, newline neutralized');
  assert.ok(!rejections[0].includes('x'.repeat(300)), 'evidence value capped');
  assert.ok(rejections[0].length < 1500, `log line capped (${rejections[0].length})`);
});

test('N6: legit trailing comma/dot, IDN and IPv6 shapes pass; smuggled variants still deny', () => {
  const base = { 'sec-fetch-site': 'same-origin' };
  // Trailing-dot FQDN either side.
  assert.equal(decide({ ...base, host: PUBLIC, origin: `https://${PUBLIC}.` }), true);
  assert.equal(decide({ ...base, host: `${PUBLIC}.`, origin: `https://${PUBLIC}` }), true);
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}`,
    'x-forwarded-host': `${PUBLIC}.`,
  }), true, 'XFH trailing dot');
  // Trailing comma in forwarded lists.
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}`,
    'x-forwarded-host': `${PUBLIC},`,
  }), true, 'XFH trailing comma');
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}`,
    forwarded: `host=${PUBLIC},`,
  }), true, 'Forwarded trailing comma');
  // IDN unicode canonicalized to punycode either side.
  assert.equal(decide({
    ...base, host: INTERNAL, origin: 'https://xn--mnchen-3ya.example',
    'x-forwarded-host': 'münchen.example',
  }), true, 'XFH IDN unicode');
  assert.equal(decide({
    ...base, host: 'xn--mnchen-3ya.example', origin: 'https://münchen.example',
  }), true, 'Origin IDN unicode');
  // IPv6 non-canonical spelling canonicalized either side.
  assert.equal(decide({
    ...base, host: INTERNAL, origin: 'http://[::1]:3080',
    'x-forwarded-host': '[0:0:0:0:0:0:0:1]:3080',
  }), true, 'XFH IPv6 expanded');
  assert.equal(decide({
    ...base, host: '[0:0:0:0:0:0:0:1]:3080', origin: 'http://[::1]:3080',
  }), true, 'Host IPv6 expanded');

  // Same loosening must not reopen bypasses.
  assert.equal(decide({
    ...base, host: INTERNAL, origin: `https://${PUBLIC}`,
    'x-forwarded-host': `${PUBLIC}, evil.example.test,`,
  }), false, 'last non-empty XFH value still wins');
  assert.equal(decide({
    ...base, host: PUBLIC, origin: 'https://evil.example.test.',
  }), false, 'trailing-dot evil Origin');
  assert.equal(decide({
    ...base, host: 'xn--mnchen-3ya.example', origin: 'https://munchen.example',
  }), false, 'different IDN/punycode host');
  assert.equal(decide({
    ...base, host: '[0:0:0:0:0:0:0:2]:3080', origin: 'http://[::1]:3080',
  }), false, 'different IPv6 host');
  assert.equal(decide({ ...base, host: `${PUBLIC}..`, origin: `https://${PUBLIC}` }), false,
    'double trailing dot malformed');
  assert.equal(decide({
    ...base, host: '0x7f.0.0.1:3080', origin: `http://${INTERNAL}`,
  }), false, 'numeric-obfuscated IPv4 still malformed');
  assert.equal(decide({
    ...base, host: '%76ault.example.test', origin: `https://${PUBLIC}`,
  }), false, 'percent-encoded host malformed');
});
