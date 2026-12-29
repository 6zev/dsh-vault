// 0.2.3 narrow audit fixes: TB1 IPv4-mapped IPv6 SSRF, TB3 strict
// one-shot double-use, scrub derived forms (hex / wrapped base64 /
// form-encode / JSON-escape). TB2 approval-action binding is deferred.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  hostAllowed, isLoopbackHost, isPrivateHost, normalizeBinding, parseOrigin,
} from '../lib/store.js';
import { MASK, Scrubber } from '../lib/scrub.js';
import { execAs, makeVault, SECRET } from './helpers.js';

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
async function waitFor(cond, label) {
  for (let i = 0; i < 100; i += 1) {
    if (cond()) return;
    await tick(10);
  }
  throw new Error(`waitFor timed out: ${label}`);
}

// ---- TB1: IPv4-mapped / embedded IPv6 ------------------------------------

test('TB1 isPrivateHost/isLoopbackHost parse mapped + embedded IPv6', () => {
  // Node URL canonicalizes ::ffff:127.0.0.1 to hex [::ffff:7f00:1];
  // 0.2.2 only recognized the dotted spelling.
  for (const host of [
    '::ffff:7f00:1', '[::ffff:7f00:1]', '::ffff:127.0.0.1',
    '0:0:0:0:0:ffff:7f00:0001', '::7f00:1', '::127.0.0.1',
    '::ffff:c0a8:101', // 192.168.1.1 LAN
    '::ffff:a9fe:a9fe', // 169.254.169.254 metadata
    '::ffff:a00:1', // 10.0.0.1
    '::ffff:6440:1', // 100.64.0.1 CGNAT
    'fd00::1', 'fc12:3456::1', // ULA fc00::/7
    'fe80::1', 'febf::1', // link-local fe80::/10
    '::', '::1', '0:0:0:0:0:0:0:1',
    '2002:7f00:1::', // 6to4 embedding 127.0.0.1
    '2002:c0a8:101::', // 6to4 embedding 192.168.1.1
    '64:ff9b::a9fe:a9fe', // NAT64 embedding metadata
    '64:ff9b:1::a9fe:a9fe', // local-use NAT64
    '2001:0:4136:e378:8000:63bf:3fff:fdd2', // Teredo 2001:0000::/32
    'ff02::1', // multicast
    '2001:db8::1', // documentation
  ]) {
    assert.equal(isPrivateHost(host), true, `${host} is private`);
  }
  for (const host of [
    '::ffff:808:808', // mapped 8.8.8.8 is public
    '2606:4700:4700::1111',
    '2002:808:808::', // 6to4 embedding public 8.8.8.8
    'api.example.com',
  ]) {
    assert.equal(isPrivateHost(host), false, `${host} is public`);
  }
  assert.equal(isLoopbackHost('::ffff:7f00:1'), true);
  assert.equal(isLoopbackHost('[::ffff:7f00:1]'), true);
  assert.equal(isLoopbackHost('0:0:0:0:0:0:0:1'), true);
  assert.equal(isLoopbackHost('::ffff:c0a8:101'), false);
  assert.equal(isLoopbackHost('::ffff:808:808'), false);
});

test('TB1 mapped binding canonicalizes to the embedded IPv4 origin', () => {
  assert.equal(
    normalizeBinding('http://[::ffff:7f00:1]:8080'),
    'http://127.0.0.1:8080',
    'mapped binding stored as dotted IPv4 origin',
  );
  assert.equal(
    normalizeBinding('http://[::ffff:127.0.0.1]:8080'),
    'http://127.0.0.1:8080',
  );
  assert.equal(parseOrigin('http://[::ffff:7f00:1]:8080').origin, 'http://127.0.0.1:8080');
  // Bound dotted == fetch mapped, and bound mapped == fetch dotted.
  assert.equal(hostAllowed('http://127.0.0.1:8080', 'http://[::ffff:7f00:1]:8080'), true);
  assert.equal(hostAllowed('http://[::ffff:7f00:1]:8080', 'http://127.0.0.1:8080'), true);
  assert.equal(hostAllowed('http://127.0.0.1:8080', 'http://[::ffff:7f00:1]:9090'), false);
  assert.equal(hostAllowed('https://[::ffff:c0a8:101]', 'https://192.168.1.1'), true);
});

test('TB1 unbound fetch to mapped LAN refused, no credential, no auto-bind', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), auth: opts.headers.authorization });
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  const entry = store.create({ name: 'API', value: SECRET });
  await assert.rejects(
    () => service.fetch({ url: 'https://[::ffff:c0a8:101]/me', entry: 'API' }, execAs()),
    /private|loopback|SSRF/i,
  );
  await assert.rejects(
    () => service.fetch({ url: 'https://[::ffff:a9fe:a9fe]/latest/meta-data/', entry: 'API' }, execAs()),
    /private|loopback|SSRF/i,
  );
  assert.equal(calls.length, 0, 'credential never dispatched to mapped private host');
  assert.equal(store.resolve(entry.id).host ?? '', '', 'no auto-bind to mapped private origin');
});

test('TB1 redirect to mapped loopback is refused, never dispatched', async () => {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (calls.length === 1) {
      return {
        status: 307,
        headers: { get: (n) => (n === 'location' ? 'http://[::ffff:7f00:1]:3080/internal-admin' : null) },
        text: async () => '',
      };
    }
    return { status: 200, headers: { get: () => null }, text: async () => 'internal' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'API', value: SECRET });
  await assert.rejects(
    () => service.fetch(
      { url: 'https://api.example.com/start', entry: 'API', method: 'POST', body: 'x=1' },
      execAs(),
    ),
    /private|loopback|SSRF|redirect|refused/i,
  );
  assert.equal(calls.length, 1, 'mapped-loopback redirect target never requested');
});

test('TB1 bound loopback still works via dotted and mapped spellings', async () => {
  const seen = [];
  const urls = [];
  const fetchImpl = async (url, opts) => {
    seen.push(opts.headers.authorization);
    urls.push(String(url));
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'Local', value: SECRET, host: 'http://127.0.0.1:8080' });
  const viaMapped = await service.fetch(
    { url: 'http://[::ffff:7f00:1]:8080/me', entry: 'Local' }, execAs(),
  );
  assert.equal(viaMapped.status, 'done', 'bound dotted origin accepts mapped fetch URL');
  store.create({ name: 'Local2', value: SECRET, host: 'http://[::ffff:7f00:1]:8080' });
  const viaDotted = await service.fetch(
    { url: 'http://127.0.0.1:8080/me', entry: 'Local2' }, execAs(),
  );
  assert.equal(viaDotted.status, 'done', 'bound mapped origin accepts dotted fetch URL');
  assert.deepEqual(seen, [`Bearer ${SECRET}`, `Bearer ${SECRET}`]);
  assert.deepEqual(
    urls,
    ['http://127.0.0.1:8080/me', 'http://127.0.0.1:8080/me'],
    'mapped fetch URL canonicalized to dotted IPv4 before dispatch',
  );
});

// ---- TB3: strict one-shot bound to its batch ------------------------------

test('TB3 host-approval: parallel single call cannot spend batch one-shot', async () => {
  const requests = [];
  const approvalProvider = () => ({
    request: ({ reason }) => new Promise((resolve) => {
      requests.push({ reason, resolve });
    }),
  });
  const { store, service } = makeVault({ approvalProvider });
  store.saveSettings({ approvalMode: 'strict' });
  store.create({ name: 'A', value: SECRET });
  store.create({ name: 'B', value: 'fixture-secret-b-123456' });

  // Batch A+B: A approved by host, B approval still outstanding.
  const batchP = service.run(
    { command: 'true', env: { A: 'A', B: 'B' } }, execAs(),
  );
  await waitFor(() => requests.length === 1, 'batch asks for A');
  requests[0].resolve('allowed-once');
  await waitFor(() => requests.length === 2, 'batch asks for B');

  // Parallel single-A must ask for its OWN approval, not spend the
  // batch's one-shot for A (0.2.2: it ran immediately, then the
  // batch ran too — one approval, two uses).
  const singleP = service.run({ command: 'true', env: { A: 'A' } }, execAs());
  await tick(60);
  assert.equal(requests.length, 3, 'single A asks its own approval while batch waits');
  requests[2].resolve('allowed-once');
  const single = await singleP;
  assert.equal(single.status, 'done');

  requests[1].resolve('allowed-once');
  const batch = await batchP;
  assert.equal(batch.status, 'done');
  assert.equal(store.resolve('A').useCount, 2, 'two approvals, two uses of A');
  assert.equal(store.resolve('B').useCount, 1);
});

test('TB3 pending queue: approved batch entry cannot be spent by single call', async () => {
  const { store, service } = makeVault(); // no host approval -> pending queue
  store.saveSettings({ approvalMode: 'strict' });
  store.create({ name: 'A', value: SECRET });
  store.create({ name: 'B', value: 'fixture-secret-b-123456' });
  const batchArgs = { command: 'true', env: { A: 'A', B: 'B' } };

  const first = await service.run(batchArgs, execAs());
  assert.equal(first.status, 'pending_approval');
  const batchApprovals = first.pendingApprovals;
  assert.equal(batchApprovals.length, 2);
  const batchA = batchApprovals.find((a) => a.entry === 'A');
  const batchB = batchApprovals.find((a) => a.entry === 'B');
  service.decideApproval(batchA.id, true); // A approved for the batch; B still pending

  // Single A must not spend the batch approval.
  const singleArgs = { command: 'true', env: { A: 'A' } };
  const singleFirst = await service.run(singleArgs, execAs());
  assert.equal(singleFirst.status, 'pending_approval', 'single A needs its own approval');
  assert.notEqual(singleFirst.id, batchA.id);

  service.decideApproval(batchB.id, true);
  const batch = await service.run(batchArgs, execAs());
  assert.equal(batch.status, 'done', 'batch retry spends its own approvals');

  service.decideApproval(singleFirst.id, true);
  const single = await service.run(singleArgs, execAs());
  assert.equal(single.status, 'done', 'single retry spends its own approval');
  assert.equal(store.resolve('A').useCount, 2);
  assert.equal(store.resolve('B').useCount, 1);

  // And strict still asks again after both one-shots are spent.
  const again = await service.run(singleArgs, execAs());
  assert.equal(again.status, 'pending_approval');
});

// ---- Scrub derived forms ---------------------------------------------------

const LONG = 'fixture-secret-0123456789abcdef>>??/with+special &="quoted"\\é-'
  .repeat(2);

function derivedForms(secret) {
  const buf = Buffer.from(secret, 'utf8');
  const b64 = buf.toString('base64');
  const wrap = (s, width, eol = '\n') => s.match(new RegExp(`.{1,${width}}`, 'g')).join(eol);
  const form = new URLSearchParams([['k', secret]]).toString().slice(2);
  const jsonInner = JSON.stringify(secret).slice(1, -1);
  const unicodeEscaped = [...secret].map((ch) => {
    const code = ch.codePointAt(0);
    if (ch === '"' || ch === '\\' || code < 0x20 || code > 0x7e) {
      return [...ch].map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');
    }
    return ch;
  }).join('');
  return {
    hexLower: buf.toString('hex'),
    hexUpper: buf.toString('hex').toUpperCase(),
    b64Wrapped76: wrap(b64, 76),
    b64Wrapped64: wrap(b64, 64),
    b64Wrapped76Crlf: wrap(b64, 76, '\r\n'),
    b64Unpadded: b64.replace(/=+$/, ''),
    b64UrlUnpadded: buf.toString('base64url').replace(/=+$/, ''),
    formEncode: form,
    formPlus: encodeURIComponent(secret).replace(/%20/g, '+'),
    percentLower: encodeURIComponent(secret).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()),
    percentAllBytes: [...buf].map((b) => `%${b.toString(16).padStart(2, '0')}`).join(''),
    jsonEscape: jsonInner,
    jsonUnicodeEscape: unicodeEscaped,
  };
}

test('scrub masks hex / wrapped+unpadded base64 / form / JSON-escape forms', () => {
  const scrubber = new Scrubber();
  scrubber.register(LONG);
  const b64 = Buffer.from(LONG, 'utf8').toString('base64');
  for (const [name, form] of Object.entries(derivedForms(LONG))) {
    const out = scrubber.scrub(`before ${form} after`);
    assert.ok(!out.includes(form), `${name} form masked`);
    assert.ok(out.includes(MASK), `${name} replaced with mask`);
    assert.ok(
      !out.replace(/\s+/g, '').includes(b64.replace(/=+$/, '')),
      `${name}: no whitespace-stripped base64 remains`,
    );
  }
  // Arbitrary wrap width (whitespace-insensitive base64 detection).
  const oddWrap = b64.match(/.{1,40}/g).join('\n');
  const oddOut = scrubber.scrub(oddWrap);
  assert.ok(!oddOut.replace(/\s+/g, '').includes(b64), 'odd-width wrapped base64 masked');
  assert.ok(oddOut.includes(MASK));
});

test('scrub truncated boundary masks derived-form prefixes', () => {
  const scrubber = new Scrubber();
  scrubber.register(LONG);
  const forms = derivedForms(LONG);
  for (const [name, form] of Object.entries(forms)) {
    const cut = form.slice(0, 60);
    const out = scrubber.scrub(`prefix ${cut}`, { truncated: true });
    assert.ok(!out.includes(cut.slice(0, 40)), `${name} truncated prefix masked`);
  }
});

test('scrub short-secret policy: exact masked, derived forms not registered', () => {
  const scrubber = new Scrubber();
  scrubber.register('x9z');
  assert.equal(scrubber.scrub('value x9z here'), `value ${MASK} here`);
  // Hex of "x9z" is a common-looking string; derived forms only
  // register for secrets >= 8 bytes (documented false-positive guard).
  assert.equal(scrubber.scrub('code 78397a end'), 'code 78397a end');
});

test('scrub vault_run echo via real base64 + hex commands is masked', async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Long', value: LONG });
  const result = await service.run({
    command: 'printf %s "$K" | base64; printf %s "$K" | od -An -tx1 | tr -d " \\n"; echo',
    env: { K: 'Long' },
  }, execAs());
  assert.equal(result.status, 'done');
  const b64 = Buffer.from(LONG, 'utf8').toString('base64');
  const hex = Buffer.from(LONG, 'utf8').toString('hex');
  assert.ok(!result.stdout.replace(/\s+/g, '').includes(b64), 'wrapped base64 output masked');
  assert.ok(!result.stdout.includes(hex), 'hex output masked');
  assert.ok(result.stdout.includes(MASK));
});

test('scrub vault_fetch response echo of derived forms is masked', async () => {
  const forms = derivedForms(LONG);
  const body = `hex=${forms.hexLower} form=${forms.formEncode} json=${forms.jsonUnicodeEscape}`;
  const fetchImpl = async () => ({
    status: 200, headers: { get: () => null }, text: async () => body,
  });
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'API', value: LONG, host: 'https://api.example.com' });
  const result = await service.fetch({ url: 'https://api.example.com/me', entry: 'API' }, execAs());
  assert.equal(result.status, 'done');
  assert.ok(!result.responseBody.includes(forms.hexLower));
  assert.ok(!result.responseBody.includes(forms.formEncode));
  assert.ok(!result.responseBody.includes(forms.jsonUnicodeEscape));
  assert.ok(result.responseBody.includes(MASK));
});
