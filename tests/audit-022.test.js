// Regression tests for the 0.2.1 static audit (fix batch 0.2.2).
// Each test fails on 0.2.1 behavior (see AUDIT-0.2.1.md).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { hostAllowed, isLoopbackHost, normalizeBinding, VaultStore } from '../lib/store.js';
import { isSecretEnvName } from '../lib/vault.js';
import { Scrubber } from '../lib/scrub.js';
import { makeVault, execAs, SECRET } from './helpers.js';

test('#1 loopback is exact: 127.evil.com is not loopback, no plaintext + auto-bind', async () => {
  assert.equal(isLoopbackHost('127.0.0.1'), true);
  assert.equal(isLoopbackHost('127.10.20.30'), true);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('[::1]'), true);
  assert.equal(isLoopbackHost('localhost'), true);
  assert.equal(isLoopbackHost('127.evil.com'), false);
  assert.equal(isLoopbackHost('127.0.0.1.evil.com'), false);
  assert.equal(isLoopbackHost('localhost.evil.com'), false);
  assert.equal(isLoopbackHost('evil-localhost'), false);

  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), headers: { ...opts.headers } });
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'API', value: SECRET });
  await assert.rejects(
    () => service.fetch({ url: 'http://127.evil.com/me', entry: 'API' }, execAs()),
    /plaintext|private|loopback|bound/i,
  );
  assert.equal(calls.length, 0, 'credential never sent to 127.evil.com');
  assert.equal(store.listEntries()[0].host, undefined, 'no auto-bind to attacker origin');
});

test('#2 vault_fetch SSRF: private/loopback unbound blocked, bound loopback works, own routes always blocked', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), method: opts.method, headers: { ...opts.headers }, body: opts.body });
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.saveSettings({ allowShell: false }); // fetch-only mode: the audited bypass
  store.create({ name: 'Unbound', value: SECRET });
  for (const url of [
    'http://127.0.0.1:3080/dsh-vault/entries/delete',
    'https://127.0.0.1:3080/admin',
    'https://10.0.0.5/admin',
    'https://172.16.0.5/admin',
    'https://192.168.1.5/admin',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]:3080/admin',
    'https://[fe80::1]/admin',
    'https://localhost:3080/admin',
  ]) {
    await assert.rejects(
      () => service.fetch({
        url, entry: 'Unbound', method: 'POST', body: '{"id":"x"}',
        headers: { 'x-dsh-vault': '1', Origin: 'http://127.0.0.1:3080', 'content-type': 'application/json' },
      }, execAs()),
      /private|loopback|SSRF|bound|refused/i,
      url,
    );
  }
  assert.equal(calls.length, 0, 'no SSRF request dispatched');

  // Explicitly bound loopback API still works (binding = consent),
  // but dangerous caller headers are stripped even then.
  store.create({ name: 'LocalAPI', value: SECRET, host: 'http://127.0.0.1:8080' });
  const ok = await service.fetch({
    url: 'http://127.0.0.1:8080/me', entry: 'LocalAPI', method: 'POST', body: '{}',
    headers: {
      'x-dsh-vault': '1', Origin: 'http://127.0.0.1:8080', Host: '127.0.0.1:8080',
      Cookie: 'session=fixture', 'Content-Length': '999', 'x-custom': 'kept',
      'content-type': 'application/json',
    },
  }, execAs());
  assert.equal(ok.status, 'done');
  const sent = calls.at(-1).headers;
  const lower = Object.fromEntries(Object.entries(sent).map(([k, v]) => [k.toLowerCase(), v]));
  assert.equal(lower['x-dsh-vault'], undefined, 'route-guard header stripped');
  assert.equal(lower.origin, undefined, 'Origin stripped');
  assert.equal(lower.host, undefined, 'Host stripped');
  assert.equal(lower.cookie, undefined, 'Cookie stripped');
  assert.equal(lower['content-length'], undefined, 'caller Content-Length stripped');
  assert.equal(lower['x-custom'], 'kept', 'benign custom header kept');
  assert.equal(lower.authorization, `Bearer ${SECRET}`);

  // Even a bound entry may not call the vault's own routes.
  await assert.rejects(
    () => service.fetch({
      url: 'http://127.0.0.1:8080/dsh-vault/entries/delete', entry: 'LocalAPI', method: 'POST', body: '{}',
    }, execAs()),
    /vault.*route|own route|refused/i,
  );

  // Redirect from public origin into private space is refused, not followed.
  const redirCalls = [];
  const redirFetch = async (url, opts) => {
    redirCalls.push(String(url));
    if (redirCalls.length === 1) {
      return {
        status: 302,
        headers: { get: (n) => (n === 'location' ? 'http://127.0.0.1:3080/dsh-vault/state' : null) },
        text: async () => '',
      };
    }
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const v2 = makeVault({ fetchImpl: redirFetch });
  v2.store.create({ name: 'API', value: SECRET });
  await assert.rejects(
    () => v2.service.fetch({ url: 'https://api.example.com/start', entry: 'API' }, execAs()),
    /private|loopback|SSRF|redirect|refused/i,
  );
  assert.equal(redirCalls.length, 1, 'private redirect target never requested');
});

test('#3 strict + pending queue: vault_run with 2 entries does not deadlock', async () => {
  const { store, service } = makeVault();
  store.saveSettings({ approvalMode: 'strict' });
  store.create({ name: 'A', value: SECRET });
  store.create({ name: 'B', value: 'fixture-secret-b-123456' });
  const args = { command: 'true', env: { A: 'A', B: 'B' } };
  const first = await service.run(args, execAs());
  assert.equal(first.status, 'pending_approval');
  // ALL entries queue in one round; approving them all and retrying
  // proceeds immediately (0.2.1 consumed A's one-shot on the retry
  // that then pended on B, bouncing A->B->A…).
  const pending = store.pending().approvals.filter((a) => a.status === 'pending');
  assert.deepEqual(
    pending.map((a) => a.entryName).sort(), ['A', 'B'],
    'both entries queued in a single approval round',
  );
  for (const approval of pending) service.decideApproval(approval.id, true);
  const result = await service.run(args, execAs());
  assert.equal(result.status, 'done', 'one approve-all round is enough');
});

test('#4 use-once: concurrent fetch uses it once; redirect after send consumes + audits', async () => {
  // Concurrent: exactly one wins.
  let release;
  const gate = new Promise((r) => { release = r; });
  let dispatched = 0;
  const fetchImpl = async () => {
    dispatched += 1;
    await gate;
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'Once', value: SECRET, useOnce: true, host: 'https://api.example.com' });
  const p1 = service.fetch({ url: 'https://api.example.com/me', entry: 'Once' }, execAs());
  const p2 = service.fetch({ url: 'https://api.example.com/me', entry: 'Once' }, execAs('session-2'))
    .then((r) => ({ ok: r }), (e) => ({ err: e }));
  await new Promise((r) => setTimeout(r, 30));
  release();
  const first = await p1;
  const second = await p2;
  assert.equal(first.status, 'done');
  assert.ok(second.err, 'second concurrent use-once refused');
  assert.equal(dispatched, 1, 'credential dispatched once');
  assert.equal(store.listEntries().length, 0, 'use-once deleted');

  // Cross-origin redirect after credential sent: consumed + audited.
  const redirFetch = async (url) => {
    if (String(url).includes('/start')) {
      return {
        status: 302,
        headers: { get: (n) => (n === 'location' ? 'https://other.example.com/x' : null) },
        text: async () => '',
      };
    }
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const v2 = makeVault({ fetchImpl: redirFetch });
  v2.store.create({ name: 'Once', value: SECRET, useOnce: true, host: 'https://api.example.com' });
  await assert.rejects(
    () => v2.service.fetch({ url: 'https://api.example.com/start', entry: 'Once' }, execAs()),
    /redirect/i,
  );
  assert.equal(v2.store.listEntries().length, 0, 'use-once consumed once credential was sent');
  const audit = readFileSync(v2.store.auditPath, 'utf8');
  assert.ok(audit.includes('"event":"use"'), 'use audited despite redirect refusal');
  assert.ok(audit.includes('use_once_consumed'), 'consumption audited');

  // Network failure after dispatch also consumes.
  const v3 = makeVault({ fetchImpl: async () => { throw new Error('socket reset fixture'); } });
  v3.store.create({ name: 'Once', value: SECRET, useOnce: true, host: 'https://api.example.com' });
  await assert.rejects(
    () => v3.service.fetch({ url: 'https://api.example.com/me', entry: 'Once' }, execAs()),
    /socket reset/,
  );
  assert.equal(v3.store.listEntries().length, 0, 'use-once consumed on network failure after send');

  // vault_run spawn error (bad cwd): command never ran, entry NOT burned.
  const v4 = makeVault();
  v4.store.create({ name: 'Once', value: SECRET, useOnce: true });
  await assert.rejects(
    () => v4.service.run(
      { command: 'true', env: { K: 'Once' }, cwd: '/nonexistent-vault-fixture-dir' }, execAs(),
    ),
    /cwd does not exist/,
  );
  assert.equal(v4.store.listEntries().length, 1, 'spawn error does not consume use-once');
  const good = await v4.service.run({ command: 'true', env: { K: 'Once' } }, execAs());
  assert.equal(good.status, 'done');
  assert.equal(v4.store.listEntries().length, 0, 'real run consumes');

  // Invalid authScheme: refused before approval/claim, entry intact.
  const v5 = makeVault({ fetchImpl: async () => ({ status: 200, headers: { get: () => null }, text: async () => 'ok' }) });
  v5.store.saveSettings({ approvalMode: 'strict' });
  v5.store.create({ name: 'Once', value: SECRET, useOnce: true, host: 'https://api.example.com' });
  await assert.rejects(
    () => v5.service.fetch({ url: 'https://api.example.com/me', entry: 'Once', authScheme: 'bogus' }, execAs()),
    /authScheme/,
  );
  assert.equal(v5.store.listEntries().length, 1);
  assert.equal(
    v5.store.pending().approvals.filter((a) => a.status === 'pending').length, 0,
    'invalid authScheme does not burn an approval round',
  );
});

test('#5 bare host binding pins https:443 (normalize + legacy read)', () => {
  assert.equal(normalizeBinding('api.example.com'), 'https://api.example.com');
  assert.equal(normalizeBinding('*.example.com'), 'https://*.example.com');
  assert.equal(normalizeBinding('api.example.com:8443'), 'https://api.example.com:8443');
  assert.equal(hostAllowed('api.example.com', 'https://api.example.com'), true);
  assert.equal(hostAllowed('api.example.com', 'https://api.example.com:8443'), false, 'bare host no longer any-port');
  assert.equal(hostAllowed('*.example.com', 'https://api.example.com:8443'), false, 'wildcard pins 443');
  assert.equal(hostAllowed('*.example.com', 'https://api.example.com'), true);
  assert.equal(hostAllowed('api.example.com:8443', 'https://api.example.com:8443'), true);
});

test('#6 rotate leaves no decryptable .bak pair; legacy .bak cleaned on load', () => {
  const { store } = makeVault();
  store.create({ name: 'K', value: SECRET });
  store.rotateKey();
  assert.equal(store.secret(store.listRecords()[0]), SECRET);
  assert.ok(!existsSync(join(store.dir, 'entries.json.bak')), 'entries .bak deleted after rotate');
  assert.ok(!existsSync(join(store.dir, 'master.key.bak')), 'key .bak deleted after rotate');

  // Legacy .bak pair from <=0.2.1 is removed when the vault loads.
  const legacy = makeVault();
  legacy.store.create({ name: 'K', value: SECRET });
  writeFileSync(join(legacy.store.dir, 'master.key.bak'), readFileSync(legacy.store.keyPath));
  writeFileSync(join(legacy.store.dir, 'entries.json.bak'), readFileSync(legacy.store.entriesPath));
  const reloaded = new VaultStore({ dshHome: legacy.home }, {});
  assert.equal(reloaded.secret(reloaded.listRecords()[0]), SECRET);
  assert.ok(!existsSync(join(legacy.store.dir, 'master.key.bak')), 'legacy key .bak cleaned');
  assert.ok(!existsSync(join(legacy.store.dir, 'entries.json.bak')), 'legacy entries .bak cleaned');
});

test('#7 secret-looking env names: DATABASE_URL, OPENAI_KEY, DB_PASS, PAT, COOKIE…', async () => {
  for (const name of [
    'DATABASE_URL', 'OPENAI_KEY', 'MY_KEY', 'DB_PASS', 'SESSION_COOKIE',
    'GITHUB_PAT', 'REDIS_URL', 'ENCRYPTION_KEY', 'MONGO_URI', 'SMTP_PASS',
  ]) {
    assert.equal(isSecretEnvName(name), true, name);
  }
  for (const name of ['PATH', 'HOME', 'CUSTOM_THING', 'PUBLIC_URL', 'KEYBOARD_LAYOUT']) {
    assert.equal(isSecretEnvName(name), false, name);
  }
  const { store, service } = makeVault({
    env: {
      DATABASE_URL: 'postgres://fixture-user:fixture-pass@db.example/app',
      OPENAI_KEY: 'openai-fixture-secret-999',
    },
    config: { passEnv: ['DATABASE_URL', 'OPENAI_KEY'] },
  });
  store.create({ name: 'Key', value: SECRET });
  const result = await service.run({ command: 'env | sort', env: { K: 'Key' } }, execAs());
  assert.ok(!result.stdout.includes('fixture-pass'), 'DATABASE_URL value leaked');
  assert.ok(!result.stdout.includes('openai-fixture-secret-999'), 'OPENAI_KEY leaked');
  assert.ok(!result.stdout.includes('DATABASE_URL'), 'DATABASE_URL not passed');
});

test('#8 truncated output does not leak a secret prefix at the cut', async () => {
  const scrubber = new Scrubber();
  scrubber.register(SECRET);
  const cut = `padding-${SECRET.slice(0, 9)}`;
  const masked = scrubber.scrub(cut, { truncated: true });
  assert.ok(!masked.includes(SECRET.slice(0, 9)), `prefix leaked: ${masked}`);
  assert.ok(masked.includes('[VAULT-SECRET]'));
  // Non-truncated output that merely ends in a coincidental prefix is kept.
  assert.equal(scrubber.scrub('ends with fix'), 'ends with fix');

  const { store, service } = makeVault({ config: { maxOutputBytes: 1024 } });
  store.create({ name: 'Key', value: SECRET });
  const result = await service.run(
    { command: 'printf "%1015s" ""; printf "%s" "$K"', env: { K: 'Key' } },
    execAs(),
  );
  assert.equal(result.truncated, true);
  assert.ok(!result.stdout.includes(SECRET.slice(0, 8)), 'run output prefix leak at truncation');
});

test('#9 Settings form stays open (secret kept) when the API save fails', () => {
  const source = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8');
  assert.ok(
    /const ok = await act\(api\('\/dsh-vault\/entries'/.test(source)
      && /if \(ok\) setAdding\(false\)/.test(source),
    'add form closes only on success',
  );
  assert.ok(
    /const ok = await act\(api\('\/dsh-vault\/entries\/update'/.test(source)
      && /if \(ok\) setEditingId\(null\)/.test(source),
    'edit form closes only on success',
  );
});

test('small: garbage bindings rejected at save, not stored silently', () => {
  const { store } = makeVault();
  for (const host of ['::1', 'https://api.example.com:99999', 'https://api.example.com:0', 'not a host!!', '*.', 'https://exa mple.com']) {
    assert.throws(() => store.create({ name: `K ${host}`, value: SECRET, host }), /binding|host|port/i, host);
  }
  const v6 = store.create({ name: 'V6', value: SECRET, host: 'http://[::1]:8080' });
  assert.equal(v6.host, 'http://[::1]:8080');
  const idn = store.create({ name: 'IDN', value: SECRET, host: 'https://bücher.example' });
  assert.ok(idn.host.includes('xn--'), `IDN punycoded: ${idn.host}`);
});

test('small: 307 redirect preserves method+body same-origin; POST sets content-length', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), method: opts.method, body: opts.body, headers: { ...opts.headers } });
    if (calls.length === 1) {
      return {
        status: 307,
        headers: { get: (n) => (n === 'location' ? 'https://api.example.com/final' : null) },
        text: async () => '',
      };
    }
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'API', value: SECRET, host: 'https://api.example.com' });
  const result = await service.fetch(
    { url: 'https://api.example.com/start', entry: 'API', method: 'POST', body: '{"a":1}' },
    execAs(),
  );
  assert.equal(result.httpStatus, 200);
  assert.equal(calls[1].method, 'POST', '307 keeps method');
  assert.equal(calls[1].body, '{"a":1}', '307 keeps body');

  // Real transport: content-length is set (not chunked) for a string body.
  const seen = [];
  const server = createServer((req, res) => {
    seen.push({ len: req.headers['content-length'], te: req.headers['transfer-encoding'] });
    req.resume();
    req.on('end', () => { res.writeHead(200); res.end('ok'); });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const v = makeVault();
    const port = server.address().port;
    v.store.create({ name: 'Local', value: SECRET, host: `http://127.0.0.1:${port}` });
    await v.service.fetch(
      { url: `http://127.0.0.1:${port}/x`, entry: 'Local', method: 'POST', body: 'hello-body' },
      execAs(),
    );
    assert.equal(seen[0].len, '10', 'content-length set by transport');
    assert.equal(seen[0].te, undefined, 'not chunked');
  } finally {
    server.close();
  }
});

test('small: invalid timeoutSeconds refused; pending approvals expire; subagent cannot list', async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Key', value: SECRET });
  await assert.rejects(
    () => service.run({ command: 'true', env: { K: 'Key' }, timeoutSeconds: 'abc' }, execAs()),
    /timeoutSeconds/,
  );
  await assert.rejects(
    () => service.run({ command: 'true', env: { K: 'Key' }, timeoutSeconds: -5 }, execAs()),
    /timeoutSeconds/,
  );

  store.saveSettings({ approvalMode: 'strict' });
  const pending = await service.run({ command: 'true', env: { K: 'Key' } }, execAs());
  assert.equal(pending.status, 'pending_approval');
  const data = store.pending();
  data.approvals[0].createdAt = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
  store.savePending(data);
  assert.equal(
    store.pending().approvals.filter((a) => a.status === 'pending').length, 0,
    'stale pending approval expired',
  );
  assert.throws(() => service.decideApproval(pending.id, true), /unknown|expired|resolved/i);

  const child = execAs('child', { origin: 'subagent', delegationDepth: 1 });
  assert.throws(() => service.listEntries(child), /subagent/);
  assert.equal(service.listEntries(execAs()).length, 1);
});

test('small: fetch total deadline kills slow-drip; url userinfo refused', async () => {
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.write('first');
    const timer = setInterval(() => res.write('x'), 100);
    res.on('close', () => clearInterval(timer));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const port = server.address().port;
    const { store, service } = makeVault({ config: { fetchTimeoutMs: 300 } });
    store.create({ name: 'Local', value: SECRET, host: `http://127.0.0.1:${port}` });
    const started = Date.now();
    await assert.rejects(
      () => service.fetch({ url: `http://127.0.0.1:${port}/drip`, entry: 'Local' }, execAs()),
      /timed out/,
    );
    assert.ok(Date.now() - started < 3000, 'total deadline, not inactivity only');
    await assert.rejects(
      () => service.fetch({ url: `http://user:fixture-pass@127.0.0.1:${port}/x`, entry: 'Local' }, execAs()),
      /userinfo/,
    );
  } finally {
    server.close();
  }
});
