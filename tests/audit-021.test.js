// Regression tests for the 0.2.0 static audit (fix batch 0.2.1).
// Each test fails on 0.2.0 behavior.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  existsSync, readFileSync, renameSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { generateMasterKey, sealValue } from '../lib/crypto.js';
import { VaultStore } from '../lib/store.js';
import { createVaultRoutes } from '../lib/routes.js';
import { makeVault, execAs, mockReq, mockRes, SECRET } from './helpers.js';

const GOOD_HEADERS = { host: 'localhost', origin: 'http://localhost', 'x-dsh-vault': '1' };

test('P0-1 vault_run env is allowlisted: no master key / provider secrets, passEnv honored but deny-list wins', async () => {
  const master = generateMasterKey();
  const { store, service } = makeVault({
    env: {
      DSH_VAULT_KEY: master.toString('base64'),
      PROVIDER_API_KEY: 'provider-fixture-secret-111',
      SOME_TOKEN: 'token-fixture-secret-222',
      CUSTOM_THING: 'custom-visible-value',
      PLAIN_UNLISTED: 'unlisted-value-333',
    },
    config: { passEnv: ['CUSTOM_THING', 'DSH_VAULT_KEY', 'PROVIDER_API_KEY'] },
  });
  store.create({ name: 'Key', value: SECRET });
  const result = await service.run({ command: 'env | sort; echo "K=$K"', env: { K: 'Key' } }, execAs());
  assert.equal(result.status, 'done');
  assert.ok(!result.stdout.includes(master.toString('base64')), 'master key value leaked');
  assert.ok(!result.stdout.includes(master.toString('hex')), 'master key hex leaked');
  assert.ok(!result.stdout.includes('DSH_VAULT_KEY'), 'master key name present in env');
  assert.ok(!result.stdout.includes('provider-fixture-secret-111'), 'provider key leaked');
  assert.ok(!result.stdout.includes('token-fixture-secret-222'), 'token env leaked');
  assert.ok(!result.stdout.includes('unlisted-value-333'), 'non-allowlisted env passed through');
  assert.ok(result.stdout.includes('CUSTOM_THING=custom-visible-value'), 'explicit passEnv honored');
  assert.ok(result.stdout.includes('PATH='), 'PATH allowlisted');
  assert.ok(!result.stdout.includes(SECRET), 'injected entry scrubbed');
  assert.ok(result.stdout.includes('[VAULT-SECRET]'));
});

test('P0-2 fetch binding is scheme+host+port; plaintext refused unless explicitly bound http', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), headers: { ...opts.headers } });
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.create({ name: 'HttpsBound', value: SECRET, host: 'https://api.example.com' });
  await assert.rejects(
    () => service.fetch({ url: 'http://api.example.com/me', entry: 'HttpsBound' }, execAs()),
    /bound|plaintext|http/i,
  );
  store.create({ name: 'LegacyBound', value: SECRET, host: 'api.example.com' });
  await assert.rejects(
    () => service.fetch({ url: 'http://api.example.com/me', entry: 'LegacyBound' }, execAs()),
    /bound|plaintext|http/i,
    'legacy plain-host binding implies https',
  );
  store.create({ name: 'HttpBound', value: SECRET, host: 'http://127.0.0.1:8080' });
  const ok = await service.fetch({ url: 'http://127.0.0.1:8080/me', entry: 'HttpBound' }, execAs());
  assert.equal(ok.status, 'done', 'explicit http binding works');
  await assert.rejects(
    () => service.fetch({ url: 'http://127.0.0.1:9090/me', entry: 'HttpBound' }, execAs()),
    /bound/i,
    'different port refused',
  );
  store.create({ name: 'Unbound', value: SECRET });
  const before = calls.length;
  await assert.rejects(
    () => service.fetch({ url: 'http://api.example.com/me', entry: 'Unbound' }, execAs()),
    /plaintext|https/i,
    'unbound entry not sent over plaintext to non-loopback',
  );
  assert.equal(calls.length, before, 'no request made for plaintext refusal');
});

test('P0-2 redirect downgrade / port change never carries credential', async () => {
  const mkFetch = (location) => {
    const calls = [];
    const fetchImpl = async (url, opts) => {
      calls.push({ url: String(url), headers: { ...opts.headers } });
      if (calls.length === 1) {
        return { status: 302, headers: { get: (n) => (n === 'location' ? location : null) }, text: async () => '' };
      }
      return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
    };
    return { calls, fetchImpl };
  };
  // https -> http same host, unbound: strip and continue
  {
    const { calls, fetchImpl } = mkFetch('http://api.example.com/x');
    const { store, service } = makeVault({ fetchImpl });
    store.create({ name: 'API', value: SECRET });
    const result = await service.fetch({ url: 'https://api.example.com/start', entry: 'API' }, execAs());
    assert.equal(result.httpStatus, 200);
    assert.equal(calls[0].headers.authorization, `Bearer ${SECRET}`);
    assert.equal(calls[1].headers.authorization, undefined, 'downgrade redirect stripped');
  }
  // port change, unbound: strip
  {
    const { calls, fetchImpl } = mkFetch('https://api.example.com:9443/x');
    const { store, service } = makeVault({ fetchImpl });
    store.create({ name: 'API', value: SECRET });
    await service.fetch({ url: 'https://api.example.com:8443/start', entry: 'API' }, execAs());
    assert.equal(calls[1].headers.authorization, undefined, 'port-change redirect stripped');
  }
  // port change, bound: refuse
  {
    const { fetchImpl } = mkFetch('https://api.example.com:9443/x');
    const { store, service } = makeVault({ fetchImpl });
    store.create({ name: 'API', value: SECRET, host: 'https://api.example.com:8443' });
    await assert.rejects(
      () => service.fetch({ url: 'https://api.example.com:8443/start', entry: 'API' }, execAs()),
      /redirect/i,
    );
  }
});

test('P0-3 rotate refused when env key active, vault untouched', () => {
  const envKey = generateMasterKey();
  const { store } = makeVault({ env: { DSH_VAULT_KEY: envKey.toString('base64') } });
  const entry = store.create({ name: 'K', value: SECRET });
  const sealedBefore = store.listRecords()[0].sealed;
  assert.throws(() => store.rotateKey(), /DSH_VAULT_KEY/);
  assert.deepEqual(store.listRecords()[0].sealed, sealedBefore, 'entries untouched');
  assert.ok(!existsSync(store.keyPath), 'no keyfile written');
  assert.equal(store.secret(store.listRecords()[0]), SECRET);
  assert.equal(entry.name, 'K');
});

test('P0-3 rotate crash recovery: pre-commit discard, post-commit complete', () => {
  // keyfile rotate happy path + backups
  const { home, store } = makeVault();
  store.create({ name: 'K', value: SECRET });
  const oldSealed = store.listRecords()[0].sealed;
  const rotated = store.rotateKey();
  assert.equal(rotated.entries, 1);
  assert.notEqual(store.listRecords()[0].sealed.data, oldSealed.data);
  assert.equal(store.secret(store.listRecords()[0]), SECRET);
  // 0.2.2: .bak pair is shredded once rotate commits (decryptable copy).
  assert.ok(!existsSync(join(store.dir, 'entries.json.bak')), 'entries backup shredded');
  assert.ok(!existsSync(join(store.dir, 'master.key.bak')), 'key backup shredded');

  // crash BEFORE commit point: .new files, no journal -> old pair intact
  const a = makeVault();
  a.store.create({ name: 'K', value: SECRET });
  writeFileSync(join(a.store.dir, 'master.key.new'), `${generateMasterKey().toString('base64')}\n`);
  writeFileSync(join(a.store.dir, 'entries.json.new'), '{"version":1,"entries":[]}\n');
  const aReloaded = new VaultStore({ dshHome: a.home }, {});
  assert.equal(aReloaded.secret(aReloaded.listRecords()[0]), SECRET, 'pre-commit crash keeps old vault');
  assert.ok(!existsSync(join(a.store.dir, 'master.key.new')), 'stale .new discarded');

  // crash AFTER commit, entries swapped but key not yet: recovery completes
  const b = makeVault();
  const bEntry = b.store.create({ name: 'K', value: SECRET });
  const newKey = generateMasterKey();
  const records = b.store.listRecords();
  records[0].sealed = sealValue(newKey, SECRET, `${bEntry.id}:api_key`);
  writeFileSync(join(b.store.dir, 'entries.json.new'), JSON.stringify({ version: 1, entries: records }));
  writeFileSync(join(b.store.dir, 'master.key.new'), `${newKey.toString('base64')}\n`);
  writeFileSync(join(b.store.dir, 'rotate.pending.json'), '{"phase":"commit"}\n');
  renameSync(join(b.store.dir, 'entries.json.new'), b.store.entriesPath); // crash here
  const bReloaded = new VaultStore({ dshHome: b.home }, {});
  assert.equal(bReloaded.secret(bReloaded.listRecords()[0]), SECRET, 'post-commit crash completes rotate');
  assert.ok(!existsSync(join(b.store.dir, 'rotate.pending.json')), 'journal cleared');
  assert.equal(home.length > 0, true);
});

test('P0-4 routes: enabled + custom header + Origin required on every route', async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Key', value: SECRET });
  const routes = createVaultRoutes({ store, service });
  const byPath = Object.fromEntries(routes.map((r) => [r.path, r.handler]));
  const id = store.listEntries()[0].id;

  let res = mockRes(); // no Origin, no header (curl/LAN)
  await byPath['/dsh-vault/entries/delete'](mockReq('POST', { id }, { host: 'localhost' }), res);
  assert.equal(res.statusCode, 403, 'no-origin mutate rejected');
  assert.equal(store.listEntries().length, 1, 'entry not deleted');

  res = mockRes(); // Origin ok, custom header missing (simple CSRF / rebinding)
  await byPath['/dsh-vault/entries/delete'](
    mockReq('POST', { id }, { host: 'localhost', origin: 'http://localhost' }), res,
  );
  assert.equal(res.statusCode, 403, 'missing x-dsh-vault header rejected');
  assert.equal(store.listEntries().length, 1);

  res = mockRes(); // header present, Origin + fetch metadata missing (curl shape;
  // 0.2.4 accepts no-Origin only with sec-fetch-site same-origin/none — see guard-024)
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, { host: 'localhost', 'x-dsh-vault': '1' }), res);
  assert.equal(res.statusCode, 403, 'state requires Origin or fetch-metadata evidence');

  res = mockRes(); // wrong origin with header
  await byPath['/dsh-vault/state'](
    mockReq('GET', undefined, { host: 'localhost', origin: 'https://evil.example', 'x-dsh-vault': '1' }), res,
  );
  assert.equal(res.statusCode, 403);

  res = mockRes(); // good request
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, GOOD_HEADERS), res);
  assert.equal(res.statusCode, 200);

  // disabled plugin: routes dead even with good headers
  const disabled = createVaultRoutes({ store, service, enabled: () => false });
  const dByPath = Object.fromEntries(disabled.map((r) => [r.path, r.handler]));
  res = mockRes();
  await dByPath['/dsh-vault/state'](mockReq('GET', undefined, GOOD_HEADERS), res);
  assert.equal(res.statusCode, 403, 'disabled plugin state route dead');
  res = mockRes();
  await dByPath['/dsh-vault/settings'](mockReq('POST', { approvalMode: 'never' }, GOOD_HEADERS), res);
  assert.equal(res.statusCode, 403, 'disabled plugin mutate route dead');
});

test('smaller: short secret scrubbed; username not scrubbed forever', async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Short', value: 'x9z' });
  const short = await service.run({ command: 'echo "v=$K"', env: { K: 'Short' } }, execAs());
  assert.ok(!short.stdout.includes('x9z'), `short secret verbatim: ${short.stdout}`);
  assert.ok(short.stdout.includes('[VAULT-SECRET]'));

  store.create({ name: 'Login', kind: 'username_password', username: 'alice-fixture', value: SECRET });
  const login = await service.run(
    { command: 'echo "user=alice-fixture pass=$K"', env: { K: 'Login' } }, execAs(),
  );
  assert.ok(login.stdout.includes('alice-fixture'), 'username must not be scrubbed');
  assert.ok(!login.stdout.includes(SECRET));
  // and a later unrelated run still shows the username
  const later = await service.run({ command: 'echo alice-fixture', env: { K: 'Short' } }, execAs());
  assert.ok(later.stdout.includes('alice-fixture'), 'username scrub registration must not persist');
});

test('smaller: vault_run timeout kills whole process group promptly', { timeout: 15000 }, async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Key', value: SECRET });
  const started = Date.now();
  const result = await service.run(
    { command: '(sleep 10; echo late) & echo started; wait', env: { K: 'Key' }, timeoutSeconds: 1 },
    execAs(),
  );
  const elapsed = Date.now() - started;
  assert.equal(result.timedOut, true);
  assert.ok(elapsed < 6000, `timeout resolved promptly (${elapsed}ms)`);
  assert.ok(result.stdout.includes('started'));
});

test('smaller: vault_fetch streams with cap instead of buffering whole response', async () => {
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    const chunk = Buffer.alloc(65536, 'a');
    let sent = 0;
    const timer = setInterval(() => {
      sent += chunk.length;
      if (sent > 4 * 1024 * 1024 || res.destroyed) { clearInterval(timer); res.end(); return; }
      res.write(chunk);
    }, 50);
    res.on('close', () => clearInterval(timer));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const { store, service } = makeVault({ config: { maxOutputBytes: 4096 } });
    store.create({ name: 'API', value: SECRET, host: `http://127.0.0.1:${server.address().port}` });
    const started = Date.now();
    const result = await service.fetch(
      { url: `http://127.0.0.1:${server.address().port}/big`, entry: 'API' }, execAs(),
    );
    assert.equal(result.truncated, true);
    assert.ok(result.responseBody.length <= 4096, `body capped (${result.responseBody.length})`);
    assert.ok(Date.now() - started < 1500, `aborted past cap instead of draining 4MB (${Date.now() - started}ms)`);
  } finally {
    server.close();
  }
});

test('smaller: fill resolves when entry was added manually while pending', () => {
  const { store, service } = makeVault();
  const pending = service.requestEntry({ name: 'Manual key', kind: 'token' }, execAs());
  assert.equal(pending.status, 'pending_fill');
  store.create({ name: 'Manual key', value: 'manual-fixture-value' });
  const filled = service.fillRequest(pending.requestId, { value: SECRET });
  assert.equal(filled.name, 'Manual key');
  assert.equal(store.pending().requests.filter((r) => r.status === 'pending').length, 0, 'banner not stuck');
  assert.equal(store.secret(store.listRecords()[0]), 'manual-fixture-value', 'manual value kept, fill value discarded');
});

test('smaller: UI surfaces API errors + sends route header + rotate env warning', () => {
  const source = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8');
  assert.ok(source.includes("'x-dsh-vault': '1'"), 'client sends custom route header');
  assert.ok(/const act = async[\s\S]{0,200}catch/.test(source), 'act() catches API errors');
  assert.ok(source.includes('bannerError'), 'banner surfaces approve/deny errors');
  assert.ok(source.includes('rotateEnvWarning'), 'rotate disabled/warned when env key active');
});
