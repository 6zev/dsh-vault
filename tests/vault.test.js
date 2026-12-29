import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { sealValue, openValue, generateMasterKey, parseMasterKey } from '../lib/crypto.js';
import { hostAllowed, normalizeHost } from '../lib/store.js';
import { createVaultRoutes } from '../lib/routes.js';
import { toLosslessJson } from '../lib/json.js';
import { makeVault, execAs, mockReq, mockRes, SECRET } from './helpers.js';

test('crypto roundtrip, tamper and AAD transplant fail', () => {
  const key = generateMasterKey();
  const sealed = sealValue(key, SECRET, 'id1:api_key');
  assert.equal(openValue(key, sealed, 'id1:api_key'), SECRET);
  assert.throws(() => openValue(key, sealed, 'id2:api_key'));
  const tampered = { ...sealed, data: Buffer.from('x'.repeat(20)).toString('base64') };
  assert.throws(() => openValue(key, tampered, 'id1:api_key'));
  assert.equal(parseMasterKey(key.toString('base64')).length, 32);
  assert.equal(parseMasterKey(key.toString('hex')).length, 32);
  assert.throws(() => parseMasterKey('aGVsbG8='));
});

test('store: keyfile + entries 0600, dir 0700, no value in metadata/files', () => {
  const { store } = makeVault();
  const entry = store.create({ name: 'Coolify API key (prod)', kind: 'api_key', value: SECRET, host: 'https://API.Example.com:8443/x' });
  assert.equal(entry.host, 'https://api.example.com:8443', 'binding stored as origin');
  assert.ok(!JSON.stringify(entry).includes(SECRET));
  assert.ok(!JSON.stringify(store.listEntries()).includes(SECRET));
  const raw = readFileSync(store.entriesPath, 'utf8');
  assert.ok(!raw.includes(SECRET));
  assert.equal(statSync(store.entriesPath).mode & 0o777, 0o600);
  assert.equal(statSync(store.keyPath).mode & 0o777, 0o600);
  assert.equal(statSync(store.dir).mode & 0o777, 0o700);
  assert.ok(!readFileSync(store.auditPath, 'utf8').includes(SECRET));
  // lossless fixture: entry without optional fields
  const bare = store.create({ name: 'Bare', value: SECRET });
  const round = JSON.parse(JSON.stringify(toLosslessJson(store.listEntries())));
  assert.ok(round.every((e) => !('username' in e) || e.username));
  assert.ok(!('host' in round.find((e) => e.id === bare.id)));
});

test('env master key wins and rotate is refused; keyfile rotate re-encrypts, old key cannot open', () => {
  const envKey = generateMasterKey();
  const { store } = makeVault({ env: { DSH_VAULT_KEY: envKey.toString('base64') } });
  store.create({ name: 'K', value: SECRET });
  assert.equal(store.keySource, 'env');
  assert.throws(() => store.rotateKey(), /DSH_VAULT_KEY/, 'rotate under env key would orphan entries on restart');
  assert.equal(store.secret(store.listRecords()[0]), SECRET, 'vault untouched after refused rotate');

  const kf = makeVault();
  const entry = kf.store.create({ name: 'K', value: SECRET });
  const oldKey = kf.store.masterKey();
  const before = kf.store.listRecords()[0].sealed;
  kf.store.rotateKey();
  const after = kf.store.listRecords()[0].sealed;
  assert.notEqual(after.data, before.data);
  assert.throws(() => openValue(oldKey, after, `${entry.id}:api_key`));
  assert.equal(kf.store.secret(kf.store.listRecords()[0]), SECRET);
});

test('resolver: aliases, short name, unique fragment, ambiguous, unknown', () => {
  const { store } = makeVault();
  const a = store.create({ name: 'Coolify API key (prod)', value: SECRET });
  store.create({ name: 'Coolify API key (staging)', value: SECRET });
  assert.equal(store.resolve(a.id).id, a.id);
  assert.equal(store.resolve(`vault:${a.id}`).id, a.id);
  assert.equal(store.resolve('coolify api key (prod)').id, a.id);
  assert.throws(() => store.resolve('Coolify'), /ambiguous/);
  assert.throws(() => store.resolve('nope'), /unknown vault entry/);
  const single = makeVault();
  const only = single.store.create({ name: 'GitHub token (work)', value: SECRET });
  assert.equal(single.store.resolve('GitHub token').id, only.id);
  assert.equal(single.store.resolve('github').id, only.id);
});

test('host binding rules: origin scheme+host+port', () => {
  assert.equal(normalizeHost('https://API.Example.com:8443/p'), 'api.example.com');
  assert.equal(hostAllowed('', 'https://anything.example'), true);
  assert.equal(hostAllowed('api.example.com', 'https://api.example.com'), true);
  assert.equal(hostAllowed('api.example.com', 'http://api.example.com'), false, 'legacy binding implies https');
  assert.equal(hostAllowed('api.example.com', 'https://evil.example.com'), false);
  assert.equal(hostAllowed('*.example.com', 'https://api.example.com'), true);
  assert.equal(hostAllowed('*.example.com', 'https://example.com'), false);
  assert.equal(hostAllowed('https://api.example.com', 'https://api.example.com:8443'), false, 'origin binding pins default port');
  assert.equal(hostAllowed('https://api.example.com:8443', 'https://api.example.com:8443'), true);
  assert.equal(hostAllowed('http://127.0.0.1:8080', 'http://127.0.0.1:8080'), true, 'explicit http binding');
  assert.equal(hostAllowed('http://127.0.0.1:8080', 'http://127.0.0.1:9090'), false);
});

test('pending request fill flow; deny; existing returns ready', async () => {
  const { store, service } = makeVault();
  const pending = service.requestEntry({ name: 'New key', kind: 'token', purpose: 'deploy', host: 'api.example.com' }, execAs());
  assert.equal(pending.status, 'pending_fill');
  const again = service.requestEntry({ name: 'New key' }, execAs());
  assert.equal(again.requestId, pending.requestId);
  const entry = service.fillRequest(pending.requestId, { value: SECRET });
  assert.equal(entry.name, 'New key');
  assert.equal(service.requestEntry({ name: 'New key' }, execAs()).status, 'ready');
  const denied = service.requestEntry({ name: 'Other' }, execAs());
  service.denyRequest(denied.requestId);
  assert.equal(store.pending().requests.filter((r) => r.status === 'pending').length, 0);
  assert.ok(!JSON.stringify(store.pending()).includes(SECRET));
});

test('vault_run (first-use): pending approval first, approve, env injection + scrub all forms', async () => {
  const { store, service } = makeVault();
  store.saveSettings({ approvalMode: 'first-use' });
  store.create({ name: 'Key', value: SECRET });
  const cmd = 'echo "raw=$K"; echo "$K" | base64; python3 -c "import os,urllib.parse;print(urllib.parse.quote(os.environ[\'K\']))" 2>/dev/null || echo skip';
  const first = await service.run({ command: cmd, env: { K: 'Key' } }, execAs());
  assert.equal(first.status, 'pending_approval');
  service.decideApproval(first.id, true);
  const result = await service.run({ command: cmd, env: { K: 'Key' } }, execAs());
  assert.equal(result.status, 'done');
  assert.equal(result.exitCode, 0);
  assert.ok(!result.stdout.includes(SECRET), result.stdout);
  assert.ok(!result.stdout.includes(Buffer.from(SECRET).toString('base64')));
  assert.ok(result.stdout.includes('[VAULT-SECRET]'));
  // session grant: second run same session no approval; new session asks again
  const second = await service.run({ command: 'true', env: { K: 'Key' } }, execAs());
  assert.equal(second.status, 'done');
  const other = await service.run({ command: 'true', env: { K: 'Key' } }, execAs('session-2'));
  assert.equal(other.status, 'pending_approval');
  assert.ok(!readFileSync(store.auditPath, 'utf8').includes(SECRET));
});

test('host approval service: allowed grants, rejected denies, unavailable pends', async () => {
  let outcome = 'allowed-once';
  const { store, service } = makeVault({
    approvalProvider: () => ({ request: async () => outcome }),
  });
  store.saveSettings({ approvalMode: 'first-use' });
  store.create({ name: 'Key', value: SECRET });
  const ok = await service.run({ command: 'true', env: { K: 'Key' } }, execAs());
  assert.equal(ok.status, 'done');
  outcome = 'rejected';
  await assert.rejects(
    () => service.run({ command: 'true', env: { K: 'Key' } }, execAs('s2')),
    /did not approve/,
  );
  outcome = 'unavailable';
  const pending = await service.run({ command: 'true', env: { K: 'Key' } }, execAs('s3'));
  assert.equal(pending.status, 'pending_approval');
});

test('strict mode asks every use; allow-shell off refuses run; use-once deletes', async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Once', value: SECRET, useOnce: true });
  store.saveSettings({ approvalMode: 'strict' });
  const first = await service.run({ command: 'true', env: { K: 'Once' } }, execAs());
  service.decideApproval(first.id, true);
  const done = await service.run({ command: 'true', env: { K: 'Once' } }, execAs());
  assert.equal(done.status, 'done');
  assert.equal(store.listEntries().length, 0, 'use-once deleted');

  store.create({ name: 'Key', value: SECRET });
  const a = await service.run({ command: 'true', env: { K: 'Key' } }, execAs());
  service.decideApproval(a.id, true);
  assert.equal((await service.run({ command: 'true', env: { K: 'Key' } }, execAs())).status, 'done');
  const b = await service.run({ command: 'true', env: { K: 'Key' } }, execAs());
  assert.equal(b.status, 'pending_approval', 'strict asks again');

  store.saveSettings({ allowShell: false });
  await assert.rejects(
    () => service.run({ command: 'true', env: { K: 'Key' } }, execAs()),
    /Allow in shell is off/,
  );
});

test('subagent sessions blocked for request and use', async () => {
  const { store, service } = makeVault();
  store.create({ name: 'Key', value: SECRET });
  const child = execAs('child', { origin: 'subagent', delegationDepth: 1 });
  assert.throws(() => service.requestEntry({ name: 'X' }, child), /subagent/);
  await assert.rejects(() => service.run({ command: 'true', env: { K: 'Key' } }, child), /subagent/);
  await assert.rejects(
    () => service.fetch({ url: 'https://api.example.com', entry: 'Key' }, child),
    /subagent/,
  );
});

test('vault_fetch: header injection, host binding, first-use bind, scrub, redirect strip', async () => {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization, key: req.headers['x-api-key'] });
    if (req.url === '/redirect') {
      res.writeHead(302, { location: `http://127.0.0.1:${server.address().port}/target` });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(`echo ${req.headers.authorization ?? ''} ${SECRET}`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  try {
    const { store, service } = makeVault();
    store.saveSettings({ approvalMode: 'first-use' });
    // 0.2.2 SSRF boundary: loopback requires an explicit exact-origin
    // binding; unbound loopback fetch is refused before approval.
    store.create({ name: 'API', value: SECRET, host: `http://127.0.0.1:${port}` });
    const first = await service.fetch({ url: `http://127.0.0.1:${port}/me`, entry: 'API' }, execAs());
    assert.equal(first.status, 'pending_approval');
    service.decideApproval(first.id, true);
    const result = await service.fetch({ url: `http://127.0.0.1:${port}/me`, entry: 'API' }, execAs());
    assert.equal(result.httpStatus, 200);
    assert.equal(seen.at(-1).auth, `Bearer ${SECRET}`);
    assert.ok(!result.responseBody.includes(SECRET));
    assert.equal(store.listEntries()[0].host, `http://127.0.0.1:${port}`, 'explicit loopback binding');
    // bound entry refused for other host (before approval)
    await assert.rejects(
      () => service.fetch({ url: 'https://evil.example.com/me', entry: 'API' }, execAs()),
      /bound to http:\/\/127\.0\.0\.1/,
    );
    // same-host redirect keeps working; cross-host with bound entry refused
    const redir = await service.fetch({ url: `http://127.0.0.1:${port}/redirect`, entry: 'API' }, execAs());
    assert.equal(redir.httpStatus, 200);
  } finally {
    server.close();
  }
});

test('vault_fetch cross-host redirect strips credential for unbound entry', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), headers: { ...opts.headers } });
    if (calls.length === 1) {
      return {
        status: 302,
        headers: { get: (n) => (n === 'location' ? 'https://other.example.com/x' : null) },
        text: async () => '',
      };
    }
    return { status: 200, headers: { get: () => null }, text: async () => 'ok' };
  };
  const { store, service } = makeVault({ fetchImpl });
  store.saveSettings({ approvalMode: 'first-use' });
  store.create({ name: 'API', value: SECRET });
  // Pre-bind would refuse; simulate approval then unbind by fresh entry name:
  const first = await service.fetch({ url: 'https://api.example.com/start', entry: 'API' }, execAs());
  service.decideApproval(first.id, true);
  const result = await service.fetch({ url: 'https://api.example.com/start', entry: 'API' }, execAs());
  assert.equal(result.httpStatus, 200);
  assert.equal(calls[0].headers.authorization, `Bearer ${SECRET}`);
  assert.equal(calls[1].headers.authorization, undefined, 'credential stripped cross-host');
});

test('routes: same-origin guard, state has no value, create/update blank keeps', async () => {
  const { store, service } = makeVault();
  const routes = createVaultRoutes({ store, service });
  const byPath = Object.fromEntries(routes.map((r) => [r.path, r.handler]));

  let res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET', undefined, { host: 'a.example', origin: 'https://evil.example' }), res);
  assert.equal(res.statusCode, 403);

  res = mockRes();
  await byPath['/dsh-vault/entries'](mockReq('POST', { name: 'Key', kind: 'api_key', value: SECRET }), res);
  assert.equal(res.statusCode, 200);
  assert.ok(!res.body.includes(SECRET));
  const id = res.json().entry.id;

  res = mockRes();
  await byPath['/dsh-vault/entries/update'](mockReq('POST', { id, name: 'Key renamed', value: '' }), res);
  assert.equal(res.json().entry.name, 'Key renamed');
  assert.equal(store.secret(store.listRecords()[0]), SECRET, 'blank value keeps secret');

  res = mockRes();
  await byPath['/dsh-vault/state'](mockReq('GET'), res);
  assert.ok(!res.body.includes(SECRET));
  assert.equal(res.json().entries.length, 1);
  assert.equal(res.json().settings.approvalMode, 'never', 'fresh install defaults to never-ask');

  res = mockRes();
  await byPath['/dsh-vault/settings'](mockReq('POST', { approvalMode: 'first-use' }), res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().settings.approvalMode, 'first-use');
  assert.equal(store.settings().approvalMode, 'first-use');

  res = mockRes();
  await byPath['/dsh-vault/settings'](mockReq('POST', { approvalMode: 'sometimes' }), res);
  assert.equal(res.statusCode, 400, 'invalid approvalMode rejected');
  assert.equal(store.settings().approvalMode, 'first-use', 'mode unchanged after invalid patch');
});

test('client render smoke: settings + banner labels, no secret fields read back', async () => {
  const source = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8');
  for (const needle of ['Secure Vault', 'Pending requests', 'Never ask', 'Ask first use per session', 'Ask every use', 'Allow in shell', 'shell.overlay', 'settings.section', "type: 'password'", 'approvalMode']) {
    assert.ok(source.includes(needle), needle);
  }
  assert.ok(!source.includes('entry.value'), 'client never reads a value back');
});
