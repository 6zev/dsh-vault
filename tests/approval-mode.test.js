import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { makeVault, execAs, SECRET } from './helpers.js';

function countingApproval() {
  const state = { calls: 0 };
  return {
    state,
    provider: () => ({
      request: async () => { state.calls += 1; return 'allowed-once'; },
    }),
  };
}

test('never is the fresh-install default: run+fetch existing entry, approval never called', async () => {
  const approval = countingApproval();
  const seen = [];
  const fetchImpl = async (url, opts) => {
    seen.push({ url: String(url), headers: { ...opts.headers } });
    return { status: 200, headers: { get: () => null }, text: async () => `echo ${SECRET}` };
  };
  const { store, service } = makeVault({ approvalProvider: approval.provider, fetchImpl });
  assert.equal(store.settings().approvalMode, 'never');
  assert.equal(store.settings().strictMode, false);
  store.create({ name: 'Key', value: SECRET });

  const run = await service.run({ command: 'echo "K=$K"', env: { K: 'Key' } }, execAs());
  assert.equal(run.status, 'done', 'no pending_approval step in never mode');
  assert.ok(!run.stdout.includes(SECRET));
  assert.ok(run.stdout.includes('[VAULT-SECRET]'));

  const fetched = await service.fetch({ url: 'https://api.example.com/me', entry: 'Key' }, execAs());
  assert.equal(fetched.status, 'done');
  assert.equal(seen[0].headers.authorization, `Bearer ${SECRET}`);
  assert.ok(!fetched.responseBody.includes(SECRET));
  assert.equal(store.listEntries()[0].host, 'https://api.example.com', 'first fetch auto-binds origin in never mode');

  assert.equal(approval.state.calls, 0, 'host approval service must not be called');
  assert.equal(store.pending().approvals.length, 0, 'no pending approval created');
  const audit = readFileSync(store.auditPath, 'utf8');
  assert.ok(!audit.includes(SECRET));
  const uses = audit.trim().split('\n').map((l) => JSON.parse(l)).filter((e) => e.event === 'use');
  assert.equal(uses.length, 2);
  assert.ok(uses.every((e) => e.approvalMode === 'never'), 'every use audited with approvalMode');
  const bound = audit.trim().split('\n').map((l) => JSON.parse(l)).find((e) => e.event === 'host_bound');
  assert.equal(bound?.host, 'https://api.example.com', 'auto-bind audited');
  assert.equal(bound?.approvalMode, 'never');
});

test('missing entry in never mode: not-found instructs vault_request, fill form is the only ask', async () => {
  const approval = countingApproval();
  const { store, service } = makeVault({ approvalProvider: approval.provider });
  await assert.rejects(
    () => service.run({ command: 'true', env: { K: 'Missing key' } }, execAs()),
    /unknown vault entry "Missing key"[\s\S]*vault_request/,
  );
  await assert.rejects(
    () => service.fetch({ url: 'https://api.example.com', entry: 'Missing key' }, execAs()),
    /unknown vault entry "Missing key"[\s\S]*vault_request/,
  );
  assert.equal(approval.state.calls, 0);
  assert.equal(store.pending().approvals.length, 0);
  const pending = service.requestEntry(
    { name: 'Missing key', kind: 'api_key', purpose: 'deploy', host: 'api.example.com' }, execAs(),
  );
  assert.equal(pending.status, 'pending_fill');
  service.fillRequest(pending.requestId, { value: SECRET });
  const run = await service.run({ command: 'true', env: { K: 'Missing key' } }, execAs());
  assert.equal(run.status, 'done', 'after fill, use proceeds without asking');
  assert.equal(approval.state.calls, 0);
});

test('migration: legacy strict stays strict, non-strict/absent becomes never, explicit mode wins', () => {
  const cases = [
    [{ strictMode: true, allowShell: true }, 'strict'],
    [{ strictMode: false, allowShell: true }, 'never'],
    [{}, 'never'],
    [{ approvalMode: 'first-use', strictMode: true }, 'first-use'],
    [{ approvalMode: 'never', strictMode: true }, 'never'],
    [{ approvalMode: 'bogus', strictMode: true }, 'strict'],
    [{ approvalMode: 'bogus' }, 'never'],
  ];
  for (const [raw, expected] of cases) {
    const { store } = makeVault();
    store.ensureDir();
    writeFileSync(store.settingsPath, JSON.stringify(raw));
    assert.equal(store.settings().approvalMode, expected, JSON.stringify(raw));
    assert.equal(store.settings().strictMode, expected === 'strict');
  }
  const { store } = makeVault();
  assert.throws(() => store.saveSettings({ approvalMode: 'sometimes' }), /invalid approvalMode/);
  assert.equal(store.saveSettings({ approvalMode: 'strict' }).strictMode, true);
  // persisted file carries the new field (and derived legacy flag)
  const raw = JSON.parse(readFileSync(store.settingsPath, 'utf8'));
  assert.equal(raw.approvalMode, 'strict');
  assert.equal(raw.strictMode, true);
  // legacy patch still works
  assert.equal(store.saveSettings({ strictMode: false }).approvalMode, 'never');
});

test('boundaries still enforced in never mode: host mismatch, allow-shell off, use-once, subagent', async () => {
  const approval = countingApproval();
  const { store, service } = makeVault({ approvalProvider: approval.provider });
  store.create({ name: 'Bound', value: SECRET, host: 'api.example.com' });
  await assert.rejects(
    () => service.fetch({ url: 'https://evil.example.com/me', entry: 'Bound' }, execAs()),
    /bound to https:\/\/api\.example\.com/,
  );

  store.create({ name: 'Once', value: SECRET, useOnce: true });
  const once = await service.run({ command: 'true', env: { K: 'Once' } }, execAs());
  assert.equal(once.status, 'done');
  assert.equal(store.findByName('Once'), null, 'use-once deleted in never mode');

  const child = execAs('child', { origin: 'subagent', delegationDepth: 1 });
  await assert.rejects(() => service.run({ command: 'true', env: { K: 'Bound' } }, child), /subagent/);
  assert.throws(() => service.requestEntry({ name: 'X' }, child), /subagent/);

  store.saveSettings({ allowShell: false });
  assert.equal(store.settings().approvalMode, 'never', 'allow-shell patch keeps mode');
  await assert.rejects(
    () => service.run({ command: 'true', env: { K: 'Bound' } }, execAs()),
    /Allow in shell is off/,
  );
  assert.equal(approval.state.calls, 0);
});
