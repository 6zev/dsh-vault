import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { VaultStore } from '../lib/store.js';
import { VaultService } from '../lib/vault.js';

export const SECRET = 'fixture-secret-9f8e7d6c5b';

export function makeVault({ approvalProvider, fetchImpl, env = {}, config = {} } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'dsh-vault-test-'));
  const store = new VaultStore({ dshHome: home }, env);
  const service = new VaultService({ store, config, approvalProvider, fetchImpl });
  return { home, store, service };
}

export const execAs = (sessionId = 'session-1', header = {}) => ({
  agent: { session: { header: { id: sessionId, ...header } } },
});

export function mockRes() {
  return {
    statusCode: 0,
    headers: {},
    body: '',
    writeHead(status, headers) { this.statusCode = status; this.headers = headers; },
    setHeader(k, v) { this.headers[k] = v; },
    end(body) { this.body = body ?? ''; },
    json() { return JSON.parse(this.body); },
  };
}

export function mockReq(method, body, headers = { host: 'localhost', origin: 'http://localhost', 'x-dsh-vault': '1' }) {
  return {
    method,
    headers,
    body,
    async *[Symbol.asyncIterator]() { /* body preset */ },
  };
}
