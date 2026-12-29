// Vault use paths + approval gate (OpenMinis VaultRequestCenter parity,
// adapted to a server plugin):
//  - approvalMode 'never' (default): existing entries are used without
//    asking — the only prompt is the fill form for a missing entry
//    (vault_request). 'first-use' approves first use per
//    session+entry+scope; 'strict' asks every use and a strict approval
//    grants that one use only;
//  - approval goes through the host approval service (ctx.approval,
//    fail-closed) when an agent is present; when it is unavailable the
//    request lands in a pending queue the user decides in Settings /
//    the shell.overlay banner, and the tool returns pending state;
//  - values are injected server-side only (env / header), never argv,
//    never returned; outputs are scrubbed of exact + encoded forms;
//  - use-once entries are deleted after the first completed use;
//  - subagent children (origin 'subagent' / delegationDepth > 0) are
//    refused request + use.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';

/**
 * Default transport: node:http/https directly (host may patch fetch).
 * 0.2.1: the body is NOT buffered up front — readCapped(maxBytes)
 * streams and aborts past the cap, so a huge/slow response cannot
 * balloon memory before truncation.
 */
export function nodeFetch(url, { method = 'GET', headers = {}, body, timeoutMs = 60000 } = {}) {
  return new Promise((resolvePromise, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const finalHeaders = { ...headers };
    if (body !== undefined
      && !Object.keys(finalHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      // Explicit length (0.2.2): a string body must not go chunked.
      finalHeaders['content-length'] = String(Buffer.byteLength(String(body)));
    }
    let deadlineError = null;
    const req = lib.request(url, { method, headers: finalHeaders }, (res) => {
      res.on('end', () => clearTimeout(deadline));
      const response = {
        status: res.statusCode,
        headers: { get: (name) => res.headers[String(name).toLowerCase()] ?? null },
        discard() { clearTimeout(deadline); res.destroy(); req.destroy(); },
        async readCapped(maxBytes) {
          const chunks = [];
          let total = 0;
          let truncated = false;
          try {
          for await (const chunk of res) {
            total += chunk.length;
            if (total > maxBytes) {
              const keep = chunk.length - (total - maxBytes);
              if (keep > 0) chunks.push(chunk.subarray(0, keep));
              truncated = true;
              break; // exiting the iterator destroys the socket
            }
            chunks.push(chunk);
          }
          } catch (error) {
            throw deadlineError ?? error;
          }
          return { text: Buffer.concat(chunks).toString('utf8'), truncated, bytes: total };
        },
        async text() {
          return (await response.readCapped(Number.POSITIVE_INFINITY)).text;
        },
      };
      resolvePromise(response);
    });
    // Total deadline (0.2.2), not just socket inactivity: a slow-drip
    // response cannot hold the call (and the credential) open forever.
    const deadline = setTimeout(() => {
      deadlineError = new Error('vault_fetch timed out (total deadline)');
      req.destroy(deadlineError);
    }, timeoutMs);
    deadline.unref?.();
    req.on('error', (error) => { clearTimeout(deadline); reject(error); });
    req.on('close', () => clearTimeout(deadline));
    req.setTimeout(timeoutMs, () => {
      deadlineError = new Error('vault_fetch timed out');
      req.destroy(deadlineError);
    });
    if (body !== undefined) req.write(body);
    req.end();
  });
}
import { statSync } from 'node:fs';
import { Scrubber } from './scrub.js';
import {
  canonicalFetchUrl, hostAllowed, isPrivateHost, normalizeBinding, normalizeKind,
  parseOrigin, publicEntry,
} from './store.js';

/**
 * vault_run environment (0.2.1): minimal allowlist, never the host's
 * full process.env — the old spread handed the shell DSH_VAULT_KEY
 * and provider API keys, and `env` printed them past the scrubber.
 * Extra names may be passed via plugin config `passEnv`, but
 * secret-looking names are refused even then. Injected vault bindings
 * are added after (they are the point of the tool).
 */
export const ENV_ALLOWLIST = [
  'PATH', 'HOME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'TMPDIR',
  'USER', 'LOGNAME', 'SHELL', 'TZ',
];
const SECRET_ENV_NAME = /(^|_)(API_?KEY|ACCESS_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PAT|COOKIE|CREDENTIALS?|PRIVATE_?KEY|AUTH|DSN|URI)($|_)/i;
const SECRET_URL_NAME = /(^|_)(DATABASE|DB|REDIS|MONGO|MYSQL|POSTGRES|PG|AMQP|SMTP|RABBITMQ|ELASTICSEARCH|MEMCACHED)_URL$/i;
export function isSecretEnvName(name, value) {
  const text = String(name ?? '');
  if (text === 'DSH_VAULT_KEY' || /^AWS_/.test(text)) return true;
  if (SECRET_ENV_NAME.test(text) || SECRET_URL_NAME.test(text)) return true;
  // Any env value that is a URL with embedded credentials is secret,
  // whatever its name (DATABASE_URL-style values under innocent names).
  if (typeof value === 'string' && /:\/\/[^/@\s]+:[^/@\s]+@/.test(value)) return true;
  return false;
}

/**
 * Caller-supplied fetch headers (0.2.2): the credential header is set
 * by the plugin only, and headers that would let vault_fetch speak
 * as the Settings UI (x-dsh-vault, Origin, Cookie…) or smuggle
 * request framing (Host, Content-Length, Connection…) are stripped.
 * Benign headers (content-type, accept, x-custom…) pass through.
 */
const FORBIDDEN_CALLER_HEADERS = new Set([
  'origin', 'host', 'cookie', 'x-dsh-vault', 'content-length',
  'connection', 'keep-alive', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'expect', 'referer',
]);
export function isForbiddenCallerHeader(name) {
  const lower = String(name ?? '').toLowerCase();
  return FORBIDDEN_CALLER_HEADERS.has(lower)
    || lower.startsWith('sec-') || lower.startsWith('proxy-')
    || lower.startsWith('x-forwarded-');
}

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
export function sanitizeCallerHeaders(headers, credentialHeader) {
  if (headers === undefined || headers === null) return {};
  if (typeof headers !== 'object' || Array.isArray(headers)) {
    throw new Error('vault_fetch headers must be an object');
  }
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    if (!HEADER_NAME.test(name)) throw new Error(`invalid header name "${name}"`);
    const lower = name.toLowerCase();
    if (lower === credentialHeader || isForbiddenCallerHeader(lower)) continue;
    const text = String(value);
    if (/[\r\n]/.test(text)) throw new Error(`invalid value for header "${name}"`);
    out[lower] = text;
  }
  return out;
}

export function sessionInfo(exec) {
  const header = exec?.agent?.session?.header ?? {};
  return {
    sessionId: header.id ? String(header.id) : 'no-session',
    isSubagent: header.origin === 'subagent' || (header.delegationDepth ?? 0) > 0,
  };
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export class VaultService {
  constructor({ store, config = {}, logger, approvalProvider, fetchImpl } = {}) {
    this.store = store;
    this.config = config;
    this.logger = logger;
    this.approvalProvider = approvalProvider ?? (() => undefined);
    this.fetchImpl = fetchImpl ?? nodeFetch;
    this.scrubber = new Scrubber();
    this.grants = new Set(); // session|entry|scope (non-strict approvals)
    // Strict one-shot approvals (0.2.3): key -> [{batchSig, expiresAt}].
    // A one-shot is a reservation bound to the exact batch (set of
    // session|entry|scope gates) it was approved for, claimed
    // atomically by a retry of that batch — a parallel different call
    // cannot spend it while a sibling approval is outstanding.
    this.oneShot = new Map();
    this.useOnceClaims = new Set(); // entry ids with a use in flight (0.2.2)
  }

  assertNotSubagent(exec, action) {
    if (sessionInfo(exec).isSubagent) {
      throw new Error(`vault ${action} is blocked for subagent sessions; the parent session must do it`);
    }
  }

  /** Metadata list; subagents get nothing, not even names (0.2.2). */
  listEntries(exec) {
    this.assertNotSubagent(exec, 'list');
    return this.store.listEntries();
  }

  /**
   * Atomically claim use-once entries before dispatch (0.2.2): a
   * second concurrent use is refused instead of both succeeding.
   * Synchronous check+add — no await in between, so no race window.
   * Returns claimed ids; caller releases in finally (consumption
   * deletes the entry, failure before dispatch leaves it intact).
   */
  claimUseOnce(entries) {
    const unique = [...new Map(entries.map((e) => [e.id, e])).values()]
      .filter((e) => e.useOnce);
    for (const entry of unique) {
      if (this.useOnceClaims.has(entry.id)) {
        throw new Error(`vault entry "${entry.name}" is use-once and already in use`);
      }
    }
    for (const entry of unique) this.useOnceClaims.add(entry.id);
    return unique.map((e) => e.id);
  }

  releaseUseOnce(ids) {
    for (const id of ids ?? []) this.useOnceClaims.delete(id);
  }

  // ---- pending fill requests (vault_request) ------------------------------
  requestEntry(args = {}, exec) {
    this.assertNotSubagent(exec, 'request');
    const name = String(args.name ?? '').trim();
    if (!name) throw new Error('vault_request needs a name');
    const existing = this.store.findByName(name);
    if (existing) {
      return { status: 'ready', entry: publicEntry(existing), reference: `vault:${existing.id}` };
    }
    const pending = this.store.pending();
    let request = pending.requests.find(
      (r) => r.status === 'pending' && r.name.toLowerCase() === name.toLowerCase(),
    );
    if (!request) {
      request = {
        id: randomUUID(),
        name,
        kind: normalizeKind(args.kind),
        purpose: String(args.purpose ?? ''),
        ...(normalizeBinding(args.host) ? { host: normalizeBinding(args.host) } : {}),
        useOnce: args.useOnce === true,
        sessionId: sessionInfo(exec).sessionId,
        status: 'pending',
        createdAt: new Date().toISOString(),
      };
      pending.requests.push(request);
      this.store.savePending(pending);
      this.store.audit({ event: 'request', requestId: request.id, name, kind: request.kind, sessionId: request.sessionId });
    }
    return {
      status: 'pending_fill',
      requestId: request.id,
      name,
      reference: `vault:${name}`,
      instructions: 'Tell the user to fill this secret in Settings > Vault (or the vault banner) — never ask them to paste it in chat. Then call vault_request again or vault_list to confirm it is ready before using it.',
    };
  }

  fillRequest(requestId, { value, username, host, useOnce } = {}) {
    const pending = this.store.pending();
    const request = pending.requests.find((r) => r.id === requestId && r.status === 'pending');
    if (!request) throw new Error('unknown or already-resolved vault request');
    // 0.2.1: the user may have added the entry manually while the
    // request was pending — resolve to that entry (its value wins,
    // the fill value is discarded) instead of erroring "already
    // exists" forever with the banner stuck until Deny.
    const existing = this.store.findByName(request.name);
    if (existing) {
      request.status = 'fulfilled';
      request.entryId = existing.id;
      request.resolvedAt = new Date().toISOString();
      this.store.savePending(pending);
      this.store.audit({
        event: 'request_fulfilled_existing', requestId, entryId: existing.id, name: existing.name,
      });
      return publicEntry(existing);
    }
    const entry = this.store.create({
      name: request.name,
      kind: request.kind,
      value,
      username,
      host: host ?? request.host,
      useOnce: useOnce ?? request.useOnce,
    });
    request.status = 'fulfilled';
    request.entryId = entry.id;
    request.resolvedAt = new Date().toISOString();
    this.store.savePending(pending);
    this.store.audit({ event: 'request_fulfilled', requestId, entryId: entry.id, name: entry.name });
    return entry;
  }

  denyRequest(requestId) {
    const pending = this.store.pending();
    const request = pending.requests.find((r) => r.id === requestId && r.status === 'pending');
    if (!request) throw new Error('unknown or already-resolved vault request');
    request.status = 'denied';
    request.resolvedAt = new Date().toISOString();
    this.store.savePending(pending);
    this.store.audit({ event: 'request_denied', requestId, name: request.name });
    return request;
  }

  // ---- approval gate --------------------------------------------------------
  grantKey(sessionId, entryId, scope) {
    return `${sessionId}|${entryId}|${scope}`;
  }

  // Strict one-shot reservations (0.2.3): a one-shot approval is
  // bound to the exact batch signature (sorted gate keys) it was
  // approved for and claimed atomically — synchronously, before any
  // await — by a retry of that same batch. 0.2.2 kept one-shots in
  // a plain key set while a sibling approval was outstanding, so a
  // parallel single-entry call could spend the batch's approval and
  // the batch then ran too: one approval, two uses.
  batchSignature(gates) {
    return JSON.stringify(gates.map((g) => g.key).sort());
  }

  pruneOneShots(now = Date.now()) {
    for (const [key, list] of this.oneShot) {
      const live = list.filter((r) => r.expiresAt > now);
      if (live.length) this.oneShot.set(key, live);
      else this.oneShot.delete(key);
    }
  }

  claimOneShot(key, batchSig) {
    this.pruneOneShots();
    const list = this.oneShot.get(key) ?? [];
    const index = list.findIndex((r) => r.batchSig === batchSig);
    if (index < 0) return false;
    list.splice(index, 1);
    if (list.length) this.oneShot.set(key, list);
    else this.oneShot.delete(key);
    return true;
  }

  storeOneShot(key, batchSig) {
    this.pruneOneShots();
    const list = this.oneShot.get(key) ?? [];
    // 24h, matching pending-approval expiry: an unretried batch's
    // approval does not stay spendable forever.
    list.push({ batchSig, expiresAt: Date.now() + 24 * 60 * 60 * 1000 });
    this.oneShot.set(key, list);
  }

  /**
   * Batch approval gate (0.2.2, one-shot identity 0.2.3). A
   * multi-entry vault_run queues EVERY missing approval in one
   * round (0.2.1 bounced A->B->A), and strict one-shots are
   * reservations for this exact batch: claimed atomically at gate
   * check, re-stored only if a sibling pends or the batch is denied,
   * never visible to a parallel different call. Host approvals
   * granted inside this call are held in memory, not pooled, for
   * the same reason.
   * Returns {granted:true} or {granted:false, pendingApproval};
   * throws on deny.
   */
  async ensureApprovals(items, exec) {
    const { sessionId } = sessionInfo(exec);
    const approvalMode = this.store.settings().approvalMode;
    if (approvalMode === 'never') {
      // No-ask mode: existing entries are used directly. Boundaries
      // that are not approval (host binding, SSRF, allow-shell,
      // use-once, subagent block, scrubbing) are enforced by callers.
      return { granted: true, via: 'never-ask', approvalMode };
    }
    const strict = approvalMode === 'strict';
    const gates = [];
    const seen = new Set();
    for (const item of items) {
      const key = this.grantKey(sessionId, item.entry.id, item.scope);
      if (seen.has(key)) continue;
      seen.add(key);
      gates.push({ ...item, key, ready: false, via: null, claimed: false, hostApproved: false });
    }
    const batchSig = this.batchSignature(gates);
    // Claim this batch's one-shot reservations synchronously, before
    // any await: a parallel call starting now cannot also claim them.
    for (const gate of gates) {
      if (strict && this.claimOneShot(gate.key, batchSig)) {
        gate.ready = true;
        gate.via = 'one-shot';
        gate.claimed = true;
      } else if (!strict && this.grants.has(gate.key)) {
        gate.ready = true;
        gate.via = 'session-grant';
      }
    }
    const restoreReservations = () => {
      if (!strict) return;
      for (const gate of gates) {
        if (gate.claimed || gate.hostApproved) this.storeOneShot(gate.key, batchSig);
      }
    };
    try {
      const needs = gates.filter((g) => !g.ready);
      const pendingNeeds = [];
      const approval = this.approvalProvider();
      const agent = exec?.agent;
      for (const gate of needs) {
        let outcome = 'unavailable';
        if (approval && typeof approval.request === 'function' && agent) {
          try {
            outcome = await approval.request({
              agent,
              toolName: gate.toolName,
              reason: gate.reason ?? `Use vault entry "${gate.entry.name}" (${gate.scope}). The value is injected server-side and scrubbed from output; it is not shown to the model.${strict ? ' Strict vault mode: approval is asked for every use.' : ''}`,
              ...(exec?.signal ? { signal: exec.signal } : {}),
            });
          } catch {
            outcome = 'unavailable'; // e.g. no open turn: pending queue
          }
        }
        if (outcome === 'allowed-once') {
          gate.ready = true;
          gate.via = 'host-approval';
          // Strict: held in this call only, never pooled while a
          // sibling approval is outstanding (0.2.3).
          if (strict) gate.hostApproved = true;
          else this.grants.add(gate.key);
          this.store.audit({
            event: 'approve', entryId: gate.entry.id, name: gate.entry.name,
            scope: gate.scope, sessionId, via: 'host-approval',
          });
        } else if (outcome === 'rejected' || outcome === 'cancelled') {
          this.store.audit({
            event: 'deny', entryId: gate.entry.id, name: gate.entry.name,
            scope: gate.scope, sessionId, via: 'host-approval',
          });
          throw new Error(`user did not approve using vault entry "${gate.entry.name}" (${gate.scope}). Do not work around it.`);
        } else {
          pendingNeeds.push(gate);
        }
      }
      if (pendingNeeds.length > 0) {
        const pending = this.store.pending();
        const queued = [];
        for (const gate of pendingNeeds) {
          let approvalRequest = pending.approvals.find(
            (a) => a.status === 'pending' && a.sessionId === sessionId
              && a.entryId === gate.entry.id && a.scope === gate.scope
              && (a.batchSig ?? JSON.stringify([gate.key])) === batchSig,
          );
          if (!approvalRequest) {
            approvalRequest = {
              id: randomUUID(),
              entryId: gate.entry.id,
              entryName: gate.entry.name,
              scope: gate.scope,
              toolName: gate.toolName,
              sessionId,
              batchSig,
              status: 'pending',
              createdAt: new Date().toISOString(),
            };
            pending.approvals.push(approvalRequest);
            this.store.audit({
              event: 'approval_pending', entryId: gate.entry.id, name: gate.entry.name,
              scope: gate.scope, sessionId,
            });
          }
          queued.push(approvalRequest);
        }
        this.store.savePending(pending);
        // Sibling still pending: this batch's already-approved gates
        // become reservations for THIS batch only.
        restoreReservations();
        const first = queued[0];
        return {
          granted: false,
          pendingApproval: {
            id: first.id,
            entry: first.entryName,
            scope: first.scope,
            pendingApprovals: queued.map((a) => ({ id: a.id, entry: a.entryName, scope: a.scope })),
            instructions: 'Ask the user to approve this vault use in Settings > Vault (or the vault banner), then retry the exact same call. Do not work around it.',
          },
        };
      }
      // Whole batch granted: claimed reservations stay claimed
      // (consumed), host approvals were never pooled.
      return { granted: true, via: gates[0]?.via ?? 'never-ask', approvalMode };
    } catch (error) {
      // Denied/errored batch: its approvals were not spent; restore
      // them as reservations for a retry of the same batch.
      restoreReservations();
      throw error;
    }
  }

  async ensureApproval({ exec, entry, scope, toolName, reason }) {
    return this.ensureApprovals([{ entry, scope, toolName, reason }], exec);
  }

  decideApproval(approvalId, approve) {
    const pending = this.store.pending();
    const approvalRequest = pending.approvals.find((a) => a.id === approvalId && a.status === 'pending');
    if (!approvalRequest) throw new Error('unknown or already-resolved approval request');
    approvalRequest.status = approve ? 'approved' : 'denied';
    approvalRequest.resolvedAt = new Date().toISOString();
    this.store.savePending(pending);
    const key = this.grantKey(approvalRequest.sessionId, approvalRequest.entryId, approvalRequest.scope);
    if (approve) {
      if (this.store.settings().approvalMode === 'strict') {
        // Bound to the batch this approval was queued for (0.2.3);
        // legacy pending rows without a signature are single-gate.
        this.storeOneShot(key, approvalRequest.batchSig ?? JSON.stringify([key]));
      } else this.grants.add(key);
    }
    this.store.audit({
      event: approve ? 'approve' : 'deny',
      entryId: approvalRequest.entryId, name: approvalRequest.entryName,
      scope: approvalRequest.scope, sessionId: approvalRequest.sessionId, via: 'settings',
    });
    return approvalRequest;
  }

  consumeIfUseOnce(entry) {
    if (entry.useOnce) {
      this.store.delete(entry.id);
      this.store.audit({ event: 'use_once_consumed', entryId: entry.id, name: entry.name });
      return true;
    }
    return false;
  }

  /**
   * Defense-in-depth scrub registry: master key (base64 + hex) and
   * secret-looking host env values, so even if some other path echoes
   * them they are masked. Registered lazily at use time.
   */
  ensureDefenseScrub() {
    try {
      const key = this.store.masterKey();
      this.scrubber.register(key.toString('base64'), key.toString('hex'));
    } catch { /* no key yet / invalid env key: use path will surface it */ }
    const source = { ...process.env, ...(this.store.env ?? {}) };
    for (const [name, value] of Object.entries(source)) {
      if (value && isSecretEnvName(name, value)) this.scrubber.register(value);
    }
    return this.scrubber;
  }

  /**
   * Open a value into a PER-USE scrubber (0.2.1): the value and the
   * user:pass combo are masked for this use only; the username alone
   * is never registered (it is metadata, shown in vault_list, and
   * used to be scrubbed forever after first use).
   */
  openSecret(entry, scrubber) {
    const value = this.store.secret(entry);
    scrubber.register(value);
    if (entry.username) scrubber.register(`${entry.username}:${value}`);
    return value;
  }

  /** Minimal allowlisted shell env + injected bindings (see ENV_ALLOWLIST). */
  buildRunEnv(bindings, scrubber) {
    const source = { ...process.env, ...(this.store.env ?? {}) };
    const passEnv = Array.isArray(this.config.passEnv) ? this.config.passEnv : [];
    const env = {};
    for (const name of [...ENV_ALLOWLIST, ...passEnv]) {
      if (typeof name !== 'string' || isSecretEnvName(name, source[name])) continue;
      if (source[name] !== undefined) env[name] = source[name];
    }
    for (const { varName, entry } of bindings) env[varName] = this.openSecret(entry, scrubber);
    return env;
  }

  // ---- vault_run --------------------------------------------------------------
  async run(args = {}, exec) {
    this.assertNotSubagent(exec, 'use');
    if (!this.store.settings().allowShell) {
      throw new Error('vault shell use is disabled (Settings > Vault > Allow in shell is off); use vault_fetch instead');
    }
    const command = String(args.command ?? '');
    if (!command.trim()) throw new Error('vault_run needs a command');
    const envSpec = args.env ?? {};
    if (typeof envSpec !== 'object' || Array.isArray(envSpec)) {
      throw new Error('vault_run env must be an object mapping VAR_NAME to a vault entry reference');
    }
    const bindings = [];
    for (const [varName, ref] of Object.entries(envSpec)) {
      if (!ENV_NAME.test(varName)) throw new Error(`invalid environment variable name "${varName}"`);
      bindings.push({ varName, entry: this.store.resolve(ref) });
    }
    if (bindings.length === 0) throw new Error('vault_run needs at least one env binding');
    // Validate everything cheap BEFORE approval/claim (0.2.2): a bad
    // timeout or cwd must not burn a strict approval or a use-once.
    const timeoutSeconds = args.timeoutSeconds ?? 120;
    if (!Number.isFinite(Number(timeoutSeconds)) || Number(timeoutSeconds) <= 0) {
      throw new Error(`vault_run timeoutSeconds must be a positive number, got "${args.timeoutSeconds}"`);
    }
    const timeoutMs = Math.min(Number(timeoutSeconds), 3600) * 1000;
    if (args.cwd !== undefined && args.cwd !== null && args.cwd !== '') {
      let stat;
      try { stat = statSync(String(args.cwd)); } catch {
        throw new Error(`vault_run cwd does not exist: ${args.cwd}`);
      }
      if (!stat.isDirectory()) throw new Error(`vault_run cwd is not a directory: ${args.cwd}`);
    }
    const gate = await this.ensureApprovals(bindings.map(({ entry }) => ({
      entry, scope: 'run', toolName: 'vault_run',
      reason: `Run a shell command with vault entry "${entry.name}" injected as an environment variable. The value never appears in the command or output.`,
    })), exec);
    if (!gate.granted) return { status: 'pending_approval', ...gate.pendingApproval };
    const claimed = this.claimUseOnce(bindings.map(({ entry }) => entry));
    try {
      const scrubber = new Scrubber().absorb(this.ensureDefenseScrub());
      const env = this.buildRunEnv(bindings, scrubber);
      const maxBytes = this.config.maxOutputBytes ?? 65536;
      const result = await runShell(command, { cwd: args.cwd, env, timeoutMs, maxBytes });
      const uniqueEntries = [...new Map(bindings.map(({ entry }) => [entry.id, entry])).values()];
      if (result.spawnError) {
        // The command never ran: use-once is NOT consumed (0.2.2).
        for (const entry of uniqueEntries) {
          this.store.audit({
            event: 'use_failed', entryId: entry.id, name: entry.name, scope: 'run',
            sessionId: sessionInfo(exec).sessionId, reason: 'spawn-error',
            approvalMode: this.store.settings().approvalMode,
          });
        }
      } else {
        for (const entry of uniqueEntries) {
          this.store.markUsed(entry);
          this.consumeIfUseOnce(entry);
          this.store.audit({
            event: 'use', entryId: entry.id, name: entry.name, scope: 'run',
            sessionId: sessionInfo(exec).sessionId, exitCode: result.exitCode,
            approvalMode: this.store.settings().approvalMode,
          });
        }
      }
      return {
        status: 'done',
        exitCode: result.exitCode,
        stdout: scrubber.scrub(result.stdout, { truncated: result.truncated }),
        stderr: scrubber.scrub(result.stderr, { truncated: result.truncated }),
        truncated: result.truncated,
        timedOut: result.timedOut,
        entries: bindings.map(({ varName, entry }) => ({ varName, entry: entry.name })),
      };
    } finally {
      this.releaseUseOnce(claimed);
    }
  }

  /**
   * SSRF destination boundary (0.2.2), checked before approval and
   * again on every redirect:
   *  - the vault's own Settings routes are never a fetch target;
   *  - private/loopback/link-local destinations require the entry to
   *    be explicitly bound to that exact origin (binding = consent);
   *    an unbound entry cannot be aimed at localhost/LAN/metadata.
   */
  assertFetchDestination(entry, url) {
    let path = url.pathname;
    try { path = decodeURIComponent(path); } catch { /* keep raw */ }
    if (path === '/dsh-vault' || path.startsWith('/dsh-vault/')) {
      throw new Error('vault_fetch refused: the vault Settings routes are not a fetch target');
    }
    const target = parseOrigin(url);
    if (isPrivateHost(target.host) && !(entry.host && hostAllowed(entry.host, url))) {
      throw new Error(
        `vault_fetch refused SSRF to private/loopback destination ${target.origin}: `
        + `bind entry "${entry.name}" explicitly to that exact origin in Settings > Vault if you really mean it`,
      );
    }
    return target;
  }

  // ---- vault_fetch --------------------------------------------------------------
  async fetch(args = {}, exec) {
    this.assertNotSubagent(exec, 'use');
    const entry = this.store.resolve(args.entry);
    let url;
    try { url = canonicalFetchUrl(new URL(String(args.url ?? ''))); } catch { throw new Error('vault_fetch needs a valid url'); }
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('vault_fetch only supports http/https');
    if (url.username || url.password) {
      throw new Error('vault_fetch url must not contain userinfo credentials; use a vault entry');
    }
    // Validate auth/method/headers/body BEFORE approval/claim (0.2.2):
    // an invalid authScheme must not burn a strict approval or a
    // use-once entry.
    const scheme = String(args.authScheme ?? (entry.kind === 'username_password' ? 'basic' : 'bearer')).toLowerCase();
    if (!['bearer', 'basic', 'header'].includes(scheme)) {
      throw new Error(`unknown authScheme "${scheme}" (bearer|basic|header)`);
    }
    const headerName = String(args.headerName ?? (scheme === 'header' ? 'x-api-key' : 'authorization')).toLowerCase();
    if (!HEADER_NAME.test(headerName) || isForbiddenCallerHeader(headerName)) {
      throw new Error(`vault_fetch headerName "${headerName}" is not allowed`);
    }
    const method = String(args.method ?? 'GET').toUpperCase();
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(method)) {
      throw new Error(`vault_fetch method "${method}" is not allowed`);
    }
    if (args.body !== undefined && typeof args.body !== 'string') {
      throw new Error('vault_fetch body must be a string');
    }
    const callerHeaders = sanitizeCallerHeaders(args.headers, headerName);
    // Binding is an origin (scheme+host+port): a bound entry is
    // refused for any other origin, including http downgrade / port
    // change. Plaintext http only for an explicit http:// binding;
    // private/loopback only when bound to that exact origin.
    const target = this.assertFetchDestination(entry, url);
    if (entry.host && !hostAllowed(entry.host, url)) {
      throw new Error(
        `vault entry "${entry.name}" is bound to ${entry.host} and cannot be sent to ${target.origin}`
        + (target.scheme === 'http' ? ' (plaintext http is only allowed for an explicit http:// binding)' : ''),
      );
    }
    if (!entry.host && target.scheme === 'http') {
      throw new Error(
        `vault_fetch refuses plaintext http to ${target.origin} for unbound entry "${entry.name}"; `
        + 'use https, or bind the entry explicitly to that http origin in Settings > Vault if you really mean it',
      );
    }
    const scope = `fetch:${target.origin}`;
    const gate = await this.ensureApprovals([{
      entry, scope, toolName: 'vault_fetch',
      reason: `Send vault entry "${entry.name}" as a credential header to ${target.origin}. The value is injected server-side and scrubbed from the response.`,
    }], exec);
    if (!gate.granted) return { status: 'pending_approval', ...gate.pendingApproval };
    const claimed = this.claimUseOnce([entry]);
    const scrubber = new Scrubber().absorb(this.ensureDefenseScrub());
    let dispatched = false;
    let httpStatus;
    let failed = false;
    try {
      const value = this.openSecret(entry, scrubber);
      let headerValue;
      if (scheme === 'bearer') headerValue = `Bearer ${value}`;
      else if (scheme === 'basic') {
        const user = entry.username ?? '';
        scrubber.register(Buffer.from(`${user}:${value}`).toString('base64'));
        headerValue = `Basic ${Buffer.from(`${user}:${value}`).toString('base64')}`;
      } else headerValue = value;
      scrubber.register(headerValue);

      const headers = { ...callerHeaders, [headerName]: headerValue };
      const maxBytes = this.config.maxOutputBytes ?? 65536;
      let response;
      let finalUrl = url;
      let currentMethod = method;
      let currentBody = args.body;
      let redirects = 0;
      for (;;) {
        dispatched = true; // credential leaves with this request
        response = await this.fetchImpl(finalUrl, {
          method: currentMethod,
          headers,
          body: currentBody,
          redirect: 'manual',
          timeoutMs: this.config.fetchTimeoutMs ?? 60000,
        });
        httpStatus = response.status;
        const location = response.headers?.get?.('location');
        if (![301, 302, 303, 307, 308].includes(response.status) || !location || redirects >= 5) break;
        const next = canonicalFetchUrl(new URL(location, finalUrl));
        redirects += 1;
        if (!['http:', 'https:'].includes(next.protocol) || next.username || next.password) {
          response.discard?.();
          throw new Error(`redirect to ${next.protocol} refused`);
        }
        const nextOrigin = parseOrigin(next);
        const originChanged = !nextOrigin || nextOrigin.origin !== parseOrigin(finalUrl).origin;
        response.discard?.();
        if (originChanged) {
          // Credential never rides an origin change; bound entries
          // refuse outright, private targets are SSRF-refused.
          delete headers[headerName];
          if (entry.host) {
            throw new Error(`redirect to ${nextOrigin?.origin ?? next.toString()} refused: entry "${entry.name}" is bound to ${entry.host}`);
          }
          this.assertFetchDestination(entry, next);
          if (nextOrigin.scheme === 'http') {
            // Downgrade target is fetched without the credential;
            // plaintext itself is the caller's explicit redirect.
          }
        }
        // 307/308 preserve method+body; 303 always GET; 301/302 turn
        // POST into GET (historical fetch semantics).
        if (response.status === 303 || ([301, 302].includes(response.status) && currentMethod === 'POST')) {
          currentMethod = 'GET';
          currentBody = undefined;
          delete headers['content-type'];
        }
        finalUrl = next;
      }
      // Stream with cap; stub transports without readCapped fall back
      // to text() + slice.
      let text;
      let truncated;
      let responseBytes;
      if (typeof response.readCapped === 'function') {
        ({ text, truncated, bytes: responseBytes } = await response.readCapped(maxBytes));
      } else {
        text = await response.text();
        responseBytes = text.length;
        truncated = text.length > maxBytes;
        text = text.slice(0, maxBytes);
      }
      return {
        status: 'done',
        httpStatus: response.status,
        url: scrubber.scrub(finalUrl.toString()),
        responseBody: scrubber.scrub(text, { truncated }),
        responseBytes,
        truncated,
        entry: entry.name,
        host: target.origin,
      };
    } catch (error) {
      // Once the credential was dispatched, the use counts even when
      // the request then fails (redirect refusal, network error):
      // use-once is consumed and the use is audited in finally below.
      failed = true;
      const message = scrubber.scrub(error?.message ?? String(error));
      throw new Error(message);
    } finally {
      if (dispatched) {
        // First fetch binds an unbound entry to this origin (also on
        // failure after dispatch: the credential already went there).
        if (!entry.host && !entry.useOnce) {
          try {
            this.store.update(entry.id, { host: target.origin });
            this.store.audit({
              event: 'host_bound', entryId: entry.id, name: entry.name, host: target.origin,
              approvalMode: this.store.settings().approvalMode,
            });
          } catch { /* entry may have been deleted concurrently */ }
        }
        this.store.markUsed(entry);
        this.consumeIfUseOnce(entry);
        this.store.audit({
          event: 'use', entryId: entry.id, name: entry.name, scope,
          sessionId: sessionInfo(exec).sessionId,
          ...(httpStatus !== undefined ? { status: httpStatus } : {}),
          ...(failed ? { failed: true } : {}),
          approvalMode: this.store.settings().approvalMode,
        });
      }
      this.releaseUseOnce(claimed);
    }
  }
}

function runShell(command, { cwd, env, timeoutMs, maxBytes }) {
  return new Promise((resolvePromise) => {
    // detached: own process group, so timeout can kill the WHOLE tree
    // (0.2.1). Killing only `sh` left background children holding the
    // stdout pipe (call hung past timeout) and the secret env.
    const child = spawn('sh', ['-c', command], { cwd: cwd || undefined, env, detached: true });
    let stdout = '';
    let stderr = '';
    let truncated = false;
    let timedOut = false;
    let spawnError = false;
    let settled = false;
    const append = (current, chunk) => {
      const next = current + chunk.toString('utf8');
      if (next.length > maxBytes) {
        truncated = true;
        return next.slice(0, maxBytes);
      }
      return next;
    };
    child.stdout.on('data', (chunk) => { stdout = append(stdout, chunk); });
    child.stderr.on('data', (chunk) => { stderr = append(stderr, chunk); });
    const killGroup = (signal) => {
      try { process.kill(-child.pid, signal); } catch {
        try { child.kill(signal); } catch { /* already gone */ }
      }
    };
    let graceTimer;
    let forceTimer;
    const settle = (exitCode) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(graceTimer);
      clearTimeout(forceTimer);
      resolvePromise({ exitCode, stdout, stderr, truncated, timedOut, spawnError });
    };
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup('SIGTERM');
      graceTimer = setTimeout(() => killGroup('SIGKILL'), 500);
      // Last resort: never hang past timeout + grace even if a pipe
      // stays open in some descendant we could not kill.
      forceTimer = setTimeout(() => settle(-1), 2000);
    }, timeoutMs);
    child.on('error', (error) => {
      spawnError = true; // never ran: caller must not consume use-once
      stderr = `${stderr}${error.message}`;
      settle(-1);
    });
    child.on('close', (code) => settle(code ?? -1));
  });
}
