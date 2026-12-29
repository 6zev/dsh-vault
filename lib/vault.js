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
export function nodeFetch(url, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolvePromise, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, { method, headers }, (res) => {
      const response = {
        status: res.statusCode,
        headers: { get: (name) => res.headers[String(name).toLowerCase()] ?? null },
        discard() { res.destroy(); req.destroy(); },
        async readCapped(maxBytes) {
          const chunks = [];
          let total = 0;
          let truncated = false;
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
          return { text: Buffer.concat(chunks).toString('utf8'), truncated, bytes: total };
        },
        async text() {
          return (await response.readCapped(Number.POSITIVE_INFINITY)).text;
        },
      };
      resolvePromise(response);
    });
    req.on('error', reject);
    req.setTimeout(60000, () => req.destroy(new Error('vault_fetch timed out')));
    if (body !== undefined) req.write(body);
    req.end();
  });
}
import { Scrubber } from './scrub.js';
import {
  hostAllowed, isLoopbackHost, normalizeBinding, normalizeKind, parseOrigin, publicEntry,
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
const SECRET_ENV_NAME = /(^|_)(API_?KEY|ACCESS_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE_?KEY|AUTH)($|_)/i;
export function isSecretEnvName(name) {
  return name === 'DSH_VAULT_KEY' || /^AWS_/.test(name) || SECRET_ENV_NAME.test(name);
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
    this.oneShot = new Set(); // strict/pending approvals: next use only
  }

  assertNotSubagent(exec, action) {
    if (sessionInfo(exec).isSubagent) {
      throw new Error(`vault ${action} is blocked for subagent sessions; the parent session must do it`);
    }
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

  /** Returns {granted:true} or {pendingApproval:{...}}; throws on deny. */
  async ensureApproval({ exec, entry, scope, toolName, reason }) {
    const { sessionId } = sessionInfo(exec);
    const key = this.grantKey(sessionId, entry.id, scope);
    const approvalMode = this.store.settings().approvalMode;
    if (approvalMode === 'never') {
      // No-ask mode: an existing entry is used directly. Boundaries that
      // are not approval (host binding, allow-shell, use-once, subagent
      // block, scrubbing) are enforced by the callers regardless.
      return { granted: true, via: 'never-ask', approvalMode };
    }
    const strict = approvalMode === 'strict';
    if (this.oneShot.has(key)) {
      this.oneShot.delete(key);
      return { granted: true, via: 'one-shot' };
    }
    if (!strict && this.grants.has(key)) return { granted: true, via: 'session-grant' };

    const approval = this.approvalProvider();
    const agent = exec?.agent;
    if (approval && typeof approval.request === 'function' && agent) {
      let outcome;
      try {
        outcome = await approval.request({
          agent,
          toolName,
          reason: reason ?? `Use vault entry "${entry.name}" (${scope}). The value is injected server-side and scrubbed from output; it is not shown to the model.${strict ? ' Strict vault mode: approval is asked for every use.' : ''}`,
          ...(exec?.signal ? { signal: exec.signal } : {}),
        });
      } catch {
        outcome = 'unavailable'; // e.g. no open turn: fall to pending queue
      }
      if (outcome === 'allowed-once') {
        if (!strict) this.grants.add(key);
        this.store.audit({ event: 'approve', entryId: entry.id, name: entry.name, scope, sessionId, via: 'host-approval' });
        return { granted: true, via: 'host-approval' };
      }
      if (outcome === 'rejected' || outcome === 'cancelled') {
        this.store.audit({ event: 'deny', entryId: entry.id, name: entry.name, scope, sessionId, via: 'host-approval' });
        throw new Error(`user did not approve using vault entry "${entry.name}" (${scope}). Do not work around it.`);
      }
      // 'unavailable': no answerer composed — pending queue below.
    }

    const pending = this.store.pending();
    let approvalRequest = pending.approvals.find(
      (a) => a.status === 'pending' && a.sessionId === sessionId
        && a.entryId === entry.id && a.scope === scope,
    );
    if (!approvalRequest) {
      approvalRequest = {
        id: randomUUID(),
        entryId: entry.id,
        entryName: entry.name,
        scope,
        toolName,
        sessionId,
        status: 'pending',
        createdAt: new Date().toISOString(),
      };
      pending.approvals.push(approvalRequest);
      this.store.savePending(pending);
      this.store.audit({ event: 'approval_pending', entryId: entry.id, name: entry.name, scope, sessionId });
    }
    return {
      granted: false,
      pendingApproval: {
        id: approvalRequest.id,
        entry: entry.name,
        scope,
        instructions: 'Ask the user to approve this vault use in Settings > Vault (or the vault banner), then retry the exact same call. Do not work around it.',
      },
    };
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
      if (this.store.settings().approvalMode === 'strict') this.oneShot.add(key);
      else this.grants.add(key);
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
      if (value && isSecretEnvName(name)) this.scrubber.register(value);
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
      if (typeof name !== 'string' || isSecretEnvName(name)) continue;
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
    for (const { entry } of bindings) {
      const gate = await this.ensureApproval({
        exec, entry, scope: 'run', toolName: 'vault_run',
        reason: `Run a shell command with vault entry "${entry.name}" injected as an environment variable. The value never appears in the command or output.`,
      });
      if (!gate.granted) return { status: 'pending_approval', ...gate.pendingApproval };
    }
    const scrubber = new Scrubber().absorb(this.ensureDefenseScrub());
    const env = this.buildRunEnv(bindings, scrubber);
    const timeoutMs = Math.min(Math.max(Number(args.timeoutSeconds ?? 120), 1), 3600) * 1000;
    const maxBytes = this.config.maxOutputBytes ?? 65536;
    const result = await runShell(command, { cwd: args.cwd, env, timeoutMs, maxBytes });
    for (const { entry } of bindings) {
      this.store.markUsed(entry);
      this.consumeIfUseOnce(entry);
      this.store.audit({
        event: 'use', entryId: entry.id, name: entry.name, scope: 'run',
        sessionId: sessionInfo(exec).sessionId, exitCode: result.exitCode,
        approvalMode: this.store.settings().approvalMode,
      });
    }
    return {
      status: 'done',
      exitCode: result.exitCode,
      stdout: scrubber.scrub(result.stdout),
      stderr: scrubber.scrub(result.stderr),
      truncated: result.truncated,
      timedOut: result.timedOut,
      entries: bindings.map(({ varName, entry }) => ({ varName, entry: entry.name })),
    };
  }

  // ---- vault_fetch --------------------------------------------------------------
  async fetch(args = {}, exec) {
    this.assertNotSubagent(exec, 'use');
    const entry = this.store.resolve(args.entry);
    let url;
    try { url = new URL(String(args.url ?? '')); } catch { throw new Error('vault_fetch needs a valid url'); }
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('vault_fetch only supports http/https');
    // Binding is an origin (scheme+host+port, 0.2.1): a bound entry is
    // refused for any other origin, including http downgrade / port
    // change on the same host. Plaintext http is allowed only when the
    // binding explicitly says http://host:port, or for an unbound
    // entry fetched over loopback (which then auto-binds that origin).
    const target = parseOrigin(url);
    if (entry.host && !hostAllowed(entry.host, url)) {
      throw new Error(
        `vault entry "${entry.name}" is bound to ${entry.host} and cannot be sent to ${target.origin}`
        + (target.scheme === 'http' ? ' (plaintext http is only allowed for an explicit http:// binding)' : ''),
      );
    }
    if (!entry.host && target.scheme === 'http' && !isLoopbackHost(target.host)) {
      throw new Error(
        `vault_fetch refuses plaintext http to ${target.origin} for unbound entry "${entry.name}"; `
        + 'use https, or bind the entry explicitly to that http origin in Settings > Vault if you really mean it',
      );
    }
    const scope = `fetch:${target.origin}`;
    const gate = await this.ensureApproval({
      exec, entry, scope, toolName: 'vault_fetch',
      reason: `Send vault entry "${entry.name}" as a credential header to ${target.origin}. The value is injected server-side and scrubbed from the response.`,
    });
    if (!gate.granted) return { status: 'pending_approval', ...gate.pendingApproval };
    const scrubber = new Scrubber().absorb(this.ensureDefenseScrub());
    const value = this.openSecret(entry, scrubber);
    const scheme = String(args.authScheme ?? (entry.kind === 'username_password' ? 'basic' : 'bearer')).toLowerCase();
    const headerName = String(args.headerName ?? (scheme === 'header' ? 'x-api-key' : 'authorization')).toLowerCase();
    let headerValue;
    if (scheme === 'bearer') headerValue = `Bearer ${value}`;
    else if (scheme === 'basic') {
      const user = entry.username ?? '';
      scrubber.register(Buffer.from(`${user}:${value}`).toString('base64'));
      headerValue = `Basic ${Buffer.from(`${user}:${value}`).toString('base64')}`;
    } else if (scheme === 'header') headerValue = value;
    else throw new Error(`unknown authScheme "${scheme}" (bearer|basic|header)`);
    scrubber.register(headerValue);

    const method = String(args.method ?? 'GET').toUpperCase();
    const headers = { ...(args.headers ?? {}) };
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === headerName) delete headers[key];
    }
    headers[headerName] = headerValue;
    const maxBytes = this.config.maxOutputBytes ?? 65536;
    let response;
    let finalUrl = url;
    let redirects = 0;
    for (;;) {
      response = await this.fetchImpl(finalUrl, {
        method: redirects === 0 ? method : 'GET',
        headers,
        body: redirects === 0 && args.body !== undefined ? String(args.body) : undefined,
        redirect: 'manual',
      });
      const location = response.headers?.get?.('location');
      if (![301, 302, 303, 307, 308].includes(response.status) || !location || redirects >= 5) break;
      const next = new URL(location, finalUrl);
      redirects += 1;
      const nextOrigin = parseOrigin(next);
      if (!nextOrigin || nextOrigin.origin !== parseOrigin(finalUrl).origin) {
        // Origin change (host, scheme downgrade, or port): the
        // credential never rides along. Bound entries refuse outright.
        response.discard?.();
        delete headers[headerName];
        if (entry.host) {
          throw new Error(`redirect to ${nextOrigin?.origin ?? next.toString()} refused: entry "${entry.name}" is bound to ${entry.host}`);
        }
      } else {
        response.discard?.();
      }
      finalUrl = next;
    }
    // Stream with cap (0.2.1); stub transports without readCapped fall
    // back to text() + slice.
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
    // First fetch binds an unbound entry to this origin (also in
    // never-ask mode: auto-bind is a boundary, not an approval).
    if (!entry.host) {
      try {
        this.store.update(entry.id, { host: target.origin });
        this.store.audit({
          event: 'host_bound', entryId: entry.id, name: entry.name, host: target.origin,
          approvalMode: this.store.settings().approvalMode,
        });
      } catch { /* entry may be use-once */ }
    }
    this.store.markUsed(entry);
    this.consumeIfUseOnce(entry);
    this.store.audit({
      event: 'use', entryId: entry.id, name: entry.name, scope,
      sessionId: sessionInfo(exec).sessionId, status: response.status,
      approvalMode: this.store.settings().approvalMode,
    });
    return {
      status: 'done',
      httpStatus: response.status,
      url: scrubber.scrub(finalUrl.toString()),
      responseBody: scrubber.scrub(text),
      responseBytes,
      truncated,
      entry: entry.name,
      host: target.origin,
    };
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
      resolvePromise({ exitCode, stdout, stderr, truncated, timedOut });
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
      stderr = `${stderr}${error.message}`;
      settle(-1);
    });
    child.on('close', (code) => settle(code ?? -1));
  });
}
