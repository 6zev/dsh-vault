// Vault store: $DSH_HOME/vault/{entries.json,settings.json,pending.json,
// audit.jsonl,master.key}. Entries are AES-256-GCM sealed; metadata is
// plaintext (names/hosts are not secrets). Files 0600, dir 0700.
// Values NEVER leave through list/metadata paths — only secret() opens
// a value, and only the use paths (run/fetch) call it.
import {
  appendFileSync, chmodSync, closeSync, copyFileSync, existsSync, fsyncSync,
  mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { generateMasterKey, openValue, parseMasterKey, sealValue } from './crypto.js';

export const KINDS = ['api_key', 'token', 'password', 'username_password', 'custom'];
export const REF_PREFIX = 'vault:';
/**
 * Approval modes (0.2.0):
 *  - 'never' (default): existing entries are used without asking; the
 *    only prompt is the fill form when an entry does not exist yet.
 *  - 'first-use': approve first use per session + entry + scope.
 *  - 'strict': approve every use.
 */
export const APPROVAL_MODES = ['never', 'first-use', 'strict'];
export const DEFAULT_APPROVAL_MODE = 'never';

export function normalizeKind(raw) {
  const kind = String(raw ?? '').trim().toLowerCase();
  if (kind === 'login' || kind === 'username+password') return 'username_password';
  return KINDS.includes(kind) ? kind : 'api_key';
}

/** "https://API.Example.com:8443/p" -> "api.example.com"; "*.example.com" stays. */
export function normalizeHost(raw) {
  let host = String(raw ?? '').trim().toLowerCase();
  if (!host) return '';
  host = host.includes('://') ? host.split('://')[1] : host;
  host = host.split('/')[0].split('?')[0].split('#')[0];
  if (host.includes('@')) host = host.slice(host.lastIndexOf('@') + 1);
  const colon = host.lastIndexOf(':');
  if (colon > 0 && /^\d+$/.test(host.slice(colon + 1))) host = host.slice(0, colon);
  return host.replace(/\.+$/, '');
}

/**
 * Host binding (0.2.1) is an ORIGIN: scheme + host + port.
 * Stored forms:
 *  - "https://api.example.com" / "https://api.example.com:8443"
 *  - "http://127.0.0.1:8080"  (explicit http: the ONLY way a credential
 *    may travel over plaintext)
 *  - "api.example.com" / "*.example.com" / "api.example.com:8443"
 *    (legacy/plain: https implied; plain host allows any https port,
 *    an explicit port pins it)
 * A bound entry is never sent over http unless the binding itself
 * says http://, and never to a different port than pinned.
 */
export function defaultPort(scheme) {
  return scheme === 'http' ? 80 : 443;
}

export function parseBinding(raw) {
  let text = String(raw ?? '').trim().toLowerCase();
  if (!text) return null;
  let scheme = null;
  if (text.includes('://')) {
    scheme = text.split('://')[0];
    if (scheme !== 'http' && scheme !== 'https') {
      throw new Error(`vault host binding scheme must be http or https, got "${scheme}"`);
    }
    text = text.split('://')[1];
  }
  text = text.split('/')[0].split('?')[0].split('#')[0];
  if (text.includes('@')) text = text.slice(text.lastIndexOf('@') + 1);
  let port = null;
  const bracket = text.match(/^(\[[^\]]+\])(?::(\d+))?$/);
  if (bracket) {
    text = bracket[1];
    if (bracket[2]) port = Number(bracket[2]);
  } else {
    const colon = text.lastIndexOf(':');
    if (colon > 0 && /^\d+$/.test(text.slice(colon + 1))) {
      port = Number(text.slice(colon + 1));
      text = text.slice(0, colon);
    }
  }
  const host = text.replace(/\.+$/, '');
  if (!host) return null;
  return { scheme, host, port, wildcard: host.startsWith('*.') };
}

/** Canonical stored binding string (default ports omitted). */
export function normalizeBinding(raw) {
  const binding = parseBinding(raw);
  if (!binding) return '';
  const showPort = binding.port !== null
    && !(binding.scheme && binding.port === defaultPort(binding.scheme));
  const hostPort = showPort ? `${binding.host}:${binding.port}` : binding.host;
  return binding.scheme ? `${binding.scheme}://${hostPort}` : hostPort;
}

/** Parse a fetch target (URL / origin string / bare host) to an origin. */
export function parseOrigin(target) {
  let url = null;
  if (target instanceof URL) url = target;
  else {
    const text = String(target ?? '').trim();
    if (!text) return null;
    try {
      url = new URL(text.includes('://') ? text : `https://${text}`);
    } catch {
      return null;
    }
  }
  const scheme = url.protocol.replace(':', '');
  if (scheme !== 'http' && scheme !== 'https') return null;
  const host = url.hostname.toLowerCase().replace(/\.+$/, '');
  const port = url.port ? Number(url.port) : defaultPort(scheme);
  const displayHost = host.includes(':') ? `[${host}]` : host;
  const origin = port === defaultPort(scheme)
    ? `${scheme}://${displayHost}`
    : `${scheme}://${displayHost}:${port}`;
  return { scheme, host, port, origin };
}

export function isLoopbackHost(host) {
  const bare = String(host ?? '').toLowerCase().replace(/^\[|\]$/g, '');
  return bare === 'localhost' || bare === '::1' || bare.startsWith('127.');
}

/** Bound entry vs fetch target origin: scheme + host + port must match. */
export function hostAllowed(boundHost, target) {
  const bound = parseBinding(boundHost);
  if (!bound) return true;
  const origin = parseOrigin(target);
  if (!origin) return false;
  const boundScheme = bound.scheme ?? 'https'; // legacy plain host = https only
  if (origin.scheme !== boundScheme) return false;
  const boundHostBare = bound.host.replace(/^\[|\]$/g, '');
  if (bound.wildcard) {
    const suffix = boundHostBare.slice(1);
    if (!(origin.host.endsWith(suffix) && origin.host.length > suffix.length)) return false;
  } else if (origin.host !== boundHostBare) {
    return false;
  }
  if (bound.port !== null) return origin.port === bound.port;
  if (bound.scheme) return origin.port === defaultPort(bound.scheme);
  return true; // legacy plain host: any https port (redirect origin check still applies)
}

export function entryAliases(entry) {
  const aliases = new Set([entry.name, entry.id, `${REF_PREFIX}${entry.id}`, `${REF_PREFIX}${entry.name}`]);
  const short = entry.name.replace(/\s*\([^)]*\)\s*$/, '').trim();
  if (short && short !== entry.name) aliases.add(short);
  return [...aliases];
}

/** Public metadata — the ONLY shape list/UI/tools ever see. */
export function publicEntry(entry) {
  return {
    id: entry.id,
    ref: `${REF_PREFIX}${entry.id}`,
    name: entry.name,
    aliases: entryAliases(entry),
    kind: entry.kind,
    ...(entry.username ? { username: entry.username } : {}),
    ...(entry.host ? { host: entry.host } : {}),
    useOnce: entry.useOnce === true,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    ...(entry.lastUsedAt ? { lastUsedAt: entry.lastUsedAt } : {}),
    useCount: entry.useCount ?? 0,
  };
}

function fsyncDir(dir) {
  try {
    const fd = openSync(dir, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
  } catch { /* best effort on exotic filesystems */ }
}

function writePrivate(path, text) {
  const tmp = `${path}.tmp`;
  const fd = openSync(tmp, 'w', 0o600);
  try {
    writeFileSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(tmp, 0o600);
  renameSync(tmp, path);
  chmodSync(path, 0o600);
}

export class VaultStore {
  constructor(config = {}, env = process.env) {
    const home = config.dshHome || env.DSH_HOME || join(homedir(), '.dsh');
    this.dir = config.vaultDir || join(home, 'vault');
    this.env = env;
    this._key = null;
    this.keySource = null;
  }

  get entriesPath() { return join(this.dir, 'entries.json'); }
  get settingsPath() { return join(this.dir, 'settings.json'); }
  get pendingPath() { return join(this.dir, 'pending.json'); }
  get auditPath() { return join(this.dir, 'audit.jsonl'); }
  get keyPath() { return join(this.dir, 'master.key'); }
  get keyNewPath() { return join(this.dir, 'master.key.new'); }
  get entriesNewPath() { return join(this.dir, 'entries.json.new'); }
  get rotateJournalPath() { return join(this.dir, 'rotate.pending.json'); }
  get keyBakPath() { return join(this.dir, 'master.key.bak'); }
  get entriesBakPath() { return join(this.dir, 'entries.json.bak'); }

  /**
   * Rotate crash recovery (0.2.1). Rotate writes master.key.new +
   * entries.json.new, then rotate.pending.json (the commit point),
   * then renames both into place. On load:
   *  - journal present  -> complete whichever rename is still pending;
   *  - no journal       -> any .new files are pre-commit debris from a
   *    crashed rotate; the old key+entries pair is intact, discard them.
   * Either way the vault is fully old or fully new, never mixed.
   */
  recoverRotate() {
    if (this._inRotate || !existsSync(this.dir)) return;
    const hasJournal = existsSync(this.rotateJournalPath);
    if (hasJournal) {
      if (existsSync(this.entriesNewPath)) renameSync(this.entriesNewPath, this.entriesPath);
      if (existsSync(this.keyNewPath)) renameSync(this.keyNewPath, this.keyPath);
      try { chmodSync(this.entriesPath, 0o600); } catch { /* may not exist yet */ }
      try { chmodSync(this.keyPath, 0o600); } catch { /* env key */ }
      unlinkSync(this.rotateJournalPath);
      fsyncDir(this.dir);
      this._key = null; // key may have just been swapped under us
      this.keySource = null;
    } else {
      for (const debris of [this.entriesNewPath, this.keyNewPath]) {
        if (existsSync(debris)) unlinkSync(debris);
      }
    }
  }

  ensureDir() {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    try { chmodSync(this.dir, 0o700); } catch { /* best effort */ }
  }

  masterKey() {
    this.recoverRotate();
    if (this._key) return this._key;
    const fromEnv = parseMasterKey(this.env.DSH_VAULT_KEY);
    if (fromEnv) {
      this._key = fromEnv;
      this.keySource = 'env';
      return this._key;
    }
    this.ensureDir();
    if (existsSync(this.keyPath)) {
      const key = parseMasterKey(readFileSync(this.keyPath, 'utf8'));
      if (!key) throw new Error(`vault master key file ${this.keyPath} is empty or invalid`);
      this._key = key;
    } else {
      this._key = generateMasterKey();
      writePrivate(this.keyPath, `${this._key.toString('base64')}\n`);
    }
    this.keySource = 'keyfile';
    return this._key;
  }

  readJson(path, fallback) {
    if (!existsSync(path)) return fallback;
    try {
      return JSON.parse(readFileSync(path, 'utf8'));
    } catch {
      throw new Error(`vault file ${path} is corrupt; refusing to overwrite it`);
    }
  }

  listRecords() {
    this.recoverRotate();
    const data = this.readJson(this.entriesPath, { version: 1, entries: [] });
    return Array.isArray(data.entries) ? data.entries : [];
  }

  saveRecords(entries) {
    this.ensureDir();
    writePrivate(this.entriesPath, `${JSON.stringify({ version: 1, entries }, null, 2)}\n`);
  }

  listEntries() {
    return this.listRecords().map(publicEntry);
  }

  settings() {
    const raw = this.readJson(this.settingsPath, {});
    // Migration from 0.1.x: an explicit approvalMode wins; legacy
    // strictMode:true stays 'strict'; everything else (including a
    // missing settings file or strictMode:false) becomes the new
    // default 'never' — existing entries are used without asking.
    const approvalMode = APPROVAL_MODES.includes(raw.approvalMode)
      ? raw.approvalMode
      : raw.strictMode === true ? 'strict' : DEFAULT_APPROVAL_MODE;
    return {
      approvalMode,
      // Derived legacy flag, kept so older clients/files still read sanely.
      strictMode: approvalMode === 'strict',
      allowShell: raw.allowShell !== false,
    };
  }

  saveSettings(patch = {}) {
    const next = { ...this.settings() };
    if (patch.approvalMode !== undefined) {
      if (!APPROVAL_MODES.includes(patch.approvalMode)) {
        throw new Error(
          `invalid approvalMode "${patch.approvalMode}" (expected ${APPROVAL_MODES.join(' | ')})`,
        );
      }
      next.approvalMode = patch.approvalMode;
    } else if (patch.strictMode !== undefined) {
      // Legacy 0.1.x toggle: on = strict, off = the new default never-ask.
      next.approvalMode = patch.strictMode === true ? 'strict' : DEFAULT_APPROVAL_MODE;
    }
    next.strictMode = next.approvalMode === 'strict';
    if (patch.allowShell !== undefined) next.allowShell = patch.allowShell === true;
    this.ensureDir();
    writePrivate(this.settingsPath, `${JSON.stringify(next, null, 2)}\n`);
    this.audit({
      event: 'settings', approvalMode: next.approvalMode, allowShell: next.allowShell,
    });
    return next;
  }

  pending() {
    const data = this.readJson(this.pendingPath, { requests: [], approvals: [] });
    return {
      requests: Array.isArray(data.requests) ? data.requests : [],
      approvals: Array.isArray(data.approvals) ? data.approvals : [],
    };
  }

  savePending(pending) {
    this.ensureDir();
    writePrivate(this.pendingPath, `${JSON.stringify(pending, null, 2)}\n`);
  }

  audit(event) {
    this.ensureDir();
    const line = JSON.stringify({ at: new Date().toISOString(), ...event });
    appendFileSync(this.auditPath, `${line}\n`, { mode: 0o600 });
    try { chmodSync(this.auditPath, 0o600); } catch { /* best effort */ }
  }

  auditRecent(limit = 50) {
    if (!existsSync(this.auditPath)) return [];
    const lines = readFileSync(this.auditPath, 'utf8').trim().split('\n').filter(Boolean);
    return lines.slice(-limit).reverse().map((line) => {
      try { return JSON.parse(line); } catch { return { event: 'corrupt-line' }; }
    });
  }

  /** Resolve exact name/id/ref, short name, unique prefix/substring. */
  resolve(ref) {
    const wanted = String(ref ?? '').trim();
    if (!wanted) throw new Error('vault entry reference is required');
    const records = this.listRecords();
    const lower = wanted.toLowerCase();
    const exact = records.filter((e) => entryAliases(e).some((a) => a.toLowerCase() === lower));
    if (exact.length === 1) return exact[0];
    if (exact.length > 1) throw ambiguous(wanted, exact);
    const partial = records.filter((e) => entryAliases(e)
      .some((a) => a.toLowerCase().includes(lower)));
    if (partial.length === 1) return partial[0];
    if (partial.length > 1) throw ambiguous(wanted, partial);
    throw new Error(`unknown vault entry "${wanted}". Use vault_list to see entries, or vault_request to ask the user to add one.`);
  }

  findByName(name) {
    const lower = String(name ?? '').trim().toLowerCase();
    return this.listRecords().find((e) => e.name.toLowerCase() === lower) ?? null;
  }

  create({ name, kind, value, username, host, useOnce } = {}) {
    const cleanName = String(name ?? '').trim();
    if (!cleanName) throw new Error('entry name is required');
    if (typeof value !== 'string' || value.length === 0) throw new Error('secret value is required');
    if (this.findByName(cleanName)) throw new Error(`vault entry "${cleanName}" already exists`);
    const now = new Date().toISOString();
    const entry = {
      id: randomUUID(),
      name: cleanName,
      kind: normalizeKind(kind),
      ...(username ? { username: String(username) } : {}),
      ...(normalizeBinding(host) ? { host: normalizeBinding(host) } : {}),
      useOnce: useOnce === true,
      createdAt: now,
      updatedAt: now,
      useCount: 0,
    };
    entry.sealed = sealValue(this.masterKey(), value, `${entry.id}:${entry.kind}`);
    const records = this.listRecords();
    records.push(entry);
    this.saveRecords(records);
    this.audit({ event: 'create', entryId: entry.id, name: entry.name, kind: entry.kind });
    return publicEntry(entry);
  }

  /** Edit metadata; blank/absent value keeps the stored secret. */
  update(id, patch = {}) {
    const records = this.listRecords();
    const entry = records.find((e) => e.id === id);
    if (!entry) throw new Error('unknown vault entry id');
    if (patch.name !== undefined) {
      const cleanName = String(patch.name).trim();
      if (!cleanName) throw new Error('entry name is required');
      const clash = records.find((e) => e.id !== id && e.name.toLowerCase() === cleanName.toLowerCase());
      if (clash) throw new Error(`vault entry "${cleanName}" already exists`);
      entry.name = cleanName;
    }
    if (patch.kind !== undefined && normalizeKind(patch.kind) !== entry.kind) {
      // AAD binds kind: re-seal under the new kind.
      const value = this.secret(entry);
      entry.kind = normalizeKind(patch.kind);
      entry.sealed = sealValue(this.masterKey(), value, `${entry.id}:${entry.kind}`);
    }
    if (patch.username !== undefined) {
      if (patch.username) entry.username = String(patch.username);
      else delete entry.username;
    }
    if (patch.host !== undefined) {
      const host = normalizeBinding(patch.host);
      if (host) entry.host = host;
      else delete entry.host;
    }
    if (patch.useOnce !== undefined) entry.useOnce = patch.useOnce === true;
    if (typeof patch.value === 'string' && patch.value.length > 0) {
      entry.sealed = sealValue(this.masterKey(), patch.value, `${entry.id}:${entry.kind}`);
    }
    entry.updatedAt = new Date().toISOString();
    this.saveRecords(records);
    this.audit({ event: 'update', entryId: entry.id, name: entry.name });
    return publicEntry(entry);
  }

  delete(id) {
    const records = this.listRecords();
    const entry = records.find((e) => e.id === id);
    if (!entry) return false;
    this.saveRecords(records.filter((e) => e.id !== id));
    this.audit({ event: 'delete', entryId: entry.id, name: entry.name });
    return true;
  }

  /** The ONLY value-opening path. Callers: run/fetch use paths. */
  secret(entry) {
    return openValue(this.masterKey(), entry.sealed, `${entry.id}:${entry.kind}`);
  }

  markUsed(entry) {
    const records = this.listRecords();
    const record = records.find((e) => e.id === entry.id);
    if (!record) return;
    record.lastUsedAt = new Date().toISOString();
    record.useCount = (record.useCount ?? 0) + 1;
    this.saveRecords(records);
  }

  /**
   * Re-encrypt every entry under a fresh keyfile key (0.2.1):
   *  - REFUSED while DSH_VAULT_KEY is set: rotate writes a keyfile, but
   *    the env key would override it on restart and every entry would
   *    become unreadable. Rotate the env value yourself instead
   *    (unset it first if you want keyfile mode). Nothing is written.
   *  - Atomic via journal (see recoverRotate): old pair backed up to
   *    *.bak, new pair staged as *.new, journal = commit point, then
   *    renames. A crash leaves the vault fully old or fully new.
   */
  rotateKey() {
    if (parseMasterKey(this.env.DSH_VAULT_KEY)) {
      throw new Error(
        'vault rotate refused: DSH_VAULT_KEY is set, so a rotated keyfile would be overridden by the env key on restart and entries would become unreadable. '
        + 'To rotate, generate a new 32-byte key, re-encrypt offline, or unset DSH_VAULT_KEY and restart first (keyfile mode), then rotate.',
      );
    }
    this.recoverRotate();
    const oldKey = this.masterKey();
    const records = this.listRecords();
    // Decrypt everything BEFORE writing anything: a corrupt entry
    // aborts the rotate with the vault untouched.
    const values = records.map((e) => openValue(oldKey, e.sealed, `${e.id}:${e.kind}`));
    const newKey = generateMasterKey();
    const rotated = records.map((entry, i) => ({
      ...entry,
      sealed: sealValue(newKey, values[i], `${entry.id}:${entry.kind}`),
    }));
    this.ensureDir();
    this._inRotate = true;
    try {
      if (existsSync(this.entriesPath)) {
        copyFileSync(this.entriesPath, this.entriesBakPath);
        chmodSync(this.entriesBakPath, 0o600);
      }
      if (existsSync(this.keyPath)) {
        copyFileSync(this.keyPath, this.keyBakPath);
        chmodSync(this.keyBakPath, 0o600);
      }
      writePrivate(this.entriesNewPath, `${JSON.stringify({ version: 1, entries: rotated }, null, 2)}\n`);
      writePrivate(this.keyNewPath, `${newKey.toString('base64')}\n`);
      writePrivate(this.rotateJournalPath, `${JSON.stringify({ phase: 'commit', at: new Date().toISOString() })}\n`);
      fsyncDir(this.dir);
      renameSync(this.entriesNewPath, this.entriesPath);
      renameSync(this.keyNewPath, this.keyPath);
      chmodSync(this.entriesPath, 0o600);
      chmodSync(this.keyPath, 0o600);
      unlinkSync(this.rotateJournalPath);
      fsyncDir(this.dir);
    } finally {
      this._inRotate = false;
    }
    this._key = newKey;
    this.keySource = 'keyfile';
    this.audit({ event: 'rotate', entries: records.length });
    return { entries: records.length, keySource: this.keySource };
  }
}

function ambiguous(wanted, matches) {
  return new Error(
    `vault entry "${wanted}" is ambiguous; matches: ${matches.map((e) => `"${e.name}"`).join(', ')}. Retry with the exact name or ref.`,
  );
}
