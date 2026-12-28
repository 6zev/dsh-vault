// Vault store: $DSH_HOME/vault/{entries.json,settings.json,pending.json,
// audit.jsonl,master.key}. Entries are AES-256-GCM sealed; metadata is
// plaintext (names/hosts are not secrets). Files 0600, dir 0700.
// Values NEVER leave through list/metadata paths — only secret() opens
// a value, and only the use paths (run/fetch) call it.
import {
  appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync,
  renameSync, writeFileSync,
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

/** Bound entry: exact host or "*.domain" (subdomains only, not apex). */
export function hostAllowed(boundHost, targetHost) {
  const bound = normalizeHost(boundHost);
  if (!bound) return true;
  const target = normalizeHost(targetHost);
  if (!target) return false;
  if (bound.startsWith('*.')) {
    const suffix = bound.slice(1);
    return target.endsWith(suffix) && target.length > suffix.length;
  }
  return target === bound;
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

function writePrivate(path, text) {
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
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

  ensureDir() {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    try { chmodSync(this.dir, 0o700); } catch { /* best effort */ }
  }

  masterKey() {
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
      ...(normalizeHost(host) ? { host: normalizeHost(host) } : {}),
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
      const host = normalizeHost(patch.host);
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

  /** Re-encrypt every entry under a fresh key; writes the keyfile. */
  rotateKey() {
    const oldKey = this.masterKey();
    const records = this.listRecords();
    const values = records.map((e) => openValue(oldKey, e.sealed, `${e.id}:${e.kind}`));
    const newKey = generateMasterKey();
    records.forEach((entry, i) => {
      entry.sealed = sealValue(newKey, values[i], `${entry.id}:${entry.kind}`);
    });
    this.ensureDir();
    writePrivate(this.keyPath, `${newKey.toString('base64')}\n`);
    this.saveRecords(records);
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
