// Vault store: $DSH_HOME/vault/{entries.json,settings.json,pending.json,
// audit.jsonl,master.key}. Entries are AES-256-GCM sealed; metadata is
// plaintext (names/hosts are not secrets). Files 0600, dir 0700.
// Values NEVER leave through list/metadata paths — only secret() opens
// a value, and only the use paths (run/fetch) call it.
import {
  appendFileSync, chmodSync, closeSync, copyFileSync, existsSync, fsyncSync,
  mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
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
 * Host binding (0.2.1, tightened 0.2.2) is an ORIGIN: scheme + host +
 * port, always pinned. Stored forms:
 *  - "https://api.example.com" (port 443 pinned) / ":8443" explicit
 *  - "http://127.0.0.1:8080"  (explicit http: the ONLY way a credential
 *    may travel over plaintext)
 *  - "https://*.example.com" wildcard subdomain, port pinned too
 * Bare input ("api.example.com", "*.example.com", "host:8443") is
 * normalized to the https origin form at save time; a legacy bare
 * binding already stored is read as https with port 443 pinned
 * (0.2.1 allowed any https port — re-bind with an explicit port if
 * the API really lives on one). Garbage bindings (unbracketed IPv6,
 * out-of-range port, spaces, userinfo) are rejected at save instead
 * of being stored silently and never matching; IDN is punycoded.
 */
export function defaultPort(scheme) {
  return scheme === 'http' ? 80 : 443;
}

function bindingError(raw, why) {
  return new Error(`invalid vault host binding "${String(raw ?? '').trim()}": ${why}`);
}

function validateHostname(host, raw) {
  // Returns canonical (punycode) hostname or throws.
  if (host.length > 253) throw bindingError(raw, 'hostname too long');
  if (/^[0-9.]+$/.test(host)) {
    const octets = host.split('.');
    if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) {
      throw bindingError(raw, 'IPv4 binding must be a full dotted quad, e.g. 127.0.0.1');
    }
    return octets.map((o) => String(Number(o))).join('.');
  }
  let ascii;
  try {
    ascii = new URL(`https://${host}`).hostname;
  } catch {
    throw bindingError(raw, 'not a valid hostname');
  }
  const labels = ascii.split('.');
  if (labels.some((l) => !/^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/.test(l))) {
    throw bindingError(raw, 'not a valid hostname');
  }
  return ascii;
}

export function parseBinding(raw) {
  let text = String(raw ?? '').trim().toLowerCase();
  if (!text) return null;
  let scheme = null;
  if (text.includes('://')) {
    scheme = text.split('://')[0];
    if (scheme !== 'http' && scheme !== 'https') {
      throw bindingError(raw, `scheme must be http or https, got "${scheme}"`);
    }
    text = text.split('://')[1];
  }
  text = text.split('/')[0].split('?')[0].split('#')[0];
  if (!text) throw bindingError(raw, 'missing host');
  if (text.includes('@')) throw bindingError(raw, 'userinfo is not allowed in a binding');
  if (/\s/.test(text)) throw bindingError(raw, 'spaces are not allowed');
  let port = null;
  let host;
  const bracket = text.match(/^(\[[^\]]+\])(?::(\d+))?$/);
  if (bracket) {
    let parsed;
    try {
      parsed = new URL(`https://${bracket[1]}`).hostname.replace(/^\[|\]$/g, '');
    } catch {
      throw bindingError(raw, 'invalid IPv6 literal');
    }
    if (!parsed.includes(':')) throw bindingError(raw, 'bracketed host must be an IPv6 literal');
    // IPv4-mapped/compatible/translated literals canonicalize to the
    // embedded dotted IPv4 (0.2.3): a binding written either way is
    // the same origin, stored one way.
    host = embeddedIpv4Host(parsed) ?? `[${parsed}]`;
    if (bracket[2]) port = Number(bracket[2]);
  } else {
    if (text.includes('[') || text.includes(']')) {
      throw bindingError(raw, 'malformed bracketed host');
    }
    const colon = text.lastIndexOf(':');
    if (colon >= 0) {
      const tail = text.slice(colon + 1);
      if (!/^\d+$/.test(tail) || text.indexOf(':') !== colon) {
        throw bindingError(raw, 'IPv6 bindings must be bracketed, e.g. http://[::1]:8080');
      }
      port = Number(tail);
      text = text.slice(0, colon);
    }
    const bare = text.replace(/\.+$/, '');
    if (!bare) throw bindingError(raw, 'missing host');
    if (bare.startsWith('*.')) {
      const suffix = bare.slice(2);
      if (!suffix || suffix.includes('*')) throw bindingError(raw, 'wildcard must be *.domain');
      host = `*.${validateHostname(suffix, raw)}`;
    } else {
      if (bare.includes('*')) throw bindingError(raw, 'wildcard must be *.domain');
      host = validateHostname(bare, raw);
    }
  }
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    throw bindingError(raw, `port must be 1-65535, got ${port}`);
  }
  return { scheme, host, port, wildcard: host.startsWith('*.') };
}

/** Canonical stored binding: explicit origin, default port omitted. */
export function normalizeBinding(raw) {
  const binding = parseBinding(raw);
  if (!binding) return '';
  const scheme = binding.scheme ?? 'https'; // bare host means https origin
  const showPort = binding.port !== null && binding.port !== defaultPort(scheme);
  const hostPort = showPort ? `${binding.host}:${binding.port}` : binding.host;
  return `${scheme}://${hostPort}`;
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
  const rawHost = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  // Node canonicalizes [::ffff:127.0.0.1] to hex [::ffff:7f00:1];
  // fold mapped/compatible/translated literals back to the embedded
  // IPv4 so origin/binding comparison sees one spelling (0.2.3).
  const host = embeddedIpv4Host(rawHost) ?? rawHost;
  const port = url.port ? Number(url.port) : defaultPort(scheme);
  const displayHost = host.includes(':') ? `[${host}]` : host;
  const origin = port === defaultPort(scheme)
    ? `${scheme}://${displayHost}`
    : `${scheme}://${displayHost}:${port}`;
  return { scheme, host, port, origin };
}

function ipv4Octets(host) {
  const match = String(host ?? '').match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return null;
  const octets = match.slice(1).map(Number);
  return octets.every((o) => o <= 255) ? octets : null;
}

function isPrivateIpv4(octets) {
  const [a, b] = octets;
  return a === 0 || a === 10 || a === 127
    || (a === 100 && b >= 64 && b <= 127) // CGNAT 100.64/10
    || (a === 169 && b === 254) // link-local / cloud metadata
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168)
    || (a === 192 && b === 0) // 192.0.0/24 + TEST-NET-1 192.0.2/24
    || (a === 198 && (b === 18 || b === 19 || b === 51)) // benchmarking + TEST-NET-2
    || (a === 203 && b === 0) // TEST-NET-3
    || a >= 224; // multicast + reserved + broadcast
}

/**
 * Full IPv6 literal parser (0.2.3): 8 groups or null. Handles ::
 * compression and a dotted-IPv4 tail. Needed because Node URL
 * canonicalizes [::ffff:127.0.0.1] to hex [::ffff:7f00:1], which a
 * dotted-spelling regex (0.2.2) missed entirely — the mapped form
 * sailed through the SSRF check.
 */
function parseIpv6Groups(host) {
  let bare = String(host ?? '').toLowerCase().replace(/^\[|\]$/g, '');
  const zone = bare.indexOf('%');
  if (zone >= 0) bare = bare.slice(0, zone);
  if (!bare.includes(':')) return null;
  if (bare.includes('.')) {
    const cut = bare.lastIndexOf(':');
    const octets = ipv4Octets(bare.slice(cut + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    bare = `${bare.slice(0, cut + 1)}${hi}:${lo}`;
  }
  const halves = bare.split('::');
  if (halves.length > 2) return null;
  const parseSide = (side) => {
    if (side === '') return [];
    const parts = side.split(':');
    if (parts.some((p) => !/^[0-9a-f]{1,4}$/.test(p))) return null;
    return parts.map((p) => Number.parseInt(p, 16));
  };
  const head = parseSide(halves[0]);
  const tail = halves.length === 2 ? parseSide(halves[1]) : [];
  if (head === null || tail === null) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  if (head.length + tail.length > 7) return null;
  return [...head, ...Array(8 - head.length - tail.length).fill(0), ...tail];
}

const groupsToOctets = (hi, lo) => [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff];

/**
 * Embedded IPv4 of a mapped (::ffff:0:0/96), translated
 * (::ffff:0:0:0/96) or deprecated compatible (::/96) literal, in
 * dotted OR hex spelling; null for any other host.
 */
function embeddedIpv4Octets(groups) {
  if (!groups) return null;
  const [a, b, c, d, e, f, g, h] = groups;
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0 && f === 0xffff) {
    return groupsToOctets(g, h); // IPv4-mapped
  }
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0xffff && f === 0) {
    return groupsToOctets(g, h); // IPv4-translated (SIIT)
  }
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0 && f === 0
    && !(g === 0 && (h === 0 || h === 1))) {
    return groupsToOctets(g, h); // IPv4-compatible (deprecated)
  }
  return null;
}

/** Dotted IPv4 spelling of an embedded-IPv4 IPv6 literal, or null. */
function embeddedIpv4Host(host) {
  const octets = embeddedIpv4Octets(parseIpv6Groups(host));
  return octets ? octets.join('.') : null;
}

/**
 * Copy of a fetch URL with an embedded-IPv4 IPv6 host rewritten to
 * the dotted IPv4 (0.2.3): same destination the binding check
 * approved, but dispatch does not depend on the host OS translating
 * mapped addresses (some sandboxes reset/timeout them).
 */
export function canonicalFetchUrl(url) {
  const dotted = embeddedIpv4Host(url.hostname);
  if (!dotted) return url;
  const copy = new URL(url.toString());
  copy.hostname = dotted;
  return copy;
}

/**
 * TRUE loopback only (0.2.2, mapped forms 0.2.3): 127.0.0.0/8 IP
 * literal (including IPv4-mapped/compatible spellings), ::1 in any
 * spelling, or the exact name localhost. A DNS name that merely
 * starts with "127." (127.evil.com) is a public host, never loopback.
 */
export function isLoopbackHost(host) {
  const bare = String(host ?? '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (bare === 'localhost') return true;
  const octets = ipv4Octets(bare);
  if (octets) return octets[0] === 127;
  const groups = parseIpv6Groups(bare);
  if (!groups) return false;
  if (groups.every((g, i) => g === (i === 7 ? 1 : 0))) return true; // ::1
  const embedded = embeddedIpv4Octets(groups);
  return embedded !== null && embedded[0] === 127;
}

/**
 * Private / loopback / link-local / reserved destination (SSRF
 * boundary, 0.2.2; full IPv6 parse 0.2.3): IP literals in non-public
 * ranges plus local naming suffixes. IPv6 forms embedding an IPv4
 * (mapped, translated, compatible, 6to4, NAT64) are classified by
 * the embedded address; ULA/link-local/multicast/documentation/
 * Teredo prefixes are private outright. DNS names that RESOLVE to
 * private addresses are not detected here (no lookup on the fetch
 * path; a bound origin is the user's consent, an unbound public
 * name is still a risk the README names).
 */
export function isPrivateHost(host) {
  const bare = String(host ?? '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!bare) return true;
  if (isLoopbackHost(bare)) return true;
  if (bare === 'localhost' || bare.endsWith('.localhost') || bare.endsWith('.local')
    || bare.endsWith('.internal') || bare.endsWith('.home.arpa')
    || bare.endsWith('.lan') || bare.endsWith('.home')) return true;
  const octets = ipv4Octets(bare);
  if (octets) return isPrivateIpv4(octets);
  if (bare.includes(':')) {
    const groups = parseIpv6Groups(bare);
    if (!groups) return true; // unparseable literal: fail closed
    const [a, b, c, d, e, f, g, h] = groups;
    if (groups.every((x) => x === 0)) return true; // :: unspecified
    const embedded = embeddedIpv4Octets(groups);
    if (embedded) return isPrivateIpv4(embedded);
    if (a === 0x2002) return isPrivateIpv4(groupsToOctets(b, c)); // 6to4
    if (a === 0x0064 && b === 0xff9b && c === 0 && d === 0 && e === 0 && f === 0) {
      return isPrivateIpv4(groupsToOctets(g, h)); // NAT64 64:ff9b::/96
    }
    if (a === 0x0064 && b === 0xff9b && c === 0x0001) return true; // local-use NAT64 /48
    if (a === 0x2001 && b === 0x0000) return true; // Teredo 2001:0000::/32
    return (a & 0xfe00) === 0xfc00 // fc00::/7 unique-local
      || (a & 0xffc0) === 0xfe80 // fe80::/10 link-local
      || (a & 0xff00) === 0xff00 // ff00::/8 multicast
      || (a === 0x2001 && b === 0x0db8) // documentation
      || (a === 0x2001 && b === 0x0002 && c === 0) // benchmarking /48
      || (a === 0x0100 && b === 0 && c === 0 && d === 0); // discard 100::/64
  }
  return false;
}

/** Bound entry vs fetch target origin: scheme + host + port must match. */
export function hostAllowed(boundHost, target) {
  let bound;
  try {
    bound = parseBinding(boundHost);
  } catch {
    return false; // a legacy garbage binding matches nothing
  }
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
  // Port is always pinned (0.2.2): explicit port, else scheme default.
  return origin.port === (bound.port ?? defaultPort(boundScheme));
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
  /** Best-effort secure delete: overwrite, fsync, unlink. */
  secureDelete(path) {
    try {
      const { size } = statSync(path);
      if (size > 0) {
        const fd = openSync(path, 'r+');
        try {
          writeFileSync(fd, randomBytes(size));
          fsyncSync(fd);
        } finally { closeSync(fd); }
      }
    } catch { /* already gone / exotic fs */ }
    try { unlinkSync(path); } catch { /* already gone */ }
  }

  /**
   * The .bak pair is a fully decryptable copy of the pre-rotate vault
   * (0.2.2): it exists only inside the rotate journal window. Once
   * the live pair is in place (rotate done, recovery done, or a
   * legacy .bak from <=0.2.1), shred it. Never touches .bak while a
   * rotate is in flight or when the live pair is missing.
   */
  cleanupRotateBackups() {
    if (this._inRotate) return;
    if (!existsSync(this.entriesBakPath) && !existsSync(this.keyBakPath)) return;
    const livePair = existsSync(this.entriesPath)
      && (existsSync(this.keyPath) || parseMasterKey(this.env.DSH_VAULT_KEY));
    if (!livePair) return;
    this.secureDelete(this.entriesBakPath);
    this.secureDelete(this.keyBakPath);
    fsyncDir(this.dir);
  }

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
        if (existsSync(debris)) this.secureDelete(debris);
      }
    }
    this.cleanupRotateBackups();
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

  /**
   * Pending fill requests expire after 7 days, approvals after 24h
   * (0.2.2); resolved records are pruned after 7 days and capped, so
   * pending.json cannot grow without bound. Expiry is applied on
   * read and persisted when anything changed.
   */
  pending() {
    const data = this.readJson(this.pendingPath, { requests: [], approvals: [] });
    const now = Date.now();
    let changed = false;
    const prune = (items, ttlMs) => {
      const list = Array.isArray(items) ? items : [];
      for (const item of list) {
        const created = Date.parse(item.createdAt ?? '');
        if (item.status === 'pending' && Number.isFinite(created) && now - created > ttlMs) {
          item.status = 'expired';
          item.resolvedAt = new Date(now).toISOString();
          changed = true;
        }
      }
      const kept = list.filter((item) => {
        if (item.status === 'pending') return true;
        const resolved = Date.parse(item.resolvedAt ?? item.createdAt ?? '');
        return !Number.isFinite(resolved) || now - resolved <= 7 * 24 * 3600 * 1000;
      });
      if (kept.length !== list.length) changed = true;
      const pendingItems = kept.filter((i) => i.status === 'pending');
      const resolvedItems = kept.filter((i) => i.status !== 'pending').slice(-100);
      const capped = [...pendingItems.slice(-100), ...resolvedItems]
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
      if (capped.length !== kept.length) changed = true;
      return capped;
    };
    const result = {
      requests: prune(data.requests, 7 * 24 * 3600 * 1000),
      approvals: prune(data.approvals, 24 * 3600 * 1000),
    };
    if (changed && existsSync(this.pendingPath)) this.savePending(result);
    return result;
  }

  savePending(pending) {
    this.ensureDir();
    writePrivate(this.pendingPath, `${JSON.stringify(pending, null, 2)}\n`);
  }

  audit(event) {
    this.ensureDir();
    // Cap the ledger (0.2.2): past ~1MB keep the newest 500 lines.
    try {
      if (existsSync(this.auditPath) && statSync(this.auditPath).size > 1024 * 1024) {
        const lines = readFileSync(this.auditPath, 'utf8').trim().split('\n').filter(Boolean);
        writePrivate(this.auditPath, `${lines.slice(-500).join('\n')}\n`);
      }
    } catch { /* cap is best effort; never block the audited action */ }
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
   *    renames. A crash leaves the vault fully old or fully new. The
   *    .bak pair is shredded as soon as the rotate commits (0.2.2) —
   *    it is a fully decryptable copy and must not linger.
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
    this.cleanupRotateBackups();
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
