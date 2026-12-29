// Exact-value scrubbing (OpenMinis VaultScrubber/VaultSessionSecrets
// parity, extended to encoded forms a shell command might emit).
// In-memory only; values are never persisted or logged.
//
// 0.2.1: secrets of ANY length are scrubbed (previously <6 chars
// printed verbatim). Tradeoff: a very short secret (e.g. "x9z", or
// worse "a") will mask coincidental occurrences in output — that
// false-positive cost is accepted over leaking the value. Callers
// scope registration per use (see VaultService) so a username or a
// one-off value is not masked forever.
//
// 0.2.3: derived encodings a command commonly emits are masked too —
// hex (lower/upper), base64 wrapped at 76/64 columns (the `base64` /
// `openssl` defaults) and unpadded, form-encode (+ for space),
// lowercase percent-encoding, percent-encode-every-byte, and
// JSON-escaped forms. Derived forms register only for secrets of
// >= 8 bytes: the hex/base64 of a 3-char secret is a common-looking
// string and masking it would corrupt unrelated output. Exact value
// (and the legacy URL-encoded/base64 forms) still mask at any length.
export const MASK = '[VAULT-SECRET]';
const DERIVED_MIN_BYTES = 8;

function wrapColumns(text, width, eol) {
  const lines = [];
  for (let i = 0; i < text.length; i += width) lines.push(text.slice(i, i + width));
  return lines.join(eol);
}

function lowerPercent(text) {
  return text.replace(/%[0-9A-Fa-f]{2}/g, (m) => m.toLowerCase());
}

function jsonEscapedForms(text) {
  const forms = new Set();
  try { forms.add(JSON.stringify(text).slice(1, -1)); } catch { /* lone surrogate */ }
  // \uXXXX for quote/backslash/control/non-ASCII (lower + upper hex),
  // the shape JSON encoders with ensure_ascii-style escaping emit.
  for (const upper of [false, true]) {
    let out = '';
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i];
      const code = text.charCodeAt(i);
      if (ch === '"' || ch === '\\' || code < 0x20 || code > 0x7e) {
        const hex = code.toString(16).padStart(4, '0');
        out += `\\u${upper ? hex.toUpperCase() : hex}`;
      } else out += ch;
    }
    forms.add(out);
  }
  return forms;
}

export function secretVariants(value) {
  const text = String(value ?? '');
  if (!text) return [];
  const variants = new Set([text]);
  try { variants.add(encodeURIComponent(text)); } catch { /* lone surrogate */ }
  const buf = Buffer.from(text, 'utf8');
  variants.add(buf.toString('base64'));
  variants.add(buf.toString('base64url'));
  if (buf.length >= DERIVED_MIN_BYTES) {
    const b64 = buf.toString('base64');
    const b64Url = buf.toString('base64url');
    variants.add(b64.replace(/=+$/, ''));
    variants.add(b64Url.replace(/=+$/, ''));
    for (const form of [b64, b64.replace(/=+$/, '')]) {
      for (const width of [76, 64]) {
        variants.add(wrapColumns(form, width, '\n'));
        variants.add(wrapColumns(form, width, '\r\n'));
      }
    }
    variants.add(buf.toString('hex'));
    variants.add(buf.toString('hex').toUpperCase());
    try {
      const uri = encodeURIComponent(text);
      variants.add(uri.replace(/%20/g, '+')); // form-encode space
      variants.add(lowerPercent(uri));
      variants.add(lowerPercent(uri.replace(/%20/g, '+')));
      variants.add(new URLSearchParams([['k', text]]).toString().slice(2));
    } catch { /* lone surrogate */ }
    variants.add([...buf].map((b) => `%${b.toString(16).padStart(2, '0')}`).join(''));
    variants.add([...buf].map((b) => `%${b.toString(16).padStart(2, '0').toUpperCase()}`).join(''));
    for (const form of jsonEscapedForms(text)) variants.add(form);
  }
  // user:pass basic-auth form is registered by callers as its own value.
  return [...variants].filter((v) => v.length > 0)
    .sort((a, b) => b.length - a.length);
}

/**
 * Canonical forms matched whitespace-insensitively (0.2.3): base64
 * wrapped at an arbitrary width, or hex grouped with spaces, still
 * masks. Only for secrets >= DERIVED_MIN_BYTES and canonical forms
 * short enough that a per-character regex stays sane; longer secrets
 * are covered by the exact 76/64-column wrapped variants above.
 */
export function secretFlexibleForms(value) {
  const text = String(value ?? '');
  const buf = Buffer.from(text, 'utf8');
  if (buf.length < DERIVED_MIN_BYTES) return [];
  const forms = [
    buf.toString('base64'),
    buf.toString('base64').replace(/=+$/, ''),
    buf.toString('base64url'),
    buf.toString('hex'),
    buf.toString('hex').toUpperCase(),
  ];
  return [...new Set(forms)].filter((f) => f.length >= 12 && f.length <= 512);
}

const escapeRegExp = (ch) => ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export class Scrubber {
  constructor() {
    this.variants = new Set();
    this.flexible = new Set();
  }

  register(...values) {
    for (const value of values) {
      for (const variant of secretVariants(value)) this.variants.add(variant);
      for (const form of secretFlexibleForms(value)) this.flexible.add(form);
    }
  }

  /** Absorb another scrubber's variants (defense registry + per-use). */
  absorb(other) {
    if (other?.variants) for (const variant of other.variants) this.variants.add(variant);
    if (other?.flexible) for (const form of other.flexible) this.flexible.add(form);
    return this;
  }

  scrub(text, { truncated = false } = {}) {
    let out = String(text ?? '');
    if (!out || (this.variants.size === 0 && this.flexible.size === 0)) return out;
    const ordered = [...this.variants].sort((a, b) => b.length - a.length);
    for (const variant of ordered) {
      if (out.includes(variant)) out = out.split(variant).join(MASK);
    }
    // Whitespace-insensitive pass: the canonical form with arbitrary
    // whitespace (wrap newlines, grouping spaces) between characters.
    for (const form of [...this.flexible].sort((a, b) => b.length - a.length)) {
      const pattern = [...form].map(escapeRegExp).join('[ \\t\\r\\n]*');
      out = out.replace(new RegExp(pattern, 'g'), MASK);
    }
    if (truncated) {
      // The byte cap may have cut a secret in half (0.2.2): a proper
      // prefix of a variant at the very end of truncated output is
      // masked too, or repeated runs with different padding would
      // recover the value a few characters at a time.
      let cut = 0;
      for (const variant of ordered) {
        const maxPrefix = Math.min(variant.length - 1, out.length);
        for (let len = maxPrefix; len > cut; len -= 1) {
          if (out.endsWith(variant.slice(0, len))) { cut = len; break; }
        }
      }
      if (cut > 0) {
        // Keep total length within the cap the caller already applied.
        const keep = Math.max(0, out.length - Math.max(cut, MASK.length));
        out = out.length <= MASK.length ? '*'.repeat(out.length) : `${out.slice(0, keep)}${MASK}`;
      }
    }
    return out;
  }

  clear() {
    this.variants.clear();
    this.flexible.clear();
  }
}
