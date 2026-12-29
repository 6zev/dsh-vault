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
export const MASK = '[VAULT-SECRET]';

export function secretVariants(value) {
  const text = String(value ?? '');
  if (!text) return [];
  const variants = new Set([text]);
  try { variants.add(encodeURIComponent(text)); } catch { /* lone surrogate */ }
  const buf = Buffer.from(text, 'utf8');
  variants.add(buf.toString('base64'));
  variants.add(buf.toString('base64url'));
  // user:pass basic-auth form is registered by callers as its own value.
  return [...variants].filter((v) => v.length > 0)
    .sort((a, b) => b.length - a.length);
}

export class Scrubber {
  constructor() {
    this.variants = new Set();
  }

  register(...values) {
    for (const value of values) {
      for (const variant of secretVariants(value)) this.variants.add(variant);
    }
  }

  /** Absorb another scrubber's variants (defense registry + per-use). */
  absorb(other) {
    if (other?.variants) for (const variant of other.variants) this.variants.add(variant);
    return this;
  }

  scrub(text, { truncated = false } = {}) {
    let out = String(text ?? '');
    if (!out || this.variants.size === 0) return out;
    const ordered = [...this.variants].sort((a, b) => b.length - a.length);
    for (const variant of ordered) {
      if (out.includes(variant)) out = out.split(variant).join(MASK);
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
  }
}
