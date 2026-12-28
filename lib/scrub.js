// Exact-value scrubbing (OpenMinis VaultScrubber/VaultSessionSecrets
// parity, extended to encoded forms a shell command might emit).
// In-memory only; values are never persisted or logged.
export const MASK = '[VAULT-SECRET]';
export const MIN_SCRUB_LENGTH = 6;

export function secretVariants(value) {
  const text = String(value ?? '');
  if (text.length < MIN_SCRUB_LENGTH) return [];
  const variants = new Set([text]);
  try { variants.add(encodeURIComponent(text)); } catch { /* lone surrogate */ }
  const buf = Buffer.from(text, 'utf8');
  variants.add(buf.toString('base64'));
  variants.add(buf.toString('base64url'));
  // user:pass basic-auth form is registered by callers as its own value.
  return [...variants].filter((v) => v.length >= MIN_SCRUB_LENGTH)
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

  scrub(text) {
    let out = String(text ?? '');
    if (!out || this.variants.size === 0) return out;
    const ordered = [...this.variants].sort((a, b) => b.length - a.length);
    for (const variant of ordered) {
      if (out.includes(variant)) out = out.split(variant).join(MASK);
    }
    return out;
  }

  clear() {
    this.variants.clear();
  }
}
