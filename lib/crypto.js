// AES-256-GCM sealing for vault entries (OpenMinis SecureVault parity:
// per-entry IV, authenticated; here AAD binds ciphertext to entry id+kind
// so a sealed blob cannot be transplanted onto another entry).
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

export function parseMasterKey(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const text = raw.trim();
  for (const enc of ['base64', 'hex']) {
    try {
      const buf = Buffer.from(text, enc);
      if (buf.length === 32) return buf;
    } catch { /* try next */ }
  }
  throw new Error('DSH_VAULT_KEY must decode (base64 or hex) to exactly 32 bytes');
}

export function generateMasterKey() {
  return randomBytes(32);
}

export function sealValue(key, plaintext, aad) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const data = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

export function openValue(key, sealed, aad) {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64'));
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(Buffer.from(sealed.tag, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(sealed.data, 'base64')),
    decipher.final(),
  ]).toString('utf8');
}
