import crypto from 'node:crypto';

export function generateRandomToken(prefix: string, bytes = 32): string {
  const token = crypto.randomBytes(bytes).toString('base64url');
  return prefix ? `${prefix}_${token}` : token;
}

export function generatePasscode(length = 24): string {
  // Unambiguous URL-safe characters for easy copy-paste
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashSecretScrypt(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifySecretScrypt(secret: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const [, salt, expectedHex] = parts;
  const derivedHex = crypto.scryptSync(secret, salt, 64).toString('hex');
  return timingSafeEqualString(derivedHex, expectedHex);
}

export function verifyPkceS256(codeVerifier: string, expectedChallenge: string): boolean {
  if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
    return false;
  }
  const computed = crypto.createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
  return timingSafeEqualString(computed, expectedChallenge);
}

export function createSignedCsrfToken(hmacKey: string, scope: string, ttlSeconds = 900): string {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = crypto.randomBytes(12).toString('base64url');
  const payload = `${scope}.${exp}.${nonce}`;
  const sig = crypto.createHmac('sha256', hmacKey).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySignedCsrfToken(hmacKey: string, scope: string, token: string): boolean {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 4) return false;
  const [tokenScope, expStr, nonce, sig] = parts;
  if (tokenScope !== scope || !nonce) return false;
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || Math.floor(Date.now() / 1000) > exp) {
    return false;
  }
  const payload = `${tokenScope}.${expStr}.${nonce}`;
  const expectedSig = crypto.createHmac('sha256', hmacKey).update(payload).digest('base64url');
  return timingSafeEqualString(sig, expectedSig);
}

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
