import crypto from 'node:crypto';

export const DISPATCH_INFO = Buffer.from('tsuki-review-dispatch-v1', 'utf8');

export function deriveEnvelopeKey(privateKeyPem) {
  const canonicalDer = crypto.createPrivateKey(privateKeyPem)
    .export({ type: 'pkcs8', format: 'der' });
  return Buffer.from(crypto.hkdfSync('sha256', canonicalDer, Buffer.alloc(0), DISPATCH_INFO, 32));
}

export function sealEnvelope(payload, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(DISPATCH_INFO);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1.${iv.toString('base64url')}.${encrypted.toString('base64url')}.${tag.toString('base64url')}`;
}

export function openEnvelope(envelope, key, { maxAgeSec = 25200, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const parts = String(envelope || '').trim().split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid dispatch envelope version');
  }
  const iv = Buffer.from(parts[1], 'base64url');
  const ciphertext = Buffer.from(parts[2], 'base64url');
  const tag = Buffer.from(parts[3], 'base64url');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error('Invalid dispatch envelope parameters');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(DISPATCH_INFO);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const payload = JSON.parse(plaintext.toString('utf8'));
  if (!payload || typeof payload !== 'object') {
    throw new Error('Malformed dispatch payload');
  }
  if (maxAgeSec > 0) {
    const iat = Number(payload.iat);
    if (!Number.isFinite(iat) || Math.abs(nowSec - iat) > maxAgeSec) {
      throw new Error('Dispatch envelope expired');
    }
  }
  return payload;
}
