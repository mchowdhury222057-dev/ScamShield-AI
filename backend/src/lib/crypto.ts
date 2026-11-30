import crypto from 'node:crypto';
import { env } from '../config/env';

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const VERSION = 'v1';

const key = Buffer.from(env.FIELD_ENCRYPTION_KEY, 'base64');

/**
 * Encrypts a field with AES-256-GCM.
 * `aad` binds the ciphertext to its location (e.g. `scan:<id>:rawInput`) so it cannot be swapped between rows/columns.
 * Format: `v1:<iv b64>:<tag b64>:<ciphertext b64>`
 */
export function encryptField(plaintext: string, aad: string): string {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [VERSION, iv.toString('base64'), tag.toString('base64'), ciphertext.toString('base64')].join(':');
}

export function decryptField(payload: string, aad: string): string {
  const parts = payload.split(':');
  if (parts.length !== 4 || parts[0] !== VERSION) {
    throw new Error('Unsupported ciphertext format');
  }
  const iv = Buffer.from(parts[1], 'base64');
  const tag = Buffer.from(parts[2], 'base64');
  const ciphertext = Buffer.from(parts[3], 'base64');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error('Malformed ciphertext');
  }
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

export function encryptJson(value: unknown, aad: string): string {
  return encryptField(JSON.stringify(value), aad);
}

export function decryptJson<T>(payload: string, aad: string): T {
  return JSON.parse(decryptField(payload, aad)) as T;
}

/** Decrypts or returns undefined (logged) — used when rendering DTOs so one bad row never breaks a page. */
export function tryDecrypt(payload: string | null | undefined, aad: string): string | undefined {
  if (!payload) return undefined;
  try {
    return decryptField(payload, aad);
  } catch {
    console.error(`[crypto] failed to decrypt field (${aad.split(':')[0]})`);
    return undefined;
  }
}

export function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function hashIp(ip: string | undefined): string | undefined {
  if (!ip) return undefined;
  return crypto.createHmac('sha256', env.IP_HASH_SALT).update(ip).digest('hex').slice(0, 32);
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}
