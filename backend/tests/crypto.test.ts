import { describe, expect, it } from 'vitest';
import { decryptField, decryptJson, encryptField, encryptJson, hashIp, tryDecrypt } from '../src/lib/crypto';

describe('AES-256-GCM field encryption', () => {
  const secret = 'Share OTP 482913 with 01712345678';

  it('round-trips plaintext and never contains it in the ciphertext', () => {
    const enc = encryptField(secret, 'scan:1:rawInput');
    expect(enc.startsWith('v1:')).toBe(true);
    expect(enc).not.toContain('482913');
    expect(decryptField(enc, 'scan:1:rawInput')).toBe(secret);
  });

  it('uses a fresh IV for every encryption', () => {
    const a = encryptField(secret, 'aad');
    const b = encryptField(secret, 'aad');
    expect(a).not.toBe(b);
    expect(a.split(':')[1]).not.toBe(b.split(':')[1]);
  });

  it('rejects tampered ciphertext', () => {
    const enc = encryptField(secret, 'aad');
    const [v, iv, tag, ct] = enc.split(':');
    const buf = Buffer.from(ct, 'base64');
    buf[0] ^= 0xff;
    expect(() => decryptField([v, iv, tag, buf.toString('base64')].join(':'), 'aad')).toThrow();
  });

  it('rejects ciphertext moved to a different row/column (AAD mismatch)', () => {
    const enc = encryptField(secret, 'scan:1:rawInput');
    expect(() => decryptField(enc, 'scan:2:rawInput')).toThrow();
  });

  it('rejects malformed payloads', () => {
    expect(() => decryptField('not-a-ciphertext', 'aad')).toThrow('Unsupported ciphertext format');
    expect(tryDecrypt('v2:a:b:c', 'aad')).toBeUndefined();
    expect(tryDecrypt(null, 'aad')).toBeUndefined();
  });

  it('round-trips JSON values', () => {
    const lines = ['Your OTP is 123456', 'Call 01712345678'];
    expect(decryptJson<string[]>(encryptJson(lines, 'x'), 'x')).toEqual(lines);
  });

  it('hashes IPs deterministically without exposing them', () => {
    expect(hashIp('203.0.113.7')).toBe(hashIp('203.0.113.7'));
    expect(hashIp('203.0.113.7')).not.toContain('203');
    expect(hashIp(undefined)).toBeUndefined();
  });
});
