// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { hmacSha256Hex, signBody, signPayload, verifyPayload, verifySignature } from './hmac.js';
import { assertPublicUrl, isPrivateIp, SsrfError } from './ssrf.js';
import { currentTotp, newTotpSecret, totpUri, verifyTotp } from './totp.js';
import { authenticator } from 'otplib';

describe('HMAC verification', () => {
  const secret = 's3cret'; const body = Buffer.from('{"issue":{"key":"A-1"}}');
  it('accepts a valid signature', () => { expect(verifySignature(secret, body, signBody(secret, body))).toBe(true); });
  it('rejects a tampered body', () => { expect(verifySignature(secret, Buffer.from('{"x":1}'), signBody(secret, body))).toBe(false); });
  it('rejects a wrong secret, missing or malformed header', () => {
    expect(verifySignature('other', body, signBody(secret, body))).toBe(false);
    expect(verifySignature(secret, body, undefined)).toBe(false);
    expect(verifySignature(secret, body, 'sha256=zz')).toBe(false);
    expect(verifySignature(secret, body, hmacSha256Hex(secret, body))).toBe(false);
    expect(verifySignature('', body, signBody('', body))).toBe(false);
  });
  it('signs and verifies cookie payloads', () => {
    const t = signPayload(secret, { state: 'abc' });
    expect(verifyPayload(secret, t)).toEqual({ state: 'abc' });
    expect(verifyPayload('other', t)).toBeNull();
    expect(verifyPayload(secret, t.slice(0, -2) + 'aa')).toBeNull();
  });
});

describe('SSRF guard', () => {
  it('flags private and reserved addresses', () => {
    for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '0.0.0.0', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1']) expect(isPrivateIp(ip), ip).toBe(true);
    for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '2606:4700:4700::1111']) expect(isPrivateIp(ip), ip).toBe(false);
  });
  it('blocks local targets and bad schemes', async () => {
    delete process.env.ALLOW_PRIVATE_TARGETS;
    for (const u of ['http://localhost/x', 'http://127.0.0.1:8080/', 'http://169.254.169.254/latest/meta-data', 'http://[::1]/', 'http://10.0.0.5/', 'file:///etc/passwd', 'ftp://example.com', 'not a url'])
      await expect(assertPublicUrl(u), u).rejects.toBeInstanceOf(SsrfError);
  });
  it('allows public IP literals and honours ALLOW_PRIVATE_TARGETS', async () => {
    await expect(assertPublicUrl('https://8.8.8.8/hook')).resolves.toBeInstanceOf(URL);
    process.env.ALLOW_PRIVATE_TARGETS = 'true';
    await expect(assertPublicUrl('http://127.0.0.1:9/')).resolves.toBeInstanceOf(URL);
    delete process.env.ALLOW_PRIVATE_TARGETS;
  });
});

describe('TOTP flow', () => {
  it('accepts the current code and the adjacent step, rejects others', () => {
    const secret = newTotpSecret();
    expect(verifyTotp(secret, currentTotp(secret))).toBe(true);
    const gen = (offsetMs: number) => { const o = authenticator.allOptions(); const code = authenticator.clone({ epoch: Date.now() + offsetMs }).generate(secret); void o; return code; };
    expect(verifyTotp(secret, gen(-30_000))).toBe(true);
    expect(verifyTotp(secret, gen(30_000))).toBe(true);
    expect(verifyTotp(secret, gen(-120_000))).toBe(false);
    expect(verifyTotp(secret, undefined)).toBe(false);
    expect(verifyTotp(null, '123456')).toBe(false);
    expect(verifyTotp(secret, 'abcdef')).toBe(false);
  });
  it('builds an otpauth URL', () => {
    const u = totpUri('a@x.example', 'ABCDEFGH');
    expect(u.startsWith('otpauth://totp/')).toBe(true);
    expect(u).toContain('secret=ABCDEFGH');
    expect(u).toContain('issuer=VIGILO');
  });
});
