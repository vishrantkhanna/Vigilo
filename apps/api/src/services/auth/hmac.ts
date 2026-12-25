// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { createHmac, timingSafeEqual } from 'node:crypto';

export function hmacSha256Hex(secret: string, body: string | Buffer): string {
  return createHmac('sha256', secret).update(body).digest('hex');
}

/** Header value "sha256=<hex>" as sent in X-Vigilo-Signature. */
export function signBody(secret: string, body: string | Buffer): string {
  return 'sha256=' + hmacSha256Hex(secret, body);
}

/** Constant-time verification of "sha256=<hex>" over the raw body. */
export function verifySignature(secret: string, body: string | Buffer, header: string | undefined): boolean {
  if (!header || !secret) return false;
  const m = /^sha256=([0-9a-fA-F]{64})$/.exec(header.trim());
  if (!m) return false;
  const expected = Buffer.from(hmacSha256Hex(secret, body), 'hex');
  const given = Buffer.from(m[1]!, 'hex');
  return given.length === expected.length && timingSafeEqual(given, expected);
}

/** Signed short-lived payload: base64url(json).hexhmac. Used for the OIDC state cookie. */
export function signPayload(secret: string, data: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(data)).toString('base64url');
  return `${body}.${hmacSha256Hex(secret, body)}`;
}

export function verifyPayload<T = Record<string, unknown>>(secret: string, token: string | undefined): T | null {
  if (!token) return null;
  const i = token.lastIndexOf('.');
  if (i < 1) return null;
  const body = token.slice(0, i); const sig = token.slice(i + 1);
  const expected = hmacSha256Hex(secret, body);
  if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try { return JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as T; } catch { return null; }
}
