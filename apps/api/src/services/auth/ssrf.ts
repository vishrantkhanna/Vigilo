// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import dns from 'node:dns/promises';
import net from 'node:net';

export class SsrfError extends Error {}

/** True when the IP is loopback, private, link-local, metadata, multicast or otherwise non-public. */
export function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number) as [number, number];
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::' || l === '::1') return true;
    const mapped = l.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]!);
    return l.startsWith('fc') || l.startsWith('fd') || /^fe[89ab]/.test(l) || l.startsWith('ff');
  }
  return true;
}

export function privateTargetsAllowed(): boolean {
  return ['1', 'true', 'yes'].includes((process.env.ALLOW_PRIVATE_TARGETS ?? '').toLowerCase());
}

/** Throws SsrfError unless the URL is http(s) and every resolved address is public. */
export async function assertPublicUrl(raw: string): Promise<URL> {
  let u: URL;
  try { u = new URL(raw); } catch { throw new SsrfError('Invalid URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new SsrfError('Only http and https URLs are allowed');
  if (privateTargetsAllowed()) return u;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (host.toLowerCase() === 'localhost' || host.toLowerCase().endsWith('.localhost')) throw new SsrfError('Target host is not allowed');
  const addrs = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true })).map((a) => a.address);
  if (addrs.length === 0) throw new SsrfError('Host did not resolve');
  for (const a of addrs) if (isPrivateIp(a)) throw new SsrfError('Target resolves to a private or reserved address');
  return u;
}
