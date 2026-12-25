// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { Issuer, generators, type Client } from 'openid-client';
import { config } from '../../config.js';

let client: Client | null = null;
export const oidcEnabled = () => Boolean(config.oidc.issuer && config.oidc.clientId);

export async function getOidcClient(): Promise<Client> {
  if (client) return client;
  const issuer = await Issuer.discover(config.oidc.issuer);
  client = new issuer.Client({
    client_id: config.oidc.clientId,
    client_secret: config.oidc.clientSecret || undefined,
    redirect_uris: [`${config.publicUrl.replace(/\/$/, '')}/api/v1/auth/oidc/callback`],
    response_types: ['code'],
    token_endpoint_auth_method: config.oidc.clientSecret ? 'client_secret_basic' : 'none',
  });
  return client;
}
export const oidcRandom = generators;

import { createHash, randomBytes } from 'node:crypto';
let processSecret: string | null = null;
/** Key for the OIDC state cookie: SESSION_SECRET, else derived from the client secret, else random per process. */
export function oidcCookieKey(): string {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  if (config.oidc.clientSecret) return createHash('sha256').update('vigilo-oidc|' + config.oidc.clientSecret).digest('hex');
  return (processSecret ??= randomBytes(32).toString('hex'));
}
