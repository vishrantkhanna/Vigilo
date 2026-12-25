// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { authenticator } from 'otplib';

authenticator.options = { window: 1 };

export const newTotpSecret = () => authenticator.generateSecret();
export const totpUri = (email: string, secret: string) => authenticator.keyuri(email, 'VIGILO', secret);
export function verifyTotp(secret: string | null | undefined, code: string | undefined): boolean {
  if (!secret || !code) return false;
  try { return authenticator.check(code.replace(/\s/g, ''), secret); } catch { return false; }
}
export const currentTotp = (secret: string) => authenticator.generate(secret);
