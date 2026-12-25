// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useConfig } from '../lib/session.js';
import { errMsg } from '../lib/format.js';
import { IconLogo } from '../components/icons.js';
import { Field } from '../components/ui.js';

interface LoginResponse {
  user?: unknown;
  mfaRequired?: boolean;
}

export function LoginPage() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const config = useConfig();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [mfa, setMfa] = useState(false);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr('');
    try {
      const r = await api<LoginResponse>('/auth/login', { method: 'POST', body: { email, password, totp: mfa ? totp : undefined }, noRedirect: true });
      if (r.mfaRequired) {
        setMfa(true);
      } else {
        qc.clear();
        nav('/');
      }
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-full flex items-center justify-center p-4">
      <div className="card w-full max-w-sm">
        <div className="flex items-center gap-2 px-4 py-4 border-b border-line">
          <IconLogo size={28} />
          <span className="text-xl font-semibold tracking-tight">Vigilo</span>
        </div>
        <form className="card-body flex flex-col gap-3 p-4" onSubmit={(e) => void submit(e)}>
          <h1>Sign In</h1>
          {!mfa ? (
            <>
              <Field label="Email">
                <input type="email" required autoFocus autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} name="email" />
              </Field>
              <Field label="Password">
                <input type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} name="password" />
              </Field>
            </>
          ) : (
            <Field label="Authentication Code" hint="Enter the 6 digit code from your authenticator app.">
              <input inputMode="numeric" required autoFocus autoComplete="one-time-code" value={totp} onChange={(e) => setTotp(e.target.value.replace(/\D/g, '').slice(0, 6))} name="totp" />
            </Field>
          )}
          {err ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{err}</div> : null}
          <button className="btn btn-primary" type="submit" disabled={busy}>{mfa ? 'Verify And Sign In' : 'Sign In'}</button>
          {config.data?.oidcEnabled ? (
            <a className="btn" href="/api/v1/auth/oidc/login">Sign In With SSO</a>
          ) : null}
        </form>
        <div className="px-4 py-2 border-t border-line text-xs text-muted">Vigilo is open source under AGPL-3.0</div>
      </div>
    </div>
  );
}
