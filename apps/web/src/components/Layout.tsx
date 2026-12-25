// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { api, setApiTenant } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { useTheme } from '../lib/theme.js';
import { errMsg } from '../lib/format.js';
import {
  IconAssets, IconBolt, IconChat, IconChevronDown, IconFindings, IconFix, IconGroups, IconLogo, IconMenu, IconMoon, IconOverview,
  IconProject, IconReport, IconSearch, IconSettings, IconShield, IconSun, IconUpload,
} from './icons.js';
import { SearchPalette } from './SearchPalette.js';
import { CopyButton, Dialog, Field } from './ui.js';

interface NavItem {
  to: string;
  label: string;
  icon: (p: { size?: number }) => ReactNode;
  end?: boolean;
}

const NAV: NavItem[] = [
  { to: '/', label: 'Overview', icon: IconOverview, end: true },
  { to: '/findings', label: 'Findings', icon: IconFindings },
  { to: '/assets', label: 'Assets', icon: IconAssets },
  { to: '/asset-groups', label: 'Asset Groups', icon: IconGroups },
  { to: '/fix-groups', label: 'Fix Groups', icon: IconFix },
  { to: '/projects', label: 'Projects', icon: IconProject },
  { to: '/risk-acceptances', label: 'Risk Acceptances', icon: IconShield },
  { to: '/imports', label: 'Imports', icon: IconUpload },
  { to: '/emerging', label: 'Emerging Threats', icon: IconBolt },
  { to: '/reports', label: 'Reports', icon: IconReport },
  { to: '/settings', label: 'Settings', icon: IconSettings },
];

function readCollapsed(): boolean {
  try {
    return localStorage.getItem('vigilo.sidebar') === 'collapsed';
  } catch {
    return false;
  }
}

export function Layout() {
  const s = useSession();
  const { theme, toggle } = useTheme();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const [searchOpen, setSearchOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [mfaOpen, setMfaOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    try {
      localStorage.setItem('vigilo.sidebar', collapsed ? 'collapsed' : 'open');
    } catch {
      /* storage unavailable */
    }
  }, [collapsed]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
      e.preventDefault();
      setSearchOpen(true);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;
    const h = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    document.addEventListener('mousedown', h);
    return () => document.removeEventListener('mousedown', h);
  }, [menuOpen]);

  const logout = async () => {
    try {
      await api('/auth/logout', { method: 'POST', noRedirect: true });
    } finally {
      qc.clear();
      nav('/login');
      window.location.assign('/login');
    }
  };

  const changeTenant = (id: string) => {
    const next = id || null;
    setApiTenant(next);
    s.setTenantId(next);
    void qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'me' && q.queryKey[0] !== 'auth-config' });
  };

  const items = NAV;
  const showAssistant = s.config.aiEnabled;

  return (
    <div className="flex h-full">
      <aside
        className="shrink-0 flex flex-col bg-surface border-r border-line transition-[width]"
        style={{ width: collapsed ? 52 : 220 }}
        aria-label="Primary"
      >
        <div className="flex items-center gap-2 px-3 h-12 border-b border-line">
          <IconLogo size={24} />
          {collapsed ? null : <span className="font-semibold text-lg tracking-wider">VIGILO</span>}
        </div>
        <nav className="flex-1 overflow-y-auto py-2">
          <ul className="list-none m-0 p-0">
            {[...items, ...(showAssistant ? [{ to: '/assistant', label: 'Assistant', icon: IconChat } as NavItem] : [])].map((n) => (
              <li key={n.to}>
                <NavLink
                  to={n.to}
                  end={n.end}
                  title={collapsed ? n.label : undefined}
                  className={({ isActive }) => `flex items-center gap-2.5 px-3.5 py-2 text-sm font-medium border-l-2 ${isActive ? 'bg-accent-tint border-accent' : 'border-transparent'}`}
                  style={({ isActive }) => ({ color: isActive ? 'var(--accent)' : 'var(--fg)', textDecoration: 'none' })}
                >
                  <n.icon size={16} />
                  {collapsed ? <span className="sr-only">{n.label}</span> : n.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        {collapsed ? null : (
          <div className="p-3 border-t border-line text-xs text-muted">
            VIGILO is open source under AGPL-3.0
            <div className="text-faint">Version {s.config.version || 'Unknown'}</div>
          </div>
        )}
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="flex items-center gap-3 h-12 px-3 bg-surface border-b border-line shrink-0">
          <button className="btn btn-icon" onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'} aria-expanded={!collapsed}>
            <IconMenu />
          </button>
          <button className="flex items-center gap-2 flex-1 max-w-xl px-2 text-left text-sm text-faint bg-bg border border-line-strong cursor-text" style={{ minHeight: 30 }} onClick={() => setSearchOpen(true)} aria-label="Open Global Search">
            <IconSearch size={14} />
            <span className="flex-1">Search Assets, Findings, CVEs</span>
            <span className="kbd">/</span>
          </button>
          <div className="flex-1" />
          {s.isMsp && s.tenants.length > 0 ? (
            <label className="flex items-center gap-2 text-sm">
              <span className="label">Tenant</span>
              <select value={s.tenantId ?? ''} onChange={(e) => changeTenant(e.target.value)} aria-label="Tenant Switcher">
                <option value="">All Tenants</option>
                {s.tenants.map((t) => (
                  <option key={t.id} value={t.id}>{t.name}</option>
                ))}
              </select>
            </label>
          ) : null}
          <button className="btn btn-icon" onClick={toggle} aria-label={theme === 'dark' ? 'Switch To Light Theme' : 'Switch To Dark Theme'}>
            {theme === 'dark' ? <IconSun /> : <IconMoon />}
          </button>
          <div className="relative" ref={menuRef}>
            <button className="btn" onClick={() => setMenuOpen(!menuOpen)} aria-haspopup="menu" aria-expanded={menuOpen}>
              {s.user.name} <IconChevronDown size={12} />
            </button>
            {menuOpen ? (
              <div className="absolute right-0 mt-1 card w-56 z-40" role="menu">
                <div className="px-3 py-2 border-b border-line text-xs">
                  <div className="font-semibold text-sm">{s.user.email}</div>
                  <div className="text-muted">{s.user.role.replace('_', ' ')}</div>
                </div>
                <button role="menuitem" className="w-full text-left px-3 py-2 text-sm bg-transparent border-0 cursor-pointer hover:bg-subtle" onClick={() => { setMenuOpen(false); setMfaOpen(true); }}>
                  Multi-Factor Authentication
                </button>
                <button role="menuitem" className="w-full text-left px-3 py-2 text-sm bg-transparent border-0 cursor-pointer hover:bg-subtle" onClick={() => void logout()}>
                  Sign Out
                </button>
              </div>
            ) : null}
          </div>
        </header>
        <main className="flex-1 overflow-auto p-4" id="main">
          <Outlet />
        </main>
      </div>
      {searchOpen ? <SearchPalette onClose={() => setSearchOpen(false)} /> : null}
      {mfaOpen ? <MfaDialog onClose={() => setMfaOpen(false)} /> : null}
    </div>
  );
}

function MfaDialog({ onClose }: { onClose: () => void }) {
  const s = useSession();
  const [setup, setSetup] = useState<{ secret: string; otpauthUrl: string } | null>(null);
  const [code, setCode] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const enabled = s.user.totpEnabled;

  const begin = async () => {
    setErr('');
    try {
      setSetup(await api('/auth/mfa/setup', { method: 'POST' }));
    } catch (e) {
      setErr(errMsg(e));
    }
  };
  const submit = async () => {
    setBusy(true);
    setErr('');
    try {
      await api(enabled ? '/auth/mfa/disable' : '/auth/mfa/enable', { method: 'POST', body: { code } });
      s.refresh();
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      title="Multi-Factor Authentication"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          {enabled || setup ? (
            <button className={`btn ${enabled ? 'btn-danger' : 'btn-primary'}`} disabled={busy || code.length < 6} onClick={() => void submit()}>
              {enabled ? 'Disable MFA' : 'Enable MFA'}
            </button>
          ) : (
            <button className="btn btn-primary" onClick={() => void begin()}>Start Setup</button>
          )}
        </>
      }
    >
      {enabled ? (
        <p className="text-sm">Multi-factor authentication is on for your account. Enter a current code from your authenticator app to turn it off.</p>
      ) : setup ? (
        <>
          <p className="text-sm">Add this account to an authenticator app by entering the secret or opening the link, then confirm with a code.</p>
          <div className="flex items-center gap-2 text-sm"><span className="label">Secret</span><code className="break-all">{setup.secret}</code><CopyButton text={setup.secret} /></div>
          <div className="flex items-center gap-2 text-sm"><span className="label">Link</span><a href={setup.otpauthUrl} className="break-all">Open In Authenticator</a><CopyButton text={setup.otpauthUrl} label="Copy Link" /></div>
        </>
      ) : (
        <p className="text-sm">Protect your account with a time-based one-time code from an authenticator app.</p>
      )}
      {enabled || setup ? (
        <Field label="Authentication Code">
          <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} placeholder="123456" />
        </Field>
      ) : null}
      {err ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{err}</div> : null}
    </Dialog>
  );
}
