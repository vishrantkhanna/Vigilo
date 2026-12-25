// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useEffect, useRef, useState } from 'react';
import { Navigate } from 'react-router-dom';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg } from '../lib/format.js';
import type { ChatMessage, ChatReply } from '../lib/types.js';
import { PageHeader } from '../components/ui.js';

interface Turn extends ChatMessage {
  tools?: ChatReply['toolCalls'];
}

export function AssistantPage() {
  const s = useSession();
  const [turns, setTurns] = useState<Turn[]>([]);
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => end.current?.scrollIntoView({ block: 'end' }), [turns, busy]);

  if (!s.config.aiEnabled) return <Navigate to="/" replace />;

  const send = async () => {
    const content = text.trim();
    if (!content || busy) return;
    const next: Turn[] = [...turns, { role: 'user', content }];
    setTurns(next);
    setText('');
    setBusy(true);
    setErr('');
    try {
      const r = await api<ChatReply>('/ai/chat', { method: 'POST', body: { messages: next.map(({ role, content: c }) => ({ role, content: c })) } });
      setTurns([...next, { role: 'assistant', content: r.reply, tools: r.toolCalls }]);
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col" style={{ height: 'calc(100vh - 6.5rem)' }}>
      <PageHeader title="Assistant" sub="Ask questions about your exposure. Answers use your data within your access." />
      <div className="card flex-1 overflow-auto p-3 flex flex-col gap-3" aria-live="polite">
        {turns.length === 0 ? (
          <div className="text-sm text-muted">
            Try asking: Which internet facing assets have known exploited vulnerabilities? What are the three fixes that remove the most risk?
          </div>
        ) : null}
        {turns.map((t, i) => (
          <div key={i} className={`max-w-3xl ${t.role === 'user' ? 'self-end' : 'self-start'}`}>
            <div className="text-xs text-muted mb-0.5">{t.role === 'user' ? 'You' : 'Assistant'}</div>
            <div className="p-2 text-sm whitespace-pre-wrap border" style={{ background: t.role === 'user' ? 'var(--accent-tint)' : 'var(--surface)', borderColor: t.role === 'user' ? 'var(--accent)' : 'var(--border)' }}>{t.content}</div>
            {t.tools?.length ? (
              <details className="mt-1 text-xs text-muted">
                <summary className="cursor-pointer">{t.tools.length} data lookup{t.tools.length === 1 ? '' : 's'} used</summary>
                <ul className="m-0 pl-4">{t.tools.map((c, j) => <li key={j}><code>{c.tool}</code>: {c.resultSummary}</li>)}</ul>
              </details>
            ) : null}
          </div>
        ))}
        {busy ? <div className="text-sm text-muted" role="status">Thinking...</div> : null}
        <div ref={end} />
      </div>
      {err ? <div role="alert" className="text-sm mt-2" style={{ color: 'var(--sev-critical)' }}>{err}</div> : null}
      <form className="flex gap-2 mt-2" onSubmit={(e) => { e.preventDefault(); void send(); }}>
        <input className="flex-1" aria-label="Message" placeholder="Ask a question" value={text} onChange={(e) => setText(e.target.value)} />
        <button className="btn btn-primary" type="submit" disabled={busy || !text.trim()}>Send</button>
      </form>
    </div>
  );
}
