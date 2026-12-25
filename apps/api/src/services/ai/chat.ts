// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { config } from '../../config.js';
import { SYSTEM_PROMPT, TOOLS, runTool } from './tools.js';

export interface ChatMessage { role: 'user' | 'assistant'; content: string }
export interface ToolCallRecord { tool: string; args: Record<string, unknown>; resultSummary: string }
interface OllamaMessage { role: string; content: string; tool_calls?: { function: { name: string; arguments: Record<string, unknown> | string } }[]; tool_name?: string }

const MAX_ROUNDS = 5;

async function ollama(messages: OllamaMessage[], withTools: boolean): Promise<OllamaMessage> {
  const res = await fetch(`${config.ai.ollamaUrl.replace(/\/$/, '')}/api/chat`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(120_000),
    body: JSON.stringify({ model: config.ai.model, messages, stream: false, ...(withTools ? { tools: TOOLS } : {}) }),
  });
  if (!res.ok) throw new Error(`Ollama returned HTTP ${res.status}`);
  const j = (await res.json()) as { message?: OllamaMessage };
  if (!j.message) throw new Error('Ollama returned no message');
  return j.message;
}

const asArgs = (a: unknown): Record<string, unknown> => {
  if (typeof a === 'string') { try { return JSON.parse(a) as Record<string, unknown>; } catch { return {}; } }
  return a && typeof a === 'object' ? (a as Record<string, unknown>) : {};
};

export async function chat(app: FastifyInstance, req: FastifyRequest, input: ChatMessage[]): Promise<{ reply: string; toolCalls: ToolCallRecord[] }> {
  const msgs: OllamaMessage[] = [{ role: 'system', content: SYSTEM_PROMPT }, ...input.map((m) => ({ role: m.role, content: m.content }))];
  const calls: ToolCallRecord[] = [];
  for (let round = 0; round < MAX_ROUNDS; round++) {
    const m = await ollama(msgs, true);
    if (!m.tool_calls?.length) return { reply: m.content || 'No answer was produced.', toolCalls: calls };
    msgs.push({ role: 'assistant', content: m.content ?? '', tool_calls: m.tool_calls });
    for (const tc of m.tool_calls.slice(0, 4)) {
      const args = asArgs(tc.function.arguments);
      const r = await runTool(app, req, tc.function.name, args);
      calls.push({ tool: tc.function.name, args, resultSummary: r.summary });
      msgs.push({ role: 'tool', content: r.content, tool_name: tc.function.name });
    }
  }
  // Tool budget used: force a final answer from what was gathered.
  msgs.push({ role: 'user', content: 'Answer now using only the tool results above. Say what data is missing.' });
  const last = await ollama(msgs, false);
  return { reply: last.content || 'No answer was produced.', toolCalls: calls };
}
