// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { config } from '../config.js';
import { audit } from '../lib/audit.js';
import { HttpError } from '../lib/errors.js';
import { chat } from '../services/ai/chat.js';

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();

  app.post('/ai/chat', {
    config: { rateLimit: { max: 30, timeWindow: '1 minute' } },
    schema: { tags: ['AI'], summary: 'Ask the read-only assistant', body: z.object({
      messages: z.array(z.object({ role: z.enum(['user', 'assistant']), content: z.string().min(1).max(4000) })).min(1).max(40),
    }) },
  }, async (req) => {
    if (!config.ai.enabled) throw new HttpError(404, 'AI assistant is disabled');
    try {
      const r = await chat(root, req, req.body.messages);
      await audit(req, 'ai.chat', { type: 'ai', details: { tools: r.toolCalls.map((t) => t.tool) } });
      return r;
    } catch (e) {
      req.log.error(e);
      throw new HttpError(502, 'The AI backend did not respond. Check that Ollama is running.');
    }
  });
}
