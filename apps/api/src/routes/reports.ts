// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { audit } from '../lib/audit.js';
import { assertTenant } from '../lib/tenancy.js';
import { loadReportData } from '../services/reports/data.js';
import { executivePdf, technicalPdf } from '../services/reports/pdf.js';

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  const q = z.object({ tenantId: z.string().uuid().optional() });

  for (const kind of ['executive', 'technical'] as const) {
    app.get(`/reports/${kind}.pdf`, { schema: { tags: ['Reports'], summary: `${kind === 'executive' ? 'Executive' : 'Technical'} PDF report`, querystring: q } }, async (req, reply) => {
      let scope = req.tenantIds();
      if (req.query.tenantId) { assertTenant(req, req.query.tenantId); scope = [req.query.tenantId]; }
      const data = await loadReportData(scope, { technical: kind === 'technical' });
      const buf = kind === 'executive' ? await executivePdf(data) : await technicalPdf(data);
      await audit(req, 'report.generate', { type: 'report', id: kind, tenantId: scope?.length === 1 ? scope[0] : null });
      return reply.header('content-type', 'application/pdf').header('content-disposition', `attachment; filename="vigilo-${kind}-report.pdf"`).send(buf);
    });
  }
}
