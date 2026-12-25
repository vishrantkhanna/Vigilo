# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/cli/package.json packages/cli/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
RUN npm ci --no-audit --no-fund
COPY packages packages
COPY apps apps
RUN npm run build && npm prune --omit=dev --no-audit --no-fund \
 && mkdir -p apps/api/node_modules packages/shared/node_modules packages/cli/node_modules

FROM node:22-bookworm-slim
ENV NODE_ENV=production PORT=8080 WEB_DIST=/app/apps/web/dist
WORKDIR /app
COPY --from=build --chown=node:node /app/node_modules node_modules
COPY --from=build --chown=node:node /app/package.json ./
COPY --from=build --chown=node:node /app/packages/shared/package.json packages/shared/
# npm keeps some dependencies inside each workspace when versions differ, so copy those too.
COPY --from=build --chown=node:node /app/packages/shared/node_modules packages/shared/node_modules
COPY --from=build --chown=node:node /app/packages/shared/dist packages/shared/dist
COPY --from=build --chown=node:node /app/packages/cli/package.json packages/cli/
COPY --from=build --chown=node:node /app/packages/cli/node_modules packages/cli/node_modules
COPY --from=build --chown=node:node /app/packages/cli/dist packages/cli/dist
COPY --from=build --chown=node:node /app/apps/api/package.json apps/api/
COPY --from=build --chown=node:node /app/apps/api/node_modules apps/api/node_modules
COPY --from=build --chown=node:node /app/apps/api/dist apps/api/dist
COPY --from=build --chown=node:node /app/apps/api/drizzle apps/api/drizzle
COPY --from=build --chown=node:node /app/apps/web/dist apps/web/dist
COPY --chown=node:node samples samples
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD node -e "fetch('http://127.0.0.1:8080/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "apps/api/dist/index.js"]
