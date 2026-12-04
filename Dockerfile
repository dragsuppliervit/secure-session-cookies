# Multi-stage Dockerfile for HASSP (Fastify API + built React SPA + SQL migrations)
FROM node:24-bookworm-slim AS base

RUN corepack enable && corepack prepare pnpm@12.25.1 --activate
WORKDIR /app

FROM base AS deps
COPY package.json pnpm-workspace.yaml ./
COPY packages/hassp-protocol/package.json packages/hassp-protocol/
COPY packages/hassp-client/package.json packages/hassp-client/
COPY apps/server/package.json apps/server/
COPY apps/client/package.json apps/client/
COPY pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

FROM deps AS build
COPY tsconfig.base.json ./
COPY packages/ packages/
COPY apps/ apps/
RUN pnpm build

FROM node:24-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production

# Enable corepack as root, prepare pnpm, then switch to node user
RUN corepack enable && corepack prepare pnpm@12.25.1 --activate && chown node:node /app
USER node

COPY --chown=node:node package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY --chown=node:node packages/hassp-protocol/package.json packages/hassp-protocol/
COPY --chown=node:node packages/hassp-client/package.json packages/hassp-client/
COPY --chown=node:node apps/server/package.json apps/server/
COPY --chown=node:node apps/client/package.json apps/client/
RUN pnpm install --prod --frozen-lockfile

COPY --chown=node:node --from=build /app/packages/hassp-protocol/dist packages/hassp-protocol/dist
COPY --chown=node:node --from=build /app/apps/server/dist apps/server/dist
COPY --chown=node:node --from=build /app/apps/server/migrations apps/server/migrations
COPY --chown=node:node --from=build /app/apps/client/dist apps/client/dist

EXPOSE 3000
CMD ["node", "apps/server/dist/server.js"]
