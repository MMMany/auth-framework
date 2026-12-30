# syntax=docker/dockerfile:1

# -----------------------------------------------------------------------------
# Stage 1: Builder (Dual ESM/CJS library + reference-app TypeScript build)
# -----------------------------------------------------------------------------
FROM node:24-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
COPY examples/reference-app ./examples/reference-app

RUN npm run build && npm run build:reference-app

# -----------------------------------------------------------------------------
# Stage 2: Production Runner (reference-app runtime)
# -----------------------------------------------------------------------------
FROM node:24-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production

COPY package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/dist-reference-app ./dist-reference-app

# Prune test and compiler-only tooling not needed by reference-app at runtime
RUN rm -rf \
  node_modules/@types \
  node_modules/mongodb-memory-server* \
  node_modules/vitest \
  node_modules/@vitest \
  node_modules/supertest \
  node_modules/typescript \
  node_modules/tsx \
  node_modules/esbuild \
  node_modules/@esbuild

USER node

EXPOSE 3000

CMD ["node", "dist-reference-app/examples/reference-app/src/server.js"]
