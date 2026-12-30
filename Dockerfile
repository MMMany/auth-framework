# syntax=docker/dockerfile:1

# -----------------------------------------------------------------------------
# Stage 1: Builder (TypeScript compilation for reference-app)
# -----------------------------------------------------------------------------
FROM node:24-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
COPY examples/reference-app ./examples/reference-app

RUN npx tsc -p examples/reference-app/tsconfig.json

# -----------------------------------------------------------------------------
# Stage 2: Production Runner
# -----------------------------------------------------------------------------
FROM node:24-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=builder /app/dist-reference-app ./dist-reference-app

USER node

EXPOSE 3000

CMD ["node", "dist-reference-app/examples/reference-app/src/server.js"]
