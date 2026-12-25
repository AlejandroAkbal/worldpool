FROM node:22-slim AS builder

WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json tsconfig.json ./
RUN npm ci

COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-slim AS runner

WORKDIR /app

ENV NODE_ENV=production \
    NODE_OPTIONS=--max-old-space-size=768 \
    PORT=3000 \
    DB_PATH=/app/data/worldpool.db \
    AUTO_REFRESH=true \
    REFRESH_INTERVAL_MS=1200000 \
    STALE_PROXY_SEC=3600 \
    SKIP_FILE_EXPORTS=true \
    SKIP_SITE_PASS=true \
    SKIP_GEO=true \
    INCLUDE_SCANNER_FILE=false \
    SCANNER_ENABLED=false \
    TENDRIL_ENABLED=false \
    MAX_PER_SOURCE=500 \
    MAX_VALIDATE_PER_RUN=4000 \
    SCRAPER_CONCURRENCY=2 \
    VALIDATOR_CONCURRENCY=150 \
    VALIDATOR_TIMEOUT_MS=2500 \
    BLACKLIST_WINDOW_SEC=10800

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY migrations ./migrations

RUN mkdir -p /app/data && chown -R node:node /app/data

USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/index.js"]
