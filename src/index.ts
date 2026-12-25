// ─── Worldpool Entry Point ────────────────────────────────────────────────────
// Starts the Hono server, mounts all routes, and optionally runs a non-overlapping
// background refresh loop when AUTO_REFRESH=true.

import { fileURLToPath } from 'url';
import { resolve } from 'path';
import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import { config } from './config.js';
import { rateLimit } from './middleware/rate-limit.js';
import proxyRoutes from './routes/proxy.js';
import statsRoutes from './routes/stats.js';
import adminRoutes from './routes/admin.js';
import optoutRoutes from './services/optout.js';
import { getStats } from './models/proxy.js';
import { isPipelineRunning, runPipelineExclusive } from './services/pipeline.js';
import { closeDb } from './utils/db.js';
import { createLogger } from './utils/logger.js';

const log = createLogger('server');

export function createApp(): Hono {
  const app = new Hono();

  // Rate limiting — 60 requests/min per IP
  app.use('*', rateLimit());

  // Health check
  app.get('/', (c) => {
    const stats = getStats();
    return c.json({
      name: 'worldpool',
      status: 'ok',
      alive_count: stats.alive_count,
      google_pass_count: stats.google_pass_count,
      last_updated: stats.last_updated,
      pipeline_running: isPipelineRunning(),
    });
  });

  // Mount routes
  app.route('/', proxyRoutes);
  app.route('/', statsRoutes);
  app.route('/', adminRoutes);
  app.route('/', optoutRoutes);

  return app;
}

const app = createApp();

function startAutoRefresh(signal: AbortSignal): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const tick = async () => {
    if (stopped || signal.aborted) return;
    try {
      await runPipelineExclusive(signal);
    } catch (err) {
      log.error('Scheduled pipeline run failed', { error: String(err) });
    }
    if (!stopped && !signal.aborted) {
      timer = setTimeout(tick, config.scheduler.intervalMs);
      timer.unref();
    }
  };

  log.info('Auto-refresh scheduler enabled', { interval_ms: config.scheduler.intervalMs });
  // Trigger first run asynchronously after server binds so healthchecks respond immediately.
  timer = setTimeout(tick, 1_000);
  timer.unref();

  return () => {
    stopped = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  };
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  const shutdownController = new AbortController();
  const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
    log.info('Worldpool server running', { port: info.port });
  });

  const stopScheduler = config.scheduler.enabled
    ? startAutoRefresh(shutdownController.signal)
    : () => {};

  const shutdown = (signal: string) => {
    log.info(`Received ${signal}, shutting down`);
    shutdownController.abort(new Error(signal));
    stopScheduler();
    server.close(() => {
      closeDb();
      process.exit(0);
    });
    setTimeout(() => {
      closeDb();
      process.exit(0);
    }, 5_000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

export default app;
