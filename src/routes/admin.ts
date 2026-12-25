// ─── Admin Routes ─────────────────────────────────────────────────────────────
// POST /refresh — manually trigger pipeline run (requires X-Admin-Token)

import { timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { config } from '../config.js';
import { isPipelineRunning, runPipelineExclusive } from '../services/pipeline.js';
import { getStats } from '../models/proxy.js';
import { createLogger } from '../utils/logger.js';

const log = createLogger('route:admin');

const admin = new Hono();

const PIPELINE_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes

function tokensMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

admin.post('/refresh', async (c) => {
  if (!config.adminToken) {
    return c.json({ error: 'Forbidden' }, 403);
  }
  const token = c.req.header('X-Admin-Token') ?? '';
  if (!tokensMatch(token, config.adminToken)) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  if (isPipelineRunning()) {
    return c.json({ error: 'Pipeline already running' }, 409);
  }

  const controller = new AbortController();
  const timeoutTimer = setTimeout(() => {
    controller.abort(new Error('Pipeline timed out'));
  }, PIPELINE_TIMEOUT_MS);
  timeoutTimer.unref?.();

  try {
    const ran = await runPipelineExclusive(controller.signal);
    if (!ran) {
      return c.json({ error: 'Pipeline already running' }, 409);
    }
    if (controller.signal.aborted) {
      return c.json({ ok: false, error: 'Pipeline timed out' }, 504);
    }
    const stats = getStats();
    return c.json({ ok: true, alive_count: stats.alive_count });
  } catch (err) {
    log.error('Pipeline failed via /refresh', { error: String(err) });
    return c.json({ ok: false, error: String(err) }, 500);
  } finally {
    clearTimeout(timeoutTimer);
  }
});

export default admin;
