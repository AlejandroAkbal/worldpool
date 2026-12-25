import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const tempDir = mkdtempSync(join(tmpdir(), 'worldpool-test-'));
process.env.DB_PATH = join(tempDir, 'nested', 'worldpool.db');
process.env.ADMIN_TOKEN = 'test-secret-token';
process.env.VALIDATOR_TIMEOUT_MS = '800';
process.env.SKIP_GEO = 'true';
process.env.SKIP_SITE_PASS = 'true';
process.env.JUDGE_URL = '';

const { upsertProxy, markStaleProxiesDead } = await import('../dist/models/proxy.js');
const { closeDb } = await import('../dist/utils/db.js');
const { createApp } = await import('../dist/index.js');
const { validateProxy } = await import('../dist/services/validator.js');

test.after(() => {
  closeDb();
  rmSync(tempDir, { recursive: true, force: true });
});

test('GET /data/proxies.json serves flat array matching worldpool-adapter contract and excludes dead/hijacked', async () => {
  const now = Math.floor(Date.now() / 1000);
  upsertProxy([
    {
      proxy_id: '203.0.113.10:8080',
      host: '203.0.113.10',
      port: 8080,
      protocol: 'http',
      anonymity: 'elite',
      latency_ms: 120,
      google_pass: true,
      alive: true,
      hijacked: false,
      last_checked: now,
    },
    {
      proxy_id: '203.0.113.11:8080',
      host: '203.0.113.11',
      port: 8080,
      protocol: 'http',
      anonymity: 'elite',
      latency_ms: 90,
      google_pass: true,
      alive: true,
      hijacked: true,
      hijack_type: 'redirect',
      last_checked: now,
    },
    {
      proxy_id: '203.0.113.12:8080',
      host: '203.0.113.12',
      port: 8080,
      protocol: 'http',
      anonymity: 'unknown',
      latency_ms: -1,
      google_pass: false,
      alive: false,
      hijacked: false,
      last_checked: now,
    },
  ]);

  const app = createApp();
  const res = await app.request('/data/proxies.json');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');

  const body = await res.json();
  assert.ok(Array.isArray(body), 'expected flat JSON array');
  assert.equal(body.length, 1);
  assert.equal(body[0].host, '203.0.113.10');
  assert.equal(body[0].port, 8080);
  assert.equal(body[0].protocol, 'http');
  assert.equal(body[0].google_pass, true);
  assert.equal(body[0].hijacked, false);

  const health = await app.request('/');
  assert.equal(health.status, 200);
  const healthJson = await health.json();
  assert.equal(healthJson.status, 'ok');
  assert.equal(healthJson.alive_count, 1);
  assert.equal(healthJson.google_pass_count, 1);
});

test('markStaleProxiesDead retires stale rows while keeping fresh ones alive', async () => {
  const now = Math.floor(Date.now() / 1000);
  upsertProxy([
    {
      proxy_id: '203.0.113.20:3128',
      host: '203.0.113.20',
      port: 3128,
      protocol: 'http',
      anonymity: 'anonymous',
      latency_ms: 200,
      google_pass: true,
      alive: true,
      hijacked: false,
      last_checked: now - 7200,
    },
  ]);

  const retired = markStaleProxiesDead(3600);
  assert.equal(retired, 1);

  const app = createApp();
  const res = await app.request('/data/proxies.json');
  const rows = await res.json();
  assert.ok(!rows.some((r) => r.host === '203.0.113.20'));
  assert.ok(rows.some((r) => r.host === '203.0.113.10'));
});

test('POST /refresh rejects missing/wrong token with 403', async () => {
  const app = createApp();
  const res = await app.request('/refresh', { method: 'POST' });
  assert.equal(res.status, 403);
});

test('validateProxy aborts a hanging proxy socket promptly near VALIDATOR_TIMEOUT_MS', async () => {
  const server = net.createServer((socket) => {
    // Accept TCP connection and intentionally never send a byte.
    socket.on('error', () => {});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const t0 = Date.now();
  try {
    const result = await validateProxy({
      host: '127.0.0.1',
      port,
      protocol: 'http',
      source: 'test-blackhole',
    });
    const elapsed = Date.now() - t0;
    assert.equal(result.alive, false);
    assert.ok(elapsed < 3500, `expected abort well under 3.5s, took ${elapsed}ms`);
  } finally {
    server.close();
  }
});
