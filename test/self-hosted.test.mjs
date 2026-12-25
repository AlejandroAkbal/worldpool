import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const tempDir = mkdtempSync(join(tmpdir(), 'worldpool-test-'));
process.env.DB_PATH = join(tempDir, 'nested', 'worldpool.db');
process.env.ADMIN_TOKEN = '';
process.env.VALIDATOR_TIMEOUT_MS = '600';
process.env.SKIP_GEO = 'true';
process.env.SKIP_SITE_PASS = 'true';
process.env.JUDGE_URL = '';

const { upsertProxy, markStaleProxiesDead } = await import('../dist/models/proxy.js');
const { closeDb } = await import('../dist/utils/db.js');
const { createApp } = await import('../dist/index.js');
const { validateProxy, validateAll } = await import('../dist/services/validator.js');
const { isValidRawProxy } = await import('../dist/scrapers/index.js');

test.after(() => {
  closeDb();
  rmSync(tempDir, { recursive: true, force: true });
});

test('GET /data/proxies.json serves flat array matching exported JSON schema and excludes dead/hijacked', async () => {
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

test('upsertProxy updates protocol on conflict when same host:port succeeds on a new protocol', async () => {
  const now = Math.floor(Date.now() / 1000);
  upsertProxy([
    {
      proxy_id: '203.0.113.55:1080',
      host: '203.0.113.55',
      port: 1080,
      protocol: 'http',
      anonymity: 'unknown',
      latency_ms: -1,
      google_pass: false,
      alive: false,
      hijacked: false,
      last_checked: now - 10,
    },
  ]);
  upsertProxy([
    {
      proxy_id: '203.0.113.55:1080',
      host: '203.0.113.55',
      port: 1080,
      protocol: 'socks5',
      anonymity: 'elite',
      latency_ms: 85,
      google_pass: true,
      alive: true,
      hijacked: false,
      last_checked: now,
    },
  ]);

  const app = createApp();
  const res = await app.request('/data/proxies.json');
  const rows = await res.json();
  const match = rows.find((r) => r.host === '203.0.113.55');
  assert.ok(match, 'expected updated proxy in feed');
  assert.equal(match.protocol, 'socks5');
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

test('POST /refresh fails closed (403) when ADMIN_TOKEN is unset, even with legacy dev token', async () => {
  const app = createApp();
  const noHeader = await app.request('/refresh', { method: 'POST' });
  assert.equal(noHeader.status, 403);

  const devToken = await app.request('/refresh', {
    method: 'POST',
    headers: { 'X-Admin-Token': 'dev-admin-token' },
  });
  assert.equal(devToken.status, 403);
});

test('isValidRawProxy drops out-of-range ports and malformed hosts', () => {
  assert.equal(isValidRawProxy({ host: '1.2.3.4', port: 8080, protocol: 'http' }), true);
  assert.equal(isValidRawProxy({ host: '1.2.3.4', port: 99999, protocol: 'http' }), false);
  assert.equal(isValidRawProxy({ host: '1.2.3.4', port: 0, protocol: 'http' }), false);
  assert.equal(isValidRawProxy({ host: '', port: 8080, protocol: 'http' }), false);
});

test('validateProxy aborts a hanging proxy socket promptly near VALIDATOR_TIMEOUT_MS', async () => {
  const server = net.createServer((socket) => {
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
    assert.ok(elapsed < 3000, `expected abort well under 3s, took ${elapsed}ms`);
  } finally {
    server.close();
  }
});

test('validateAll stops and drains queue when onResult throws, and clears deadline timer on completion', async () => {
  const server = net.createServer((socket) => socket.destroy());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const proxies = Array.from({ length: 60 }, (_, i) => ({
      host: '127.0.0.1',
      port,
      protocol: 'http',
      source: `s-${i}`,
    }));

    let calls = 0;
    await assert.rejects(
      () =>
        validateAll(proxies, () => {
          calls++;
          if (calls === 3) {
            throw new Error('simulated sqlite write failure');
          }
        }),
      /simulated sqlite write failure/,
    );

    const callsAtRejection = calls;
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(calls, callsAtRejection, 'no further callbacks should run after rejection');

    // Verify deadline timer is cleared on fast normal completion (no late warning or hang)
    const fast = await validateAll([proxies[0]], undefined, { globalTimeoutMs: 100 });
    assert.equal(fast.length, 1);
    await new Promise((r) => setTimeout(r, 180));
  } finally {
    server.close();
  }
});

test('validateAll closes SYN-SENT sockets on unresponsive addresses after timeout', async () => {
  const proxies = Array.from({ length: 30 }, (_, i) => ({
    host: `192.0.2.${i + 1}`,
    port: 8080,
    protocol: 'http',
    source: 'test-synsent',
  }));

  await validateAll(proxies);
  await new Promise((r) => setTimeout(r, 150));

  try {
    const out = execFileSync('ss', ['-Htan', 'state', 'syn-sent'], { encoding: 'utf8' });
    const leaked = out
      .split('\n')
      .filter((line) => line.includes('192.0.2.'));
    assert.equal(leaked.length, 0, `expected 0 leaked SYN-SENT sockets, got ${leaked.length}`);
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
});
