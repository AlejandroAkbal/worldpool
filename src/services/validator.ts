// ─── Validator Service ────────────────────────────────────────────────────────
// Validates proxies for liveness, anonymity, Google pass, and latency.
// Uses p-limit for concurrency control.

import axios from 'axios';
import pLimit from 'p-limit';
import { HttpProxyAgent } from 'http-proxy-agent';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { SocksProxyAgent } from 'socks-proxy-agent';
import type { Agent } from 'http';
import type { RawProxy, ValidatedProxy, AnonymityLevel, HijackType, SitePassKey } from '../types.js';
import { config } from '../config.js';
import { createLogger } from '../utils/logger.js';
import { initGeo, initGeoAsn, lookupCountry, lookupAsn } from './geolocator.js';

const log = createLogger('validator');

let ownIp: string | null = null;
let ownIpPromise: Promise<string | null> | null = null;

async function getOwnIp(): Promise<string | null> {
  if (ownIp) return ownIp;
  if (!ownIpPromise) {
    ownIpPromise = (async () => {
      try {
        const res = await axios.get<string>('https://api.ipify.org', {
          timeout: 5_000,
          signal: AbortSignal.timeout(5_000),
          responseType: 'text',
        });
        ownIp = (res.data as string).trim();
        log.info('Own IP detected', { ip: ownIp });
      } catch {
        log.warn('Could not detect own IP — anonymity detection degraded');
      } finally {
        ownIpPromise = null;
      }
      return ownIp;
    })();
  }
  return ownIpPromise;
}

function createLinkedAbort(timeoutMs: number, outerSignal?: AbortSignal): {
  controller: AbortController;
  cleanup: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('timeout')), timeoutMs);
  timer.unref?.();

  const onOuterAbort = () => controller.abort(outerSignal?.reason);
  if (outerSignal) {
    if (outerSignal.aborted) {
      clearTimeout(timer);
      controller.abort(outerSignal.reason);
    } else {
      outerSignal.addEventListener('abort', onOuterAbort, { once: true });
    }
  }

  return {
    controller,
    cleanup: () => {
      clearTimeout(timer);
      outerSignal?.removeEventListener('abort', onOuterAbort);
    },
  };
}

function destroyAgents(httpAgent: Agent, httpsAgent: Agent): void {
  try {
    httpAgent.destroy();
  } catch {
    // ignore
  }
  if (httpsAgent !== httpAgent) {
    try {
      httpsAgent.destroy();
    } catch {
      // ignore
    }
  }
}

function buildProxyUrl(proxy: RawProxy): string {
  return `${proxy.protocol}://${proxy.host}:${proxy.port}`;
}

function buildAgent(
  proxyUrl: string,
  protocol: RawProxy['protocol'],
  signal: AbortSignal,
  timeoutMs: number,
): { httpAgent: Agent; httpsAgent: Agent } {
  if (protocol === 'socks4' || protocol === 'socks5') {
    const agent = new SocksProxyAgent(proxyUrl, {
      timeout: timeoutMs,
      socketOptions: { signal } as Record<string, unknown>,
    }) as unknown as Agent;
    return { httpAgent: agent, httpsAgent: agent };
  }
  const agentOpts = { signal, timeout: timeoutMs } as Record<string, unknown>;
  return {
    httpAgent: new HttpProxyAgent(proxyUrl, agentOpts) as unknown as Agent,
    httpsAgent: new HttpsProxyAgent(proxyUrl, agentOpts) as unknown as Agent,
  };
}

async function proxyGet<T = unknown>(
  proxyUrl: string,
  protocol: RawProxy['protocol'],
  url: string,
  opts: {
    timeoutMs?: number;
    headers?: Record<string, string>;
    maxRedirects?: number;
    validateStatus?: (status: number) => boolean;
  } = {},
  outerSignal?: AbortSignal,
) {
  const timeoutMs = opts.timeoutMs ?? config.validator.timeoutMs;
  const { controller, cleanup } = createLinkedAbort(timeoutMs, outerSignal);
  const { httpAgent, httpsAgent } = buildAgent(proxyUrl, protocol, controller.signal, timeoutMs);
  let succeeded = false;
  try {
    const res = await axios.get<T>(url, {
      httpAgent,
      httpsAgent,
      timeout: timeoutMs,
      signal: controller.signal,
      headers: opts.headers,
      maxRedirects: opts.maxRedirects,
      validateStatus: opts.validateStatus,
    });
    succeeded = true;
    return res;
  } finally {
    cleanup();
    // Aborting on failure destroys sockets still stuck in TCP SYN-SENT before agent-base tracks them.
    if (!succeeded && !controller.signal.aborted) {
      controller.abort();
    }
    destroyAgents(httpAgent, httpsAgent);
  }
}

function classifyAnonymity(
  headers: Record<string, string | string[] | undefined>,
  myIp: string | null,
): AnonymityLevel {
  const headerStr = JSON.stringify(headers).toLowerCase();

  if (myIp && headerStr.includes(myIp.toLowerCase())) {
    return 'transparent';
  }

  const proxyHeaders = ['via', 'x-forwarded-for', 'x-proxy-id', 'forwarded'];
  const hasProxyHeader = proxyHeaders.some((h) => headers[h] !== undefined);

  if (hasProxyHeader) {
    return 'anonymous';
  }

  return 'elite';
}

const AD_NETWORK_PATTERNS = [
  '<script', '<iframe', 'doubleclick.net', 'googlesyndication.com',
  'adservice.google', 'amazon-adsystem.com', 'ads.yahoo.com',
  'pagead2.googlesyndication', 'adnxs.com', 'taboola.com', 'outbrain.com',
  'popads.net',
];

const CAPTIVE_PORTAL_PATTERNS = ['<form', '<input', 'password', 'login', 'captive', 'portal', 'authenticate'];

type HijackResult =
  | { hijacked: false }
  | { hijacked: true; hijack_type: HijackType; hijack_body: string };

/**
 * Send a request through the proxy to a known endpoint and verify the response
 * matches the expected structure. Returns a result object indicating whether
 * the proxy is hijacked, and if so, classifies the type and captures a body
 * sample (first 500 chars).
 */
async function checkHijacked(
  proxyUrl: string,
  protocol: RawProxy['protocol'],
  outerSignal?: AbortSignal,
): Promise<HijackResult> {
  try {
    const res = await proxyGet<unknown>(
      proxyUrl,
      protocol,
      'http://httpbin.org/get',
      {
        validateStatus: () => true,
        maxRedirects: 0,
      },
      outerSignal,
    );

    const rawBody = res.data;
    const bodyStr =
      typeof rawBody === 'string'
        ? rawBody
        : typeof rawBody === 'object'
          ? JSON.stringify(rawBody)
          : String(rawBody);
    const hijack_body = bodyStr.slice(0, 500);
    const bodyLower = hijack_body.toLowerCase();

    // ── Redirect detection ────────────────────────────────────────────────
    if (
      ([301, 302, 307, 308].includes(res.status)) ||
      res.headers['location'] !== undefined
    ) {
      return { hijacked: true, hijack_type: 'redirect', hijack_body };
    }

    if (res.status !== 200) {
      return { hijacked: true, hijack_type: 'content_substitution', hijack_body };
    }

    // ── Ad injection detection ────────────────────────────────────────────
    // All patterns are already lowercase; bodyLower is already lowercased above.
    if (AD_NETWORK_PATTERNS.some((p) => bodyLower.includes(p))) {
      return { hijacked: true, hijack_type: 'ad_injection', hijack_body };
    }

    // ── Captive portal detection (HTML with login form) ───────────────────
    if (
      (bodyLower.includes('<html') || bodyLower.includes('<!doctype')) &&
      CAPTIVE_PORTAL_PATTERNS.some((p) => bodyLower.includes(p))
    ) {
      return { hijacked: true, hijack_type: 'captive_portal', hijack_body };
    }

    // ── Structural validation (expected JSON shape) ───────────────────────
    if (typeof rawBody !== 'object' || rawBody === null) {
      return { hijacked: true, hijack_type: 'content_substitution', hijack_body };
    }

    const body = rawBody as Record<string, unknown>;
    const hasOrigin = 'origin' in body;
    const hasHeaders = 'headers' in body && typeof body['headers'] === 'object';
    if (!hasOrigin || !hasHeaders) {
      return { hijacked: true, hijack_type: 'content_substitution', hijack_body };
    }

    // ── SSL-strip detection (HTTPS request served over plain HTTP) ────────
    try {
      const httpsRes = await proxyGet<unknown>(
        proxyUrl,
        protocol,
        'https://httpbin.org/get',
        { validateStatus: () => true },
        outerSignal,
      );

      if (
        httpsRes.status === 200 &&
        typeof httpsRes.data === 'object' &&
        httpsRes.data !== null
      ) {
        const httpsBody = httpsRes.data as Record<string, unknown>;
        // httpbin echoes the URL as seen by the server in its 'url' field.
        // An ssl_strip MITM intercepts the HTTPS request and forwards it as
        // plain HTTP, so the server sees an http:// URL even though the client
        // requested https://.
        if (typeof httpsBody.url === 'string' && httpsBody.url.startsWith('http://')) {
          const sslBodyStr = JSON.stringify(httpsRes.data).slice(0, 500);
          return { hijacked: true, hijack_type: 'ssl_strip', hijack_body: sslBodyStr };
        }
      }
    } catch (httpsErr) {
      // HTTPS check failure is not penalised — proxy may not support HTTPS.
      log.debug('HTTPS hijack check failed (proxy may not support HTTPS)', { error: String(httpsErr) });
    }

    return { hijacked: false };
  } catch (err) {
    // Network failure during hijack check — don't penalise the proxy.
    log.debug('Hijack check network failure', { error: String(err) });
    return { hijacked: false };
  }
}

// ─── Site-Pass Checks ──────────────────────────────────────────────────────────
// Tests whether a proxy can reach popular sites. Each site has a lightweight
// endpoint that returns a predictable status code — no heavy page loads.

const SITE_CHECKS: Array<{ key: SitePassKey; url: string; pass: (status: number) => boolean }> = [
  { key: 'discord', url: 'https://discord.com/api/v10/gateway', pass: (s) => s === 200 },
  { key: 'tiktok', url: 'https://www.tiktok.com/robots.txt', pass: (s) => s >= 200 && s < 400 },
  { key: 'instagram', url: 'https://www.instagram.com/robots.txt', pass: (s) => s >= 200 && s < 400 },
  { key: 'x', url: 'https://x.com/robots.txt', pass: (s) => s >= 200 && s < 400 },
  { key: 'reddit', url: 'https://www.reddit.com/robots.txt', pass: (s) => s >= 200 && s < 400 },
  // Watsons PH is heavily geo-fenced behind Akamai. robots.txt is served
  // pre-challenge so this surfaces any proxy that Akamai accepts at all
  // (typically PH residential IPs). Consumed by external scrapers via
  // proxies/by-site/watsons.txt.
  { key: 'watsons', url: 'https://www.watsons.com.ph/robots.txt', pass: (s) => s >= 200 && s < 400 },
];

async function checkSitePass(
  proxyUrl: string,
  protocol: RawProxy['protocol'],
  timeoutMs: number,
  outerSignal?: AbortSignal,
): Promise<Partial<Record<SitePassKey, boolean>>> {
  const results: Partial<Record<SitePassKey, boolean>> = {};

  await Promise.all(
    SITE_CHECKS.map(async ({ key, url, pass }) => {
      try {
        const res = await proxyGet(
          proxyUrl,
          protocol,
          url,
          {
            timeoutMs,
            validateStatus: () => true,
            maxRedirects: 3,
          },
          outerSignal,
        );
        results[key] = pass(res.status);
      } catch {
        results[key] = false;
      }
    }),
  );

  return results;
}

// Hard per-proxy timeout — kills the entire validation if it hangs.
const PER_PROXY_HARD_TIMEOUT_MS = Math.min(30_000, Math.max(5_000, config.validator.timeoutMs * 4));

export async function validateProxy(
  proxy: RawProxy,
  outerSignal?: AbortSignal,
): Promise<ValidatedProxy> {
  const proxyId = `${proxy.host}:${proxy.port}`;
  const base: ValidatedProxy = {
    proxy_id: proxyId,
    host: proxy.host,
    port: proxy.port,
    protocol: proxy.protocol,
    anonymity: 'unknown',
    latency_ms: -1,
    google_pass: false,
    alive: false,
    hijacked: false,
    country: proxy.country,
    source: proxy.source,
    last_checked: Math.floor(Date.now() / 1000),
  };

  if (outerSignal?.aborted) return base;

  const { controller, cleanup } = createLinkedAbort(PER_PROXY_HARD_TIMEOUT_MS, outerSignal);
  try {
    return await validateProxyInner(proxy, base, controller.signal);
  } catch {
    return base;
  } finally {
    cleanup();
    if (!controller.signal.aborted) {
      controller.abort();
    }
  }
}

async function validateProxyInner(
  proxy: RawProxy,
  base: ValidatedProxy,
  signal: AbortSignal,
): Promise<ValidatedProxy> {
  const proxyUrl = buildProxyUrl(proxy);
  const proxyId = base.proxy_id;

  try {
    // ── Alive check + latency + anonymity ──────────────────────────────
    const start = Date.now();
    let judgeHeaders: Record<string, string | string[] | undefined> = {};
    let alive = false;

    const probeLiveness = async () => {
      const livenessRes = await proxyGet<unknown>(
        proxyUrl,
        proxy.protocol,
        config.validator.livenessUrl,
        {
          validateStatus: () => true,
          maxRedirects: 0,
        },
        signal,
      );
      if (livenessRes.status >= 200 && livenessRes.status < 400) {
        alive = true;
        judgeHeaders = livenessRes.headers as Record<string, string | string[] | undefined>;
      }
    };

    if (config.judge.url) {
      try {
        const judgeRes = await proxyGet<unknown>(
          proxyUrl,
          proxy.protocol,
          config.judge.url,
          {
            headers: { 'X-Judge-Token': config.judge.token },
            validateStatus: () => true,
          },
          signal,
        );
        alive = judgeRes.status >= 200 && judgeRes.status < 400;
        judgeHeaders = judgeRes.headers as Record<string, string | string[] | undefined>;
      } catch (judgeErr) {
        if (signal.aborted) return { ...base, alive: false };
        log.debug(`Judge unreachable for ${proxyId}, falling back to liveness URL`, { error: String(judgeErr) });
        try {
          await probeLiveness();
        } catch (livenessErr) {
          log.debug(`Both judge and liveness check failed for ${proxyId}`, { error: String(livenessErr) });
          alive = false;
        }
      }
    } else {
      try {
        await probeLiveness();
      } catch (livenessErr) {
        log.debug(`Liveness check failed for ${proxyId}`, { error: String(livenessErr) });
        alive = false;
      }
    }

    const latency = Date.now() - start;

    if (!alive || signal.aborted) {
      return { ...base, alive: false };
    }

    const myIp = await getOwnIp();
    const anonymity = classifyAnonymity(judgeHeaders, myIp);

    // ── Geo lookup ─────────────────────────────────────────────────────
    let country = proxy.country;
    let asn: string | undefined;
    if (!config.validator.skipGeo) {
      const geoCountry = await lookupCountry(proxy.host);
      country = geoCountry ?? proxy.country;
      asn = (await lookupAsn(proxy.host)) ?? undefined;
    }

    // ── Hijack detection ───────────────────────────────────────────────
    const hijackResult = await checkHijacked(proxyUrl, proxy.protocol, signal);

    if (hijackResult.hijacked) {
      // Persisted to DB with classification — never served to API clients
      return {
        ...base,
        alive: false,
        hijacked: true,
        hijack_type: hijackResult.hijack_type,
        hijack_body: hijackResult.hijack_body,
        country,
        asn,
      };
    }

    // ── Google pass ────────────────────────────────────────────────────
    let googlePass = false;
    if (!config.validator.skipGooglePass) {
      try {
        const gRes = await proxyGet(
          proxyUrl,
          proxy.protocol,
          'https://www.google.com/generate_204',
          { validateStatus: () => true },
          signal,
        );
        googlePass = gRes.status === 204;
      } catch (googleErr) {
        log.debug(`Google pass check failed for ${proxyId}`, { error: String(googleErr) });
        googlePass = false;
      }
    }

    // ── Site-pass checks ────────────────────────────────────────────
    const sitePass = config.validator.skipSitePass
      ? {}
      : await checkSitePass(proxyUrl, proxy.protocol, config.validator.timeoutMs, signal);

    return {
      ...base,
      alive: true,
      latency_ms: latency,
      anonymity,
      google_pass: googlePass,
      hijacked: false,
      asn,
      country,
      site_pass: { google: googlePass, ...sitePass },
    };
  } catch (err) {
    log.debug(`Validation failed for ${proxyId}`, { error: String(err) });
    return base;
  }
}

export type OnProxyResult = (result: ValidatedProxy) => void;

export interface ValidateAllOptions {
  signal?: AbortSignal;
  globalTimeoutMs?: number;
}

export async function validateAll(
  proxies: RawProxy[],
  onResult?: OnProxyResult,
  opts?: ValidateAllOptions,
): Promise<ValidatedProxy[]> {
  const limit = pLimit(config.validator.concurrency);
  const globalTimeoutMs = opts?.globalTimeoutMs ?? 150 * 60 * 1000;

  log.info(`Validating ${proxies.length} proxies`, {
    concurrency: config.validator.concurrency,
    timeout_ms: config.validator.timeoutMs,
  });

  // Pre-warm own IP detection and offline GeoLite2 databases (never batch-query ip-api.com for dead IPs)
  await Promise.all([
    getOwnIp(),
    ...(config.validator.skipGeo
      ? []
      : [initGeo(config.geo.mmdbPath), initGeoAsn(config.geo.asnMmdbPath)]),
  ]);

  let completed = 0;
  let aliveCount = 0;
  let hijackedCount = 0;
  let callbackError: unknown = null;
  const results: ValidatedProxy[] = [];

  const runController = new AbortController();
  const onOuterAbort = () => runController.abort(opts?.signal?.reason);
  if (opts?.signal) {
    if (opts.signal.aborted) {
      runController.abort(opts.signal.reason);
    } else {
      opts.signal.addEventListener('abort', onOuterAbort, { once: true });
    }
  }

  // Heartbeat every 30s — prevents Actions from killing "silent" jobs
  const heartbeat = setInterval(() => {
    log.info(`Heartbeat`, {
      completed,
      total: proxies.length,
      pct: proxies.length > 0 ? ((completed / proxies.length) * 100).toFixed(1) + '%' : '100.0%',
      alive: aliveCount,
      hijacked: hijackedCount,
    });
  }, 30_000);
  heartbeat.unref?.();

  // Global deadline aborts remaining tasks cleanly and is always cleared in finally.
  const deadlineTimer = setTimeout(() => {
    log.warn(`Global validation deadline reached (${globalTimeoutMs / 60000} min) — returning ${results.length} results`, {
      completed,
      total: proxies.length,
      alive: aliveCount,
    });
    runController.abort(new Error('Global validation deadline reached'));
  }, globalTimeoutMs);
  deadlineTimer.unref?.();

  try {
    const tasks = proxies.map((proxy) =>
      limit(async () => {
        if (runController.signal.aborted) return;
        const result = await validateProxy(proxy, runController.signal);
        if (runController.signal.aborted) return;

        completed++;
        if (result.alive) aliveCount++;
        if (result.hijacked) hijackedCount++;
        results.push(result);

        // Stream result to caller immediately; abort and drain remaining work on write failure.
        if (onResult) {
          try {
            onResult(result);
          } catch (err) {
            if (callbackError === null) callbackError = err;
            runController.abort(err);
            return;
          }
        }

        // Log progress every 100 proxies
        if (completed % 100 === 0 || completed === proxies.length) {
          log.info(`Progress`, {
            completed,
            total: proxies.length,
            pct: ((completed / proxies.length) * 100).toFixed(1) + '%',
            alive: aliveCount,
            hijacked: hijackedCount,
          });
        }
      }),
    );

    await Promise.allSettled(tasks);
  } finally {
    clearTimeout(deadlineTimer);
    clearInterval(heartbeat);
    opts?.signal?.removeEventListener('abort', onOuterAbort);
  }

  if (callbackError !== null) {
    throw callbackError;
  }

  log.info(`Validation complete`, {
    total: results.length,
    alive: aliveCount,
    hijacked: hijackedCount,
  });

  return results;
}
