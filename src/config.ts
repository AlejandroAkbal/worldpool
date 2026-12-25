// ─── Worldpool Configuration ──────────────────────────────────────────────────
// All config flows through this module. Env overrides for production.

function envInt(name: string, fallback: number, min = 0): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= min ? parsed : fallback;
}

const VALID_PROTOCOLS = new Set(['http', 'socks4', 'socks5']);
const configuredProtocols = (process.env.PROTOCOLS ?? '')
  .split(',')
  .map((p) => p.trim().toLowerCase())
  .filter((p) => VALID_PROTOCOLS.has(p));

export const config = {
  // ─── Server ───────────────────────────────────────────────────────────
  port: envInt('PORT', 3000, 1),

  // ─── Database ─────────────────────────────────────────────────────────
  dbPath: process.env.DB_PATH ?? 'worldpool.db',

  // ─── Validator ────────────────────────────────────────────────────────
  validator: {
    concurrency: envInt('VALIDATOR_CONCURRENCY', 100, 1),
    timeoutMs: envInt('VALIDATOR_TIMEOUT_MS', 5000, 500),
    maxMemoryPercent: 80,   // pause validation if memory exceeds this
    skipGooglePass: process.env.SKIP_GOOGLE_PASS === 'true',
    skipSitePass: process.env.SKIP_SITE_PASS === 'true',
    skipGeo: process.env.SKIP_GEO === 'true',
    livenessUrl: process.env.LIVENESS_URL ?? 'http://httpbin.org/ip',
    maxPerRun: envInt('MAX_VALIDATE_PER_RUN', 0, 0), // 0 = no cap
    protocols: configuredProtocols,
  },

  // ─── Scraper ─────────────────────────────────────────────────────────
  scraper: {
    maxPerSource: envInt('MAX_PER_SOURCE', 0, 0), // 0 = no cap
    concurrency: envInt('SCRAPER_CONCURRENCY', 4, 1),
    includeScannerFile: process.env.INCLUDE_SCANNER_FILE !== 'false',
    blacklistWindowSec: envInt('BLACKLIST_WINDOW_SEC', 3 * 60 * 60, 0), // 3 hours
  },

  // ─── Judge Server ─────────────────────────────────────────────────────
  judge: {
    url: process.env.JUDGE_URL ?? '',
    token: process.env.JUDGE_TOKEN ?? 'dev-token',
  },

  // ─── Scheduler ────────────────────────────────────────────────────────
  scheduler: {
    enabled: process.env.AUTO_REFRESH === 'true',
    intervalMs: envInt('REFRESH_INTERVAL_MS', 20 * 60 * 1000, 60_000), // 20 min
    staleProxySec: envInt('STALE_PROXY_SEC', 0, 0), // 0 = disabled
  },

  // ─── Admin ────────────────────────────────────────────────────────────
  // Fail closed when unset so unconfigured deployments never expose /refresh.
  adminToken: (process.env.ADMIN_TOKEN ?? '').trim(),

  // ─── Export ───────────────────────────────────────────────────────────
  export: {
    proxiesDir: 'proxies',
    dataDir: 'data',
    skipFiles: process.env.SKIP_FILE_EXPORTS === 'true',
  },

  // ─── Geo ──────────────────────────────────────────────────────────────
  geo: {
    mmdbPath: process.env.MMDB_PATH ?? 'data/GeoLite2-Country.mmdb',
    asnMmdbPath: process.env.ASN_MMDB_PATH ?? 'data/GeoLite2-ASN.mmdb',
  },

  // ─── Shodan ───────────────────────────────────────────────────────────
  shodan: {
    apiKey: process.env.SHODAN_API_KEY ?? '',
    maxPages: parseInt(process.env.SHODAN_MAX_PAGES ?? '5', 10),
  },

  // ─── Censys ───────────────────────────────────────────────────────────
  censys: {
    apiId: process.env.CENSYS_API_ID ?? '',
    apiSecret: process.env.CENSYS_API_SECRET ?? '',
    maxPages: parseInt(process.env.CENSYS_MAX_PAGES ?? '3', 10),
  },

  // ─── Tendril ───────────────────────────────────────────────────────────
  // Distributed scraping subsystem. Disabled by default.
  tendril: {
    enabled: process.env.TENDRIL_ENABLED === 'true',
    swarmTopic: process.env.TENDRIL_TOPIC ?? 'worldpool',
    port: parseInt(process.env.TENDRIL_PORT ?? '3001', 10),
    maxConcurrentJob: parseInt(process.env.TENDRIL_MAX_CONCURRENT ?? '5', 10),
    requestPerSecond: parseInt(process.env.TENDRIL_RPS ?? '10', 10),
    defaultTimeoutMs: parseInt(process.env.TENDRIL_TIMEOUT_MS ?? '30000', 10),
    batchSize: parseInt(process.env.TENDRIL_BATCH_SIZE ?? '500', 10),
    collectTimeoutMs: parseInt(process.env.TENDRIL_COLLECT_TIMEOUT_MS ?? '300000', 10),
    /** Seconds to wait for peers before falling back to local validation. */
    peerDiscoveryWaitSec: parseInt(process.env.TENDRIL_PEER_WAIT_SEC ?? '15', 10),
  },

  // ─── Scanner ──────────────────────────────────────────────────────────
  // Disabled by default — flip SCANNER_ENABLED=true to enable active probing.
  scanner: {
    enabled: process.env.SCANNER_ENABLED === 'true',
    ratePps: parseInt(process.env.SCANNER_RATE_PPS ?? '500', 10),
    concurrency: parseInt(process.env.SCANNER_CONCURRENCY ?? '100', 10),
    ports: (process.env.SCANNER_PORTS ?? '1080,3128,8080')
      .split(',')
      .map((p) => parseInt(p.trim(), 10))
      .filter((p) => !isNaN(p)),
    timeoutMs: parseInt(process.env.SCANNER_TIMEOUT_MS ?? '2000', 10),
    targetsFile: process.env.SCANNER_TARGETS_FILE ?? 'data/scan-targets.txt',
    excludeFile: process.env.SCANNER_EXCLUDE_FILE ?? 'data/scan-exclude.txt',
  },
} as const;
