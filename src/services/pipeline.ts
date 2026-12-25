// ─── Pipeline Service ─────────────────────────────────────────────────────────
// Orchestrates the full pipeline: scrape → validate → [tendril] → store → export.
// Called by GitHub Actions (npm run pipeline) and the /refresh endpoint.

import { scrapeAll, isValidRawProxy } from '../scrapers/index.js';
import { validateAll } from './validator.js';
import {
  upsertProxy,
  getPreviouslyAliveProxies,
  getRecentlyDeadProxyIds,
  markStaleProxiesDead,
} from '../models/proxy.js';
import { exportFiles, updateReadmeStats } from './exporter.js';
import { initStreamExport, streamResult } from './stream-export.js';
import { config } from '../config.js';
import { createLogger } from '../utils/logger.js';
import type { ProxyProtocol, RawProxy, ValidatedProxy } from '../types.js';

const log = createLogger('pipeline');
const UPSERT_BATCH_SIZE = 500;

let pipelineRunning = false;

export function isPipelineRunning(): boolean {
  return pipelineRunning;
}

export async function runPipelineExclusive(signal?: AbortSignal): Promise<boolean> {
  if (pipelineRunning) return false;
  pipelineRunning = true;
  try {
    await runPipeline(signal);
    return true;
  } finally {
    pipelineRunning = false;
  }
}

export async function runPipeline(signal?: AbortSignal): Promise<void> {
  const pipelineStart = Date.now();
  log.info('Pipeline started');

  // Step 1: Scrape
  log.info('Step 1/5: Scraping proxies...');
  const scraped = await scrapeAll();
  if (signal?.aborted) {
    log.info('Pipeline aborted after scrape');
    return;
  }

  // Always re-check previously alive proxies first so known-good nodes stay fresh.
  const allowedProtocols =
    config.validator.protocols.length > 0 ? new Set(config.validator.protocols) : null;
  const raw: RawProxy[] = [];
  const seen = new Set<string>();
  try {
    for (const prev of getPreviouslyAliveProxies()) {
      const protocol = prev.protocol as ProxyProtocol;
      const candidate: RawProxy = {
        host: prev.host,
        port: prev.port,
        protocol,
        country: prev.country ?? undefined,
        source: prev.source ?? 'previous',
      };
      if (!isValidRawProxy(candidate)) continue;
      if (allowedProtocols && !allowedProtocols.has(protocol)) continue;
      const key = `${prev.host.toLowerCase().trim()}:${prev.port}`;
      if (seen.has(key)) continue;
      seen.add(key);
      raw.push(candidate);
    }
  } catch (err) {
    log.warn('Previous-alive query failed (first run?)', { error: String(err) });
  }
  const prevAliveCount = raw.length;
  for (const p of scraped) {
    if (!isValidRawProxy(p)) continue;
    const key = `${p.host.toLowerCase().trim()}:${p.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    raw.push(p);
  }

  if (raw.length === 0) {
    log.error('All scrapers returned zero proxies — aborting pipeline');
    return;
  }
  log.info(`Scraped ${scraped.length} proxies (${prevAliveCount} previously alive queued first)`);

  // Filter out proxies that were dead recently — no point re-checking
  const blacklistSec = config.scraper.blacklistWindowSec;
  let toValidate = raw;
  try {
    const recentlyDead = getRecentlyDeadProxyIds(blacklistSec);
    if (recentlyDead.size > 0) {
      toValidate = raw.filter(p => !recentlyDead.has(`${p.host}:${p.port}`));
      const skipped = raw.length - toValidate.length;
      log.info(`Blacklist: skipping ${skipped} recently-dead proxies (checked within ${blacklistSec / 3600}h)`, {
        scraped: raw.length,
        after_blacklist: toValidate.length,
        blacklisted: skipped,
      });
    }
  } catch (err) {
    log.warn('Blacklist query failed (first run?) — validating all', { error: String(err) });
  }

  if (config.validator.maxPerRun > 0 && toValidate.length > config.validator.maxPerRun) {
    log.info(`Capping validation batch at ${config.validator.maxPerRun} (from ${toValidate.length})`);
    toValidate = toValidate.slice(0, config.validator.maxPerRun);
  }

  // Step 2: Validate (local) — flush incrementally to SQLite so progress survives crashes
  log.info('Step 2/5: Validating proxies...');
  if (!config.export.skipFiles) {
    initStreamExport();
  }
  const pendingUpsert: ValidatedProxy[] = [];
  let storedCount = 0;
  const flushBatch = () => {
    if (pendingUpsert.length === 0) return;
    const batch = pendingUpsert.splice(0, pendingUpsert.length);
    upsertProxy(batch);
    storedCount += batch.length;
  };

  const validated = await validateAll(
    toValidate,
    (result) => {
      if (!config.export.skipFiles) {
        streamResult(result);
      }
      pendingUpsert.push(result);
      if (pendingUpsert.length >= UPSERT_BATCH_SIZE) {
        flushBatch();
      }
    },
    { signal },
  );
  if (signal?.aborted) {
    log.info('Pipeline aborted during validation');
    return;
  }
  flushBatch();

  const aliveCount = validated.filter((p) => p.alive).length;
  if (aliveCount === 0) {
    log.warn('Zero alive proxies after validation — possible network issue or judge server down');
  }
  log.info(`Validated: ${validated.length} total, ${aliveCount} alive`);

  // Step 3: Distributed validation (if Tendril is enabled)
  if (config.tendril.enabled) {
    log.info('Step 3/5: Distributing validation jobs to Tendril swarm...');
    try {
      await runDistributedValidation(validated.filter(p => p.alive));
      log.info('Distributed validation complete');
    } catch (err) {
      log.error('Distributed validation failed — continuing with local results', {
        error: String(err),
      });
    }
  } else {
    log.info('Step 3/5: Tendril disabled — skipping distributed validation');
  }

  // Step 4: Retire stale proxies that were not re-verified within staleProxySec
  log.info(`Step 4/5: Stored ${storedCount} proxies incrementally`);
  if (config.scheduler.staleProxySec > 0) {
    const expired = markStaleProxiesDead(config.scheduler.staleProxySec);
    if (expired > 0) {
      log.info(`Marked ${expired} stale proxies inactive (older than ${config.scheduler.staleProxySec}s)`);
    }
  }

  // Step 5: Export (skipped in self-hosted API mode so repo files are not mutated)
  if (config.export.skipFiles) {
    log.info('Step 5/5: Skipping file exports (SKIP_FILE_EXPORTS=true)');
  } else {
    log.info('Step 5/5: Exporting files...');
    try {
      await exportFiles();
    } catch (err) {
      log.error('Export failed', { error: String(err) });
    }
    try {
      await updateReadmeStats();
    } catch (err) {
      log.error('README update failed', { error: String(err) });
    }
  }

  const elapsed = Date.now() - pipelineStart;
  log.info(`Pipeline complete`, { elapsed_ms: elapsed, alive_count: aliveCount });
}

// ─── Distributed Validation via Tendril ───────────────────────────────────────
// Posts proxy validation jobs to the swarm. Each peer validates from their
// region and stores results in the regional_validation table.

import { regionalModel, type RegionalResult } from '../models/regional.js';

async function runDistributedValidation(aliveProxies: ValidatedProxy[]): Promise<void> {
  // Lazy-import TendrilNode to avoid loading Hyperswarm when Tendril is off
  const { TendrilNode } = await import('../tendril/core/node.js');

  const node = new TendrilNode({
    enabled: true,
    swarmTopic: config.tendril.swarmTopic,
    maxConcurrentJob: config.tendril.maxConcurrentJob,
    requestPerSecond: config.tendril.requestPerSecond,
    defaultTimeoutMs: config.tendril.defaultTimeoutMs,
    batchSize: config.tendril.batchSize,
    collectTimeoutMs: config.tendril.collectTimeoutMs,
  });

  try {
    await node.start();

    // Wait for peer discovery
    const waitSec = config.tendril.peerDiscoveryWaitSec;
    log.info(`Waiting ${waitSec}s for peer discovery...`);
    await new Promise(r => setTimeout(r, waitSec * 1000));

    const peerCount = node.getSwarm().getPeerCount();
    if (peerCount === 0) {
      log.warn('No peers found — validating locally only');
      // Still store our own local results as regional data
      storeLocalAsRegional(node.nodeId, aliveProxies);
      return;
    }

    log.info(`Connected to ${peerCount} peer(s) — creating validation jobs`);

    // Batch proxies into validation jobs
    const batchSize = config.tendril.batchSize;
    const batches: ValidatedProxy[][] = [];
    for (let i = 0; i < aliveProxies.length; i += batchSize) {
      batches.push(aliveProxies.slice(i, i + batchSize));
    }

    for (let i = 0; i < batches.length; i++) {
      const batch = batches[i];
      for (const proxy of batch) {
        const proxyUrl = `${proxy.protocol}://${proxy.host}:${proxy.port}`;
        node.createJob({
          targetUrl: 'https://httpbin.org/ip',   // simple connectivity test
          proxyUrl,
          minCompletion: 1,
          maxCompletion: Math.min(peerCount + 1, 5), // one per peer, max 5
          isPublic: true,
        });
      }

      log.info(`Job batch ${i + 1}/${batches.length} dispatched (${batch.length} proxies)`);
    }

    // Also store our own local validation as a regional entry
    storeLocalAsRegional(node.nodeId, aliveProxies);

    // Wait for collection (with timeout)
    const collectTimeout = config.tendril.collectTimeoutMs;
    log.info(`Waiting up to ${collectTimeout / 1000}s for distributed results...`);
    await new Promise(r => setTimeout(r, Math.min(collectTimeout, 60_000)));

    log.info('Distribution phase complete', {
      peer_count: peerCount,
      jobs_dispatched: aliveProxies.length,
    });
  } finally {
    await node.stop();
  }
}

/**
 * Store our own local validation results as regional validation entries.
 * This means even a single-node deployment populates the regional_validation table.
 */
function storeLocalAsRegional(nodeId: string, proxies: ValidatedProxy[]): void {
  // Detect our own region from env or default to 'XX' (unknown)
  const region = process.env.TENDRIL_REGION ?? process.env.NODE_REGION ?? 'XX';
  const now = Math.floor(Date.now() / 1000);

  const results: RegionalResult[] = proxies.map(p => ({
    proxyId: p.proxy_id,
    region,
    nodeId,
    alive: p.alive,
    latencyMs: p.latency_ms,
    googlePass: p.google_pass,
    checkedAt: now,
  }));

  regionalModel.saveBatch(results);
  log.info(`Stored ${results.length} local-region validations`, { region });
}
