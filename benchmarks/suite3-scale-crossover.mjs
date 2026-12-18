#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Suite 3: SQLite vs DuckDB Scale Crossover, 100k x 1500 256MB External Scaling & Exact Parity.
 *
 * Usage:
 *   node --import ./scripts/wan-egress-guard.mjs benchmarks/suite3-scale-crossover.mjs \
 *     --pin <label> --out <path> [--smoke] [--duckdb-threads <N>]
 */

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileSigmaRule, SqliteSigmaEngine } from '@j-tech-sa/sigma';
import { DuckDbSigmaEngine } from '@j-tech-sa/sigma/duckdb';
import {
  buildProvenance,
  DEFAULT_DUCKDB_MEMORY_LIMIT,
  readEnvSnapshot,
  readProcVmHwmKiB,
  sha256Hex,
} from './lib/provenance.mjs';
import { computeLatencyDistribution, deriveLatencyThroughput, roundNum } from './lib/stats.mjs';
import {
  computeCorpusSha256,
  computeSelectivitySummary,
  generateCalibratedRuleSet,
  hashRuleSet,
  streamCalibratedEventsInBatches,
  streamCalibratedEventsInBatchesAsync,
} from './lib/synthetic-generator.mjs';
import { assertWanGuardActive } from './lib/wan-guard-check.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const WAN_GUARD_PATH = path.join(REPO_ROOT, 'scripts', 'wan-egress-guard.mjs');
const SELF_PATH = fileURLToPath(import.meta.url);

function parseArgs(argv) {
  const opts = {
    pin: 'host',
    out: null,
    smoke: false,
    duckdbThreads: null,
    workerCell: false,
    engine: null,
    events: 0,
    rules: 0,
    memoryLimit: DEFAULT_DUCKDB_MEMORY_LIMIT,
    role: 'ladder',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--pin') opts.pin = argv[++i];
    else if (a === '--out') opts.out = argv[++i];
    else if (a === '--smoke') opts.smoke = true;
    else if (a === '--duckdb-threads') opts.duckdbThreads = Number(argv[++i]);
    else if (a === '--worker-cell') opts.workerCell = true;
    else if (a === '--engine') opts.engine = argv[++i];
    else if (a === '--events') opts.events = Number(argv[++i]);
    else if (a === '--rules') opts.rules = Number(argv[++i]);
    else if (a === '--memory-limit') opts.memoryLimit = argv[++i];
    else if (a === '--role') opts.role = argv[++i];
    else throw new Error(`ERR_BENCH_ARGS: Unknown flag '${a}' in suite3-scale-crossover.mjs`);
  }
  if (!opts.out) {
    throw new Error('ERR_BENCH_ARGS: Missing required --out <path>');
  }
  return opts;
}

function computeMatchSetSha256(matchesByRuleId, ruleIds) {
  const sortedRuleIds = [...ruleIds].sort();
  const hasher = crypto.createHash('sha256');
  let totalMatchedEvents = 0;
  for (const ruleId of sortedRuleIds) {
    const uids = matchesByRuleId[ruleId] ? [...matchesByRuleId[ruleId]].sort() : [];
    totalMatchedEvents += uids.length;
    hasher.update(`${ruleId}:${uids.join(',')}\n`);
  }
  return {
    matchSetSha256: hasher.digest('hex'),
    totalMatchedEvents,
  };
}

async function runWorkerCell(opts) {
  assertWanGuardActive();
  const engineName = opts.engine;
  const eventCount = opts.events;
  const ruleCount = opts.rules;
  const memoryLimit = opts.memoryLimit || DEFAULT_DUCKDB_MEMORY_LIMIT;
  const warmupIterations = 5;
  const measuredIterations = opts.smoke || eventCount <= 5000 ? 15 : 10;
  const duckdbThreads =
    opts.duckdbThreads !== null && Number.isInteger(opts.duckdbThreads) && opts.duckdbThreads > 0
      ? opts.duckdbThreads
      : opts.pin === 'c0'
        ? 1
        : Math.max(1, Math.min(os.availableParallelism(), 8));

  if (engineName !== 'sqlite' && engineName !== 'duckdb') {
    throw new Error(`ERR_BENCH_ARGS: Invalid --engine '${String(engineName)}'`);
  }

  const rules = generateCalibratedRuleSet(ruleCount);
  const ruleIds = rules.map((r) => r.ruleId);
  const ruleCorpusSha256 = hashRuleSet(rules);

  const compiledRules = rules.map((r) => {
    const compiled = compileSigmaRule(r.yaml, { dialect: engineName });
    if (!compiled.valid) {
      throw new Error(
        `ERR_BENCH_SCALE_COMPILE: Rule '${r.ruleId}' failed to compile on '${engineName}': ${compiled.errors.join('; ')}`,
      );
    }
    return compiled;
  });

  // Pre-buffer event batches once when <= 20,000 events so ingest measures pure engine ingestion;
  // stream directly in 4096-row batches for larger corpora to stay well under edge RSS ceilings.
  const cachedBatches = [];
  let eventCorpusSha256 = '';
  if (eventCount <= 20_000) {
    eventCorpusSha256 = streamCalibratedEventsInBatches(eventCount, 4096, (batch) => {
      cachedBatches.push(batch);
    });
  }

  const loadIntoSqlite = (eng) => {
    if (cachedBatches.length > 0) {
      for (const batch of cachedBatches) eng.loadEvents(batch);
      return eventCorpusSha256;
    }
    return streamCalibratedEventsInBatches(eventCount, 4096, (batch) => {
      eng.loadEvents(batch);
    });
  };

  const loadIntoDuckdb = async (eng) => {
    if (cachedBatches.length > 0) {
      for (const batch of cachedBatches) await eng.loadEvents(batch);
      return eventCorpusSha256;
    }
    return await streamCalibratedEventsInBatchesAsync(eventCount, 4096, async (batch) => {
      await eng.loadEvents(batch);
    });
  };

  // Measure ingest latency across 5 warmups + measuredIterations; keep final engine instance for eval
  const ingestSamplesMs = [];
  const ingestMeasuredIters = eventCount >= 50_000 ? 10 : measuredIterations;
  const ingestBatchRepeats = engineName === 'sqlite' && eventCount <= 2000 ? 10 : 1;
  let activeEngine = null;

  try {
    for (let iter = 0; iter < warmupIterations + ingestMeasuredIters; iter += 1) {
      const isFinal = iter === warmupIterations + ingestMeasuredIters - 1;
      const iterRepeats = isFinal ? 1 : ingestBatchRepeats;
      let iterElapsedMs = 0;

      for (let rep = 0; rep < iterRepeats; rep += 1) {
        const keepOpen = isFinal && rep === iterRepeats - 1;
        let eng;
        if (engineName === 'sqlite') {
          eng = new SqliteSigmaEngine({ allowInMemory: true });
          const t0 = performance.now();
          const sha = loadIntoSqlite(eng);
          iterElapsedMs += performance.now() - t0;
          if (!eventCorpusSha256) eventCorpusSha256 = sha;
        } else {
          eng = await DuckDbSigmaEngine.create({
            allowInMemory: true,
            threads: duckdbThreads,
            memoryLimit,
          });
          const t0 = performance.now();
          const sha = await loadIntoDuckdb(eng);
          iterElapsedMs += performance.now() - t0;
          if (!eventCorpusSha256) eventCorpusSha256 = sha;
        }

        if (keepOpen) {
          activeEngine = eng;
        } else {
          eng.close();
        }
      }

      if (iter >= warmupIterations) {
        // Normalize per-corpus ingest latency when small tables use batch repeats
        ingestSamplesMs.push(isFinal ? iterElapsedMs : iterElapsedMs / iterRepeats);
      }
    }

    // Release cached event batches before evaluation passes so VmHWM reflects active evaluation
    cachedBatches.length = 0;

    // Measure evaluateBatch latency distribution on populated engine
    const evalSamplesMs = [];
    const evalRepeats =
      engineName === 'sqlite' && eventCount <= 1000 && ruleCount <= 100
        ? 120
        : engineName === 'sqlite' && eventCount <= 5000 && ruleCount <= 100
          ? 20
          : eventCount <= 1000 && ruleCount <= 100
            ? 12
            : 1;
    let lastMatchDigest = null;
    let lastSelectivity = null;

    for (let iter = 0; iter < warmupIterations + measuredIterations; iter += 1) {
      let lastRes = null;
      const t0 = performance.now();
      for (let rep = 0; rep < evalRepeats; rep += 1) {
        lastRes =
          engineName === 'sqlite'
            ? activeEngine.evaluateBatch(compiledRules)
            : await activeEngine.evaluateBatch(compiledRules);
      }
      const elapsedMs = performance.now() - t0;
      if (iter >= warmupIterations) {
        evalSamplesMs.push(elapsedMs / evalRepeats);
      }
      if (iter === warmupIterations + measuredIterations - 1 && lastRes) {
        lastMatchDigest = computeMatchSetSha256(lastRes.matchesByRuleId, ruleIds);
        lastSelectivity = computeSelectivitySummary(lastRes.matchesByRuleId, ruleIds, eventCount);
      }
      lastRes = null;
    }

    if (!lastSelectivity || !lastSelectivity.allWithinBounds) {
      throw new Error(
        `ERR_BENCH_SELECTIVITY: Cell (${engineName}, ${eventCount}x${ruleCount}) failed selectivity bounds: ${JSON.stringify(lastSelectivity)}`,
      );
    }

    // CRITICAL: Capture /proc/self/status VmHWM BEFORE calling .close()
    const mem = readProcVmHwmKiB();
    if (!(mem.peakVmHwmKiB > 0)) {
      throw new Error(`ERR_BENCH_MEMORY_PROBE: Expected peakVmHwmKiB > 0, got ${mem.peakVmHwmKiB}`);
    }

    const ingestLatency = computeLatencyDistribution(ingestSamplesMs, {
      warmupIterations,
      discardedWarmup: true,
    });
    const ingestThroughput = deriveLatencyThroughput(eventCount, ingestLatency);

    const evalLatency = computeLatencyDistribution(evalSamplesMs, {
      warmupIterations,
      discardedWarmup: true,
    });
    const evalThroughput = deriveLatencyThroughput(eventCount, evalLatency);

    const cellResult = {
      engine: engineName,
      role: opts.role,
      eventCount,
      ruleCount,
      evalBatchRepeats: evalRepeats,
      ...(engineName === 'duckdb' ? { threads: duckdbThreads, memoryLimit } : {}),
      peakVmHwmKiB: mem.peakVmHwmKiB,
      peakVmRssKiB: mem.peakVmRssKiB,
      measuredBeforeClose: true,
      ingestLatency,
      ingestThroughput,
      evalLatency,
      evalThroughput,
      selectivity: lastSelectivity,
      matchSetSha256: lastMatchDigest.matchSetSha256,
      totalMatchedEvents: lastMatchDigest.totalMatchedEvents,
      eventCorpusSha256,
      ruleCorpusSha256,
    };

    const outAbs = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(outAbs), { recursive: true });
    fs.writeFileSync(outAbs, `${JSON.stringify(cellResult, null, 2)}\n`, 'utf8');
  } finally {
    if (activeEngine) {
      activeEngine.close();
    }
  }
}

function buildCellPlan(isSmoke) {
  if (isSmoke) {
    return [
      { engine: 'sqlite', eventCount: 500, ruleCount: 20, role: 'crossover_ladder' },
      { engine: 'duckdb', eventCount: 500, ruleCount: 20, role: 'crossover_ladder' },
      { engine: 'sqlite', eventCount: 1000, ruleCount: 20, role: 'crossover_ladder' },
      { engine: 'duckdb', eventCount: 1000, ruleCount: 20, role: 'crossover_ladder' },
      { engine: 'duckdb', eventCount: 1000, ruleCount: 50, role: 'external_256mb_scale' },
      { engine: 'sqlite', eventCount: 500, ruleCount: 50, role: 'parity_anchor' },
      { engine: 'duckdb', eventCount: 500, ruleCount: 50, role: 'parity_anchor' },
    ];
  }
  const plan = [];
  for (const eventCount of [1000, 5000, 20000, 50000, 100000]) {
    plan.push({ engine: 'sqlite', eventCount, ruleCount: 100, role: 'crossover_ladder' });
    plan.push({ engine: 'duckdb', eventCount, ruleCount: 100, role: 'crossover_ladder' });
  }
  plan.push({ engine: 'duckdb', eventCount: 100000, ruleCount: 1500, role: 'external_256mb_scale' });
  plan.push({ engine: 'sqlite', eventCount: 10000, ruleCount: 1500, role: 'parity_anchor' });
  plan.push({ engine: 'duckdb', eventCount: 10000, ruleCount: 1500, role: 'parity_anchor' });
  return plan;
}

function runIsolatedWorkerCell(spec, opts, tmpDir, idx) {
  const cellOut = path.join(tmpDir, `cell-${idx}.json`);
  const args = [
    '--import',
    WAN_GUARD_PATH,
    SELF_PATH,
    '--worker-cell',
    '--engine',
    spec.engine,
    '--events',
    String(spec.eventCount),
    '--rules',
    String(spec.ruleCount),
    '--role',
    spec.role,
    '--pin',
    opts.pin,
    '--memory-limit',
    DEFAULT_DUCKDB_MEMORY_LIMIT,
    '--out',
    cellOut,
  ];
  if (opts.smoke) args.push('--smoke');
  if (opts.duckdbThreads !== null && Number.isInteger(opts.duckdbThreads) && opts.duckdbThreads > 0) {
    args.push('--duckdb-threads', String(opts.duckdbThreads));
  }

  const res = spawnSync(process.execPath, args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(
      `ERR_BENCH_CELL_FAILED: Worker (${spec.engine}, ${spec.eventCount}x${spec.ruleCount}) failed (exit ${String(res.status)}): ${res.stderr || res.stdout}`,
    );
  }
  return JSON.parse(fs.readFileSync(cellOut, 'utf8'));
}

async function runCoordinator(opts) {
  assertWanGuardActive();
  const envPre = readEnvSnapshot();
  const plan = buildCellPlan(opts.smoke);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsigma-s3-cells-'));

  let cells = [];
  try {
    for (let i = 0; i < plan.length; i += 1) {
      cells.push(runIsolatedWorkerCell(plan[i], opts, tmpDir, i));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const pairMap = new Map();
  for (const cell of cells) {
    const key = `${cell.eventCount}x${cell.ruleCount}`;
    if (!pairMap.has(key)) pairMap.set(key, {});
    pairMap.get(key)[cell.engine] = cell;
  }

  const parityChecks = [];
  for (const [key, pair] of pairMap.entries()) {
    if (pair.sqlite && pair.duckdb) {
      const exactParity = pair.sqlite.matchSetSha256 === pair.duckdb.matchSetSha256;
      if (!exactParity) {
        throw new Error(
          `ERR_BENCH_PARITY_MISMATCH: SQLite vs DuckDB mismatch on ${key}: ${pair.sqlite.matchSetSha256} !== ${pair.duckdb.matchSetSha256}`,
        );
      }
      pair.sqlite.exactParity = true;
      pair.duckdb.exactParity = true;
      const speedup = roundNum(pair.sqlite.evalThroughput.p50PerSec === 0 ? 0 : pair.duckdb.evalThroughput.p50PerSec / pair.sqlite.evalThroughput.p50PerSec, 3);
      parityChecks.push({
        cellKey: key,
        eventCount: pair.sqlite.eventCount,
        ruleCount: pair.sqlite.ruleCount,
        sqliteMatchSetSha256: pair.sqlite.matchSetSha256,
        duckdbMatchSetSha256: pair.duckdb.matchSetSha256,
        exactParity: true,
        sqliteP50EvPerSec: pair.sqlite.evalThroughput.p50PerSec,
        duckdbP50EvPerSec: pair.duckdb.evalThroughput.p50PerSec,
        duckdbSpeedupVsSqlite: speedup,
      });
    }
  }

  const allParityVerified = parityChecks.length > 0 && parityChecks.every((p) => p.exactParity === true);
  const crossoverRung = parityChecks.find((p) => p.duckdbSpeedupVsSqlite > 1) ?? null;

  const eventCorpusSha256 = sha256Hex(cells.map((c) => `${c.eventCount}:${c.eventCorpusSha256}`).join('|'));
  const ruleCorpusSha256 = sha256Hex(cells.map((c) => `${c.ruleCount}:${c.ruleCorpusSha256}`).join('|'));
  const corpusSha256 = computeCorpusSha256(eventCorpusSha256, ruleCorpusSha256);
  const envPost = readEnvSnapshot();

  const provenance = buildProvenance({
    repoRoot: REPO_ROOT,
    pinLabel: opts.pin,
    envPre,
    envPost,
    duckdbMemoryLimit: DEFAULT_DUCKDB_MEMORY_LIMIT,
    eventCorpusSha256,
    ruleCorpusSha256,
    corpusSha256,
  });

  const report = {
    ...provenance,
    suiteId: 'suite3-scale-crossover',
    mode: opts.smoke ? 'smoke' : 'full',
    ok: allParityVerified,
    allParityVerified,
    crossoverSummary: {
      firstDuckdbCrossoverCell: crossoverRung ? crossoverRung.cellKey : null,
      maxDuckdbSpeedupVsSqlite: Math.max(...parityChecks.map((p) => p.duckdbSpeedupVsSqlite)),
    },
    parityChecks,
    cells,
  };

  const outAbs = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outAbs), { recursive: true });
  fs.writeFileSync(outAbs, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.workerCell) {
    await runWorkerCell(opts);
  } else {
    await runCoordinator(opts);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
