#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Strict Schema 2.0.0 Benchmark Artifact & SHA-256 Manifest Verifier.
 *
 * Usage:
 *   node benchmarks/verify-benchmarks.mjs [--results-dir <path>] [--allow-smoke] [--skip-git-freshness]
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PACKAGE_NAME,
  REQUIRED_SUITE_FILES,
  SCHEMA_VERSION,
} from './lib/provenance.mjs';
import {
  isFiniteNonNegative,
  isFinitePositive,
  quantileSorted,
  roundNum,
} from './lib/stats.mjs';

const BENCH_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(BENCH_DIR, '..');
const DEFAULT_RESULTS_DIR = path.join(BENCH_DIR, 'results');

const EXPECTED_DIALECTS = [
  'sqlite',
  'duckdb',
  'opensearch_dsl',
  'splunk_spl',
  'sentinel_kql',
  'qradar_aql',
];

const EXPECTED_PIN_SPECS = {
  c0: { procCpusAllowedList: '0', availableParallelism: 1 },
  'c0-7': { procCpusAllowedList: '0-7', availableParallelism: 8 },
};

const SEED_EXPECTED = 20261215;

function printUsage() {
  process.stdout.write(
    [
      'J-Sigma Schema 2.0.0 Benchmark Verifier',
      '',
      'Usage:',
      '  node benchmarks/verify-benchmarks.mjs [--results-dir <path>] [--allow-smoke] [--skip-git-freshness]',
      '',
      'Options:',
      '  --results-dir <path>   Directory containing 6 suite JSON files and SHA256SUMS.txt',
      '  --allow-smoke          Permit mode === "smoke" reports and bypass CV <= 15% full gate',
      '  --skip-git-freshness   Skip git commit ancestor / code-diff freshness checks',
      '  -h, --help             Show help',
      '',
    ].join('\n'),
  );
}

function parseArgs(argv) {
  const opts = {
    resultsDir: DEFAULT_RESULTS_DIR,
    allowSmoke: false,
    skipGitFreshness: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') continue;
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--allow-smoke') {
      opts.allowSmoke = true;
    } else if (arg === '--skip-git-freshness') {
      opts.skipGitFreshness = true;
    } else if (arg === '--results-dir') {
      if (i + 1 >= argv.length) {
        throw new Error('ERR_BENCH_ARGS: Missing value for --results-dir');
      }
      i += 1;
      opts.resultsDir = path.resolve(argv[i]);
    } else {
      throw new Error(`ERR_BENCH_ARGS: Unknown option '${arg}'`);
    }
  }
  return opts;
}

function isPlainObject(val) {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function isNonEmptyString(val) {
  return typeof val === 'string' && val.trim().length > 0;
}

function nearlyEqual(reported, expected, absFallback = 0.0002, relMax = 0.005) {
  const diff = Math.abs(reported - expected);
  if (diff <= absFallback) return true;
  if (expected === 0) return false;
  return diff / Math.abs(expected) < relMax;
}

function validateLatencyDistribution(fileName, label, dist, allowSmoke, errors) {
  if (!isPlainObject(dist)) {
    errors.push(`${fileName}: ${label} must be an object`);
    return false;
  }

  if (!Number.isInteger(dist.warmupIterations) || dist.warmupIterations < 5) {
    errors.push(`${fileName}: ${label}.warmupIterations must be >= 5 (got ${String(dist.warmupIterations)})`);
  }
  if (dist.discardedWarmup !== true) {
    errors.push(`${fileName}: ${label}.discardedWarmup must be true`);
  }
  if (!Number.isInteger(dist.measuredIterations) || dist.measuredIterations < 10) {
    errors.push(`${fileName}: ${label}.measuredIterations must be >= 10 (got ${String(dist.measuredIterations)})`);
  }
  if (!Array.isArray(dist.samplesMs) || dist.samplesMs.length !== dist.measuredIterations) {
    errors.push(
      `${fileName}: ${label}.samplesMs length (${Array.isArray(dist.samplesMs) ? dist.samplesMs.length : 'non-array'}) must equal measuredIterations (${String(dist.measuredIterations)})`,
    );
    return false;
  }

  for (let i = 0; i < dist.samplesMs.length; i += 1) {
    if (!isFinitePositive(dist.samplesMs[i])) {
      errors.push(`${fileName}: ${label}.samplesMs[${i}] must be a positive finite number (got ${String(dist.samplesMs[i])})`);
      return false;
    }
  }

  const posFields = ['minMs', 'q25Ms', 'p50Ms', 'q75Ms', 'p95Ms', 'p99Ms', 'maxMs', 'meanMs'];
  for (const field of posFields) {
    if (!isFinitePositive(dist[field])) {
      errors.push(`${fileName}: ${label}.${field} must be positive finite (got ${String(dist[field])})`);
      return false;
    }
  }
  const nonNegFields = ['iqrMs', 'stdDevMs', 'cvPct'];
  for (const field of nonNegFields) {
    if (!isFiniteNonNegative(dist[field])) {
      errors.push(`${fileName}: ${label}.${field} must be non-negative finite (got ${String(dist[field])})`);
      return false;
    }
  }

  const monoOk =
    dist.minMs > 0 &&
    dist.minMs <= dist.q25Ms &&
    dist.q25Ms <= dist.p50Ms &&
    dist.p50Ms <= dist.q75Ms &&
    dist.q75Ms <= dist.p95Ms &&
    dist.p95Ms <= dist.p99Ms &&
    dist.p99Ms <= dist.maxMs;
  if (!monoOk) {
    errors.push(
      `${fileName}: ${label} violated monotonicity 0 < minMs <= q25Ms <= p50Ms <= q75Ms <= p95Ms <= p99Ms <= maxMs`,
    );
  }

  if (Math.abs(dist.iqrMs - (dist.q75Ms - dist.q25Ms)) > 0.001) {
    errors.push(
      `${fileName}: ${label}.iqrMs (${dist.iqrMs}) differs from q75Ms - q25Ms (${dist.q75Ms - dist.q25Ms})`,
    );
  }

  const sorted = [...dist.samplesMs].sort((a, b) => a - b);
  const n = sorted.length;
  const exp = {
    minMs: sorted[0],
    q25Ms: quantileSorted(sorted, 0.25),
    p50Ms: quantileSorted(sorted, 0.5),
    q75Ms: quantileSorted(sorted, 0.75),
    p95Ms: quantileSorted(sorted, 0.95),
    p99Ms: quantileSorted(sorted, 0.99),
    maxMs: sorted[n - 1],
    meanMs: sorted.reduce((acc, v) => acc + v, 0) / n,
  };
  const variance =
    n > 1 ? sorted.reduce((acc, v) => acc + (v - exp.meanMs) ** 2, 0) / (n - 1) : 0;
  exp.stdDevMs = Math.sqrt(variance);
  const expCvRaw = exp.meanMs > 0 ? (exp.stdDevMs / exp.meanMs) * 100 : 0;
  const expMeanRounded = roundNum(exp.meanMs, 4);
  const expStdDevRounded = roundNum(exp.stdDevMs, 4);
  const expCvFromRounded = expMeanRounded > 0 ? (expStdDevRounded / expMeanRounded) * 100 : 0;

  for (const [key, expected] of Object.entries(exp)) {
    if (!nearlyEqual(dist[key], expected, 0.0002, 0.005)) {
      errors.push(
        `${fileName}: ${label}.${key} (${dist[key]}) disagrees with samplesMs recomputation (${expected}) by >= 0.5%`,
      );
    }
  }
  if (
    !nearlyEqual(dist.cvPct, expCvRaw, 0.0002, 0.005) &&
    !nearlyEqual(dist.cvPct, expCvFromRounded, 0.0002, 0.005)
  ) {
    errors.push(
      `${fileName}: ${label}.cvPct (${dist.cvPct}) disagrees with samplesMs recomputation (${expCvFromRounded}) by >= 0.5%`,
    );
  }

  if (!allowSmoke && dist.cvPct > 15.0) {
    errors.push(`${fileName}: ${label}.cvPct (${dist.cvPct}%) exceeds 15.0% full-run stability cap`);
  }

  return true;
}

function validateThroughput(fileName, label, tp, pairedDist, errors) {
  if (!isPlainObject(tp)) {
    errors.push(`${fileName}: ${label} must be an object`);
    return false;
  }

  for (const key of ['unitCount', 'p50PerSec', 'meanPerSec', 'p95PerSec', 'p99PerSec']) {
    if (!isFinitePositive(tp[key])) {
      errors.push(`${fileName}: ${label}.${key} must be positive finite (got ${String(tp[key])})`);
      return false;
    }
  }

  if (!(tp.p99PerSec <= tp.p95PerSec && tp.p95PerSec <= tp.p50PerSec)) {
    errors.push(
      `${fileName}: ${label} throughput ordering violated (require p99PerSec <= p95PerSec <= p50PerSec; got ${tp.p99PerSec} / ${tp.p95PerSec} / ${tp.p50PerSec})`,
    );
  }

  if (pairedDist && isPlainObject(pairedDist)) {
    const pairs = [
      ['p50PerSec', pairedDist.p50Ms],
      ['meanPerSec', pairedDist.meanMs],
      ['p95PerSec', pairedDist.p95Ms],
      ['p99PerSec', pairedDist.p99Ms],
    ];
    for (const [tpKey, latMs] of pairs) {
      if (!isFinitePositive(latMs)) continue;
      const expected = tp.unitCount / (latMs / 1000);
      if (!nearlyEqual(tp[tpKey], expected, 0.006, 0.005)) {
        errors.push(
          `${fileName}: ${label}.${tpKey} (${tp[tpKey]}) drifts >= 0.5% from unitCount / (${latMs}ms / 1000) = ${expected}`,
        );
      }
    }
  }

  return true;
}

function isDistCandidate(obj) {
  return (
    isPlainObject(obj) &&
    ('samplesMs' in obj || ('p50Ms' in obj && 'measuredIterations' in obj))
  );
}

function isThroughputCandidate(obj) {
  return (
    isPlainObject(obj) &&
    'p50PerSec' in obj &&
    'p95PerSec' in obj &&
    'unitCount' in obj
  );
}

function scanAllDistributionsAndThroughputs(fileName, rootObj, allowSmoke, errors) {
  let distCount = 0;
  let tpCount = 0;
  const visited = new Set();

  const walk = (node, nodePath) => {
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${nodePath}[${i}]`);
      }
      return;
    }
    if (!isPlainObject(node)) return;

    if (isDistCandidate(node)) {
      if (!visited.has(node)) {
        visited.add(node);
        distCount += 1;
        validateLatencyDistribution(fileName, nodePath, node, allowSmoke, errors);
      }
    }
    if (isThroughputCandidate(node)) {
      if (!visited.has(node)) {
        visited.add(node);
        tpCount += 1;
        validateThroughput(fileName, nodePath, node, null, errors);
      }
    }

    // Check explicit sibling pairings commonly used across suites
    if (isDistCandidate(node) && isThroughputCandidate(node.throughput)) {
      validateThroughput(fileName, `${nodePath}.throughput`, node.throughput, node, errors);
    }
    if (isPlainObject(node.latency) && isPlainObject(node.throughput)) {
      validateThroughput(fileName, `${nodePath}.throughput`, node.throughput, node.latency, errors);
    }
    if (isPlainObject(node.dist) && isPlainObject(node.throughput)) {
      validateThroughput(fileName, `${nodePath}.throughput`, node.throughput, node.dist, errors);
    }
    if (isPlainObject(node.latencyDistribution) && isPlainObject(node.throughput)) {
      validateThroughput(
        fileName,
        `${nodePath}.throughput`,
        node.throughput,
        node.latencyDistribution,
        errors,
      );
    }
    if (isPlainObject(node.ingestLatency) && isPlainObject(node.ingestThroughput)) {
      validateThroughput(
        fileName,
        `${nodePath}.ingestThroughput`,
        node.ingestThroughput,
        node.ingestLatency,
        errors,
      );
    }
    if (isPlainObject(node.evalLatency) && isPlainObject(node.evalThroughput)) {
      validateThroughput(
        fileName,
        `${nodePath}.evalThroughput`,
        node.evalThroughput,
        node.evalLatency,
        errors,
      );
    }

    for (const [k, v] of Object.entries(node)) {
      if (v && typeof v === 'object') {
        walk(v, `${nodePath}.${k}`);
      }
    }
  };

  walk(rootObj, '$');
  if (distCount === 0) {
    errors.push(`${fileName}: contains 0 latency distribution objects`);
  }
  if (tpCount === 0) {
    errors.push(`${fileName}: contains 0 throughput objects`);
  }
}

function resolveDistAndThroughput(container) {
  if (!isPlainObject(container)) return { dist: null, tp: null };
  const dist = isDistCandidate(container.latency)
    ? container.latency
    : isDistCandidate(container.dist)
      ? container.dist
      : isDistCandidate(container.latencyDistribution)
        ? container.latencyDistribution
        : isDistCandidate(container)
          ? container
          : null;
  const tp = isThroughputCandidate(container.throughput)
    ? container.throughput
    : isThroughputCandidate(container)
      ? container
      : null;
  return { dist, tp };
}

function validateCommonProvenance(fileName, data, allowSmoke, errors) {
  if (!isPlainObject(data)) {
    errors.push(`${fileName}: JSON root must be an object`);
    return false;
  }

  if (data.schemaVersion !== SCHEMA_VERSION) {
    errors.push(
      `${fileName}: schemaVersion must be '${SCHEMA_VERSION}' (got ${String(data.schemaVersion)})`,
    );
  }
  if (data.packageName !== PACKAGE_NAME) {
    errors.push(
      `${fileName}: packageName must be '${PACKAGE_NAME}' (got ${String(data.packageName)})`,
    );
  }
  if (!isNonEmptyString(data.packageVersion)) {
    errors.push(`${fileName}: packageVersion must be a non-empty string`);
  }
  if (data.ok !== true) {
    errors.push(`${fileName}: expected ok === true (got ${String(data.ok)})`);
  }
  if (data.wanGuardActive !== true) {
    errors.push(`${fileName}: expected wanGuardActive === true (got ${String(data.wanGuardActive)})`);
  }
  if (data.wanEgressBytes !== 0) {
    errors.push(`${fileName}: expected wanEgressBytes === 0 (got ${String(data.wanEgressBytes)})`);
  }
  if (data.wanBlockedAttempts !== 0) {
    errors.push(
      `${fileName}: expected wanBlockedAttempts === 0 (got ${String(data.wanBlockedAttempts)})`,
    );
  }
  if (data.gpuUsedMiB !== 0) {
    errors.push(`${fileName}: expected gpuUsedMiB === 0 (got ${String(data.gpuUsedMiB)})`);
  }
  if (data.prng !== 'mulberry32') {
    errors.push(`${fileName}: expected prng === 'mulberry32' (got ${String(data.prng)})`);
  }
  if (data.seed !== SEED_EXPECTED) {
    errors.push(`${fileName}: expected seed === ${SEED_EXPECTED} (got ${String(data.seed)})`);
  }

  if (data.mode !== 'full' && data.mode !== 'smoke') {
    errors.push(`${fileName}: mode must be 'full' or 'smoke' (got ${String(data.mode)})`);
  } else if (data.mode === 'smoke' && !allowSmoke) {
    errors.push(`${fileName}: smoke report rejected without --allow-smoke`);
  }

  if (!isPlainObject(data.envPre)) {
    errors.push(`${fileName}: envPre must be an object`);
  }
  if (!isPlainObject(data.envPost)) {
    errors.push(`${fileName}: envPost must be an object`);
  }
  if (!isNonEmptyString(data.procCpusAllowedList)) {
    errors.push(`${fileName}: procCpusAllowedList must be a non-empty string`);
  }
  if (!isFinitePositive(data.availableParallelism)) {
    errors.push(`${fileName}: availableParallelism must be positive finite`);
  }

  if (isNonEmptyString(data.pinLabel) && data.pinLabel in EXPECTED_PIN_SPECS) {
    const spec = EXPECTED_PIN_SPECS[data.pinLabel];
    if (data.procCpusAllowedList !== spec.procCpusAllowedList) {
      errors.push(
        `${fileName}: pinLabel='${data.pinLabel}' requires procCpusAllowedList === '${spec.procCpusAllowedList}' (got '${String(data.procCpusAllowedList)}')`,
      );
    }
    if (data.availableParallelism !== spec.availableParallelism) {
      errors.push(
        `${fileName}: pinLabel='${data.pinLabel}' requires availableParallelism === ${spec.availableParallelism} (got ${String(data.availableParallelism)})`,
      );
    }
  }

  for (const hashField of ['eventCorpusSha256', 'ruleCorpusSha256', 'corpusSha256']) {
    if (!isNonEmptyString(data[hashField])) {
      errors.push(`${fileName}: ${hashField} must be a non-empty string`);
    }
  }

  return true;
}

function validateSuite1(fileName, data, allowSmoke, errors) {
  if (data.suiteId !== 'suite1-engine-shootout') {
    errors.push(`${fileName}: expected suiteId === 'suite1-engine-shootout' (got ${String(data.suiteId)})`);
  }
  const expectedPin = fileName.includes('-c0-7.') ? 'c0-7' : 'c0';
  if (data.pinLabel !== expectedPin) {
    errors.push(`${fileName}: expected pinLabel === '${expectedPin}' (got ${String(data.pinLabel)})`);
  }

  const cs = data.coldStarts;
  if (!isPlainObject(cs)) {
    errors.push(`${fileName}: missing coldStarts object`);
  } else {
    const cli = cs.cliVersionColdStart;
    if (!isPlainObject(cli)) {
      errors.push(`${fileName}: missing coldStarts.cliVersionColdStart`);
    } else {
      if (cli.targetBinary !== 'dist/src/core/cli-bin.js') {
        errors.push(
          `${fileName}: coldStarts.cliVersionColdStart.targetBinary must be 'dist/src/core/cli-bin.js' (got ${String(cli.targetBinary)})`,
        );
      }
      if (cli.stderrBytes !== 0) {
        errors.push(
          `${fileName}: coldStarts.cliVersionColdStart.stderrBytes must be 0 (got ${String(cli.stderrBytes)})`,
        );
      }
    }

    for (const key of [
      'cliVersionColdStart',
      'esmImportAndFirst6DialectCompile',
      'sqliteEngineInit',
      'duckdbEngineInit',
    ]) {
      const probe = cs[key];
      if (!isPlainObject(probe)) {
        errors.push(`${fileName}: missing coldStarts.${key}`);
        continue;
      }
      if (!isFinitePositive(probe.peakVmHwmKiB)) {
        errors.push(`${fileName}: coldStarts.${key}.peakVmHwmKiB must be > 0`);
      }
      if (probe.measuredBeforeClose !== true) {
        errors.push(`${fileName}: coldStarts.${key}.measuredBeforeClose must be true`);
      }
      const { dist } = resolveDistAndThroughput(probe);
      if (!dist) {
        errors.push(`${fileName}: coldStarts.${key} missing latency distribution`);
      } else {
        validateLatencyDistribution(fileName, `coldStarts.${key}`, dist, allowSmoke, errors);
      }
    }
  }

  const ct = data.compilationThroughput;
  const dialectMap = isPlainObject(ct?.byDialect) ? ct.byDialect : ct?.dialects;
  if (!isPlainObject(ct) || !isPlainObject(dialectMap)) {
    errors.push(`${fileName}: missing compilationThroughput.byDialect`);
  } else {
    for (const d of EXPECTED_DIALECTS) {
      const entry = dialectMap[d];
      if (!isPlainObject(entry)) {
        errors.push(`${fileName}: compilationThroughput.byDialect missing '${d}'`);
        continue;
      }
      const { dist, tp } = resolveDistAndThroughput(entry);
      if (!dist || !tp) {
        errors.push(`${fileName}: compilationThroughput.byDialect.${d} missing latency or throughput`);
      } else {
        validateLatencyDistribution(fileName, `compilationThroughput.byDialect.${d}.latency`, dist, allowSmoke, errors);
        validateThroughput(fileName, `compilationThroughput.byDialect.${d}.throughput`, tp, dist, errors);
      }
    }
    const comb = ct.combinedAll6Dialects;
    if (!isPlainObject(comb)) {
      errors.push(`${fileName}: missing compilationThroughput.combinedAll6Dialects`);
    } else {
      const { dist, tp } = resolveDistAndThroughput(comb);
      if (!dist || !tp) {
        errors.push(`${fileName}: compilationThroughput.combinedAll6Dialects missing latency or throughput`);
      } else {
        validateLatencyDistribution(fileName, 'compilationThroughput.combinedAll6Dialects.latency', dist, allowSmoke, errors);
        validateThroughput(fileName, 'compilationThroughput.combinedAll6Dialects.throughput', tp, dist, errors);
      }
    }
  }
}

function validateSuite2(fileName, data, allowSmoke, errors) {
  if (data.suiteId !== 'suite2-sigmahq-coverage') {
    errors.push(`${fileName}: expected suiteId === 'suite2-sigmahq-coverage' (got ${String(data.suiteId)})`);
  }
  if (!isFinitePositive(data.peakVmHwmKiB)) {
    errors.push(`${fileName}: peakVmHwmKiB must be > 0`);
  }
  if (data.measuredBeforeClose !== true) {
    errors.push(`${fileName}: measuredBeforeClose must be true`);
  }
  if (!isPlainObject(data.coverage)) {
    errors.push(`${fileName}: missing coverage object`);
  }
  if (!isPlainObject(data.windowsVsNonWindows)) {
    errors.push(`${fileName}: missing windowsVsNonWindows object`);
  }
  if (!isPlainObject(data.errorHistogram)) {
    errors.push(`${fileName}: missing errorHistogram object`);
  }

  const ct = data.compilationThroughput;
  const dialectMap = isPlainObject(ct?.byDialect) ? ct.byDialect : ct?.dialects;
  if (!isPlainObject(ct) || !isPlainObject(dialectMap)) {
    errors.push(`${fileName}: missing compilationThroughput.byDialect`);
  } else {
    for (const d of EXPECTED_DIALECTS) {
      const entry = dialectMap[d];
      if (!isPlainObject(entry)) {
        errors.push(`${fileName}: compilationThroughput.byDialect missing '${d}'`);
        continue;
      }
      const { dist, tp } = resolveDistAndThroughput(entry);
      if (!dist || !tp) {
        errors.push(`${fileName}: compilationThroughput.byDialect.${d} missing latency or throughput`);
      } else {
        validateLatencyDistribution(fileName, `compilationThroughput.byDialect.${d}.latency`, dist, allowSmoke, errors);
        validateThroughput(fileName, `compilationThroughput.byDialect.${d}.throughput`, tp, dist, errors);
      }
    }
    const comb = ct.combinedAll6Dialects;
    if (!isPlainObject(comb)) {
      errors.push(`${fileName}: missing compilationThroughput.combinedAll6Dialects`);
    } else {
      const { dist, tp } = resolveDistAndThroughput(comb);
      if (!dist || !tp) {
        errors.push(`${fileName}: compilationThroughput.combinedAll6Dialects missing latency or throughput`);
      } else {
        validateLatencyDistribution(fileName, 'compilationThroughput.combinedAll6Dialects.latency', dist, allowSmoke, errors);
        validateThroughput(fileName, 'compilationThroughput.combinedAll6Dialects.throughput', tp, dist, errors);
      }
    }
  }
}

function validateSuite3(fileName, data, allowSmoke, errors) {
  if (data.suiteId !== 'suite3-scale-crossover') {
    errors.push(`${fileName}: expected suiteId === 'suite3-scale-crossover' (got ${String(data.suiteId)})`);
  }
  const expectedPin = fileName.includes('-c0-7.') ? 'c0-7' : 'c0';
  if (data.pinLabel !== expectedPin) {
    errors.push(`${fileName}: expected pinLabel === '${expectedPin}' (got ${String(data.pinLabel)})`);
  }

  if (!Array.isArray(data.cells) || data.cells.length === 0) {
    errors.push(`${fileName}: cells must be a non-empty array`);
    return;
  }

  const cellsByPair = new Map();
  for (let i = 0; i < data.cells.length; i += 1) {
    const cell = data.cells[i];
    if (!isPlainObject(cell)) {
      errors.push(`${fileName}: cells[${i}] must be an object`);
      continue;
    }
    if (!isFinitePositive(cell.peakVmHwmKiB)) {
      errors.push(`${fileName}: cells[${i}].peakVmHwmKiB must be > 0`);
    }
    if (cell.measuredBeforeClose !== true) {
      errors.push(`${fileName}: cells[${i}].measuredBeforeClose must be true`);
    }

    const sel = cell.selectivity;
    if (!isPlainObject(sel)) {
      errors.push(`${fileName}: cells[${i}].selectivity missing`);
    } else {
      if (sel.rulesWithZeroMatches !== 0) {
        errors.push(`${fileName}: cells[${i}].selectivity.rulesWithZeroMatches must be 0`);
      }
      if (sel.rulesAt100PctMatches !== 0) {
        errors.push(`${fileName}: cells[${i}].selectivity.rulesAt100PctMatches must be 0`);
      }
      if (!isFinitePositive(sel.minRuleSelectivityPct) || sel.minRuleSelectivityPct < 0.5) {
        errors.push(
          `${fileName}: cells[${i}].selectivity.minRuleSelectivityPct must be >= 0.5 (got ${String(sel.minRuleSelectivityPct)})`,
        );
      }
      if (!isFinitePositive(sel.maxRuleSelectivityPct) || sel.maxRuleSelectivityPct > 5.0) {
        errors.push(
          `${fileName}: cells[${i}].selectivity.maxRuleSelectivityPct must be <= 5.0 (got ${String(sel.maxRuleSelectivityPct)})`,
        );
      }
    }

    // Validate ingest & evaluation paired metrics (required on every cell)
    const ingestPair = cell.ingest ?? (cell.ingestLatency || cell.ingestThroughput ? { latency: cell.ingestLatency, throughput: cell.ingestThroughput } : null);
    const evalPair = cell.evaluate ?? cell.eval ?? (cell.evalLatency || cell.evalThroughput || cell.evaluateLatency || cell.evaluateThroughput ? { latency: cell.evalLatency ?? cell.evaluateLatency, throughput: cell.evalThroughput ?? cell.evaluateThroughput } : null);

    for (const [subName, pairContainer] of [
      ['ingest', ingestPair],
      ['evaluate', evalPair],
    ]) {
      const { dist, tp } = resolveDistAndThroughput(pairContainer);
      if (!dist || !tp) {
        errors.push(`${fileName}: cells[${i}].${subName} missing latency or throughput`);
      } else {
        validateLatencyDistribution(fileName, `cells[${i}].${subName}.latency`, dist, allowSmoke, errors);
        validateThroughput(fileName, `cells[${i}].${subName}.throughput`, tp, dist, errors);
      }
    }

    if (isFinitePositive(cell.eventCount) && isFinitePositive(cell.ruleCount) && isNonEmptyString(cell.engine)) {
      const key = `${cell.eventCount}x${cell.ruleCount}`;
      if (!cellsByPair.has(key)) cellsByPair.set(key, {});
      cellsByPair.get(key)[cell.engine] = cell;
    }
  }

  for (const [key, pair] of cellsByPair.entries()) {
    if (pair.sqlite && pair.duckdb) {
      if (pair.sqlite.exactParity !== true && pair.duckdb.exactParity !== true) {
        // Also accept parity field on pair or explicit parityChecks array below
        if (pair.sqlite.matchSetSha256 !== pair.duckdb.matchSetSha256) {
          errors.push(`${fileName}: parity mismatch on ${key} between sqlite and duckdb`);
        }
      }
      if (
        isNonEmptyString(pair.sqlite.matchSetSha256) &&
        isNonEmptyString(pair.duckdb.matchSetSha256) &&
        pair.sqlite.matchSetSha256 !== pair.duckdb.matchSetSha256
      ) {
        errors.push(`${fileName}: matchSetSha256 mismatch on ${key} between sqlite and duckdb`);
      }
      if ('exactParity' in pair.sqlite && pair.sqlite.exactParity !== true) {
        errors.push(`${fileName}: sqlite cell ${key} exactParity must be true`);
      }
      if ('exactParity' in pair.duckdb && pair.duckdb.exactParity !== true) {
        errors.push(`${fileName}: duckdb cell ${key} exactParity must be true`);
      }
    }
  }

  const parityChecks = data.parityChecks ?? data.parityComparisons;
  if (!Array.isArray(parityChecks) || parityChecks.length === 0) {
    errors.push(`${fileName}: parityChecks must be a non-empty array`);
  } else {
    for (let i = 0; i < parityChecks.length; i += 1) {
      if (parityChecks[i]?.exactParity !== true) {
        errors.push(`${fileName}: parityChecks[${i}].exactParity must be true`);
      }
    }
  }
}

function validateSuite4(fileName, data, allowSmoke, errors) {
  if (data.suiteId !== 'suite4-adversarial-portability') {
    errors.push(`${fileName}: expected suiteId === 'suite4-adversarial-portability' (got ${String(data.suiteId)})`);
  }

  const redos = data.redosTorture;
  if (!isPlainObject(redos)) {
    errors.push(`${fileName}: missing redosTorture object`);
  } else {
    if (redos.allRejectedWithExpectedCode !== true) {
      errors.push(`${fileName}: redosTorture.allRejectedWithExpectedCode must be true`);
    }
    if (redos.wildcard50Over10kAsMatched !== false) {
      errors.push(`${fileName}: redosTorture.wildcard50Over10kAsMatched must be false`);
    }
    if (!isFinitePositive(redos.singleCallWorstCaseP99Ms) || redos.singleCallWorstCaseP99Ms >= 5.0) {
      errors.push(
        `${fileName}: redosTorture.singleCallWorstCaseP99Ms must be < 5.0 ms (got ${String(redos.singleCallWorstCaseP99Ms)})`,
      );
    }
    const { dist, tp } = resolveDistAndThroughput(redos.batch ?? redos);
    if (dist) {
      validateLatencyDistribution(fileName, 'redosTorture.latency', dist, allowSmoke, errors);
      if (tp) {
        validateThroughput(fileName, 'redosTorture.throughput', tp, dist, errors);
      }
    }
  }

  const wan = data.wanProbe;
  if (!isPlainObject(wan)) {
    errors.push(`${fileName}: missing wanProbe object`);
  } else {
    if (wan.allSurfacesBlocked !== true) {
      errors.push(`${fileName}: wanProbe.allSurfacesBlocked must be true`);
    }
    if (wan.probedSurfacesCount !== 12) {
      errors.push(`${fileName}: wanProbe.probedSurfacesCount must be 12 (got ${String(wan.probedSurfacesCount)})`);
    }
    if (wan.wanBlockedAttemptsAfterReset !== 0) {
      errors.push(
        `${fileName}: wanProbe.wanBlockedAttemptsAfterReset must be 0 (got ${String(wan.wanBlockedAttemptsAfterReset)})`,
      );
    }
  }

  const omit = data.omitOptional;
  if (!isPlainObject(omit)) {
    errors.push(`${fileName}: missing omitOptional object`);
  } else {
    if (omit.errDuckDbUnavailableVerified !== true) {
      errors.push(`${fileName}: omitOptional.errDuckDbUnavailableVerified must be true`);
    }
    if (!isPlainObject(omit.sqliteOnly) || !isFinitePositive(omit.sqliteOnly.peakVmHwmKiB)) {
      errors.push(`${fileName}: omitOptional.sqliteOnly.peakVmHwmKiB must be > 0`);
    } else if (omit.sqliteOnly.measuredBeforeClose !== true) {
      errors.push(`${fileName}: omitOptional.sqliteOnly.measuredBeforeClose must be true`);
    }
    if (!isPlainObject(omit.duckdbEnabled) || !isFinitePositive(omit.duckdbEnabled.peakVmHwmKiB)) {
      errors.push(`${fileName}: omitOptional.duckdbEnabled.peakVmHwmKiB must be > 0`);
    } else if (omit.duckdbEnabled.measuredBeforeClose !== true) {
      errors.push(`${fileName}: omitOptional.duckdbEnabled.measuredBeforeClose must be true`);
    }
  }
}

function checkGitFreshness(fileName, gitCommitSha, errors) {
  if (!fs.existsSync(path.join(REPO_ROOT, '.git'))) {
    return;
  }
  if (!isNonEmptyString(gitCommitSha) || !/^[0-9a-f]{40}$/i.test(gitCommitSha)) {
    errors.push(`${fileName}: gitCommitSha must be a 40-char hex SHA (got ${String(gitCommitSha)})`);
    return;
  }
  try {
    execFileSync('git', ['merge-base', '--is-ancestor', gitCommitSha, 'HEAD'], {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    errors.push(`${fileName}: gitCommitSha ${gitCommitSha} is not an ancestor of HEAD`);
    return;
  }

  try {
    const diffOut = execFileSync(
      'git',
      [
        'diff',
        '--name-only',
        `${gitCommitSha}..HEAD`,
        '--',
        'src/',
        'package.json',
        'pnpm-lock.yaml',
        'benchmarks/run-benchmarks.mjs',
        'benchmarks/lib/',
        'benchmarks/verify-benchmarks.mjs',
        'benchmarks/suite1-engine-shootout.mjs',
        'benchmarks/suite2-sigmahq-coverage.mjs',
        'benchmarks/suite3-scale-crossover.mjs',
        'benchmarks/suite4-adversarial-portability.mjs',
      ],
      { cwd: REPO_ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    )
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (diffOut.length > 0) {
      errors.push(
        `${fileName}: gitCommitSha ${gitCommitSha} is stale; changed files since commit: ${diffOut.join(', ')}`,
      );
    }
  } catch (err) {
    errors.push(
      `${fileName}: git freshness check failed (${err instanceof Error ? err.message : String(err)})`,
    );
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  const resultsDir = opts.resultsDir;
  if (!fs.existsSync(resultsDir) || !fs.statSync(resultsDir).isDirectory()) {
    console.error(`❌ [bench:verify] Results directory does not exist: ${resultsDir}`);
    process.exit(1);
  }

  const shaManifestPath = path.join(resultsDir, 'SHA256SUMS.txt');
  if (!fs.existsSync(shaManifestPath)) {
    console.error(`❌ [bench:verify] Missing SHA256SUMS.txt in ${resultsDir}`);
    process.exit(1);
  }

  const manifestRaw = fs.readFileSync(shaManifestPath, 'utf8');
  const lines = manifestRaw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    console.error('❌ [bench:verify] SHA256SUMS.txt contains 0 entries');
    process.exit(1);
  }

  const errors = [];
  const manifestSet = new Set();
  const parsedReports = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const match = /^([0-9a-f]{64})\s+\*?([^\s/\\][^\s]*)$/i.exec(line);
    if (!match) {
      errors.push(`SHA256SUMS.txt line ${i + 1}: invalid sha256sum format "${line}"`);
      continue;
    }
    const expectedSha = match[1].toLowerCase();
    const relName = match[2];
    if (relName.includes('..') || relName.includes('/') || relName.includes('\\')) {
      errors.push(`SHA256SUMS.txt line ${i + 1}: path traversal forbidden ("${relName}")`);
      continue;
    }
    if (manifestSet.has(relName)) {
      errors.push(`SHA256SUMS.txt line ${i + 1}: duplicate file entry "${relName}"`);
      continue;
    }
    manifestSet.add(relName);

    const filePath = path.join(resultsDir, relName);
    if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
      errors.push(`${relName}: listed in SHA256SUMS.txt but missing from results directory`);
      continue;
    }

    const buf = fs.readFileSync(filePath);
    const actualSha = crypto.createHash('sha256').update(buf).digest('hex');
    if (actualSha !== expectedSha) {
      errors.push(`${relName}: SHA-256 mismatch (expected ${expectedSha}, got ${actualSha})`);
      continue;
    }

    if (!relName.endsWith('.json')) {
      errors.push(`${relName}: unexpected non-JSON file in SHA256SUMS.txt`);
      continue;
    }

    try {
      const parsed = JSON.parse(buf.toString('utf8'));
      parsedReports.set(relName, parsed);
    } catch (err) {
      errors.push(`${relName}: invalid JSON (${err instanceof Error ? err.message : String(err)})`);
    }
  }

  // Enforce strict 1:1 set equality across resultsDir *.json, SHA256SUMS.txt, and REQUIRED_SUITE_FILES
  const actualJsonFiles = new Set(
    fs
      .readdirSync(resultsDir, { withFileTypes: true })
      .filter((ent) => ent.isFile() && ent.name.endsWith('.json'))
      .map((ent) => ent.name),
  );
  const requiredSet = new Set(REQUIRED_SUITE_FILES);

  for (const actual of actualJsonFiles) {
    if (!manifestSet.has(actual)) {
      errors.push(`${actual}: unlisted .json file in resultsDir not present in SHA256SUMS.txt`);
    }
    if (!requiredSet.has(actual)) {
      errors.push(`${actual}: forbidden or unexpected .json file in resultsDir (expected only the 6 Schema 2.0.0 suite files)`);
    }
  }
  for (const reqFile of REQUIRED_SUITE_FILES) {
    if (!actualJsonFiles.has(reqFile)) {
      errors.push(`${reqFile}: missing required Schema 2.0.0 suite JSON in resultsDir`);
    }
    if (!manifestSet.has(reqFile)) {
      errors.push(`${reqFile}: missing required entry in SHA256SUMS.txt`);
    }
  }

  for (const [fileName, data] of parsedReports.entries()) {
    const okRoot = validateCommonProvenance(fileName, data, opts.allowSmoke, errors);
    if (!okRoot) continue;

    scanAllDistributionsAndThroughputs(fileName, data, opts.allowSmoke, errors);

    if (fileName === 'suite1-shootout-c0.json' || fileName === 'suite1-shootout-c0-7.json') {
      validateSuite1(fileName, data, opts.allowSmoke, errors);
    } else if (fileName === 'suite2-sigmahq-coverage.json') {
      validateSuite2(fileName, data, opts.allowSmoke, errors);
    } else if (fileName === 'suite3-scale-c0.json' || fileName === 'suite3-scale-c0-7.json') {
      validateSuite3(fileName, data, opts.allowSmoke, errors);
    } else if (fileName === 'suite4-adversarial-portability.json') {
      validateSuite4(fileName, data, opts.allowSmoke, errors);
    }

    if (!opts.skipGitFreshness) {
      checkGitFreshness(fileName, data.gitCommitSha, errors);
    }
  }

  if (errors.length > 0) {
    console.error(`❌ [bench:verify] FAILED with ${errors.length} error(s):`);
    for (const e of errors) {
      console.error(`  - ${e}`);
    }
    process.exit(1);
  }

  console.log(
    `✅ [bench:verify] PASSED (${manifestSet.size}/${REQUIRED_SUITE_FILES.length} Schema ${SCHEMA_VERSION} suite reports SHA-256 verified, wanEgressBytes=0, 0 regressions)`,
  );
}

try {
  main();
} catch (err) {
  console.error(`❌ [bench:verify] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
