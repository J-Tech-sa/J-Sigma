#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Suite 1: Engine Cold-Start Shootout & 6-Dialect Compilation Throughput Benchmark.
 *
 * Usage:
 *   node --import ./scripts/wan-egress-guard.mjs benchmarks/suite1-engine-shootout.mjs \
 *     --pin <label> --out <path> [--smoke] [--duckdb-threads <N>] [--with-pysigma] [--pysigma-python <path>]
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  kqlDialectPlugin,
  qradarAqlDialectPlugin,
  splunkSplDialectPlugin,
} from '@j-tech-sa/sigma';
import {
  buildProvenance,
  DEFAULT_DUCKDB_MEMORY_LIMIT,
  readEnvSnapshot,
  readPackageMeta,
  sha256Hex,
} from './lib/provenance.mjs';
import { computeLatencyDistribution, deriveLatencyThroughput } from './lib/stats.mjs';
import {
  computeCorpusSha256,
  generateCalibratedRuleSet,
  hashRuleSet,
} from './lib/synthetic-generator.mjs';
import { assertWanGuardActive } from './lib/wan-guard-check.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const WAN_GUARD_PATH = path.join(REPO_ROOT, 'scripts', 'wan-egress-guard.mjs');
const CLI_BIN_REL = 'dist/src/core/cli-bin.js';
const CLI_BIN_ABS = path.join(REPO_ROOT, CLI_BIN_REL);

function parseArgs(argv) {
  const opts = {
    pin: 'host',
    out: null,
    smoke: false,
    duckdbThreads: null,
    withPysigma: false,
    pysigmaPython: 'python3',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--pin') {
      opts.pin = argv[++i];
    } else if (a === '--out') {
      opts.out = argv[++i];
    } else if (a === '--smoke') {
      opts.smoke = true;
    } else if (a === '--duckdb-threads') {
      opts.duckdbThreads = Number(argv[++i]);
    } else if (a === '--with-pysigma') {
      opts.withPysigma = true;
    } else if (a === '--pysigma-python') {
      opts.pysigmaPython = argv[++i];
    } else {
      throw new Error(`ERR_BENCH_ARGS: Unknown flag '${a}' in suite1-engine-shootout.mjs`);
    }
  }
  if (!opts.out) {
    throw new Error('ERR_BENCH_ARGS: Missing required --out <path>');
  }
  if (!opts.pin) {
    throw new Error('ERR_BENCH_ARGS: Missing required --pin <label>');
  }
  return opts;
}

function runTimedChild(args, cwd = REPO_ROOT) {
  const t0 = performance.now();
  const res = spawnSync(process.execPath, args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const elapsedMs = performance.now() - t0;
  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    throw new Error(
      `ERR_BENCH_PROBE_FAILED: Child exited with ${String(res.status)}: ${res.stderr || res.stdout}`,
    );
  }
  return {
    elapsedMs,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
  };
}

function measureCliVersionColdStart({ warmupIterations, measuredIterations, expectedVersion }) {
  const samplesMs = [];
  let maxStderrBytes = 0;
  let observedVersion = '';

  const args = ['--import', WAN_GUARD_PATH, CLI_BIN_ABS, '--version'];

  for (let i = 0; i < warmupIterations + measuredIterations; i += 1) {
    const res = runTimedChild(args);
    const stderrBytes = Buffer.byteLength(res.stderr, 'utf8');
    if (stderrBytes > maxStderrBytes) {
      maxStderrBytes = stderrBytes;
    }
    if (stderrBytes !== 0) {
      throw new Error(
        `ERR_BENCH_CLI_STDERR_NONZERO: Expected 0 stderr bytes from ${CLI_BIN_REL} --version, got ${stderrBytes}: ${res.stderr}`,
      );
    }
    observedVersion = res.stdout.trim();
    if (observedVersion !== expectedVersion) {
      throw new Error(
        `ERR_BENCH_CLI_VERSION_MISMATCH: Expected '${expectedVersion}', got '${observedVersion}'`,
      );
    }
    if (i >= warmupIterations) {
      samplesMs.push(res.elapsedMs);
    }
  }

  // Capture /proc/self/status VmHWM via an isolated temporary preload without polluting timed runs
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsigma-cli-hwm-'));
  let peakVmHwmKiB = 0;
  let peakVmRssKiB = 0;
  try {
    const memOutPath = path.join(tmpDir, 'mem.json');
    const preloadPath = path.join(tmpDir, 'hwm-preload.mjs');
    fs.writeFileSync(
      preloadPath,
      [
        "import fs from 'node:fs';",
        "process.on('exit', () => {",
        "  const raw = fs.readFileSync('/proc/self/status', 'utf8');",
        '  const hwm = /^VmHWM:\\s+(\\d+)\\s+kB/m.exec(raw);',
        '  const rss = /^VmRSS:\\s+(\\d+)\\s+kB/m.exec(raw);',
        `  fs.writeFileSync(${JSON.stringify(memOutPath)}, JSON.stringify({`,
        '    peakVmHwmKiB: Number(hwm?.[1] ?? 0),',
        '    peakVmRssKiB: Number(rss?.[1] ?? 0),',
        '  }));',
        '});',
      ].join('\n'),
      'utf8',
    );
    const probeRes = runTimedChild([
      '--import',
      WAN_GUARD_PATH,
      '--import',
      preloadPath,
      CLI_BIN_ABS,
      '--version',
    ]);
    if (Buffer.byteLength(probeRes.stderr, 'utf8') !== 0) {
      throw new Error(`ERR_BENCH_CLI_STDERR_NONZERO: Memory probe emitted stderr: ${probeRes.stderr}`);
    }
    const mem = JSON.parse(fs.readFileSync(memOutPath, 'utf8'));
    peakVmHwmKiB = Number(mem.peakVmHwmKiB);
    peakVmRssKiB = Number(mem.peakVmRssKiB);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  if (!(peakVmHwmKiB > 0)) {
    throw new Error(`ERR_BENCH_MEMORY_PROBE: Expected peakVmHwmKiB > 0, got ${peakVmHwmKiB}`);
  }

  return {
    targetBinary: CLI_BIN_REL,
    stderrBytes: maxStderrBytes,
    versionOutput: observedVersion,
    peakVmHwmKiB,
    peakVmRssKiB,
    measuredBeforeClose: true,
    latency: computeLatencyDistribution(samplesMs, {
      warmupIterations,
      discardedWarmup: true,
    }),
  };
}

function measureInlineNodeProbe({ warmupIterations, measuredIterations, inlineCode, extraMeta = {} }) {
  const samplesMs = [];
  let maxHwmKiB = 0;
  let maxRssKiB = 0;

  const args = ['--import', WAN_GUARD_PATH, '--input-type=module', '-e', inlineCode];

  for (let i = 0; i < warmupIterations + measuredIterations; i += 1) {
    const res = runTimedChild(args);
    const parsed = JSON.parse(res.stdout.trim());
    if (!(Number(parsed.peakVmHwmKiB) > 0)) {
      throw new Error(`ERR_BENCH_MEMORY_PROBE: Probe returned non-positive VmHWM: ${res.stdout}`);
    }
    if (i >= warmupIterations) {
      samplesMs.push(res.elapsedMs);
      if (parsed.peakVmHwmKiB > maxHwmKiB) maxHwmKiB = parsed.peakVmHwmKiB;
      if (parsed.peakVmRssKiB > maxRssKiB) maxRssKiB = parsed.peakVmRssKiB;
    }
  }

  return {
    ...extraMeta,
    peakVmHwmKiB: maxHwmKiB,
    peakVmRssKiB: maxRssKiB,
    measuredBeforeClose: true,
    latency: computeLatencyDistribution(samplesMs, {
      warmupIterations,
      discardedWarmup: true,
    }),
  };
}

function buildProcStatusReaderSnippet() {
  return [
    "import fs from 'node:fs';",
    'function readMem() {',
    "  const raw = fs.readFileSync('/proc/self/status', 'utf8');",
    '  const h = /^VmHWM:\\s+(\\d+)\\s+kB/m.exec(raw);',
    '  const r = /^VmRSS:\\s+(\\d+)\\s+kB/m.exec(raw);',
    '  return { peakVmHwmKiB: Number(h?.[1] ?? 0), peakVmRssKiB: Number(r?.[1] ?? 0) };',
    '}',
  ].join('\n');
}

function compileRuleForDialect(yaml, dialect) {
  if (dialect === 'sqlite' || dialect === 'duckdb' || dialect === 'opensearch_dsl') {
    return compileSigmaRule(yaml, { dialect });
  }
  if (dialect === 'splunk_spl') {
    return compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin);
  }
  if (dialect === 'sentinel_kql') {
    return compileSigmaRuleWithPlugin(yaml, kqlDialectPlugin);
  }
  if (dialect === 'qradar_aql') {
    return compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin);
  }
  throw new Error(`ERR_BENCH_DIALECT: Unknown dialect '${dialect}'`);
}

function benchmarkCompilationThroughput(
  rules,
  { warmupIterations = 5, measuredIterations = 10, batchRepeats = 1 } = {},
) {
  const dialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ];
  // Pre-warm V8 / TurboFan across all 6 dialects before per-dialect timing starts
  for (let w = 0; w < 3; w += 1) {
    for (const dialect of dialects) {
      for (let i = 0; i < rules.length; i += 1) {
        compileRuleForDialect(rules[i].yaml, dialect);
      }
    }
  }
  const byDialect = {};
  const unitsPerPass = rules.length * batchRepeats;

  for (const dialect of dialects) {
    const samplesMs = [];
    let compiledCount = 0;

    for (let iter = 0; iter < warmupIterations + measuredIterations; iter += 1) {
      let okCount = 0;
      const t0 = performance.now();
      for (let rep = 0; rep < batchRepeats; rep += 1) {
        for (let i = 0; i < rules.length; i += 1) {
          const res = compileRuleForDialect(rules[i].yaml, dialect);
          if (!res.valid) {
            throw new Error(
              `ERR_BENCH_COMPILE_FAILED: Rule '${rules[i].ruleId}' failed on '${dialect}': ${res.errors.join('; ')}`,
            );
          }
          if (rep === 0) okCount += 1;
        }
      }
      const elapsedMs = performance.now() - t0;
      compiledCount = okCount;
      if (iter >= warmupIterations) {
        samplesMs.push(elapsedMs);
      }
    }

    const latency = computeLatencyDistribution(samplesMs, {
      warmupIterations,
      discardedWarmup: true,
    });
    const throughput = deriveLatencyThroughput(unitsPerPass, latency);

    byDialect[dialect] = {
      dialect,
      ruleCount: rules.length,
      batchRepeats,
      compiledCount,
      failedCount: 0,
      latency,
      throughput,
    };
  }

  const combinedSamplesMs = [];
  for (let iter = 0; iter < warmupIterations + measuredIterations; iter += 1) {
    const t0 = performance.now();
    for (let rep = 0; rep < batchRepeats; rep += 1) {
      for (const dialect of dialects) {
        for (let i = 0; i < rules.length; i += 1) {
          const res = compileRuleForDialect(rules[i].yaml, dialect);
          if (!res.valid) {
            throw new Error(`ERR_BENCH_COMPILE_FAILED: Combined compile failed on '${dialect}'`);
          }
        }
      }
    }
    const elapsedMs = performance.now() - t0;
    if (iter >= warmupIterations) {
      combinedSamplesMs.push(elapsedMs);
    }
  }

  const combinedUnits = unitsPerPass * dialects.length;
  const combinedLatency = computeLatencyDistribution(combinedSamplesMs, {
    warmupIterations,
    discardedWarmup: true,
  });
  const combinedThroughput = deriveLatencyThroughput(combinedUnits, combinedLatency);

  return {
    ruleCount: rules.length,
    batchRepeats,
    dialectsCount: dialects.length,
    byDialect,
    combinedAll6Dialects: {
      unitCount: combinedUnits,
      latency: combinedLatency,
      throughput: combinedThroughput,
    },
  };
}

function runOptionalPysigmaComparator(opts, rules) {
  if (!opts.withPysigma) {
    return {
      name: 'pySigma',
      status: 'skipped_not_requested',
    };
  }
  const comparatorScript = path.join(REPO_ROOT, 'benchmarks', 'comparators', 'pysigma-comparator.py');
  if (!fs.existsSync(comparatorScript)) {
    return {
      name: 'pySigma',
      status: 'comparator_script_missing',
    };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsigma-pysigma-s1-'));
  try {
    const rulesDir = path.join(tmpDir, 'rules');
    fs.mkdirSync(rulesDir, { recursive: true });
    for (const r of rules) {
      fs.writeFileSync(path.join(rulesDir, `${r.ruleId}.yml`), r.yaml, 'utf8');
    }
    const res = spawnSync(
      opts.pysigmaPython,
      [comparatorScript, '--mode', 'compile', '--rules-dir', rulesDir],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    if (res.error) {
      return {
        name: 'pySigma',
        status: 'unavailable',
        reason: res.error.message,
      };
    }
    const raw = (res.stdout ?? '').trim();
    if (!raw) {
      return {
        name: 'pySigma',
        status: 'unavailable',
        exitCode: res.status,
        reason: (res.stderr ?? '').trim() || 'empty_output',
      };
    }
    const parsed = JSON.parse(raw);
    return {
      name: 'pySigma',
      status: parsed.available === false ? 'unavailable' : 'measured',
      ...parsed,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  assertWanGuardActive();
  const opts = parseArgs(process.argv.slice(2));
  const envPre = readEnvSnapshot();
  const pkgMeta = readPackageMeta(REPO_ROOT);

  const coldStartWarmups = 5;
  const coldStartMeasured = opts.smoke ? 10 : 20;
  const effectiveThreads =
    opts.duckdbThreads !== null && Number.isInteger(opts.duckdbThreads) && opts.duckdbThreads > 0
      ? opts.duckdbThreads
      : opts.pin === 'c0'
        ? 1
        : Math.max(1, Math.min(os.availableParallelism(), 8));

  const cliVersionColdStart = measureCliVersionColdStart({
    warmupIterations: coldStartWarmups,
    measuredIterations: coldStartMeasured,
    expectedVersion: pkgMeta.packageVersion,
  });

  const sampleRuleYaml = [
    'title: Cold-Start 6-Dialect Probe',
    'id: cold-start-probe-001',
    'logsource:',
    '  product: windows',
    '  category: process_creation',
    'detection:',
    '  sel:',
    '    Image|endswith: "\\\\powershell.exe"',
    '    CommandLine|contains: "-EncodedCommand"',
    '  condition: sel',
  ].join('\n');

  const esmImportAndFirst6DialectCompile = measureInlineNodeProbe({
    warmupIterations: coldStartWarmups,
    measuredIterations: coldStartMeasured,
    extraMeta: { compiledDialects: 6 },
    inlineCode: [
      buildProcStatusReaderSnippet(),
      "import { compileSigmaRule, compileSigmaRuleWithPlugin } from '@j-tech-sa/sigma';",
      "import { splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin } from '@j-tech-sa/sigma/dialects';",
      `const y = ${JSON.stringify(sampleRuleYaml)};`,
      "for (const d of ['sqlite', 'duckdb', 'opensearch_dsl']) {",
      '  const r = compileSigmaRule(y, { dialect: d });',
      "  if (!r.valid) throw new Error('Failed ' + d);",
      '}',
      'for (const p of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {',
      '  const r = compileSigmaRuleWithPlugin(y, p);',
      "  if (!r.valid) throw new Error('Failed ' + p.id);",
      '}',
      'const mem = readMem();',
      'console.log(JSON.stringify({ ...mem, compiledDialects: 6 }));',
    ].join('\n'),
  });

  const sqliteEngineInit = measureInlineNodeProbe({
    warmupIterations: coldStartWarmups,
    measuredIterations: coldStartMeasured,
    extraMeta: { engine: 'sqlite' },
    inlineCode: [
      buildProcStatusReaderSnippet(),
      "import { SqliteSigmaEngine } from '@j-tech-sa/sigma';",
      'const engine = new SqliteSigmaEngine({ allowInMemory: true });',
      'const rows = engine.countEvents();',
      'const mem = readMem();',
      'engine.close();',
      'console.log(JSON.stringify({ ...mem, rows }));',
    ].join('\n'),
  });

  const duckdbEngineInit = measureInlineNodeProbe({
    warmupIterations: coldStartWarmups,
    measuredIterations: coldStartMeasured,
    extraMeta: {
      engine: 'duckdb',
      threads: effectiveThreads,
      memoryLimit: DEFAULT_DUCKDB_MEMORY_LIMIT,
    },
    inlineCode: [
      buildProcStatusReaderSnippet(),
      "import { DuckDbSigmaEngine } from '@j-tech-sa/sigma/duckdb';",
      `const engine = await DuckDbSigmaEngine.create({ allowInMemory: true, threads: ${effectiveThreads}, memoryLimit: ${JSON.stringify(DEFAULT_DUCKDB_MEMORY_LIMIT)} });`,
      'const rows = await engine.countEvents();',
      'const mem = readMem();',
      'engine.close();',
      'console.log(JSON.stringify({ ...mem, rows }));',
    ].join('\n'),
  });

  const ruleCount = opts.smoke ? 30 : 300;
  const rules = generateCalibratedRuleSet(ruleCount);
  // 20 repeats (6,000 compilations/dialect on full runs) amortizes V8 single-core Mark-Compact cycles uniformly across measured runs.
  const compilationThroughput = benchmarkCompilationThroughput(rules, {
    warmupIterations: 6,
    measuredIterations: 12,
    batchRepeats: 20,
  });

  const comparator = runOptionalPysigmaComparator(opts, rules);

  const eventCorpusSha256 = sha256Hex('suite1:cold_start_and_compile_shootout');
  const ruleCorpusSha256 = hashRuleSet(rules);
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
    comparatorInfo: comparator,
  });

  const report = {
    ...provenance,
    suiteId: 'suite1-engine-shootout',
    mode: opts.smoke ? 'smoke' : 'full',
    ok: true,
    coldStarts: {
      cliVersionColdStart,
      esmImportAndFirst6DialectCompile,
      sqliteEngineInit,
      duckdbEngineInit,
    },
    compilationThroughput,
    comparator,
  };

  const outAbs = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outAbs), { recursive: true });
  fs.writeFileSync(outAbs, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
