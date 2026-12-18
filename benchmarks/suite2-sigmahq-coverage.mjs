#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Suite 2: SigmaHQ Rule Coverage, Error Histogram & Opt-In pySigma Comparator.
 *
 * Usage:
 *   node --import ./scripts/wan-egress-guard.mjs benchmarks/suite2-sigmahq-coverage.mjs \
 *     --pin <label> --out <path> [--sigmahq-dir <path>] [--smoke] [--with-pysigma] [--pysigma-python <path>]
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  extractSigmaErrorCode,
  parseYamlDocuments,
  SqliteSigmaEngine,
} from '@j-tech-sa/sigma';
import {
  kqlDialectPlugin,
  qradarAqlDialectPlugin,
  splunkSplDialectPlugin,
} from '@j-tech-sa/sigma/dialects';
import {
  buildProvenance,
  readEnvSnapshot,
  readProcCpusAllowedList,
  readProcVmHwmKiB,
  sha256Hex,
} from './lib/provenance.mjs';
import {
  computeLatencyDistribution,
  deriveLatencyThroughput,
  roundNum,
} from './lib/stats.mjs';
import {
  computeCorpusSha256,
  generateCalibratedRuleSet,
  generateMultiLogsourceCorpus,
} from './lib/synthetic-generator.mjs';
import { assertWanGuardActive } from './lib/wan-guard-check.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const SYNTHETIC_RULES_DIR = path.join(SCRIPT_DIR, 'fixtures', 'rules');
const SYNTHETIC_EVENTS_PATH = path.join(SCRIPT_DIR, 'fixtures', 'events.ndjson');
const DEFAULT_SIGMAHQ_DIR = path.join(REPO_ROOT, '.bench-cache', 'sigmahq');
const COMPARATOR_PATH = path.join(SCRIPT_DIR, 'comparators', 'pysigma-comparator.py');

const PINNED_SIGMAHQ_COMMIT = '97a340da810a1dc0a0f937caf462c912a9923528';
const WARMUP_ITERATIONS = 5;
const MEASURED_ITERATIONS = 10;

const ALL_SIX_DIALECTS = [
  'sqlite',
  'duckdb',
  'opensearch_dsl',
  'splunk_spl',
  'sentinel_kql',
  'qradar_aql',
];

const PLUGIN_BY_DIALECT = new Map([
  ['splunk_spl', splunkSplDialectPlugin],
  ['sentinel_kql', kqlDialectPlugin],
  ['qradar_aql', qradarAqlDialectPlugin],
]);

const NON_WINDOWS_SUBDIRS = [
  'web',
  'linux/auditd',
  'cloud/aws',
  'cloud/azure',
  'cloud/okta',
  'cloud/gcp',
  'application/kubernetes',
  'network/zeek',
  'network/dns',
  'macos',
  'other',
];

function printUsage() {
  process.stdout.write(
    [
      'J-Sigma Suite 2: SigmaHQ Coverage & Dialect Matrix',
      '',
      'Options:',
      '  --pin <label>            CPU pin label (e.g. c0, c0-7)',
      '  --out <path>             Write JSON report to file path',
      '  --sigmahq-dir <path>     External pinned SigmaHQ repo or rules directory',
      '  --smoke                  Smoke mode (falls back cleanly to synthetic rules when cache absent)',
      '  --with-pysigma           Run optional local Python comparator over 5,000-event multi-logsource corpus',
      '  --pysigma-python <path>  Python interpreter path for comparator (default: python3)',
      '  -h, --help               Show help',
      '',
    ].join('\n'),
  );
}

function parseArgs(argv) {
  const opts = {
    pin: undefined,
    out: undefined,
    sigmahqDir: undefined,
    smoke: false,
    withComparator: false,
    comparatorPython: 'python3',
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') continue;
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`ERR_BENCH_ARGS: Missing value for ${arg}`);
      }
      i += 1;
      return argv[i];
    };

    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--pin') {
      opts.pin = next();
    } else if (arg === '--out') {
      opts.out = path.resolve(next());
    } else if (arg === '--sigmahq-dir') {
      opts.sigmahqDir = path.resolve(next());
    } else if (arg === '--smoke') {
      opts.smoke = true;
    } else if (arg === '--with-pysigma') {
      opts.withComparator = true;
    } else if (arg === '--pysigma-python') {
      opts.comparatorPython = next();
    } else {
      throw new Error(`ERR_BENCH_ARGS: Unknown option '${arg}'`);
    }
  }

  if (!opts.pin) {
    const allowed = readProcCpusAllowedList();
    opts.pin = allowed === '0' ? 'c0' : allowed === '0-7' ? 'c0-7' : 'unpinned';
  }
  return opts;
}

function collectYamlFiles(rootDir) {
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`ERR_BENCH_FIXTURE: Rules directory does not exist: ${rootDir}`);
  }
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && (ent.name.endsWith('.yml') || ent.name.endsWith('.yaml'))) {
        files.push(full);
      }
    }
  };
  walk(rootDir);
  files.sort();
  return files.map((full) => ({
    name: path.relative(rootDir, full).replace(/\\/g, '/'),
    yaml: fs.readFileSync(full, 'utf8'),
  }));
}

function verifySigmahqCheckout(targetPath) {
  if (!fs.existsSync(targetPath)) {
    throw new Error(`ERR_BENCH_FIXTURE: SigmaHQ directory does not exist: ${targetPath}`);
  }

  let repoDir;
  let rulesDir;
  if (
    fs.existsSync(path.join(targetPath, '.git')) &&
    fs.existsSync(path.join(targetPath, 'rules'))
  ) {
    repoDir = targetPath;
    rulesDir = path.join(targetPath, 'rules');
  } else if (fs.existsSync(path.join(path.dirname(targetPath), '.git'))) {
    repoDir = path.dirname(targetPath);
    rulesDir = targetPath;
  } else {
    throw new Error(
      `ERR_BENCH_FIXTURE: '${targetPath}' must be inside a pinned SigmaHQ git checkout (missing .git)`,
    );
  }

  const headSha = execFileSync('git', ['rev-parse', 'HEAD'], {
    cwd: repoDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  if (headSha !== PINNED_SIGMAHQ_COMMIT) {
    throw new Error(
      `ERR_BENCH_FIXTURE: SigmaHQ commit mismatch (expected ${PINNED_SIGMAHQ_COMMIT}, got ${headSha})`,
    );
  }

  const dirty = execFileSync('git', ['status', '--porcelain'], {
    cwd: repoDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  if (dirty.length > 0) {
    throw new Error(`ERR_BENCH_FIXTURE: SigmaHQ checkout has uncommitted changes`);
  }

  return { repoDir, rulesDir, commitSha: headSha };
}

function classifyRuleBucket(ruleName, rawYaml) {
  const rel = ruleName.toLowerCase();
  let product = '';
  let category = '';
  let service = '';

  try {
    const docs = parseYamlDocuments(rawYaml);
    if (docs.length === 1 && docs[0] && typeof docs[0] === 'object') {
      const ls = docs[0].logsource;
      if (ls && typeof ls === 'object') {
        if (typeof ls.product === 'string') product = ls.product.toLowerCase();
        if (typeof ls.category === 'string') category = ls.category.toLowerCase();
        if (typeof ls.service === 'string') service = ls.service.toLowerCase();
      }
    }
  } catch {
    // Classification falls back cleanly to path hints when YAML parsing fails
  }

  if (rel.startsWith('windows/') || rel.includes('/windows/') || product === 'windows') {
    return { isWindows: true, bucket: 'windows' };
  }
  if (rel.startsWith('web/') || rel.includes('/web/') || product === 'web' || category === 'webserver') {
    return { isWindows: false, bucket: 'web' };
  }
  if (
    rel.startsWith('linux/auditd/') ||
    rel.includes('/linux/auditd/') ||
    (product === 'linux' && (service === 'auditd' || category === 'auditd'))
  ) {
    return { isWindows: false, bucket: 'linux/auditd' };
  }
  if (rel.startsWith('cloud/aws/') || rel.includes('/cloud/aws/') || product === 'aws') {
    return { isWindows: false, bucket: 'cloud/aws' };
  }
  if (rel.startsWith('cloud/azure/') || rel.includes('/cloud/azure/') || product === 'azure') {
    return { isWindows: false, bucket: 'cloud/azure' };
  }
  if (rel.startsWith('cloud/okta/') || rel.includes('/cloud/okta/') || product === 'okta') {
    return { isWindows: false, bucket: 'cloud/okta' };
  }
  if (rel.startsWith('cloud/gcp/') || rel.includes('/cloud/gcp/') || product === 'gcp') {
    return { isWindows: false, bucket: 'cloud/gcp' };
  }
  if (
    rel.startsWith('application/kubernetes/') ||
    rel.includes('/application/kubernetes/') ||
    product === 'kubernetes'
  ) {
    return { isWindows: false, bucket: 'application/kubernetes' };
  }
  if (rel.startsWith('network/zeek/') || rel.includes('/network/zeek/') || product === 'zeek') {
    return { isWindows: false, bucket: 'network/zeek' };
  }
  if (rel.startsWith('network/dns/') || rel.includes('/network/dns/') || category === 'dns') {
    return { isWindows: false, bucket: 'network/dns' };
  }
  if (rel.startsWith('macos/') || rel.includes('/macos/') || product === 'macos') {
    return { isWindows: false, bucket: 'macos' };
  }
  return { isWindows: false, bucket: 'other' };
}

function compileForDialect(rawYaml, dialectId) {
  const plugin = PLUGIN_BY_DIALECT.get(dialectId);
  if (plugin) {
    return compileSigmaRuleWithPlugin(rawYaml, plugin);
  }
  return compileSigmaRule(rawYaml, { targetDialect: dialectId });
}

function createBucketTracker() {
  const byDialect = {};
  for (const d of ALL_SIX_DIALECTS) {
    byDialect[d] = { compiledCount: 0, failedCount: 0, compileRatePct: 0 };
  }
  return { rulesTotal: 0, byDialect };
}

function finalizeBucketRates(tracker) {
  for (const d of ALL_SIX_DIALECTS) {
    const entry = tracker.byDialect[d];
    entry.compileRatePct =
      tracker.rulesTotal > 0 ? roundNum((100 * entry.compiledCount) / tracker.rulesTotal, 2) : 0;
  }
}

function resolveErrorCode(errors) {
  if (Array.isArray(errors)) {
    for (const msg of errors) {
      const code = extractSigmaErrorCode(msg);
      if (code) return code;
    }
  }
  return 'ERR_SIGMA_UNKNOWN';
}

function runCompilationMatrix(rules) {
  const dialectSamples = new Map(ALL_SIX_DIALECTS.map((d) => [d, []]));
  const combinedSamples = [];

  for (let w = 0; w < WARMUP_ITERATIONS; w += 1) {
    for (const dialect of ALL_SIX_DIALECTS) {
      for (const r of rules) {
        compileForDialect(r.yaml, dialect);
      }
    }
  }

  for (let iter = 0; iter < MEASURED_ITERATIONS; iter += 1) {
    let combinedMs = 0;
    for (const dialect of ALL_SIX_DIALECTS) {
      const t0 = performance.now();
      for (const r of rules) {
        compileForDialect(r.yaml, dialect);
      }
      const elapsedMs = Math.max(performance.now() - t0, 0.0001);
      dialectSamples.get(dialect).push(elapsedMs);
      combinedMs += elapsedMs;
    }
    combinedSamples.push(combinedMs);
  }

  // Coverage, category split, and error histogram pass
  const winTracker = createBucketTracker();
  const nonWinTracker = createBucketTracker();
  const subTrackers = {};
  for (const sub of NON_WINDOWS_SUBDIRS) {
    subTrackers[sub] = createBucketTracker();
  }

  const dialectTotals = {};
  const errorCountsByCode = {};
  const errorCountsByDialect = {};
  let totalFailures = 0;
  for (const d of ALL_SIX_DIALECTS) {
    dialectTotals[d] = { compiledCount: 0, failedCount: 0, compileRatePct: 0 };
    errorCountsByDialect[d] = {};
  }

  for (const r of rules) {
    const cls = classifyRuleBucket(r.name, r.yaml);
    if (cls.isWindows) {
      winTracker.rulesTotal += 1;
    } else {
      nonWinTracker.rulesTotal += 1;
      subTrackers[cls.bucket].rulesTotal += 1;
    }

    for (const d of ALL_SIX_DIALECTS) {
      const res = compileForDialect(r.yaml, d);
      if (res.valid) {
        dialectTotals[d].compiledCount += 1;
        if (cls.isWindows) {
          winTracker.byDialect[d].compiledCount += 1;
        } else {
          nonWinTracker.byDialect[d].compiledCount += 1;
          subTrackers[cls.bucket].byDialect[d].compiledCount += 1;
        }
      } else {
        dialectTotals[d].failedCount += 1;
        if (cls.isWindows) {
          winTracker.byDialect[d].failedCount += 1;
        } else {
          nonWinTracker.byDialect[d].failedCount += 1;
          subTrackers[cls.bucket].byDialect[d].failedCount += 1;
        }
        const code = resolveErrorCode(res.errors);
        totalFailures += 1;
        errorCountsByCode[code] = (errorCountsByCode[code] ?? 0) + 1;
        errorCountsByDialect[d][code] = (errorCountsByDialect[d][code] ?? 0) + 1;
      }
    }
  }

  finalizeBucketRates(winTracker);
  finalizeBucketRates(nonWinTracker);
  for (const sub of NON_WINDOWS_SUBDIRS) {
    finalizeBucketRates(subTrackers[sub]);
  }

  const dialectsThroughput = {};
  for (const d of ALL_SIX_DIALECTS) {
    const tot = dialectTotals[d];
    tot.compileRatePct =
      rules.length > 0 ? roundNum((100 * tot.compiledCount) / rules.length, 2) : 0;
    const latency = computeLatencyDistribution(dialectSamples.get(d), {
      warmupIterations: WARMUP_ITERATIONS,
      discardedWarmup: true,
      decimals: 4,
    });
    const throughput = deriveLatencyThroughput(rules.length, latency);
    dialectsThroughput[d] = {
      compiledCount: tot.compiledCount,
      failedCount: tot.failedCount,
      compileRatePct: tot.compileRatePct,
      latency,
      throughput,
    };
  }

  const combinedLatency = computeLatencyDistribution(combinedSamples, {
    warmupIterations: WARMUP_ITERATIONS,
    discardedWarmup: true,
    decimals: 4,
  });
  const combinedThroughput = deriveLatencyThroughput(rules.length * ALL_SIX_DIALECTS.length, combinedLatency);

  const sortedByCode = Object.fromEntries(
    Object.entries(errorCountsByCode).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
  );

  return {
    coverage: {
      rulesTotal: rules.length,
      dialects: dialectTotals,
    },
    compilationThroughput: {
      rulesTotal: rules.length,
      dialects: dialectsThroughput,
      combinedAll6Dialects: {
        latency: combinedLatency,
        throughput: combinedThroughput,
      },
    },
    windowsVsNonWindows: {
      windows: winTracker,
      nonWindows: {
        ...nonWinTracker,
        bySubdirectory: subTrackers,
      },
    },
    errorHistogram: {
      totalFailures,
      byCode: sortedByCode,
      byDialect: errorCountsByDialect,
    },
  };
}

function runOptionalComparator(pythonExe, rules) {
  const pyEnv = { ...process.env, PYTHONDONTWRITEBYTECODE: '1' };
  const versionRaw = execFileSync(
    pythonExe,
    [COMPARATOR_PATH, '--mode', 'version'],
    { encoding: 'utf8', env: pyEnv, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const versionInfo = JSON.parse(versionRaw);
  if (!versionInfo.available) {
    return {
      name: 'pySigma',
      status: 'unavailable',
      reason: versionInfo.reason ?? 'comparator_not_installed',
    };
  }

  const corpus = generateMultiLogsourceCorpus(5000);
  const corpusEvents = Array.isArray(corpus.events) ? corpus.events : [];

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-comparator-'));
  try {
    const tmpRulesDir = path.join(tmpDir, 'rules');
    fs.mkdirSync(tmpRulesDir, { recursive: true });
    for (let i = 0; i < rules.length; i += 1) {
      const r = rules[i];
      const safeStem = (r.name ?? `rule-${i}`).replace(/[^A-Za-z0-9._-]/g, '_');
      const fname = `${String(i).padStart(4, '0')}-${safeStem}.yml`;
      fs.writeFileSync(path.join(tmpRulesDir, fname), r.yaml, 'utf8');
    }
    const eventsPath = path.join(tmpDir, 'events.ndjson');
    fs.writeFileSync(
      eventsPath,
      corpusEvents.map((ev) => JSON.stringify(ev)).join('\n') + '\n',
      'utf8',
    );

    const compileOut = JSON.parse(
      execFileSync(
        pythonExe,
        [COMPARATOR_PATH, '--mode', 'compile', '--rules-dir', tmpRulesDir],
        { encoding: 'utf8', env: pyEnv, stdio: ['ignore', 'pipe', 'pipe'] },
      ),
    );
    const parityOut = JSON.parse(
      execFileSync(
        pythonExe,
        [
          COMPARATOR_PATH,
          '--mode',
          'parity',
          '--rules-dir',
          tmpRulesDir,
          '--events-ndjson',
          eventsPath,
        ],
        { encoding: 'utf8', env: pyEnv, stdio: ['ignore', 'pipe', 'pipe'] },
      ),
    );

    const compiledSqlite = rules
      .map((r) => compileSigmaRule(r.yaml, { targetDialect: 'sqlite' }))
      .filter((c) => c.valid);
    const engine = new SqliteSigmaEngine({ allowInMemory: true });
    let jSigmaMatches = {};
    try {
      engine.loadEvents(corpusEvents);
      jSigmaMatches = engine.evaluateBatch(compiledSqlite).matchesByRuleId;
    } finally {
      engine.close();
    }

    const comparatorMatches = parityOut.matchesByRuleId ?? {};
    let comparedRules = 0;
    let exactMatchRules = 0;
    for (const [rid, expectedUids] of Object.entries(jSigmaMatches)) {
      if (!(rid in comparatorMatches)) continue;
      comparedRules += 1;
      const a = [...expectedUids].sort().join('\0');
      const b = [...(comparatorMatches[rid] ?? [])].sort().join('\0');
      if (a === b) exactMatchRules += 1;
    }

    return {
      name: 'pySigma',
      status: compileOut.available ? 'executed' : 'unavailable',
      version: versionInfo.version ?? 'unknown',
      multiLogsourceEventCount: corpusEvents.length,
      compileSummary: compileOut,
      paritySummary: {
        comparedRules,
        exactMatchRules,
        comparatorCompiledCount: parityOut.compiledCount ?? 0,
        comparatorFailedCount: parityOut.failedCount ?? 0,
      },
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  assertWanGuardActive();
  const envPre = readEnvSnapshot();

  let corpusMode;
  let sigmahqCommitSha = null;
  let rules = [];

  if (!opts.smoke) {
    const target = opts.sigmahqDir ?? path.join(DEFAULT_SIGMAHQ_DIR, 'rules');
    const verified = verifySigmahqCheckout(target);
    sigmahqCommitSha = verified.commitSha;
    corpusMode = 'byo_sigmahq';
    rules = collectYamlFiles(verified.rulesDir);
  } else {
    const defaultRules = path.join(DEFAULT_SIGMAHQ_DIR, 'rules');
    if (opts.sigmahqDir) {
      const verified = verifySigmahqCheckout(opts.sigmahqDir);
      sigmahqCommitSha = verified.commitSha;
      corpusMode = 'byo_sigmahq';
      rules = collectYamlFiles(verified.rulesDir);
    } else if (fs.existsSync(defaultRules)) {
      const verified = verifySigmahqCheckout(defaultRules);
      sigmahqCommitSha = verified.commitSha;
      corpusMode = 'byo_sigmahq';
      rules = collectYamlFiles(verified.rulesDir);
    } else {
      corpusMode = 'synthetic_smoke';
      const fixtureRules = collectYamlFiles(SYNTHETIC_RULES_DIR);
      const calibratedRules = generateCalibratedRuleSet(48).map((r, idx) => ({
        name: `${r.family ?? 'synthetic'}/calibrated-${String(idx).padStart(3, '0')}.yml`,
        yaml: r.yaml,
      }));
      rules = [...fixtureRules, ...calibratedRules];
    }
  }

  if (rules.length === 0) {
    throw new Error('ERR_BENCH_FIXTURE: Loaded 0 Sigma YAML rules for Suite 2');
  }

  const ruleCorpusSha256 = sha256Hex(
    rules.map((r) => `${r.name}\0${r.yaml}`).join('\n'),
  );
  const eventCorpusSha256 = fs.existsSync(SYNTHETIC_EVENTS_PATH)
    ? sha256Hex(fs.readFileSync(SYNTHETIC_EVENTS_PATH, 'utf8'))
    : sha256Hex('suite2-compilation-corpus');
  const corpusSha256 = computeCorpusSha256(eventCorpusSha256, ruleCorpusSha256);

  const matrix = runCompilationMatrix(rules);

  // Run an active SQLite evaluation check and measure VmHWM BEFORE closing
  const evalCheckRules = [];
  for (const r of rules) {
    if (evalCheckRules.length >= 24) break;
    const compiled = compileSigmaRule(r.yaml, { targetDialect: 'sqlite' });
    if (compiled.valid) evalCheckRules.push(compiled);
  }
  const checkEvents = fs.existsSync(SYNTHETIC_EVENTS_PATH)
    ? fs
        .readFileSync(SYNTHETIC_EVENTS_PATH, 'utf8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l))
    : [];

  let peakVmHwmKiB = 0;
  const sqliteEngine = new SqliteSigmaEngine({ allowInMemory: true });
  try {
    if (checkEvents.length > 0 && evalCheckRules.length > 0) {
      sqliteEngine.loadEvents(checkEvents);
      sqliteEngine.evaluateBatch(evalCheckRules);
    }
    peakVmHwmKiB = readProcVmHwmKiB().peakVmHwmKiB;
  } finally {
    sqliteEngine.close();
  }

  const comparator = opts.withComparator
    ? runOptionalComparator(opts.comparatorPython, rules)
    : { name: 'pySigma', status: 'skipped_not_requested' };

  const envPost = readEnvSnapshot();
  const provenance = buildProvenance({
    repoRoot: REPO_ROOT,
    pinLabel: opts.pin,
    envPre,
    envPost,
    eventCorpusSha256,
    ruleCorpusSha256,
    corpusSha256,
    sigmahqCommitSha,
    comparatorInfo: comparator,
  });

  const allDialectsCompiledNonZero = ALL_SIX_DIALECTS.every(
    (d) => matrix.coverage.dialects[d].compiledCount > 0,
  );
  const syntheticZeroFailures =
    corpusMode !== 'synthetic_smoke' ||
    ALL_SIX_DIALECTS.every((d) => matrix.coverage.dialects[d].failedCount === 0);

  const ok =
    provenance.wanGuardActive === true &&
    provenance.wanEgressBytes === 0 &&
    provenance.wanBlockedAttempts === 0 &&
    peakVmHwmKiB > 0 &&
    allDialectsCompiledNonZero &&
    syntheticZeroFailures;

  const report = {
    ...provenance,
    suiteId: 'suite2-sigmahq-coverage',
    mode: opts.smoke ? 'smoke' : 'full',
    corpusMode,
    ok,
    peakVmHwmKiB,
    measuredBeforeClose: true,
    coverage: matrix.coverage,
    compilationThroughput: matrix.compilationThroughput,
    windowsVsNonWindows: matrix.windowsVsNonWindows,
    errorHistogram: matrix.errorHistogram,
    comparator,
  };

  const jsonText = `${JSON.stringify(report, null, 2)}\n`;
  if (opts.out) {
    fs.mkdirSync(path.dirname(opts.out), { recursive: true });
    fs.writeFileSync(opts.out, jsonText, 'utf8');
    process.stdout.write(
      `${JSON.stringify({
        ok: report.ok,
        suiteId: report.suiteId,
        mode: report.mode,
        corpusMode: report.corpusMode,
        rulesTotal: matrix.coverage.rulesTotal,
        peakVmHwmKiB: report.peakVmHwmKiB,
      })}\n`,
    );
  } else {
    process.stdout.write(jsonText);
  }

  if (!report.ok) {
    process.exit(1);
  }
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
}
