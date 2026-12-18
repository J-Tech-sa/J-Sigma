#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Suite 4: Adversarial ReDoS Torture, Active 12-Surface WAN Probe & --omit=optional Portability.
 *
 * Usage:
 *   node --import ./scripts/wan-egress-guard.mjs benchmarks/suite4-adversarial-portability.mjs \
 *     --pin <label> --out <path> [--smoke]
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compileSigmaRule,
  InMemoryOpenSearchDslEngine,
  SqliteSigmaEngine,
} from '@j-tech-sa/sigma';
import {
  buildProvenance,
  DEFAULT_DUCKDB_MEMORY_LIMIT,
  readEnvSnapshot,
  sha256Hex,
} from './lib/provenance.mjs';
import {
  computeLatencyDistribution,
  deriveLatencyThroughput,
  quantileSorted,
  roundNum,
} from './lib/stats.mjs';
import { computeCorpusSha256 } from './lib/synthetic-generator.mjs';
import {
  assertWanGuardActive,
  probeAllGuardedNetworkSurfaces,
} from './lib/wan-guard-check.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const WAN_GUARD_PATH = path.join(REPO_ROOT, 'scripts', 'wan-egress-guard.mjs');

const ADVERSARIAL_REGEXES = [
  '(a+){1,30}$',
  '(?:.*\\)){1,}',
  '(a+a){2,}$',
  '(a{1,50}){1,50}',
  'a+a+a+a+a+b',
  '(a|aa)+$',
  '([a-zA-Z]+)*$',
];

function parseArgs(argv) {
  const opts = {
    pin: 'host',
    out: null,
    smoke: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--pin') opts.pin = argv[++i];
    else if (a === '--out') opts.out = argv[++i];
    else if (a === '--smoke') opts.smoke = true;
    else throw new Error(`ERR_BENCH_ARGS: Unknown flag '${a}' in suite4-adversarial-portability.mjs`);
  }
  if (!opts.out) {
    throw new Error('ERR_BENCH_ARGS: Missing required --out <path>');
  }
  return opts;
}

function runRedosTorture(isSmoke) {
  const adversarialRules = ADVERSARIAL_REGEXES.map((pat, idx) => ({
    pattern: pat,
    yaml: [
      `title: Adversarial ReDoS ${idx}`,
      `id: redos-torture-${idx}`,
      'logsource:',
      '  product: windows',
      '  category: process_creation',
      'detection:',
      '  sel:',
      `    CommandLine|re: ${JSON.stringify(pat)}`,
      '  condition: sel',
    ].join('\n'),
  }));

  const wildcard50Pattern = `${'*'.repeat(50)}z`;
  const wildcardYaml = [
    'title: Adversarial 50x Wildcard Torture',
    'id: wildcard-torture-50',
    'logsource:',
    '  product: windows',
    '  category: process_creation',
    'detection:',
    '  sel:',
    `    CommandLine: ${JSON.stringify(wildcard50Pattern)}`,
    '  condition: sel',
  ].join('\n');

  const compiledWildcardDsl = compileSigmaRule(wildcardYaml, { dialect: 'opensearch_dsl' });
  const compiledWildcardSql = compileSigmaRule(wildcardYaml, { dialect: 'sqlite' });
  if (!compiledWildcardDsl.valid || !compiledWildcardSql.valid) {
    throw new Error('ERR_BENCH_REDOS_SETUP: Wildcard rule failed to compile');
  }

  const tenKAs = 'a'.repeat(10_000);
  const tortureEvent = {
    event_uid: 'redos-ev-001',
    logsource_product: 'windows',
    logsource_category: 'process_creation',
    process_cmd_line: tenKAs,
  };

  const dslEngine = new InMemoryOpenSearchDslEngine();
  dslEngine.loadEvents([tortureEvent]);
  const sqliteEngine = new SqliteSigmaEngine({ allowInMemory: true });
  sqliteEngine.loadEvents([tortureEvent]);

  const dslAdversarialNodes = ADVERSARIAL_REGEXES.map((pat, idx) => ({
    valid: true,
    ruleId: `dsl-redos-${idx}`,
    title: `DSL ReDoS ${idx}`,
    compiledQueryJson: { regexp: { process_cmd_line: pat } },
    errors: [],
  }));

  let allRejectedWithExpectedCode = true;
  let wildcard50Matched = true;

  const runSingleUnitCheck = (mode) => {
    for (let i = 0; i < adversarialRules.length; i += 1) {
      const rule = adversarialRules[i];
      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl']) {
        const res = compileSigmaRule(rule.yaml, { dialect });
        const hasCode =
          !res.valid &&
          res.errors.some((e) => e.includes('ERR_SIGMA_REGEX_REDOS_REJECTED'));
        if (!hasCode) {
          allRejectedWithExpectedCode = false;
        }
      }

      let dslRejected = false;
      try {
        dslEngine.evaluateRule(dslAdversarialNodes[i]);
      } catch (err) {
        if (
          err &&
          (err.code === 'ERR_SIGMA_REGEX_REDOS_REJECTED' ||
            String(err.message).includes('ERR_SIGMA_REGEX_REDOS_REJECTED'))
        ) {
          dslRejected = true;
        }
      }
      if (!dslRejected) {
        allRejectedWithExpectedCode = false;
      }
    }

    const dslWc = dslEngine.evaluateRule(compiledWildcardDsl);
    const sqWc = mode === 'with_sqlite' ? sqliteEngine.evaluateRule(compiledWildcardSql) : { matchedCount: 0 };
    if (dslWc.matchedCount !== 0 || sqWc.matchedCount !== 0) {
      wildcard50Matched = true;
    } else {
      wildcard50Matched = false;
    }
  };

  const warmupIterations = 5;
  const measuredIterations = 10;
  const runsPerBatch = isSmoke ? 80 : 200;
  const opsPerBatch = runsPerBatch * (ADVERSARIAL_REGEXES.length * 4 + 1);
  const batchSamplesMs = [];

  for (let iter = 0; iter < warmupIterations + measuredIterations; iter += 1) {
    const t0 = performance.now();
    for (let r = 0; r < runsPerBatch; r += 1) {
      runSingleUnitCheck(r === 0 ? 'with_sqlite' : 'dsl_only');
    }
    const elapsedMs = performance.now() - t0;
    if (iter >= warmupIterations) {
      batchSamplesMs.push(elapsedMs);
    }
  }

  // Measure individual single-call worst-case latency across all regex rejections and 50x-wildcard eval
  const singleCallSamplesMs = [];
  for (let w = 0; w < 20; w += 1) {
    for (let i = 0; i < adversarialRules.length; i += 1) {
      compileSigmaRule(adversarialRules[i].yaml, { dialect: 'opensearch_dsl' });
      try {
        dslEngine.evaluateRule(dslAdversarialNodes[i]);
      } catch {
        // Expected rejection
      }
    }
    dslEngine.evaluateRule(compiledWildcardDsl);
    sqliteEngine.evaluateRule(compiledWildcardSql);
  }

  for (let r = 0; r < 50; r += 1) {
    for (let i = 0; i < adversarialRules.length; i += 1) {
      const t0 = performance.now();
      compileSigmaRule(adversarialRules[i].yaml, { dialect: 'opensearch_dsl' });
      singleCallSamplesMs.push(Math.max(performance.now() - t0, 0.0001));

      const t1 = performance.now();
      try {
        dslEngine.evaluateRule(dslAdversarialNodes[i]);
      } catch {
        // Expected rejection
      }
      singleCallSamplesMs.push(Math.max(performance.now() - t1, 0.0001));
    }

    const t2 = performance.now();
    dslEngine.evaluateRule(compiledWildcardDsl);
    singleCallSamplesMs.push(Math.max(performance.now() - t2, 0.0001));

    const t3 = performance.now();
    sqliteEngine.evaluateRule(compiledWildcardSql);
    singleCallSamplesMs.push(Math.max(performance.now() - t3, 0.0001));
  }

  sqliteEngine.close();

  const sortedSingle = [...singleCallSamplesMs].sort((a, b) => a - b);
  const singleCallWorstCaseP99Ms = roundNum(quantileSorted(sortedSingle, 0.99), 4);
  const singleCallMaxMs = roundNum(sortedSingle[sortedSingle.length - 1], 4);

  if (!allRejectedWithExpectedCode) {
    throw new Error('ERR_BENCH_REDOS_FAILED: Not all adversarial regexes threw ERR_SIGMA_REGEX_REDOS_REJECTED');
  }
  if (wildcard50Matched) {
    throw new Error('ERR_BENCH_REDOS_FAILED: 50x wildcard matched 10k-char input unexpectedly');
  }
  if (!(singleCallWorstCaseP99Ms < 5.0)) {
    throw new Error(
      `ERR_BENCH_REDOS_SLOW: singleCallWorstCaseP99Ms=${singleCallWorstCaseP99Ms} >= 5.0 ms`,
    );
  }

  const latency = computeLatencyDistribution(batchSamplesMs, {
    warmupIterations,
    discardedWarmup: true,
  });
  const throughput = deriveLatencyThroughput(opsPerBatch, latency);

  return {
    patternsTestedCount: ADVERSARIAL_REGEXES.length,
    patternsTested: ADVERSARIAL_REGEXES,
    wildcard50Over10kAsMatched: wildcard50Matched,
    allRejectedWithExpectedCode,
    expectedErrorCode: 'ERR_SIGMA_REGEX_REDOS_REJECTED',
    runsPerBatch,
    opsPerBatch,
    singleCallWorstCaseP99Ms,
    singleCallMaxMs,
    latency,
    throughput,
  };
}

function buildIsolatedOmitOptionalTree(tmpRoot) {
  const nm = path.join(tmpRoot, 'node_modules');
  const scopeDir = path.join(nm, '@j-tech-sa');
  const sigmaDir = path.join(scopeDir, 'sigma');
  fs.mkdirSync(sigmaDir, { recursive: true });

  // Copy ONLY package.json and dist/ so Node ESM resolution never climbs back into repo node_modules
  fs.copyFileSync(path.join(REPO_ROOT, 'package.json'), path.join(sigmaDir, 'package.json'));
  fs.cpSync(path.join(REPO_ROOT, 'dist'), path.join(sigmaDir, 'dist'), { recursive: true });

  // Copy required runtime deps (yaml, zod) WITHOUT @duckdb/node-api
  for (const dep of ['yaml', 'zod']) {
    const srcDepReal = fs.realpathSync(path.join(REPO_ROOT, 'node_modules', dep));
    fs.cpSync(srcDepReal, path.join(nm, dep), { recursive: true });
  }
}

function runChildProbe(scriptPath, cwd, extraArgs = []) {
  const t0 = performance.now();
  const res = spawnSync(
    process.execPath,
    ['--import', WAN_GUARD_PATH, scriptPath, ...extraArgs],
    {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  const elapsedMs = performance.now() - t0;
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(
      `ERR_BENCH_PORTABILITY_CHILD: Child failed (exit ${String(res.status)}): ${res.stderr || res.stdout}`,
    );
  }
  return {
    elapsedMs,
    data: JSON.parse((res.stdout ?? '').trim()),
  };
}

function runChildInline(inlineCode, cwd) {
  const t0 = performance.now();
  const res = spawnSync(
    process.execPath,
    ['--import', WAN_GUARD_PATH, '--input-type=module', '-e', inlineCode],
    {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  const elapsedMs = performance.now() - t0;
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(
      `ERR_BENCH_PORTABILITY_CHILD: Inline child failed (exit ${String(res.status)}): ${res.stderr || res.stdout}`,
    );
  }
  return {
    elapsedMs,
    data: JSON.parse((res.stdout ?? '').trim()),
  };
}

function measureOmitOptionalComparison() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsigma-omit-opt-'));
  const warmupIterations = 5;
  const measuredIterations = 10;

  try {
    buildIsolatedOmitOptionalTree(tmpDir);

    const sqliteOnlyScript = path.join(tmpDir, 'probe-sqlite-only.mjs');

    const sampleYaml = [
      'title: Portability Synthetic Probe',
      'id: portability-probe-001',
      'logsource:',
      '  product: windows',
      '  category: process_creation',
      'detection:',
      '  sel:',
      '    Image|endswith: "\\\\whoami.exe"',
      '  condition: sel',
    ].join('\n');

    const sampleEvent = {
      event_uid: 'port-ev-001',
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Windows\\System32\\whoami.exe',
    };

    const procReaderCode = [
      "import fs from 'node:fs';",
      'function readHwm() {',
      "  const raw = fs.readFileSync('/proc/self/status', 'utf8');",
      '  const h = /^VmHWM:\\s+(\\d+)\\s+kB/m.exec(raw);',
      '  const r = /^VmRSS:\\s+(\\d+)\\s+kB/m.exec(raw);',
      '  return { peakVmHwmKiB: Number(h?.[1] ?? 0), peakVmRssKiB: Number(r?.[1] ?? 0) };',
      '}',
    ].join('\n');

    fs.writeFileSync(
      sqliteOnlyScript,
      [
        procReaderCode,
        "import { compileSigmaRule, SqliteSigmaEngine } from '@j-tech-sa/sigma';",
        "import { DuckDbSigmaEngine } from '@j-tech-sa/sigma/duckdb';",
        'let errVerified = false;',
        'try {',
        '  await DuckDbSigmaEngine.create({ allowInMemory: true });',
        '} catch (err) {',
        "  if (err && (err.code === 'ERR_SIGMA_DUCKDB_UNAVAILABLE' || String(err.message).includes('ERR_SIGMA_DUCKDB_UNAVAILABLE'))) {",
        '    errVerified = true;',
        '  }',
        '}',
        "if (!errVerified) throw new Error('Expected ERR_SIGMA_DUCKDB_UNAVAILABLE without @duckdb/node-api');",
        `const rule = compileSigmaRule(${JSON.stringify(sampleYaml)}, { dialect: 'sqlite' });`,
        'const engine = new SqliteSigmaEngine({ allowInMemory: true });',
        `engine.loadEvents([${JSON.stringify(sampleEvent)}]);`,
        'const evalRes = engine.evaluateRule(rule);',
        "if (evalRes.matchedCount !== 1) throw new Error('Expected matchedCount === 1');",
        'const mem = readHwm();',
        'engine.close();',
        'console.log(JSON.stringify({ ...mem, errDuckDbUnavailableVerified: true, matchedCount: evalRes.matchedCount }));',
      ].join('\n'),
      'utf8',
    );

    const duckdbInlineCode = [
      procReaderCode,
      "import { compileSigmaRule } from '@j-tech-sa/sigma';",
      "import { DuckDbSigmaEngine } from '@j-tech-sa/sigma/duckdb';",
      `const rule = compileSigmaRule(${JSON.stringify(sampleYaml)}, { dialect: 'duckdb' });`,
      `const engine = await DuckDbSigmaEngine.create({ allowInMemory: true, threads: 1, memoryLimit: ${JSON.stringify(DEFAULT_DUCKDB_MEMORY_LIMIT)} });`,
      `await engine.loadEvents([${JSON.stringify(sampleEvent)}]);`,
      'const evalRes = await engine.evaluateRule(rule);',
      "if (evalRes.matchedCount !== 1) throw new Error('Expected matchedCount === 1');",
      'const mem = readHwm();',
      'engine.close();',
      'console.log(JSON.stringify({ ...mem, matchedCount: evalRes.matchedCount }));',
    ].join('\n');

    const sqliteSamplesMs = [];
    let sqliteMaxHwm = 0;
    let sqliteMaxRss = 0;
    let errDuckDbUnavailableVerified = false;

    for (let i = 0; i < warmupIterations + measuredIterations; i += 1) {
      const res = runChildProbe(sqliteOnlyScript, tmpDir);
      if (res.data.errDuckDbUnavailableVerified === true) {
        errDuckDbUnavailableVerified = true;
      }
      if (!(res.data.peakVmHwmKiB > 0)) {
        throw new Error('ERR_BENCH_MEMORY_PROBE: sqliteOnly returned non-positive VmHWM');
      }
      if (i >= warmupIterations) {
        sqliteSamplesMs.push(res.elapsedMs);
        if (res.data.peakVmHwmKiB > sqliteMaxHwm) sqliteMaxHwm = res.data.peakVmHwmKiB;
        if (res.data.peakVmRssKiB > sqliteMaxRss) sqliteMaxRss = res.data.peakVmRssKiB;
      }
    }

    const duckdbSamplesMs = [];
    let duckdbMaxHwm = 0;
    let duckdbMaxRss = 0;

    for (let i = 0; i < warmupIterations + measuredIterations; i += 1) {
      const res = runChildInline(duckdbInlineCode, REPO_ROOT);
      if (!(res.data.peakVmHwmKiB > 0)) {
        throw new Error('ERR_BENCH_MEMORY_PROBE: duckdbEnabled returned non-positive VmHWM');
      }
      if (i >= warmupIterations) {
        duckdbSamplesMs.push(res.elapsedMs);
        if (res.data.peakVmHwmKiB > duckdbMaxHwm) duckdbMaxHwm = res.data.peakVmHwmKiB;
        if (res.data.peakVmRssKiB > duckdbMaxRss) duckdbMaxRss = res.data.peakVmRssKiB;
      }
    }

    if (!errDuckDbUnavailableVerified) {
      throw new Error('ERR_BENCH_OMIT_OPTIONAL: Failed to verify ERR_SIGMA_DUCKDB_UNAVAILABLE');
    }

    const sqliteLatency = computeLatencyDistribution(sqliteSamplesMs, {
      warmupIterations,
      discardedWarmup: true,
    });
    const duckdbLatency = computeLatencyDistribution(duckdbSamplesMs, {
      warmupIterations,
      discardedWarmup: true,
    });

    const rssSavingsKiB = duckdbMaxHwm - sqliteMaxHwm;
    const rssSavingsPct = duckdbMaxHwm > 0 ? roundNum((rssSavingsKiB / duckdbMaxHwm) * 100, 2) : 0;

    return {
      errDuckDbUnavailableVerified,
      sqliteOnly: {
        peakVmHwmKiB: sqliteMaxHwm,
        peakVmRssKiB: sqliteMaxRss,
        measuredBeforeClose: true,
        latency: sqliteLatency,
      },
      duckdbEnabled: {
        peakVmHwmKiB: duckdbMaxHwm,
        peakVmRssKiB: duckdbMaxRss,
        measuredBeforeClose: true,
        latency: duckdbLatency,
      },
      rssSavingsKiB,
      rssSavingsPct,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  assertWanGuardActive();
  const opts = parseArgs(process.argv.slice(2));
  const envPre = readEnvSnapshot();

  const redosTorture = runRedosTorture(opts.smoke);
  const wanProbe = await probeAllGuardedNetworkSurfaces();
  if (!wanProbe.allSurfacesBlocked || wanProbe.wanBlockedAttemptsAfterReset !== 0) {
    throw new Error(`ERR_BENCH_WAN_PROBE: WAN guard surface check failed: ${JSON.stringify(wanProbe)}`);
  }

  const omitOptional = measureOmitOptionalComparison();

  const eventCorpusSha256 = sha256Hex('suite4:adversarial_redos_and_portability_events');
  const ruleCorpusSha256 = sha256Hex(ADVERSARIAL_REGEXES.join('|'));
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
    suiteId: 'suite4-adversarial-portability',
    mode: opts.smoke ? 'smoke' : 'full',
    ok:
      redosTorture.allRejectedWithExpectedCode &&
      wanProbe.allSurfacesBlocked &&
      omitOptional.errDuckDbUnavailableVerified,
    redosTorture,
    wanProbe,
    omitOptional,
  };

  const outAbs = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outAbs), { recursive: true });
  fs.writeFileSync(outAbs, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
