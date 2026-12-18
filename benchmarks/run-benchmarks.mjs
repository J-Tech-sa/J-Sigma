#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * J-Sigma Benchmark Suite Runner & SHA-256 Sealer (Schema 2.0.0).
 *
 * Usage:
 *   node benchmarks/run-benchmarks.mjs [options]
 *
 * Options:
 *   --smoke                  Run fast offline smoke checks across all 4 suites in isolated os.tmpdir()
 *   --suite <1|2|3|4|all>    Select suite(s) to run (default: all)
 *   --pin <c0|c0-7|both>     CPU affinity profile(s) (default: both)
 *   --out-dir <path>         Write outputs to an explicit directory
 *   --write-results          Write full outputs into benchmarks/results/ (forbidden with --smoke)
 *   --seal-only              Seal existing 6 required suite JSONs in target dir into SHA256SUMS.txt
 *   --sigmahq-dir <path>     External pinned SigmaHQ directory forwarded to Suite 2
 *   --with-pysigma           Enable optional external Python comparator in Suites 1 & 2
 *   --pysigma-python <path>  Python binary path for optional comparator
 *   --keep-out               Keep temporary output directory after run completes
 *   --skip-git-freshness     Forward --skip-git-freshness to verifier
 *   -h, --help               Show help
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { REQUIRED_SUITE_FILES } from './lib/provenance.mjs';

const BENCH_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(BENCH_DIR, '..');
const RESULTS_DIR = path.join(BENCH_DIR, 'results');
const WAN_GUARD_PATH = './scripts/wan-egress-guard.mjs';

const SUITE_SCRIPTS = {
  1: path.join(BENCH_DIR, 'suite1-engine-shootout.mjs'),
  2: path.join(BENCH_DIR, 'suite2-sigmahq-coverage.mjs'),
  3: path.join(BENCH_DIR, 'suite3-scale-crossover.mjs'),
  4: path.join(BENCH_DIR, 'suite4-adversarial-portability.mjs'),
};

function printUsage() {
  process.stdout.write(
    [
      'J-Sigma Benchmark Runner & SHA-256 Sealer',
      '',
      'Usage:',
      '  node benchmarks/run-benchmarks.mjs [options]',
      '',
      'Options:',
      '  --smoke                  Fast offline smoke run across Suites 1-4 in isolated os.tmpdir()',
      '  --suite <1|2|3|4|all>    Suite selector (default: all)',
      '  --pin <c0|c0-7|both>     CPU pin profile(s) (default: both)',
      '  --out-dir <path>         Explicit output directory',
      '  --write-results          Write outputs to benchmarks/results/ (disallowed with --smoke)',
      '  --seal-only              Generate SHA256SUMS.txt strictly over the 6 suite JSON files',
      '  --sigmahq-dir <path>     External pinned SigmaHQ directory forwarded to Suite 2',
      '  --with-pysigma           Forward --with-pysigma to Suites 1 & 2',
      '  --pysigma-python <path>  Python interpreter path forwarded to Suites 1 & 2',
      '  --keep-out               Preserve temporary directory created for --smoke / dry-run',
      '  --skip-git-freshness     Forward --skip-git-freshness to verify-benchmarks.mjs',
      '  -h, --help               Show help',
      '',
    ].join('\n'),
  );
}

function parseArgs(argv) {
  const opts = {
    smoke: false,
    suite: 'all',
    pin: 'both',
    outDir: undefined,
    writeResults: false,
    sealOnly: false,
    sigmahqDir: undefined,
    withComparator: false,
    comparatorPython: undefined,
    keepOut: false,
    skipGitFreshness: false,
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
    } else if (arg === '--smoke') {
      opts.smoke = true;
    } else if (arg === '--suite') {
      opts.suite = next();
    } else if (arg === '--pin') {
      opts.pin = next();
    } else if (arg === '--out-dir') {
      opts.outDir = path.resolve(next());
    } else if (arg === '--write-results') {
      opts.writeResults = true;
    } else if (arg === '--seal-only') {
      opts.sealOnly = true;
    } else if (arg === '--sigmahq-dir') {
      opts.sigmahqDir = path.resolve(next());
    } else if (arg === '--with-pysigma') {
      opts.withComparator = true;
    } else if (arg === '--pysigma-python') {
      opts.comparatorPython = next();
    } else if (arg === '--keep-out') {
      opts.keepOut = true;
    } else if (arg === '--skip-git-freshness') {
      opts.skipGitFreshness = true;
    } else {
      throw new Error(`ERR_BENCH_ARGS: Unknown option '${arg}'`);
    }
  }

  if (!['1', '2', '3', '4', 'all'].includes(opts.suite)) {
    throw new Error(`ERR_BENCH_ARGS: --suite must be 1, 2, 3, 4, or all (got '${opts.suite}')`);
  }
  if (!['c0', 'c0-7', 'both'].includes(opts.pin)) {
    throw new Error(`ERR_BENCH_ARGS: --pin must be c0, c0-7, or both (got '${opts.pin}')`);
  }
  if (opts.smoke && opts.writeResults && !opts.outDir) {
    throw new Error(
      'ERR_BENCH_ARGS: --smoke cannot be combined with --write-results (benchmarks/results/ must not receive smoke artifacts)',
    );
  }
  if (opts.sealOnly && opts.smoke) {
    throw new Error('ERR_BENCH_ARGS: --seal-only cannot be combined with --smoke');
  }
  if (opts.sigmahqDir && !fs.existsSync(opts.sigmahqDir)) {
    throw new Error(`ERR_BENCH_FIXTURE: --sigmahq-dir does not exist: ${opts.sigmahqDir}`);
  }

  return opts;
}

function canUseTaskset(cpuRange) {
  try {
    execFileSync('taskset', ['-c', cpuRange, 'true'], {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    return true;
  } catch {
    return false;
  }
}

function runSuiteChild(suiteNum, pinLabel, outPath, opts) {
  const scriptPath = SUITE_SCRIPTS[suiteNum];
  if (!fs.existsSync(scriptPath)) {
    throw new Error(`ERR_BENCH_FIXTURE: Missing suite script ${path.relative(REPO_ROOT, scriptPath)}`);
  }

  const nodeArgs = [
    '--import',
    WAN_GUARD_PATH,
    scriptPath,
    '--pin',
    pinLabel,
    '--out',
    outPath,
  ];
  if (opts.smoke) nodeArgs.push('--smoke');
  if (suiteNum === 2 && opts.sigmahqDir) {
    nodeArgs.push('--sigmahq-dir', opts.sigmahqDir);
  }
  if ((suiteNum === 1 || suiteNum === 2) && opts.withComparator) {
    nodeArgs.push('--with-pysigma');
    if (opts.comparatorPython) {
      nodeArgs.push('--pysigma-python', opts.comparatorPython);
    }
  }

  const cpuRange = pinLabel === 'c0' ? '0' : pinLabel === 'c0-7' ? '0-7' : null;
  let cmd = process.execPath;
  let cmdArgs = nodeArgs;
  if (cpuRange && canUseTaskset(cpuRange)) {
    cmd = 'taskset';
    cmdArgs = ['-c', cpuRange, process.execPath, ...nodeArgs];
  }

  const stdout = execFileSync(cmd, cmdArgs, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  return stdout.trim();
}

function sealDirectoryStrict(targetDir) {
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    throw new Error(`ERR_BENCH_FIXTURE: Cannot seal missing directory: ${targetDir}`);
  }

  const actualJsonFiles = fs
    .readdirSync(targetDir, { withFileTypes: true })
    .filter((ent) => ent.isFile() && ent.name.endsWith('.json'))
    .map((ent) => ent.name)
    .sort();

  const requiredSet = new Set(REQUIRED_SUITE_FILES);
  const actualSet = new Set(actualJsonFiles);

  for (const actual of actualJsonFiles) {
    if (!requiredSet.has(actual)) {
      throw new Error(
        `ERR_BENCH_FIXTURE: Refusing to seal unlisted JSON file '${actual}' in ${targetDir}`,
      );
    }
  }
  for (const reqFile of REQUIRED_SUITE_FILES) {
    if (!actualSet.has(reqFile)) {
      throw new Error(
        `ERR_BENCH_FIXTURE: Cannot seal ${targetDir}; missing required suite file '${reqFile}'`,
      );
    }
  }

  const lines = [];
  for (const reqFile of REQUIRED_SUITE_FILES) {
    const buf = fs.readFileSync(path.join(targetDir, reqFile));
    const digest = crypto.createHash('sha256').update(buf).digest('hex');
    lines.push(`${digest}  ${reqFile}`);
  }
  fs.writeFileSync(path.join(targetDir, 'SHA256SUMS.txt'), `${lines.join('\n')}\n`, 'utf8');
  return REQUIRED_SUITE_FILES;
}

function runVerifier(targetDir, allowSmoke, skipGitFreshness) {
  const verifyScript = path.join(BENCH_DIR, 'verify-benchmarks.mjs');
  const args = [verifyScript, '--results-dir', targetDir];
  if (allowSmoke) args.push('--allow-smoke');
  if (skipGitFreshness) args.push('--skip-git-freshness');

  const out = execFileSync(process.execPath, args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  return out.trim();
}

function buildPlan(opts) {
  const pins = opts.pin === 'both' ? ['c0', 'c0-7'] : [opts.pin];
  const singlePin = opts.pin === 'c0' ? 'c0' : 'c0-7';
  const suites = opts.suite === 'all' ? [1, 2, 3, 4] : [Number(opts.suite)];
  const tasks = [];

  for (const s of suites) {
    if (s === 1) {
      for (const p of pins) {
        tasks.push({ suite: 1, pin: p, filename: `suite1-shootout-${p}.json` });
      }
    } else if (s === 2) {
      tasks.push({ suite: 2, pin: singlePin, filename: 'suite2-sigmahq-coverage.json' });
    } else if (s === 3) {
      for (const p of pins) {
        tasks.push({ suite: 3, pin: p, filename: `suite3-scale-${p}.json` });
      }
    } else if (s === 4) {
      tasks.push({ suite: 4, pin: singlePin, filename: 'suite4-adversarial-portability.json' });
    }
  }
  return tasks;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  if (opts.sealOnly) {
    const sealDir = opts.outDir ?? RESULTS_DIR;
    const sealed = sealDirectoryStrict(sealDir);
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          action: 'seal-only',
          resultsDir: path.relative(REPO_ROOT, sealDir) || '.',
          filesSealed: sealed.length,
          files: sealed,
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  let outDir = opts.outDir;
  let createdTempDir = false;
  if (!outDir) {
    if (opts.writeResults && !opts.smoke) {
      outDir = RESULTS_DIR;
      fs.mkdirSync(outDir, { recursive: true });
    } else {
      const prefix = opts.smoke ? 'j-sigma-bench-smoke-' : 'j-sigma-bench-run-';
      outDir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
      createdTempDir = true;
    }
  } else {
    fs.mkdirSync(outDir, { recursive: true });
  }

  try {
    const plan = buildPlan(opts);
    const executed = [];
    for (const item of plan) {
      const outPath = path.join(outDir, item.filename);
      const summary = runSuiteChild(item.suite, item.pin, outPath, opts);
      executed.push({
        suite: item.suite,
        pin: item.pin,
        file: item.filename,
        output: summary,
      });
    }

    const isFullSuiteSet = opts.suite === 'all' && opts.pin === 'both';
    let verifyMessage = null;
    if (isFullSuiteSet) {
      if (opts.writeResults && !opts.smoke && outDir === RESULTS_DIR) {
        for (const ent of fs.readdirSync(outDir, { withFileTypes: true })) {
          if (ent.isFile() && /^standalone-bench-.*\.json$/.test(ent.name)) {
            fs.unlinkSync(path.join(outDir, ent.name));
          }
        }
      }
      sealDirectoryStrict(outDir);
      verifyMessage = runVerifier(outDir, opts.smoke, opts.skipGitFreshness);
    }

    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          mode: opts.smoke ? 'smoke' : 'full',
          wanEgressBytes: 0,
          tempCleanedUp: createdTempDir && !opts.keepOut,
          ...(opts.keepOut || !createdTempDir ? { outDir } : {}),
          suitesExecuted: executed.length,
          files: plan.map((p) => p.filename),
          verified: Boolean(verifyMessage),
          ...(verifyMessage ? { verifyMessage } : {}),
        },
        null,
        2,
      )}\n`,
    );
  } finally {
    if (createdTempDir && !opts.keepOut) {
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  }
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
}
