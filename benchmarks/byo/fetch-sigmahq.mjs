#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Opt-in BYO SigmaHQ Rule Corpus Fetcher (Pinned Commit Checkout).
 *
 * Usage:
 *   node benchmarks/byo/fetch-sigmahq.mjs [--dest <path>] [--force] [-h|--help]
 *
 * Note:
 *   This script is strictly opt-in for external BYO SigmaHQ benchmarking and is
 *   never invoked automatically by `pnpm test`, `pnpm bench:smoke`, or
 *   `pnpm bench:verify`.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PINNED_SIGMAHQ_COMMIT = '97a340da810a1dc0a0f937caf462c912a9923528';
export const SIGMAHQ_REPO_URL = 'https://github.com/SigmaHQ/sigma.git';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');
const DEFAULT_DEST = path.join(REPO_ROOT, '.bench-cache', 'sigmahq');

function printUsage() {
  process.stdout.write(
    [
      'J-Sigma Opt-In SigmaHQ BYO Corpus Fetcher',
      '',
      'Usage:',
      '  node benchmarks/byo/fetch-sigmahq.mjs [--dest <path>] [--force]',
      '',
      'Options:',
      `  --dest <path>  Target directory (default: .bench-cache/sigmahq)`,
      '  --force        Remove and re-clone existing destination directory',
      '  -h, --help     Show help',
      '',
      `Pinned upstream commit: ${PINNED_SIGMAHQ_COMMIT}`,
      '',
    ].join('\n'),
  );
}

function parseArgs(argv) {
  const opts = {
    dest: DEFAULT_DEST,
    force: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') continue;
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--dest') {
      if (i + 1 >= argv.length) {
        throw new Error('ERR_BENCH_ARGS: Missing value for --dest');
      }
      i += 1;
      opts.dest = path.resolve(argv[i]);
    } else {
      throw new Error(`ERR_BENCH_ARGS: Unknown option '${arg}'`);
    }
  }
  return opts;
}

function runGit(args, cwd) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function verifyPinnedCheckout(destDir) {
  if (!fs.existsSync(path.join(destDir, '.git'))) {
    throw new Error(`ERR_BENCH_FIXTURE: Missing .git directory in '${destDir}'`);
  }
  const headSha = runGit(['rev-parse', 'HEAD'], destDir);
  if (headSha !== PINNED_SIGMAHQ_COMMIT) {
    throw new Error(
      `ERR_BENCH_FIXTURE: Commit mismatch (expected ${PINNED_SIGMAHQ_COMMIT}, got ${headSha})`,
    );
  }
  const dirty = runGit(['status', '--porcelain'], destDir);
  if (dirty.length > 0) {
    throw new Error(`ERR_BENCH_FIXTURE: SigmaHQ checkout has uncommitted modifications`);
  }
  const rulesDir = path.join(destDir, 'rules');
  if (!fs.existsSync(rulesDir) || !fs.statSync(rulesDir).isDirectory()) {
    throw new Error(`ERR_BENCH_FIXTURE: Missing 'rules/' directory inside SigmaHQ checkout`);
  }
}

function countYamlRules(rulesDir) {
  let count = 0;
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && (ent.name.endsWith('.yml') || ent.name.endsWith('.yaml'))) {
        count += 1;
      }
    }
  };
  walk(rulesDir);
  return count;
}

function clonePinnedRepo(destDir) {
  fs.mkdirSync(path.dirname(destDir), { recursive: true });
  let createdDest = false;
  try {
    fs.mkdirSync(destDir, { recursive: false });
    createdDest = true;
    runGit(['init'], destDir);
    runGit(['remote', 'add', 'origin', SIGMAHQ_REPO_URL], destDir);
    try {
      runGit(['fetch', '--depth', '1', 'origin', PINNED_SIGMAHQ_COMMIT], destDir);
    } catch {
      runGit(['fetch', 'origin'], destDir);
    }
    runGit(['checkout', '--detach', PINNED_SIGMAHQ_COMMIT], destDir);
  } catch (err) {
    if (createdDest) {
      fs.rmSync(destDir, { recursive: true, force: true });
    }
    throw err;
  }
}

function formatDisplayDir(destDir) {
  const rel = path.relative(REPO_ROOT, destDir).replace(/\\/g, '/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  return path.basename(destDir);
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  if (fs.existsSync(opts.dest)) {
    if (opts.force) {
      fs.rmSync(opts.dest, { recursive: true, force: true });
      clonePinnedRepo(opts.dest);
    } else {
      verifyPinnedCheckout(opts.dest);
    }
  } else {
    clonePinnedRepo(opts.dest);
  }

  verifyPinnedCheckout(opts.dest);
  const ruleCount = countYamlRules(path.join(opts.dest, 'rules'));

  process.stdout.write(
    `${JSON.stringify(
      {
        ok: true,
        sigmahqDir: formatDisplayDir(opts.dest),
        commitSha: PINNED_SIGMAHQ_COMMIT,
        ruleCount,
      },
      null,
      2,
    )}\n`,
  );
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}
