#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * J-Sigma Deterministic Tarball Pack, Audit & Offline Consumer Smoke Runner.
 *
 * Usage:
 *   node scripts/pack-release.mjs [--skip-build] [--store-dir <dir>]
 */

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import ts from 'typescript';
import YAML from 'yaml';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TARBALLS_DIR = path.join(ROOT, '.tarballs');
const CLI_ARGS = process.argv.slice(2);
const skipBuild = CLI_ARGS.includes('--skip-build');

const CANONICAL_LICENSE_BYTES = 11357;
const CANONICAL_LICENSE_SHA256 =
  'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4';
const EXPORT_CONDITION_ORDER = ['types', 'node', 'import', 'require', 'default'];
const REPO_SLUG = 'J-Tech-sa/J-Sigma';
const SUBPATH_IDS = [
  '@j-tech-sa/sigma',
  '@j-tech-sa/sigma/core',
  '@j-tech-sa/sigma/compiler',
  '@j-tech-sa/sigma/dialects',
  '@j-tech-sa/sigma/duckdb',
];

// Built dynamically so self-scans stay clean
const FORBIDDEN_MACHINE_PATH_RE = new RegExp(
  `\\/(?:${['work', 'space'].join('')}|${['ho', 'me'].join('')})\\/`,
  'i',
);
const SECRET_SCAN_PATTERNS = [
  {
    label: 'PEM private key block',
    regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{24,}/,
  },
  { label: 'GitHub token', regex: new RegExp(`\\b${['gh[pousr]', '_'].join('')}[A-Za-z0-9]{20,}\\b`) },
  { label: 'GitHub fine-grained PAT', regex: new RegExp(`\\b${['github_', 'pat_'].join('')}[A-Za-z0-9_]{22,}\\b`) },
  { label: 'Google Cloud API key', regex: new RegExp(`\\b${['AI', 'za'].join('')}[0-9A-Za-z_-]{35}\\b`) },
  { label: 'Slack token', regex: new RegExp(`\\b${['xox[baprs]', '-'].join('')}[0-9A-Za-z-]{10,}\\b`) },
  { label: 'npm access token', regex: new RegExp(`\\b${['np', 'm_'].join('')}[A-Za-z0-9]{36}\\b`) },
  { label: 'AWS access key ID', regex: new RegExp(`\\b(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}\\b`) },
];
const FORBIDDEN_INTERNAL_DIR_NAMES = new Set([
  ['S', 'O', 'T'].join(''),
  ['Pha', 'ses'].join(''),
  ['Busi', 'ness'].join(''),
  ['Market', 'ing'].join(''),
]);

function fail(message) {
  console.error(`❌ [pack-release] ${message}`);
  process.exit(1);
}

function resolveStoreDir(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg.startsWith('--store-dir=')) {
      const val = arg.slice('--store-dir='.length).trim();
      if (!val) fail('Missing value for --store-dir=');
      return val;
    }
    if (arg === '--store-dir') {
      const next = args[i + 1]?.trim();
      if (!next || next.startsWith('--')) fail('Missing value after --store-dir');
      return next;
    }
  }
  const envStore = process.env.npm_config_store_dir?.trim();
  if (envStore) return envStore;
  return execFileSync('pnpm', ['store', 'path'], { cwd: ROOT, encoding: 'utf8' }).trim();
}

function buildProdLockfileSubset(rootLock) {
  const rootImp = rootLock?.importers?.['.'] ?? {};
  const prodPackages = {};
  const prodSnapshots = {};
  const visited = new Set();
  const queue = [];

  for (const section of ['dependencies', 'optionalDependencies']) {
    for (const [pkgName, info] of Object.entries(rootImp[section] ?? {})) {
      if (info && typeof info.version === 'string' && info.version.trim()) {
        queue.push(`${pkgName}@${info.version.trim()}`);
      }
    }
  }

  while (queue.length > 0) {
    const snapKey = queue.shift();
    if (!snapKey || visited.has(snapKey)) continue;
    visited.add(snapKey);

    const atIdx = snapKey.lastIndexOf('@');
    const parenIdx = snapKey.indexOf('(', Math.max(0, atIdx));
    const pkgKey = parenIdx >= 0 ? snapKey.slice(0, parenIdx) : snapKey;
    if (rootLock.packages?.[pkgKey]) {
      prodPackages[pkgKey] = rootLock.packages[pkgKey];
    }
    const snap = rootLock.snapshots?.[snapKey];
    if (snap && typeof snap === 'object') {
      prodSnapshots[snapKey] = snap;
      for (const section of ['dependencies', 'optionalDependencies']) {
        for (const [depName, depVer] of Object.entries(snap[section] ?? {})) {
          if (typeof depVer === 'string' && depVer.trim()) {
            queue.push(`${depName}@${depVer.trim()}`);
          }
        }
      }
    }
  }

  return { prodPackages, prodSnapshots };
}

function loadRootLockAndOverrides() {
  const lockPath = path.join(ROOT, 'pnpm-lock.yaml');
  if (!fs.existsSync(lockPath)) fail('Missing pnpm-lock.yaml');
  const lock = YAML.parse(fs.readFileSync(lockPath, 'utf8'));
  const rootImp = lock?.importers?.['.'];
  if (!rootImp || typeof rootImp !== 'object') fail('Invalid pnpm-lock.yaml: missing importers["."]');
  const extractVer = (section, pkgName) => {
    const raw = rootImp[section]?.[pkgName]?.version;
    if (typeof raw !== 'string' || !raw.trim()) {
      fail(`Missing pinned ${pkgName} version in pnpm-lock.yaml (${section})`);
    }
    const clean = raw.split('(')[0].trim();
    if (!lock.packages?.[`${pkgName}@${clean}`]) {
      fail(`Missing packages["${pkgName}@${clean}"] entry in pnpm-lock.yaml`);
    }
    return clean;
  };
  return {
    lock,
    overrides: {
      yaml: extractVer('dependencies', 'yaml'),
      zod: extractVer('dependencies', 'zod'),
      '@duckdb/node-api': extractVer('optionalDependencies', '@duckdb/node-api'),
    },
    ...buildProdLockfileSubset(lock),
  };
}

function compareExportConditionKeys(a, b) {
  const idxA = EXPORT_CONDITION_ORDER.indexOf(a);
  const idxB = EXPORT_CONDITION_ORDER.indexOf(b);
  if (idxA >= 0 && idxB >= 0) return idxA - idxB;
  if (idxA >= 0) return -1;
  if (idxB >= 0) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortObjectDeterministically(value, inExports = false) {
  if (Array.isArray(value)) {
    return value.map((item) => sortObjectDeterministically(item, false));
  }
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).sort(inExports ? compareExportConditionKeys : undefined);
    const out = {};
    for (const key of keys) {
      out[key] = sortObjectDeterministically(value[key], key === 'exports' || inExports);
    }
    return out;
  }
  return value;
}

function walkFilesRecursively(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFilesRecursively(full, out);
    else out.push(full);
  }
  return out.sort();
}

function stripMarkdownCode(raw) {
  const outLines = [];
  let fenceChar = '';
  let fenceLen = 0;
  for (const line of raw.split(/\r?\n/)) {
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0];
      const len = fm[1].length;
      if (!fenceChar) {
        fenceChar = ch;
        fenceLen = len;
        continue;
      }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) {
        fenceChar = '';
        fenceLen = 0;
        continue;
      }
    }
    if (!fenceChar) outLines.push(line);
  }
  return outLines.join('\n').replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, '');
}

function isRelativeUrlTarget(rawTarget) {
  let t = rawTarget.trim().replace(/\s+(?:"[^"]*"|'[^']*')\s*$/, '').trim();
  if (t.startsWith('<') && t.endsWith('>')) t = t.slice(1, -1).trim();
  if (!t || t.startsWith('#') || /^(?:https?:|mailto:|tel:|data:)/i.test(t)) return false;
  return true;
}

function rewriteTargetUrl(rawTarget, releaseTag, mode) {
  let titleSuffix = '';
  let target = rawTarget.trim();
  const titleMatch = target.match(/\s+("[^"]*"|'[^']*')\s*$/);
  if (titleMatch) {
    titleSuffix = ` ${titleMatch[1]}`;
    target = target.slice(0, titleMatch.index).trim();
  }
  const wrapped = target.startsWith('<') && target.endsWith('>');
  if (wrapped) target = target.slice(1, -1).trim();
  if (!target || target.startsWith('#') || /^(?:https?:|mailto:|tel:|data:)/i.test(target)) {
    return rawTarget;
  }
  const hashIdx = target.indexOf('#');
  const filePart = (hashIdx >= 0 ? target.slice(0, hashIdx) : target).replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
  const anchor = hashIdx >= 0 ? target.slice(hashIdx) : '';
  const rewritten =
    mode === 'raw'
      ? `https://raw.githubusercontent.com/${REPO_SLUG}/${releaseTag}/${filePart}${anchor}`
      : `https://github.com/${REPO_SLUG}/blob/${releaseTag}/${filePart}${anchor}`;
  return `${wrapped ? `<${rewritten}>` : rewritten}${titleSuffix}`;
}

function rewritePackedReadme(raw, releaseTag) {
  const lines = raw.split(/\r?\n/);
  const out = [];
  let fenceChar = '';
  let fenceLen = 0;
  for (const line of lines) {
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0];
      const len = fm[1].length;
      if (!fenceChar) {
        fenceChar = ch;
        fenceLen = len;
        out.push(line);
        continue;
      }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) {
        fenceChar = '';
        fenceLen = 0;
        out.push(line);
        continue;
      }
    }
    if (fenceChar) {
      out.push(line);
      continue;
    }
    const spans = [];
    let masked = line.replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, (m) => {
      const id = `\uE000${spans.length}\uE001`;
      spans.push(m);
      return id;
    });
    masked = masked.replace(/\bsrcset=(["'])([^"']+)\1/gi, (_m, q, val) => {
      const rewritten = val
        .split(',')
        .map((cand) => {
          const cm = cand.match(/^(\s*)(\S+)(\s+.*)?$/);
          if (!cm) return cand;
          return `${cm[1]}${rewriteTargetUrl(cm[2], releaseTag, 'raw')}${cm[3] ?? ''}`;
        })
        .join(',');
      return `srcset=${q}${rewritten}${q}`;
    });
    masked = masked.replace(/\bsrc=(["'])([^"']+)\1/gi, (_m, q, val) => `src=${q}${rewriteTargetUrl(val, releaseTag, 'raw')}${q}`);
    masked = masked.replace(/\bhref=(["'])([^"']+)\1/gi, (_m, q, val) => `href=${q}${rewriteTargetUrl(val, releaseTag, 'blob')}${q}`);
    masked = masked.replace(/!\[([^\]]*)\]\(([^)\n]+)\)/g, (_m, alt, tgt) => `![${alt}](${rewriteTargetUrl(tgt, releaseTag, 'raw')})`);
    masked = masked.replace(
      /(?<!!)(?<!\\)\[((?:[^\[\]]|!\[[^\]]*\]\([^)\n]*\))*)\]\(([^)\n]+)\)/g,
      (_m, lbl, tgt) => `[${lbl}](${rewriteTargetUrl(tgt, releaseTag, 'blob')})`,
    );
    out.push(masked.replace(/\uE000(\d+)\uE001/g, (_m, idx) => spans[Number(idx)]));
  }
  const result = out.join('\n');
  verifyPackedReadmeText(result, releaseTag);
  return result;
}

function verifyPackedReadmeText(readmeRaw, releaseTag) {
  const stripped = stripMarkdownCode(readmeRaw);
  for (const m of stripped.matchAll(/!\[[^\]]*\]\(([^)\n]+)\)/g)) {
    if (isRelativeUrlTarget(m[1])) fail(`Packed package/README.md still has relative image URL: ${m[1]}`);
  }
  for (const m of stripped.matchAll(/(?<!!)(?<!\\)\[(?:[^\[\]]|!\[[^\]]*\]\([^)\n]*\))*\]\(([^)\n]+)\)/g)) {
    if (isRelativeUrlTarget(m[1])) fail(`Packed package/README.md still has relative link URL: ${m[1]}`);
  }
  for (const m of stripped.matchAll(/\b(?:href|src)=["']([^"']+)["']/gi)) {
    if (isRelativeUrlTarget(m[1])) fail(`Packed package/README.md still has relative HTML target: ${m[1]}`);
  }
  for (const m of stripped.matchAll(/\bsrcset=["']([^"']+)["']/gi)) {
    for (const cand of m[1].split(',')) {
      const url = cand.trim().split(/\s+/)[0];
      if (url && isRelativeUrlTarget(url)) fail(`Packed package/README.md still has relative srcset target: ${url}`);
    }
  }
  if (
    new RegExp(
      `https?:\\/\\/(?:github\\.com\\/${REPO_SLUG}\\/(?:blob|raw|tree)\\/main\\/|raw\\.githubusercontent\\.com\\/${REPO_SLUG}\\/main\\/)`,
      'i',
    ).test(stripped)
  ) {
    fail('Packed package/README.md must not point to /main/ URLs (expected version tag)');
  }
  const expectedLogo = `https://raw.githubusercontent.com/${REPO_SLUG}/${releaseTag}/brand/assets/logo-cyan.png`;
  const expectedLic = `https://github.com/${REPO_SLUG}/blob/${releaseTag}/LICENSE`;
  if (!readmeRaw.includes(expectedLogo)) fail(`Packed package/README.md missing expected asset URL: ${expectedLogo}`);
  if (!readmeRaw.includes(expectedLic)) fail(`Packed package/README.md missing expected LICENSE URL: ${expectedLic}`);
}

function auditUnpackedDistAndTextFiles(pkgDir) {
  const distDir = path.join(pkgDir, 'dist');
  const allPkgFiles = walkFilesRecursively(pkgDir);
  for (const abs of allPkgFiles) {
    const rel = path.relative(pkgDir, abs).replace(/\\/g, '/');
    const buf = fs.readFileSync(abs);
    if (buf.subarray(0, 8192).includes(0)) continue;
    const text = buf.toString('utf8');
    if (FORBIDDEN_MACHINE_PATH_RE.test(text)) {
      fail(`Packed file "${rel}" leaks machine-local path`);
    }
    for (const { label, regex } of SECRET_SCAN_PATTERNS) {
      if (regex.test(text)) {
        fail(`Packed file "${rel}" contains potential ${label}`);
      }
    }
  }

  const distFiles = walkFilesRecursively(distDir).filter((f) => f.endsWith('.js') || f.endsWith('.d.ts'));
  const isDuck = (s) => s === '@duckdb/node-api' || s.startsWith('@duckdb/node-api/');
  for (const abs of distFiles) {
    const rel = path.relative(pkgDir, abs).replace(/\\/g, '/');
    const raw = fs.readFileSync(abs, 'utf8');
    const isDts = abs.endsWith('.d.ts');
    if (isDts && /\bBuffer\b/.test(raw)) {
      fail(`Packed declaration "${rel}" leaks Buffer type`);
    }
    const sf = ts.createSourceFile(abs, raw, ts.ScriptTarget.Latest, true);
    const relSpecs = [];
    const visit = (n) => {
      if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
        const s = n.moduleSpecifier.text;
        if (isDts && isDuck(s)) fail(`Packed declaration "${rel}" leaks @duckdb/node-api AST import/export`);
        relSpecs.push(s);
      } else if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference) && ts.isStringLiteral(n.moduleReference.expression)) {
        const s = n.moduleReference.expression.text;
        if (isDts && isDuck(s)) fail(`Packed declaration "${rel}" leaks @duckdb/node-api ImportEquals`);
        relSpecs.push(s);
      } else if (ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal)) {
        const s = n.argument.literal.text;
        if (isDts && isDuck(s)) fail(`Packed declaration "${rel}" leaks @duckdb/node-api ImportTypeNode`);
        relSpecs.push(s);
      } else if (ts.isCallExpression(n) && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) {
        if (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === 'require')) {
          relSpecs.push(n.arguments[0].text);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);

    for (const spec of relSpecs) {
      if (!spec.startsWith('./') && !spec.startsWith('../')) continue;
      let target = path.resolve(path.dirname(abs), spec);
      if (isDts && target.endsWith('.js')) target = `${target.slice(0, -3)}.d.ts`;
      const relToDist = path.relative(distDir, target);
      if (relToDist.startsWith('..') || path.isAbsolute(relToDist)) {
        fail(`Packed file "${rel}" resolves outside dist/: ${spec}`);
      }
      if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
        fail(`Packed file "${rel}" has missing re-export/import target "${spec}" -> ${path.relative(pkgDir, target)}`);
      }
    }
  }
}

function deterministicRepack(tgzPath) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-pack-'));
  try {
    execFileSync('tar', ['-xzf', tgzPath, '-C', tmpDir], { stdio: 'pipe' });
    const pkgDir = path.join(tmpDir, 'package');

    const leakedMaps = walkFilesRecursively(tmpDir).filter((f) => f.endsWith('.map'));
    if (leakedMaps.length > 0) {
      fail(`Sourcemap files found inside packed archive: ${leakedMaps.join(', ')}`);
    }

    for (const entry of fs.readdirSync(pkgDir, { withFileTypes: true })) {
      if (/^README\..+\.md$/i.test(entry.name)) {
        fs.rmSync(path.join(pkgDir, entry.name), { recursive: true, force: true });
      }
    }

    const extractedPkgJson = path.join(pkgDir, 'package.json');
    if (!fs.existsSync(extractedPkgJson)) fail('Missing package/package.json inside packed archive');
    const parsed = JSON.parse(fs.readFileSync(extractedPkgJson, 'utf8'));
    const normalized = sortObjectDeterministically(parsed, false);
    fs.writeFileSync(extractedPkgJson, `${JSON.stringify(normalized, null, 2)}\n`, 'utf8');

    const releaseTag = `v${normalized.version}`;
    const packedReadmePath = path.join(pkgDir, 'README.md');
    if (!fs.existsSync(packedReadmePath)) fail('Missing package/README.md inside packed archive');
    const rewrittenReadme = rewritePackedReadme(fs.readFileSync(packedReadmePath, 'utf8'), releaseTag);
    fs.writeFileSync(packedReadmePath, rewrittenReadme, 'utf8');

    const cliBinJs = path.join(pkgDir, 'dist', 'src', 'core', 'cli-bin.js');
    if (!fs.existsSync(cliBinJs)) fail('Missing package/dist/src/core/cli-bin.js inside packed archive');
    fs.chmodSync(cliBinJs, 0o755);

    auditUnpackedDistAndTextFiles(pkgDir);

    const tarBuf = execFileSync(
      'tar',
      [
        '--sort=name',
        '--mtime=@1735689600',
        '--owner=0',
        '--group=0',
        '--numeric-owner',
        '--mode=u+rwX,go+rX,go-w',
        '-cf',
        '-',
        '-C',
        tmpDir,
        'package',
      ],
      { maxBuffer: 64 * 1024 * 1024 },
    );
    const gzBuf = zlib.gzipSync(tarBuf, { level: 9 });
    gzBuf.writeUInt32LE(0, 4);
    gzBuf[9] = 0x03;
    fs.writeFileSync(tgzPath, gzBuf);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

if (!skipBuild) {
  console.log('🔨 [pack-release] Building J-Sigma (`pnpm build`)...');
  execFileSync('pnpm', ['build'], { cwd: ROOT, stdio: 'inherit' });
}

const distMaps = walkFilesRecursively(path.join(ROOT, 'dist')).filter((f) => f.endsWith('.map'));
if (distMaps.length > 0) fail(`dist/ contains forbidden .map files: ${distMaps.join(', ')}`);

const {
  lock: ROOT_LOCKFILE,
  overrides: PINNED_CONSUMER_OVERRIDES,
  prodPackages: PROD_LOCK_PACKAGES,
  prodSnapshots: PROD_LOCK_SNAPSHOTS,
} = loadRootLockAndOverrides();
const srcPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const expectedTgzFilename = `${srcPkg.name.replace(/^@/, '').replace(/\//g, '-')}-${srcPkg.version}.tgz`;
const tgzPath = path.join(TARBALLS_DIR, expectedTgzFilename);

fs.rmSync(TARBALLS_DIR, { recursive: true, force: true });
fs.mkdirSync(TARBALLS_DIR, { recursive: true });

execFileSync('pnpm', ['pack', '--pack-destination', '.tarballs'], { cwd: ROOT, stdio: 'pipe' });
if (!fs.existsSync(tgzPath)) fail(`Expected packed tarball missing: .tarballs/${expectedTgzFilename}`);

deterministicRepack(tgzPath);

const entries = execFileSync('tar', ['-tzf', tgzPath], { encoding: 'utf8' })
  .split('\n').map((l) => l.trim()).filter(Boolean);
const entrySet = new Set(entries);
const verboseList = execFileSync('tar', ['-tvzf', tgzPath], { encoding: 'utf8' })
  .split('\n').map((l) => l.trim()).filter(Boolean);

for (const entry of entries) {
  const segs = entry.split('/').filter(Boolean);
  const topChild = segs[1] ?? '';
  if (
    segs.some((s) => /^\.env(?:\.|$)/i.test(s)) ||
    /^package\/README\..+\.md$/i.test(entry) ||
    segs.includes('commercial') ||
    segs.includes('test') ||
    topChild === 'src' ||
    segs.some((s) => FORBIDDEN_INTERNAL_DIR_NAMES.has(s)) ||
    segs.includes(['AGENTS', 'md'].join('.')) ||
    entry.endsWith('.map')
  ) {
    fail(`Tarball leaked forbidden entry: ${entry}`);
  }
}

const requiredEntries = [
  'package/package.json',
  'package/LICENSE',
  'package/NOTICE',
  'package/README.md',
  'package/dist/src/index.js',
  'package/dist/src/index.d.ts',
  'package/dist/src/core/index.js',
  'package/dist/src/core/index.d.ts',
  'package/dist/src/core/compiler-entry.js',
  'package/dist/src/core/compiler-entry.d.ts',
  'package/dist/src/core/plugins/index.js',
  'package/dist/src/core/plugins/index.d.ts',
  'package/dist/src/core/duckdb-engine.js',
  'package/dist/src/core/duckdb-engine.d.ts',
  'package/dist/src/core/cli.js',
  'package/dist/src/core/cli.d.ts',
  'package/dist/src/core/cli-bin.js',
];
for (const req of requiredEntries) {
  if (!entrySet.has(req)) fail(`Tarball missing required entry: ${req}`);
}

const cliVerboseLine = verboseList.find((line) => line.endsWith(' package/dist/src/core/cli-bin.js'));
if (!cliVerboseLine || !cliVerboseLine.startsWith('-rwxr-xr-x')) {
  fail(`Expected package/dist/src/core/cli-bin.js mode 0755 (-rwxr-xr-x), got: ${cliVerboseLine ?? 'missing'}`);
}

const licBuf = execFileSync('tar', ['-xzOf', tgzPath, 'package/LICENSE']);
const licSha = crypto.createHash('sha256').update(licBuf).digest('hex');
if (licBuf.byteLength !== CANONICAL_LICENSE_BYTES || licSha !== CANONICAL_LICENSE_SHA256) {
  fail(`Packed LICENSE mismatch (${licBuf.byteLength} B, sha256:${licSha})`);
}

const packedPkg = JSON.parse(execFileSync('tar', ['-xzOf', tgzPath, 'package/package.json'], { encoding: 'utf8' }));
if (packedPkg.name !== '@j-tech-sa/sigma' || packedPkg.license !== 'Apache-2.0' || packedPkg.private === true) {
  fail(`Invalid packed package.json metadata: ${JSON.stringify({ name: packedPkg.name, license: packedPkg.license, private: packedPkg.private })}`);
}
if (packedPkg.bin?.['j-sigma'] !== './dist/src/core/cli-bin.js') {
  fail(`Invalid packed package.json bin['j-sigma']: ${JSON.stringify(packedPkg.bin)}`);
}
for (const sub of ['.', './core', './compiler', './dialects', './duckdb']) {
  const exp = packedPkg.exports?.[sub];
  if (!exp || typeof exp !== 'object') fail(`Packed package.json exports missing "${sub}"`);
  for (const cond of ['types', 'import', 'default']) {
    const val = exp[cond];
    if (typeof val !== 'string' || !val) fail(`Packed exports["${sub}"] missing "${cond}"`);
    const packedTarget = `package/${val.replace(/^\.\//, '')}`;
    if (!entrySet.has(packedTarget)) fail(`Packed exports["${sub}"].${cond} target missing from tarball: ${packedTarget}`);
  }
}
for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
  for (const depName of Object.keys(packedPkg[field] ?? {})) {
    if (depName.startsWith('@j-tech-sa/') || depName.startsWith('@j-tech/')) {
      fail(`Tarball retained workspace dependency "${depName}" in ${field}`);
    }
  }
}

const storeDir = resolveStoreDir(CLI_ARGS);
const tscBin = path.join(ROOT, 'node_modules', '.bin', 'tsc');
if (!fs.existsSync(tscBin)) fail(`Missing tsc binary at ${tscBin}`);

function writeConsumerWorkspace(tmpDir, tgzAbsPath) {
  const relTgz = path.relative(tmpDir, tgzAbsPath).split(path.sep).join('/');
  const tgzRef = `file:${relTgz}`;
  const tgzKey = `@j-tech-sa/sigma@${tgzRef}`;
  const tgzIntegrity = `sha512-${crypto.createHash('sha512').update(fs.readFileSync(tgzAbsPath)).digest('base64')}`;

  const workspaceYaml = [
    'packages:',
    '  - "."',
    'nodeLinker: isolated',
    'blockExoticSubdeps: true',
    'minimumReleaseAge: 0',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(tmpDir, 'pnpm-workspace.yaml'), workspaceYaml, 'utf8');
  fs.writeFileSync(path.join(tmpDir, '.npmrc'), 'ignore-scripts=true\n', 'utf8');
  fs.writeFileSync(
    path.join(tmpDir, 'package.json'),
    `${JSON.stringify(
      {
        name: 'j-sigma-clean-room-consumer',
        version: '0.0.0',
        private: true,
        type: 'module',
        dependencies: { '@j-tech-sa/sigma': tgzRef },
      },
      null,
      2,
    )}\n`,
    'utf8',
  );

  const consumerLock = {
    lockfileVersion: ROOT_LOCKFILE.lockfileVersion,
    settings: ROOT_LOCKFILE.settings,
    importers: {
      '.': {
        dependencies: {
          '@j-tech-sa/sigma': {
            specifier: tgzRef,
            version: tgzRef,
          },
        },
      },
    },
    packages: {
      [tgzKey]: {
        resolution: { integrity: tgzIntegrity, tarball: tgzRef },
        hasBin: true,
      },
      ...PROD_LOCK_PACKAGES,
    },
    snapshots: {
      [tgzKey]: {
        dependencies: {
          yaml: PINNED_CONSUMER_OVERRIDES.yaml,
          zod: PINNED_CONSUMER_OVERRIDES.zod,
        },
        optionalDependencies: {
          '@duckdb/node-api': PINNED_CONSUMER_OVERRIDES['@duckdb/node-api'],
        },
      },
      ...PROD_LOCK_SNAPSHOTS,
    },
  };
  fs.writeFileSync(path.join(tmpDir, 'pnpm-lock.yaml'), YAML.stringify(consumerLock), 'utf8');
}

function runDualTscCheck(tmpDir) {
  fs.writeFileSync(
    path.join(tmpDir, 'smoke-types.ts'),
    [
      "import { compileSigmaRule, SqliteSigmaEngine, InMemoryOpenSearchDslEngine, type OcsfEventRecord } from '@j-tech-sa/sigma';",
      "import { compileSigmaRuleWithPlugin } from '@j-tech-sa/sigma/core';",
      "import { compileSigma } from '@j-tech-sa/sigma/compiler';",
      "import { splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin } from '@j-tech-sa/sigma/dialects';",
      "import { DuckDbSigmaEngine } from '@j-tech-sa/sigma/duckdb';",
      '',
      'export async function verifyConsumerTypes(ev: OcsfEventRecord): Promise<number> {',
      '  const yaml = "title: Type Smoke\\nid: ts-1\\nlogsource:\\n  product: windows\\n  category: process_creation\\ndetection:\\n  s:\\n    Image|endswith: \'\\\\\\\\whoami.exe\'\\n  condition: s\\n";',
      "  const sqRule = compileSigmaRule(yaml, { targetDialect: 'sqlite' });",
      "  const unified = compileSigma(yaml, { targetDialect: 'sentinel_kql' });",
      '  const pluginRes = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin);',
      '  const sq = new SqliteSigmaEngine();',
      '  const dk = await DuckDbSigmaEngine.create({ threads: 1 });',
      '  const op = new InMemoryOpenSearchDslEngine();',
      '  sq.loadEvents([ev]);',
      '  await dk.loadEvents([ev]);',
      '  op.loadEvents([ev]);',
      '  const count = sq.evaluateRule(sqRule).matchedCount;',
      '  sq.close();',
      '  dk.close();',
      '  return count + (unified.valid ? 1 : 0) + (pluginRes.valid ? 1 : 0) + [kqlDialectPlugin, qradarAqlDialectPlugin].length;',
      '}',
      '',
    ].join('\n'),
    'utf8',
  );

  const configs = [
    ['tsconfig.nodenext.json', { target: 'ES2023', module: 'NodeNext', moduleResolution: 'NodeNext', strict: true, noEmit: true, skipLibCheck: false, types: [] }],
    ['tsconfig.bundler.json', { target: 'ES2023', module: 'ESNext', moduleResolution: 'Bundler', strict: true, noEmit: true, skipLibCheck: false, types: [] }],
  ];
  for (const [cfgName, compilerOptions] of configs) {
    fs.writeFileSync(
      path.join(tmpDir, cfgName),
      `${JSON.stringify({ compilerOptions, include: ['smoke-types.ts'] }, null, 2)}\n`,
      'utf8',
    );
    const res = spawnSync(tscBin, ['-p', path.join(tmpDir, cfgName)], { cwd: tmpDir, encoding: 'utf8' });
    if (res.status !== 0) {
      fail(`Dual tsc check failed for ${cfgName}:\n${res.stdout}\n${res.stderr}`);
    }
  }
}

function runImportAndCliSmokes(tmpDir, expectedVersion, expectDuckDb) {
  for (const sub of SUBPATH_IDS) {
    const res = spawnSync(
      process.execPath,
      ['--input-type=module', '-e', `await import(${JSON.stringify(sub)})`],
      { cwd: tmpDir, encoding: 'utf8' },
    );
    assert.equal(res.status, 0, `Importing ${sub} failed: ${res.stderr}`);
    assert.equal(res.stderr, '', `Expected 0 B stderr importing ${sub}, got: ${res.stderr}`);
  }

  const cliBin = path.join(tmpDir, 'node_modules', '.bin', 'j-sigma');
  for (const verFlag of ['--version', '-V', '-v']) {
    const res = spawnSync(cliBin, [verFlag], { cwd: tmpDir, encoding: 'utf8' });
    assert.equal(res.status, 0, `j-sigma ${verFlag} failed: ${res.stderr}`);
    assert.equal(res.stderr, '', `Expected 0 B stderr for j-sigma ${verFlag}`);
    assert.equal(res.stdout, `${expectedVersion}\n`, `Unexpected output for j-sigma ${verFlag}: ${res.stdout}`);
  }

  const helpRes = spawnSync(cliBin, ['--help'], { cwd: tmpDir, encoding: 'utf8' });
  assert.equal(helpRes.status, 0);
  assert.equal(helpRes.stderr, '', 'Expected 0 B stderr for j-sigma --help');
  assert.ok(helpRes.stdout.includes('j-sigma'), 'j-sigma --help missing usage header');

  const dialectsRes = spawnSync(cliBin, ['dialects', '--json'], { cwd: tmpDir, encoding: 'utf8' });
  assert.equal(dialectsRes.status, 0);
  assert.equal(dialectsRes.stderr, '', 'Expected 0 B stderr for j-sigma dialects --json');
  const cliDialects = JSON.parse(dialectsRes.stdout);
  assert.deepEqual(cliDialects.coreDialects, ['sqlite', 'duckdb', 'opensearch_dsl']);
  assert.deepEqual(cliDialects.pluginDialects.map((d) => d.id), ['splunk_spl', 'sentinel_kql', 'qradar_aql']);

  const demoRes = spawnSync(cliBin, ['demo', '--json'], { cwd: tmpDir, encoding: 'utf8' });
  assert.equal(demoRes.status, 0, `j-sigma demo --json failed: ${demoRes.stderr}`);
  assert.equal(demoRes.stderr.includes('ERR_'), false, `j-sigma demo --json stderr contained ERR_: ${demoRes.stderr}`);
  const demo = JSON.parse(demoRes.stdout);
  assert.equal(demo.ok, true);
  assert.equal(demo.offline, true);
  assert.equal(demo.wanEgressBytes, 0);
  assert.equal(demo.evaluations.sqlite.status, 'evaluated');
  assert.equal(demo.evaluations.opensearch_dsl.status, 'evaluated');
  assert.equal(demo.evaluations.duckdb.status, expectDuckDb ? 'evaluated' : 'skipped');
}

function buildFunctionalSmokeScript(expectDuckDb) {
  return [
    "import assert from 'node:assert/strict';",
    "import { compileSigmaRule, SqliteSigmaEngine, InMemoryOpenSearchDslEngine } from '@j-tech-sa/sigma';",
    "import { compileSigmaRuleWithPlugin } from '@j-tech-sa/sigma/core';",
    "import { compileSigma } from '@j-tech-sa/sigma/compiler';",
    "import { splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin } from '@j-tech-sa/sigma/dialects';",
    "import { DuckDbSigmaEngine } from '@j-tech-sa/sigma/duckdb';",
    '',
    'const yaml = [',
    "  'title: Consumer Smoke',",
    "  'id: smk-1',",
    "  'logsource:',",
    "  '  product: windows',",
    "  '  category: process_creation',",
    "  'detection:',",
    "  '  sel:',",
    "  '    Image|endswith: \"\\\\\\\\whoami.exe\"',",
    "  '  condition: sel',",
    "].join('\\n');",
    'const ev = {',
    "  event_uid: 'ev-1',",
    "  time: '2026-12-15T00:00:00Z',",
    '  class_uid: 1007,',
    '  category_uid: 1,',
    '  severity_id: 2,',
    "  logsource_category: 'process_creation',",
    "  logsource_product: 'windows',",
    "  process_name: 'C:\\\\Windows\\\\System32\\\\whoami.exe',",
    '};',
    "assert.equal(compileSigma(yaml, { targetDialect: 'splunk_spl' }).valid, true);",
    'const sq = new SqliteSigmaEngine();',
    'sq.loadEvents([ev]);',
    "assert.deepEqual(sq.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'sqlite' })).matchedEventUids, ['ev-1']);",
    'sq.close();',
    'const op = new InMemoryOpenSearchDslEngine();',
    'op.loadEvents([ev]);',
    "assert.deepEqual(op.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' })).matchedEventUids, ['ev-1']);",
    'for (const p of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {',
    '  const res = compileSigmaRuleWithPlugin(yaml, p);',
    '  assert.equal(res.valid, true);',
    '  assert.ok(res.query.length > 0);',
    '}',
    ...(expectDuckDb
      ? [
          'const dk = await DuckDbSigmaEngine.create({ threads: 1 });',
          'await dk.loadEvents([ev]);',
          "assert.deepEqual((await dk.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'duckdb' }))).matchedEventUids, ['ev-1']);",
          'dk.close();',
        ]
      : ['await assert.rejects(() => DuckDbSigmaEngine.create(), /ERR_SIGMA_DUCKDB_UNAVAILABLE/);']),
    '',
  ].join('\n');
}

// Consumer Smoke 1: Full install (--offline --ignore-scripts) + dual tsc + 5 subpaths + CLI + 6 dialects
const tmpFull = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-smoke-full-'));
try {
  writeConsumerWorkspace(tmpFull, tgzPath);
  execFileSync(
    'pnpm',
    ['--dir', tmpFull, 'install', '--frozen-lockfile', '--offline', '--ignore-scripts', '--store-dir', storeDir],
    { stdio: 'pipe' },
  );
  runDualTscCheck(tmpFull);
  runImportAndCliSmokes(tmpFull, packedPkg.version, true);
  fs.writeFileSync(path.join(tmpFull, 'smoke-run.mjs'), buildFunctionalSmokeScript(true), 'utf8');
  execFileSync(process.execPath, ['smoke-run.mjs'], { cwd: tmpFull, stdio: 'pipe' });
  console.log('✅ [pack-release] Smoke 1 (full offline + 5 subpaths + NodeNext/Bundler tsc + 0B stderr + CLI + 6 dialects) PASSED.');
} finally {
  fs.rmSync(tmpFull, { recursive: true, force: true });
}

// Consumer Smoke 2: --no-optional + dual tsc + 5 subpaths + CLI + fail-closed DuckDB
const tmpNoOpt = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-smoke-noopt-'));
try {
  writeConsumerWorkspace(tmpNoOpt, tgzPath);
  execFileSync(
    'pnpm',
    ['--dir', tmpNoOpt, 'install', '--frozen-lockfile', '--offline', '--ignore-scripts', '--no-optional', '--store-dir', storeDir],
    { stdio: 'pipe' },
  );
  assert.equal(fs.existsSync(path.join(tmpNoOpt, 'node_modules', '@duckdb', 'node-api')), false);
  const pnpmEntries = fs.readdirSync(path.join(tmpNoOpt, 'node_modules', '.pnpm'));
  assert.equal(pnpmEntries.some((e) => e.includes('duckdb')), false);
  runDualTscCheck(tmpNoOpt);
  runImportAndCliSmokes(tmpNoOpt, packedPkg.version, false);
  fs.writeFileSync(path.join(tmpNoOpt, 'smoke-omit-opt.mjs'), buildFunctionalSmokeScript(false), 'utf8');
  execFileSync(process.execPath, ['smoke-omit-opt.mjs'], { cwd: tmpNoOpt, stdio: 'pipe' });
  console.log('✅ [pack-release] Smoke 2 (--no-optional + 5 subpaths + NodeNext/Bundler tsc + 0B stderr + fail-closed DuckDB) PASSED.');
} finally {
  fs.rmSync(tmpNoOpt, { recursive: true, force: true });
}

const tgzBuf = fs.readFileSync(tgzPath);
const tgzSha256 = crypto.createHash('sha256').update(tgzBuf).digest('hex');

const manifest = {
  schemaVersion: 2,
  generator: 'scripts/pack-release.mjs',
  package: packedPkg.name,
  version: packedPkg.version,
  license: packedPkg.license,
  licenseSha256: CANONICAL_LICENSE_SHA256,
  filename: expectedTgzFilename,
  sizeBytes: tgzBuf.byteLength,
  sha256: tgzSha256,
  entryCount: entries.length,
  cliMode: '0755',
  dependencies: packedPkg.dependencies ?? {},
  optionalDependencies: packedPkg.optionalDependencies ?? {},
  consumerOverrides: PINNED_CONSUMER_OVERRIDES,
  smokes: {
    fullOffline5SubpathsDualTscAndCli: 'PASSED',
    omitOptional5SubpathsDualTscAndFailClosedDuckDb: 'PASSED',
  },
};

fs.writeFileSync(path.join(TARBALLS_DIR, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(
  `✅ [pack-release] Packed & verified .tarballs/${expectedTgzFilename} (${tgzBuf.byteLength} B, ${entries.length} entries, sha256:${tgzSha256})`,
);
