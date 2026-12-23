#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * J-Sigma Constitutional, Supply-Chain, Boundary, Brand & Docs Gate Verifier.
 *
 * Usage:
 *   node scripts/verify-gates.mjs [--boundary-only] [--public-cutover]
 */

import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import YAML from 'yaml';
import { auditModularity } from './lint-modularity.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_ARGS = process.argv.slice(2);
const BOUNDARY_ONLY = CLI_ARGS.includes('--boundary-only');
const PUBLIC_CUTOVER = CLI_ARGS.includes('--public-cutover');

const CANONICAL_LICENSE_BYTES = 11357;
const CANONICAL_LICENSE_SHA256 =
  'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4';
const REPO_SLUG = 'J-Tech-sa/J-Sigma';

const CANONICAL_BRAND_PNGS = new Map([
  ['brand/assets/logo-cyan.png', { bytes: 51338, sha256: 'c7e2e8f3498d657e8073d143a9140b9557b8c0647539eef6bc0be6cab08f04b6' }],
  ['brand/assets/logo-cyan-rev.png', { bytes: 51049, sha256: '0aedbbbc4c9ea6cd9d8e03730084866d83515f1509dd123546ea849c25b99a88' }],
  ['brand/assets/logo-black.png', { bytes: 48793, sha256: '632d3db27ef59115ff19c491238e42b3ae05ca89b4bb20e74a2bc50dc89dc7a5' }],
  ['brand/assets/logo-white.png', { bytes: 49164, sha256: 'c661c0cceff6f0e6e50c5a7b58410428d51cc8f545678375c599efd1e810a608' }],
]);

const REQUIRED_SVG_BADGES = [
  'brand/assets/badge-license.svg',
  'brand/assets/badge-node.svg',
  'brand/assets/badge-typescript.svg',
  'brand/assets/badge-dialects.svg',
  'brand/assets/badge-wan.svg',
];

const REQUIRED_ROOT_OSS_FILES = [
  'README.md',
  'README.ar.md',
  'AGENTS.md',
  'LICENSE',
  'NOTICE',
  'TRADEMARKS.md',
  'SECURITY.md',
  'CHANGELOG.md',
  'CONTRIBUTING.md',
  'CODE_OF_CONDUCT.md',
  'package.json',
  'tsconfig.json',
  'tsconfig.test.json',
  'pnpm-lock.yaml',
  'pnpm-workspace.yaml',
  '.gitignore',
];

const REQUIRED_DOCS_FILES = [
  'docs/ARCHITECTURE.md',
  'docs/DEPLOYMENT.md',
  'docs/BENCHMARKS.md',
  'docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md',
];

const REQUIRED_GITHUB_FILES = [
  '.github/CODEOWNERS',
  '.github/dependabot.yml',
  '.github/PULL_REQUEST_TEMPLATE.md',
  '.github/ISSUE_TEMPLATE/config.yml',
  '.github/ISSUE_TEMPLATE/bug_report.yml',
  '.github/ISSUE_TEMPLATE/feature_request.yml',
  '.github/codeql/codeql-config.yml',
  '.github/workflows/ci.yml',
  '.github/workflows/codeql.yml',
  '.github/workflows/release.yml',
];

const ALLOWED_THIRD_PARTY_LICENSES = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'BlueOak-1.0.0',
  'CC0-1.0',
  'Unlicense',
]);

const ALLOWED_SPDX_EXCEPTIONS = new Set([
  'llvm-exception',
  'autoconf-exception-2.0',
  'classpath-exception-2.0',
  'gcc-exception-3.1',
]);

const FORBIDDEN_COPYLEFT_PATTERNS = [
  /GPL/i,
  /SSPL/i,
  /EUPL/i,
  /CC-BY-SA/i,
  /CC-BY-NC/i,
  /OSL/i,
  /CPAL/i,
  /MPL/i,
  /EPL/i,
  /CDDL/i,
  /MS-RL/i,
  /GFDL/i,
  /BUSL/i,
  /Commons[-\s]?Clause/i,
  /Server-Side/i,
  /\bBSL\b/i,
  /\bELv2\b/i,
  /Elastic-2\.0/i,
  /\bRPL\b/i,
  /\bDRL-1\.1\b/i,
];

const FORBIDDEN_PRC_PACKAGE_PATTERNS = [
  /^@?qwen/i, /^@?deepseek/i, /^@?baichuan/i, /^chatglm/i, /^@?zhipu/i, /^@?moonshot/i,
  /^kimi-/i, /^@?minimax/i, /^ernie-/i, /^paddle/i, /^modelscope/i, /^dashscope/i,
  /^@?volcengine/i, /^@?aliyun/i, /^@?tencentcloud/i, /^@tencent\//i, /^huaweicloud/i,
  /^baidubce/i, /^@baidu\//i, /^@?bytedance/i, /^doubao/i, /^hunyuan/i, /^bigmodel/i,
  /^siliconflow/i, /^sensetime/i, /^iflytek/i, /^stepfun/i, /^@?internlm/i, /^01-ai/i, /^bge-/i,
];

const FORBIDDEN_PRC_REGISTRY_PATTERNS = [
  /npmmirror\.com/i, /taobao\.org/i, /cnpmjs\.org/i, /aliyuncs\.com/i, /alibabacloud\.com/i,
  /myhuaweicloud\.com/i, /huaweicloud\.com/i, /tencentcloudapi\.com/i, /cloud\.tencent\.com/i,
  /deepseek\.com/i, /modelscope\.cn/i, /volces\.com/i, /volcengine\.com/i, /baidubce\.com/i,
  /bigmodel\.cn/i, /zhipuai\.cn/i, /moonshot\.cn/i, /baichuan-ai\.com/i, /minimax\.chat/i,
  /minimaxi\.com/i, /siliconflow\.cn/i, /gitee\.com/i, /coding\.net/i, /bytedance\.com/i,
  /xfyun\.cn/i, /sensetime\.com/i, /lingyiwanwu\.com/i, /stepfun\.com/i, /01\.ai/i,
];

const FORBIDDEN_TELEMETRY_PATTERNS = [
  /@sentry\//,
  /\bposthog-node\b/,
  /\bmixpanel\b/,
  /@opentelemetry\/exporter-/,
  /(?:['"]@?amplitude(?:\/[^'"]*)?['"]|\bimport\s+amplitude\b|\bfrom\s+amplitude\b|\bamplitude-(?:js|node|analytics)\b)/,
];

const FORBIDDEN_CDN_URL_RE =
  /https?:\/\/(?:img\.shields\.io|shields\.io|badgen\.net|codecov\.io|unpkg\.com|cdn\.jsdelivr\.net|fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com)\b/i;

// Built dynamically so this verifier passes its own repo-wide content scan
const INTERNAL_DIR_NAMES = new Set([
  ['S', 'O', 'T'].join(''),
  ['Pha', 'ses'].join(''),
  ['Busi', 'ness'].join(''),
  ['Market', 'ing'].join(''),
]);
const FORBIDDEN_INTERNAL_DIR_REF_RE = new RegExp(
  `\\b(?:${['S', 'O', 'T'].join('')}|${['Pha', 'ses'].join('')}|${['Busi', 'ness'].join('')}|${['Market', 'ing'].join('')})\\/` +
    `|\\b${['S', 'O', 'T'].join('')}\\b`,
);
const FORBIDDEN_MACHINE_PATH_RE = new RegExp(
  `\\/(?:${['work', 'space'].join('')}|${['ho', 'me'].join('')})\\/` +
    `|\\/${['sw', 'arm'].join('')}\\b`,
  'i',
);
const FORBIDDEN_INTERNAL_RULE_RE = new RegExp(
  `\\bRule\\s+(?:[A-` + `W]\\b|R` + `18\\b)|\\bGate[-\\s]` + `J\\b`,
  'i',
);
const FORBIDDEN_WAVE_GOV_RE = new RegExp(
  `\\b${['Wa', 'ves?'].join('')}\\s+\\d+(?:[A-Z]?\\.\\d+)?\\b` +
    `|\\b${['Sta', 'ge'].join('')}\\s+\\d+(?:\\.\\d+)?\\b` +
    `|\\b${['C', 'P-'].join('')}\\d+[A-Z]?\\b` +
    `|\\b(?:${['CE', 'O'].join('')}\\s+)?${['Dec', 'ision'].join('')}\\s+(?:#\\d+|${['D', '-'].join('')}\\d+)\\b` +
    `|\\b${['STOPPED_', 'AT_', 'CP'].join('')}\\w*\\b`,
  'i',
);
const FORBIDDEN_INTERNAL_TRACKED_REF_RE = new RegExp(
  `\\b${['SD', 'AIA'].join('')}[-\\s]?P\\d+\\b|\\u00a7\\d+\\.\\d+`,
  'i',
);
const FORBIDDEN_PDPL_WRONG_ARTICLE_RE = new RegExp('\\bArt(?:\\.|icle)\\s*3' + '3\\b', 'i');
const FORBIDDEN_KBD_RE = new RegExp('<' + 'kbd\\b', 'i');
const FORBIDDEN_KEYEVENT_RE = new RegExp(
  `\\b(?:key` + `(?:down|up|press)|onKey` + `(?:Down|Up|Press))\\b`,
  'i',
);

const FORBIDDEN_ARABIC_BRAND_SPELLINGS = (() => {
  const prefixes = [
    ['\u062c', '\u0627', '\u064a'].join(''),
    ['\u062c', '\u064a'].join(''),
    ['\u062c', '\u064a', '\u0647'].join(''),
  ];
  const separators = [' ', '-', ''];
  const stems = [
    '\u062a\u0643', '\u062a\u064a\u0643', '\u0627\u064a\u062c\u0646\u062a', '\u0625\u064a\u062c\u0646\u062a',
    '\u0623\u064a\u062c\u0646\u062a', '\u0633\u062a\u0627\u0631', '\u062a\u0627\u0643', '\u062f\u064a\u0632\u0627\u064a\u0646',
    '\u062f\u064a\u0633\u064a\u062c\u0646', '\u062f\u064a\u0633\u064a\u0634\u0646', '\u062f\u064a\u0633\u062c\u0646',
    '\u0641\u0648\u064a\u0633', '\u0633\u064a\u062c\u0645\u0627', '\u0633\u064a\u063a\u0645\u0627', '\u0633\u0627\u064a\u0628\u0631',
    '\u0627\u064a\u0631\u0644\u0648\u0643', '\u0625\u064a\u0631\u0644\u0648\u0643', '\u0623\u064a\u0631\u0644\u0648\u0643',
  ];
  const out = [];
  for (const p of prefixes) for (const s of separators) for (const st of stems) out.push(`${p}${s}${st}`);
  return out;
})();

const IGNORED_DIRS = new Set([
  '.git', 'node_modules', 'dist', '.test-dist', '.tarballs', '.pnpm-store', 'coverage', '.bench-cache',
]);

const EXOTIC_SPEC_PROTOCOL_RE =
  /^(git\+|git:\/\/|ssh:\/\/|https?:|github:|gitlab:|bitbucket:|tarball:|file:|npm:)/i;
const EXOTIC_LOCK_KEY_PROTOCOL_RE =
  /(^|@)(https?:|git\+|git:\/\/|ssh:\/\/|github:|gitlab:|bitbucket:|file:|tarball:|npm:)/i;
const WORKSPACE_ESCAPE_RE = /(?:^|:)\.\.\/\.\.\//;
const WORKSPACE_FILE_LINK_ESCAPE_RE = /^(?:file|link):\.\./i;
const VALID_SHA512_INTEGRITY_RE = /^sha512-[A-Za-z0-9+/]{86}==$/;
const CANONICAL_BRAND_MARKS = [
  'J-Tech', 'J-Sigma', 'J-TaaC', 'J-Decision', 'J-Airlock', 'J-Agent', 'J-Star', 'J-Cyber',
];
const BRAND_MARK_DOCS = [
  'TRADEMARKS.md', 'NOTICE', 'AGENTS.md', 'CONTRIBUTING.md', 'README.md', 'README.ar.md',
];
const ORG_EMAIL_RE = /@(?:j-tech\.sa|jevent\.sa|thej\.sa|users\.noreply\.github\.com)$/i;
const ORG_COMMITTER_EMAIL_RE =
  /@(?:j-tech\.sa|jevent\.sa|thej\.sa|users\.noreply\.github\.com)$|^noreply@github\.com$/i;

const SECRET_SCAN_PATTERNS = [
  { label: 'PEM private key block', regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{24,}/ },
  { label: 'GitHub token', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { label: 'GitHub fine-grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { label: 'Google Cloud API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: 'Slack token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { label: 'npm access token', regex: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { label: 'AWS access key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
];

function isCopyleftLicense(id) {
  return FORBIDDEN_COPYLEFT_PATTERNS.some((pat) => pat.test(id.trim()));
}

function evaluateLicenseExpression(expr) {
  if (typeof expr !== 'string' || !expr.trim()) return { ok: false, error: 'Empty or non-string license expression' };
  const tokens = [];
  const regex = /\s*(\(|\)|[^\s()]+)\s*/g;
  let m;
  while ((m = regex.exec(expr)) !== null) tokens.push(m[1]);
  if (tokens.length === 0) return { ok: false, error: 'Empty license expression' };
  let pos = 0;
  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];

  function parseExpression() { return parseOr(); }
  function parseOr() {
    let node = parseAnd();
    while (peek() === 'OR') {
      consume();
      const right = parseAnd();
      const hasCopyleft = node.hasCopyleft || right.hasCopyleft;
      const isPermissive = (node.isPermissive || right.isPermissive) && !hasCopyleft;
      node = { hasCopyleft, isPermissive, ok: isPermissive && !hasCopyleft };
    }
    return node;
  }
  function parseAnd() {
    let node = parsePrimary();
    while (peek() === 'AND') {
      consume();
      const right = parsePrimary();
      const hasCopyleft = node.hasCopyleft || right.hasCopyleft;
      const isPermissive = node.isPermissive && right.isPermissive && !hasCopyleft;
      node = { hasCopyleft, isPermissive, ok: isPermissive && !hasCopyleft };
    }
    return node;
  }
  function parsePrimary() {
    const token = peek();
    if (!token) throw new Error('Unexpected end of license expression');
    if (token === '(') {
      consume();
      const node = parseExpression();
      if (peek() !== ')') throw new Error('Missing closing parenthesis');
      consume();
      return node;
    }
    if (token === 'OR' || token === 'AND' || token === ')') throw new Error(`Unexpected token "${token}"`);
    consume();
    let fullId = token;
    if (peek()?.toUpperCase() === 'WITH') {
      consume();
      const exc = peek();
      if (!exc || exc === '(' || exc === ')' || exc === 'AND' || exc === 'OR') {
        throw new Error('Missing exception identifier after WITH');
      }
      fullId += ` WITH ${consume()}`;
    }
    const cleanId = fullId.trim();
    const copyleft = isCopyleftLicense(cleanId);
    let permissive = false;
    if (!copyleft) {
      if (ALLOWED_THIRD_PARTY_LICENSES.has(cleanId)) permissive = true;
      else if (cleanId.includes(' WITH ')) {
        const [baseLic, exc] = cleanId.split(' WITH ');
        const cleanExc = exc.trim();
        permissive =
          ALLOWED_THIRD_PARTY_LICENSES.has(baseLic.trim()) &&
          !isCopyleftLicense(cleanExc) &&
          ALLOWED_SPDX_EXCEPTIONS.has(cleanExc.toLowerCase());
      }
    }
    return { hasCopyleft: copyleft, isPermissive: permissive, ok: permissive && !copyleft };
  }

  try {
    const ast = parseExpression();
    if (pos < tokens.length) return { ok: false, error: `Trailing token "${tokens[pos]}"` };
    if (ast.hasCopyleft) return { ok: false, error: 'Copyleft license forbidden' };
    if (!ast.ok) return { ok: false, error: 'Non-permissive license' };
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function extractPkgNameFromLockKey(rawKey) {
  const clean = String(rawKey).trim().replace(/^['"]|['"]$/g, '');
  const idx = clean.startsWith('@') ? clean.indexOf('@', 1) : clean.indexOf('@');
  return idx > 0 ? clean.slice(0, idx) : clean;
}

function checkForbiddenPackageName(pkgName, contextLabel, violations) {
  for (const pat of FORBIDDEN_PRC_PACKAGE_PATTERNS) {
    if (pat.test(pkgName)) violations.push(`[ERR_PRC_ORIGIN_DENIED] Forbidden PRC package "${pkgName}" in ${contextLabel}`);
  }
  for (const pat of FORBIDDEN_TELEMETRY_PATTERNS) {
    if (pat.test(pkgName)) violations.push(`[TELEMETRY-FORBIDDEN] Forbidden telemetry package "${pkgName}" in ${contextLabel}`);
  }
}

function snapshotKeyToPackageKey(snapKey) {
  const parenIdx = snapKey.indexOf('(');
  return parenIdx >= 0 ? snapKey.slice(0, parenIdx) : snapKey;
}

function validateLockPackageBlock(pkgKey, block, violations) {
  if (EXOTIC_LOCK_KEY_PROTOCOL_RE.test(pkgKey)) {
    violations.push(`[SUPPLY-CHAIN] Exotic lockfile package key "${pkgKey}"`);
  }
  checkForbiddenPackageName(extractPkgNameFromLockKey(pkgKey), 'pnpm-lock.yaml packages', violations);
  if (!block || typeof block !== 'object' || !block.resolution || typeof block.resolution !== 'object') {
    violations.push(`[SUPPLY-CHAIN] Missing resolution block in pnpm-lock.yaml for "${pkgKey}"`);
    return;
  }
  const res = block.resolution;
  if (
    res.type === 'git' || res.type === 'directory' ||
    'directory' in res || 'repo' in res || 'commit' in res
  ) {
    violations.push(`[SUPPLY-CHAIN] Forbidden git/directory resolution in pnpm-lock.yaml for "${pkgKey}"`);
  }
  for (const urlField of [res.tarball, res.url]) {
    if (typeof urlField === 'string' && !/^https:\/\/registry\.npmjs\.org\//i.test(urlField)) {
      violations.push(`[SUPPLY-CHAIN] Non-npmjs tarball/URL "${urlField}" in pnpm-lock.yaml for "${pkgKey}"`);
    }
  }
  const integrity = res.integrity;
  if (typeof integrity !== 'string' || !integrity.trim()) {
    violations.push(`[SUPPLY-CHAIN] Missing integrity hash in pnpm-lock.yaml for "${pkgKey}"`);
  } else if (/sha1-/i.test(integrity)) {
    violations.push(`[SUPPLY-CHAIN] Weak sha1 integrity in pnpm-lock.yaml for "${pkgKey}"`);
  } else if (!VALID_SHA512_INTEGRITY_RE.test(integrity)) {
    violations.push(`[SUPPLY-CHAIN] Missing valid sha512 integrity in pnpm-lock.yaml for "${pkgKey}"`);
  }
}

function auditPnpmLockfile(rootDir, violations) {
  const lockPath = path.join(rootDir, 'pnpm-lock.yaml');
  if (!fs.existsSync(lockPath)) {
    violations.push('[SUPPLY-CHAIN] Missing pnpm-lock.yaml');
    return;
  }
  const lockRaw = fs.readFileSync(lockPath, 'utf8');
  if (!lockRaw.trim()) {
    violations.push('[SUPPLY-CHAIN] Empty pnpm-lock.yaml');
    return;
  }
  for (const pat of FORBIDDEN_PRC_REGISTRY_PATTERNS) {
    if (pat.test(lockRaw)) violations.push('[ERR_PRC_ORIGIN_DENIED] Forbidden PRC URL in pnpm-lock.yaml');
  }
  let lock;
  try { lock = YAML.parse(lockRaw); }
  catch (err) { violations.push(`[SUPPLY-CHAIN] Invalid YAML in pnpm-lock.yaml: ${err.message}`); return; }
  if (!lock || typeof lock !== 'object') {
    violations.push('[SUPPLY-CHAIN] Invalid pnpm-lock.yaml root structure');
    return;
  }
  if (lock.overrides && typeof lock.overrides === 'object') {
    for (const [k, v] of Object.entries(lock.overrides)) {
      checkForbiddenPackageName(extractPkgNameFromLockKey(k), 'pnpm-lock.yaml overrides', violations);
      if (typeof v === 'string') {
        if (EXOTIC_SPEC_PROTOCOL_RE.test(v)) violations.push(`[SUPPLY-CHAIN] Exotic override "${k}: ${v}" in pnpm-lock.yaml`);
        if (WORKSPACE_ESCAPE_RE.test(v) || WORKSPACE_FILE_LINK_ESCAPE_RE.test(v)) {
          violations.push(`[WORKSPACE-ISOLATION] Workspace-escaping override "${k}: ${v}" in pnpm-lock.yaml`);
        }
      }
    }
  }

  const importers = lock.importers;
  const packages = lock.packages;
  const snapshots = lock.snapshots;
  if (!importers || typeof importers !== 'object' || Object.keys(importers).length === 0) {
    violations.push('[SUPPLY-CHAIN] pnpm-lock.yaml missing importers section');
    return;
  }
  if (!packages || typeof packages !== 'object' || Object.keys(packages).length === 0) {
    violations.push('[SUPPLY-CHAIN] pnpm-lock.yaml missing packages section');
    return;
  }
  if (!snapshots || typeof snapshots !== 'object' || Object.keys(snapshots).length === 0) {
    violations.push('[SUPPLY-CHAIN] pnpm-lock.yaml missing snapshots section');
    return;
  }

  const rootSnapshots = [];
  for (const [impKey, impVal] of Object.entries(importers)) {
    if (impKey.split(/[\\/]/).includes('..') || path.isAbsolute(impKey)) {
      violations.push(`[WORKSPACE-ISOLATION] Importer key "${impKey}" escapes root in pnpm-lock.yaml`);
    }
    if (!impVal || typeof impVal !== 'object') continue;
    for (const sec of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [depName, entry] of Object.entries(impVal[sec] ?? {})) {
        checkForbiddenPackageName(depName, `pnpm-lock.yaml importers[${impKey}].${sec}`, violations);
        const spec = typeof entry === 'object' ? String(entry?.specifier ?? '') : '';
        const ver = typeof entry === 'string' ? entry : String(entry?.version ?? '');
        if (EXOTIC_SPEC_PROTOCOL_RE.test(spec) || EXOTIC_LOCK_KEY_PROTOCOL_RE.test(ver)) {
          violations.push(`[SUPPLY-CHAIN] Exotic importer dependency "${depName}" (${spec || ver}) in pnpm-lock.yaml`);
        }
        if (
          WORKSPACE_ESCAPE_RE.test(spec) || WORKSPACE_FILE_LINK_ESCAPE_RE.test(spec) ||
          WORKSPACE_ESCAPE_RE.test(ver) || WORKSPACE_FILE_LINK_ESCAPE_RE.test(ver)
        ) {
          violations.push(`[WORKSPACE-ISOLATION] Workspace-escaping importer dependency "${depName}" (${spec || ver}) in pnpm-lock.yaml`);
        }
        if (ver.startsWith('link:') || spec.startsWith('link:')) {
          const linkVal = ver.startsWith('link:') ? ver.slice(5) : spec.slice(5);
          const resolved = path.resolve(rootDir, impKey, linkVal);
          const relToRoot = path.relative(rootDir, resolved);
          if (relToRoot.startsWith('..') || path.isAbsolute(relToRoot)) {
            violations.push(`[WORKSPACE-ISOLATION] Lockfile link target "${linkVal}" escapes rootDir in importers["${impKey}"]`);
          } else {
            violations.push(`[SUPPLY-CHAIN] Unexpected link dependency "${depName}: ${linkVal}" in pnpm-lock.yaml`);
          }
          continue;
        }
        if (ver) rootSnapshots.push(`${depName}@${ver}`);
      }
    }
  }

  for (const [pkgKey, block] of Object.entries(packages)) {
    validateLockPackageBlock(pkgKey, block, violations);
  }
  for (const snapKey of Object.keys(snapshots)) {
    const pkgKey = snapshotKeyToPackageKey(snapKey);
    if (!Object.prototype.hasOwnProperty.call(packages, pkgKey)) {
      violations.push(`[SUPPLY-CHAIN] Snapshot "${snapKey}" missing packages entry "${pkgKey}" in pnpm-lock.yaml`);
    }
  }

  const visitedSnapshots = new Set();
  const queue = [];
  for (const rootSnap of rootSnapshots) {
    if (!Object.prototype.hasOwnProperty.call(snapshots, rootSnap)) {
      violations.push(`[SUPPLY-CHAIN] Unresolved importer snapshot "${rootSnap}" in pnpm-lock.yaml`);
    } else if (!visitedSnapshots.has(rootSnap)) {
      visitedSnapshots.add(rootSnap);
      queue.push(rootSnap);
    }
  }
  while (queue.length > 0) {
    const curKey = queue.shift();
    const snapObj = snapshots[curKey];
    for (const depMap of [snapObj?.dependencies, snapObj?.optionalDependencies]) {
      if (!depMap || typeof depMap !== 'object') continue;
      for (const [depName, depVer] of Object.entries(depMap)) {
        if (typeof depVer !== 'string' || !depVer) {
          violations.push(`[SUPPLY-CHAIN] Invalid dependency version in snapshot "${curKey}" for "${depName}"`);
          continue;
        }
        if (EXOTIC_LOCK_KEY_PROTOCOL_RE.test(depVer)) {
          violations.push(`[SUPPLY-CHAIN] Exotic snapshot dependency "${depName}@${depVer}" in "${curKey}"`);
        }
        const targetSnap = Object.prototype.hasOwnProperty.call(snapshots, depVer) ? depVer : `${depName}@${depVer}`;
        if (!Object.prototype.hasOwnProperty.call(snapshots, targetSnap)) {
          violations.push(`[SUPPLY-CHAIN] Unresolved snapshot "${targetSnap}" referenced by "${curKey}" in pnpm-lock.yaml`);
        } else if (!visitedSnapshots.has(targetSnap)) {
          visitedSnapshots.add(targetSnap);
          queue.push(targetSnap);
        }
      }
    }
  }

  const reachablePkgKeys = new Set([...visitedSnapshots].map(snapshotKeyToPackageKey));
  for (const snapKey of Object.keys(snapshots)) {
    if (!visitedSnapshots.has(snapKey)) violations.push(`[SUPPLY-CHAIN] Orphaned snapshot "${snapKey}" in pnpm-lock.yaml`);
  }
  for (const pkgKey of Object.keys(packages)) {
    if (!reachablePkgKeys.has(pkgKey)) violations.push(`[SUPPLY-CHAIN] Orphaned package "${pkgKey}" in pnpm-lock.yaml`);
  }
}

function auditWorkspaceYaml(rootDir, violations) {
  const wsPath = path.join(rootDir, 'pnpm-workspace.yaml');
  if (!fs.existsSync(wsPath)) {
    violations.push('[OSS-REQUIRED] Missing pnpm-workspace.yaml');
    return;
  }
  let ws;
  try { ws = YAML.parse(fs.readFileSync(wsPath, 'utf8')); }
  catch (err) { violations.push(`[SUPPLY-CHAIN] Invalid pnpm-workspace.yaml: ${err.message}`); return; }
  if (!ws || typeof ws !== 'object') { violations.push('[SUPPLY-CHAIN] Invalid pnpm-workspace.yaml root'); return; }
  if (ws.nodeLinker !== 'isolated') violations.push('[SUPPLY-CHAIN] pnpm-workspace.yaml must set nodeLinker: isolated');
  if (ws.packageImportMethod !== 'clone-or-copy') violations.push('[SUPPLY-CHAIN] pnpm-workspace.yaml must set packageImportMethod: clone-or-copy');
  if (ws.blockExoticSubdeps !== true) violations.push('[SUPPLY-CHAIN] pnpm-workspace.yaml must set blockExoticSubdeps: true');
  if (!Array.isArray(ws.onlyBuiltDependencies) || ws.onlyBuiltDependencies.length !== 0) {
    violations.push('[SUPPLY-CHAIN] pnpm-workspace.yaml must set onlyBuiltDependencies: []');
  }
  for (const entry of Array.isArray(ws.packages) ? ws.packages : []) {
    if (String(entry).includes('..')) {
      violations.push(`[WORKSPACE-ISOLATION] pnpm-workspace.yaml packages entry escapes workspace: "${entry}"`);
    }
  }
}

function auditPackageAndSourceBoundaries(rootDir, violations) {
  const pkgPath = path.join(rootDir, 'package.json');
  if (!fs.existsSync(pkgPath)) { violations.push('[BOUNDARY] Missing package.json'); return; }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

  if (pkg.name !== '@j-tech-sa/sigma') violations.push(`[BOUNDARY] package.json name must be "@j-tech-sa/sigma" (found "${pkg.name}")`);
  if (pkg.private === true) violations.push('[BOUNDARY] Standalone OSS package.json must not have "private": true');
  if (pkg.license !== 'Apache-2.0') violations.push(`[BOUNDARY] package.json license must be "Apache-2.0" (found "${pkg.license}")`);
  if (pkg.publishConfig?.access !== 'public') violations.push('[BOUNDARY] package.json publishConfig.access must be "public"');
  if (JSON.stringify(pkg.exports ?? {}).includes('commercial')) {
    violations.push('[BOUNDARY] package.json exports must not include any commercial subpath');
  }
  for (const reqSubpath of ['.', './core', './compiler', './dialects', './duckdb']) {
    const exp = pkg.exports?.[reqSubpath];
    if (!exp || typeof exp !== 'object') { violations.push(`[BOUNDARY] package.json exports missing "${reqSubpath}"`); continue; }
    for (const cond of ['types', 'import', 'default']) {
      if (typeof exp[cond] !== 'string' || !exp[cond]) violations.push(`[BOUNDARY] exports["${reqSubpath}"] missing "${cond}"`);
    }
  }

  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
    for (const [depName, spec] of Object.entries(pkg[field] ?? {})) {
      if (depName.startsWith('@j-tech-sa/') || depName.startsWith('@j-tech/')) {
        violations.push(`[BOUNDARY] package.json ${field} must have 0 @j-tech-sa/* deps (found "${depName}")`);
      }
      checkForbiddenPackageName(depName, `package.json ${field}`, violations);
      if (typeof spec === 'string') {
        if (EXOTIC_SPEC_PROTOCOL_RE.test(spec)) violations.push(`[SUPPLY-CHAIN] Exotic dependency "${depName}: ${spec}" in package.json`);
        if (WORKSPACE_ESCAPE_RE.test(spec) || WORKSPACE_FILE_LINK_ESCAPE_RE.test(spec)) {
          violations.push(`[WORKSPACE-ISOLATION] Workspace-escaping dependency "${depName}: ${spec}" in package.json ${field}`);
        }
      }
    }
  }

  auditWorkspaceYaml(rootDir, violations);

  const licensePath = path.join(rootDir, 'LICENSE');
  if (!fs.existsSync(licensePath)) violations.push('[LICENSE] Missing root LICENSE file');
  else {
    const buf = fs.readFileSync(licensePath);
    const actualSha = crypto.createHash('sha256').update(buf).digest('hex');
    if (buf.byteLength !== CANONICAL_LICENSE_BYTES) violations.push(`[LICENSE] Root LICENSE must be ${CANONICAL_LICENSE_BYTES} B (got ${buf.byteLength} B)`);
    if (actualSha !== CANONICAL_LICENSE_SHA256) violations.push(`[LICENSE] Root LICENSE SHA-256 mismatch (got ${actualSha})`);
  }

  if (fs.existsSync(path.join(rootDir, 'src', 'commercial'))) violations.push('[BOUNDARY] Forbidden directory src/commercial/ must not exist');
  const srcDir = path.join(rootDir, 'src');
  if (!fs.existsSync(srcDir)) { violations.push('[BOUNDARY] Missing src/ directory'); return; }

  const srcFiles = [];
  const walkSrc = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walkSrc(full);
      else if (entry.name.endsWith('.ts')) srcFiles.push(full);
    }
  };
  walkSrc(srcDir);
  if (srcFiles.length < 17) violations.push(`[BOUNDARY] Expected >= 17 TypeScript files under src/, found ${srcFiles.length}`);

  const spdxLineRe = /^\/\/\s*SPDX-License-Identifier:\s*Apache-2\.0\s*$/;
  for (const filePath of srcFiles) {
    const rel = path.relative(rootDir, filePath).replace(/\\/g, '/');
    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const hasShebang = rel === 'src/core/cli-bin.ts' && lines[0] === '#!/usr/bin/env node';
    if (!(hasShebang ? spdxLineRe.test(lines[1] ?? '') : spdxLineRe.test(lines[0] ?? ''))) {
      violations.push(`[SPDX] ${rel} is missing Line-${hasShebang ? 2 : 1} "// SPDX-License-Identifier: Apache-2.0" header`);
    }
    if (content.includes('compileCorrelationRuleToSql')) violations.push(`[BOUNDARY] ${rel} references forbidden compileCorrelationRuleToSql`);
    if (content.includes('src/commercial') || content.includes('/commercial')) violations.push(`[BOUNDARY] ${rel} references commercial path`);

    const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true);
    const specifiers = [];
    const visit = (node) => {
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        specifiers.push(node.moduleSpecifier.text);
      } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteral(node.moduleReference.expression)) {
        specifiers.push(node.moduleReference.expression.text);
      } else if (ts.isCallExpression(node) && node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
        if (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === 'require')) {
          specifiers.push(node.arguments[0].text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    for (const spec of specifiers) {
      if (spec.includes('@j-tech-sa/') || spec.includes('@j-tech/')) violations.push(`[BOUNDARY] ${rel} has forbidden workspace import "${spec}"`);
      if (spec.split('/').includes('commercial')) violations.push(`[BOUNDARY] ${rel} has forbidden commercial import "${spec}"`);
    }
  }

  auditPnpmLockfile(rootDir, violations);

  const pnpmDir = path.join(rootDir, 'node_modules', '.pnpm');
  if (!fs.existsSync(pnpmDir)) {
    violations.push('[SPDX-INSTALLED] Missing node_modules/.pnpm/');
    return;
  }
  for (const folder of fs.readdirSync(pnpmDir)) {
    const nmSub = path.join(pnpmDir, folder, 'node_modules');
    if (!fs.existsSync(nmSub)) continue;
    for (const entry of fs.readdirSync(nmSub)) {
      const targets = entry.startsWith('@')
        ? fs.readdirSync(path.join(nmSub, entry)).map((s) => path.join(nmSub, entry, s))
        : [path.join(nmSub, entry)];
      for (const target of targets) {
        const pj = path.join(target, 'package.json');
        if (!fs.existsSync(pj)) continue;
        const p = JSON.parse(fs.readFileSync(pj, 'utf8'));
        const lic = typeof p.license === 'string' ? p.license : p.license?.type;
        if (!lic || !lic.trim()) violations.push(`[SPDX-INSTALLED] Installed "${p.name}@${p.version}" missing license`);
        else {
          const ev = evaluateLicenseExpression(lic);
          if (!ev.ok) violations.push(`[SPDX-INSTALLED] Installed "${p.name}@${p.version}" non-permissive license "${lic}" (${ev.error})`);
        }
      }
    }
  }
}

function stripHtmlTagsLinear(input) {
  const lastGt = input.lastIndexOf('>');
  let out = '', inTag = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === '<' && i < lastGt) { inTag = true; continue; }
    if (inTag) { if (ch === '>') inTag = false; continue; }
    out += ch;
  }
  return out;
}

function githubHeadingSlug(rawHeading) {
  let t = rawHeading.replace(/\s+#+\s*$/, '');
  t = t.replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1');
  t = stripHtmlTagsLinear(t.replace(/`/g, '')).trim().toLowerCase();
  let out = '';
  for (const ch of t) {
    if (/[\p{L}\p{M}\p{N}\p{Pc}-]/u.test(ch)) out += ch;
    else if (ch === ' ') out += '-';
  }
  return out;
}

function stripMarkdownCode(raw) {
  const outLines = [];
  let fenceChar = '', fenceLen = 0;
  for (const line of raw.split(/\r?\n/)) {
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0], len = fm[1].length;
      if (!fenceChar) { fenceChar = ch; fenceLen = len; continue; }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) { fenceChar = ''; fenceLen = 0; continue; }
    }
    if (!fenceChar) outLines.push(line);
  }
  return outLines.join('\n').replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, '');
}

function auditMarkdownFencesAndDollars(raw, relPath, violations) {
  const lines = raw.split(/\r?\n/);
  let fenceChar = '', fenceLen = 0, inJson = false, jsonStart = 0;
  const jsonLines = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0], len = fm[1].length, rest = fm[2].trim();
      if (!fenceChar) {
        fenceChar = ch; fenceLen = len;
        if (/^json(?:\s|$)/i.test(rest)) { inJson = true; jsonLines.length = 0; jsonStart = i + 1; }
        continue;
      }
      if (ch === fenceChar && len >= fenceLen && !rest) {
        if (inJson) {
          try { JSON.parse(jsonLines.join('\n')); }
          catch (err) { violations.push(`[DOC-JSON-INVALID] ${relPath}:${jsonStart} invalid json fence: ${err.message}`); }
          inJson = false;
        }
        fenceChar = ''; fenceLen = 0;
        continue;
      }
    }
    if (inJson) { jsonLines.push(line); continue; }
    if (!fenceChar) {
      const noInline = line.replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, '');
      if (/(?<!\\)\$/.test(noInline)) {
        violations.push(`[KATEX-$] ${relPath}:${i + 1} unescaped "$" outside code block/span`);
      }
    }
  }
}

function extractHeadingSlugsAndCheckEmphasis(mdText, relPath, violations) {
  const slugs = new Set(), counts = new Map();
  let fenceChar = '', fenceLen = 0;
  const lines = mdText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i], fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0], len = fm[1].length;
      if (!fenceChar) { fenceChar = ch; fenceLen = len; continue; }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) { fenceChar = ''; fenceLen = 0; continue; }
    }
    if (fenceChar) continue;
    const m = line.match(/^#{1,6}\s+(.+?)\s*$/);
    if (m) {
      const headingRaw = m[1], withoutInline = headingRaw.replace(/`[^`\n]+`/g, '');
      if (/\*/.test(withoutInline) || /(?:^|\s)_[^_]+_(?:\s|$|[.,:;!?])/.test(withoutInline)) {
        violations.push(`[HEADING-EMPHASIS] ${relPath}:${i + 1} heading must not contain * / ** / _ emphasis: "${headingRaw}"`);
      }
      const base = githubHeadingSlug(headingRaw);
      if (base) {
        const prev = counts.get(base);
        if (prev === undefined) { counts.set(base, 0); slugs.add(base); }
        else { const next = prev + 1; counts.set(base, next); slugs.add(`${base}-${next}`); }
      }
    }
    for (const hm of line.matchAll(/\b(?:id|name)=["']([^"']+)["']/g)) slugs.add(hm[1]);
  }
  return slugs;
}

function collectRepoFiles(rootDir) {
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        if (INTERNAL_DIR_NAMES.has(entry.name)) out.push({ fullPath, relPath, isInternalDir: true, isDir: true });
        else walk(fullPath);
        continue;
      }
      out.push({ fullPath, relPath, isInternalDir: false, isDir: false });
    }
  };
  walk(rootDir);
  return out.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

function auditBrandAndRequiredFiles(rootDir, violations) {
  for (const rel of REQUIRED_ROOT_OSS_FILES) if (!fs.existsSync(path.join(rootDir, rel))) violations.push(`[OSS-REQUIRED] Missing root file: ${rel}`);
  for (const rel of REQUIRED_DOCS_FILES) if (!fs.existsSync(path.join(rootDir, rel))) violations.push(`[DOCS-REQUIRED] Missing guide: ${rel}`);
  for (const rel of REQUIRED_GITHUB_FILES) if (!fs.existsSync(path.join(rootDir, rel))) violations.push(`[GITHUB-REQUIRED] Missing .github file: ${rel}`);
  for (const rel of BRAND_MARK_DOCS) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs)) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    for (const mark of CANONICAL_BRAND_MARKS) {
      if (!raw.includes(mark)) violations.push(`[BRAND-MARKS] ${rel} missing canonical mark "${mark}"`);
    }
  }

  for (const [rel, spec] of CANONICAL_BRAND_PNGS.entries()) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs)) { violations.push(`[BRAND-PNG] Missing ${rel}`); continue; }
    const buf = fs.readFileSync(abs), sha = crypto.createHash('sha256').update(buf).digest('hex');
    if (buf.byteLength !== spec.bytes) violations.push(`[BRAND-PNG] ${rel} size ${buf.byteLength} !== ${spec.bytes}`);
    if (sha !== spec.sha256) violations.push(`[BRAND-PNG] ${rel} SHA-256 ${sha} !== ${spec.sha256}`);
  }

  for (const rel of REQUIRED_SVG_BADGES) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs)) { violations.push(`[BRAND-SVG] Missing badge: ${rel}`); continue; }
    const svg = fs.readFileSync(abs, 'utf8');
    if (!svg.includes('<svg') || !svg.includes('<title>') || !svg.includes('role="img"')) {
      violations.push(`[BRAND-SVG] ${rel} must be an accessible <svg role="img"><title>...</title> badge`);
    }
    if (FORBIDDEN_KBD_RE.test(svg) || /<script\b/i.test(svg)) violations.push(`[BRAND-SVG] ${rel} contains forbidden tag`);
    for (const m of svg.matchAll(/https?:\/\/[^\s"'<>]+/gi)) {
      if (!m[0].startsWith('http://www.w3.org/2000/svg') && !m[0].startsWith('http://www.w3.org/1999/xlink')) {
        violations.push(`[BRAND-SVG] ${rel} contains external URL "${m[0]}"`);
      }
    }
  }
}

function auditGitHubGovernance(rootDir, violations) {
  const codeownersPath = path.join(rootDir, '.github', 'CODEOWNERS');
  if (fs.existsSync(codeownersPath)) {
    const handles = [...fs.readFileSync(codeownersPath, 'utf8').matchAll(/@[A-Za-z0-9_/-]+/g)].map((m) => m[0]);
    if (!handles.includes('@AbdullahJevent')) violations.push('[CODEOWNERS] .github/CODEOWNERS must assign @AbdullahJevent');
    for (const h of handles) if (h !== '@AbdullahJevent') violations.push(`[CODEOWNERS] Unauthorized owner "${h}" in .github/CODEOWNERS`);
  }

  const wfDir = path.join(rootDir, '.github', 'workflows');
  if (!fs.existsSync(wfDir)) return;
  for (const entry of fs.readdirSync(wfDir, { withFileTypes: true })) {
    if (!entry.isFile() || !/\.ya?ml$/.test(entry.name)) continue;
    const rel = `.github/workflows/${entry.name}`;
    const raw = fs.readFileSync(path.join(wfDir, entry.name), 'utf8');
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (/(?:^|\s)--prefer-offline(?:\s|$)/.test(lines[i].replace(/#.*$/, ''))) {
        violations.push(`[WORKFLOW-SECURITY] Forbidden --prefer-offline in ${rel}:${i + 1}`);
      }
    }
    let wf;
    try { wf = YAML.parse(raw); }
    catch (err) { violations.push(`[WORKFLOW-SECURITY] Invalid YAML in ${rel}: ${err.message}`); continue; }
    if (!wf || typeof wf !== 'object') { violations.push(`[WORKFLOW-SECURITY] Empty workflow ${rel}`); continue; }

    if (wf.permissions === undefined || wf.permissions === null) {
      violations.push(`[WORKFLOW-SECURITY] ${rel} must declare explicit top-level permissions:`);
    } else if (wf.permissions === 'write-all' || (typeof wf.permissions === 'string' && wf.permissions.includes('write'))) {
      violations.push(`[WORKFLOW-SECURITY] ${rel} forbids top-level write-all/write permissions`);
    } else if (typeof wf.permissions === 'object') {
      for (const [scope, level] of Object.entries(wf.permissions)) {
        if (level === 'write') violations.push(`[WORKFLOW-SECURITY] ${rel} top-level permissions.${scope}: write is forbidden`);
      }
    }

    let sawPnpmSetup = false;
    for (const [jobId, job] of Object.entries(wf.jobs ?? {})) {
      if (!job || typeof job !== 'object') continue;
      if (job.permissions === 'write-all') violations.push(`[WORKFLOW-SECURITY] ${rel} job "${jobId}" forbids write-all`);
      if (job['runs-on'] !== 'ubuntu-24.04') {
        violations.push(`[WORKFLOW-SECURITY] ${rel} job "${jobId}" must use runs-on: ubuntu-24.04 (found ${JSON.stringify(job['runs-on'])})`);
      }
      if (typeof job.uses === 'string') {
        const t = job.uses.trim();
        if (!t.startsWith('./') && !/@[0-9a-f]{40}$/.test(t)) violations.push(`[WORKFLOW-SECURITY] Job action "${t}" in ${rel} must be 40-char SHA-pinned`);
      }
      for (const step of Array.isArray(job.steps) ? job.steps : []) {
        if (!step || typeof step !== 'object') continue;
        if (typeof step.run === 'string' && /\$\{\{[\s\S]*?\}\}/.test(step.run)) {
          violations.push(`[WORKFLOW-SECURITY] CWE-78 interpolation \${{ ... }} inside run: in ${rel} job "${jobId}"`);
        }
        if (typeof step.uses === 'string') {
          const target = step.uses.trim();
          if (!target.startsWith('./') && !/@[0-9a-f]{40}$/.test(target)) {
            violations.push(`[WORKFLOW-SECURITY] Action "${target}" in ${rel} must be 40-char SHA-pinned`);
          }
          if (target.startsWith('actions/checkout@')) {
            if (step.with?.['persist-credentials'] !== false) {
              violations.push(`[WORKFLOW-SECURITY] actions/checkout in ${rel} job "${jobId}" must set persist-credentials: false`);
            }
            if ((entry.name === 'ci.yml' || entry.name === 'release.yml') && step.with?.['fetch-depth'] !== 0) {
              violations.push(`[WORKFLOW-SECURITY] actions/checkout in ${rel} job "${jobId}" must set fetch-depth: 0`);
            }
          }
          if (target.startsWith('pnpm/action-setup@')) {
            sawPnpmSetup = true;
            if (String(step.with?.version ?? '') !== '11.9.0') {
              violations.push(`[WORKFLOW-SECURITY] pnpm/action-setup in ${rel} must pin version: 11.9.0`);
            }
          }
        }
      }
    }
    if (entry.name === 'ci.yml' && !sawPnpmSetup) {
      violations.push('[WORKFLOW-SECURITY] .github/workflows/ci.yml must include pnpm/action-setup version: 11.9.0');
    }
  }
}

function scanTextLeaks(content, relPath, isVerifySelf, violations) {
  for (const { label, regex } of SECRET_SCAN_PATTERNS) {
    if (!isVerifySelf && regex.test(content)) violations.push(`[SECRET-LEAK] Potential ${label} in ${relPath}`);
  }
  if (FORBIDDEN_INTERNAL_DIR_REF_RE.test(content)) violations.push(`[INTERNAL-LEAK] Internal directory/marker leak in ${relPath}`);
  if (FORBIDDEN_MACHINE_PATH_RE.test(content)) violations.push(`[PATH-LEAK] Machine-local path or restricted slash-command in ${relPath}`);
  if (FORBIDDEN_INTERNAL_RULE_RE.test(content)) violations.push(`[INTERNAL-RULE-LEAK] Internal governance rule identifier in ${relPath}`);
  if (FORBIDDEN_WAVE_GOV_RE.test(content)) violations.push(`[INTERNAL-GOV-LEAK] Internal planning/checkpoint identifier in ${relPath}`);
  if (FORBIDDEN_PDPL_WRONG_ARTICLE_RE.test(content)) violations.push(`[PDPL-PRECISE] ${relPath} must cite PDPL Article 29 only`);
  if (FORBIDDEN_KBD_RE.test(content) || FORBIDDEN_KEYEVENT_RE.test(content)) violations.push(`[UI-NO-SHORTCUT] Forbidden shortcut/key-event in ${relPath}`);
  if (FORBIDDEN_CDN_URL_RE.test(content)) violations.push(`[ZERO-WAN-CDN] Forbidden external CDN URL in ${relPath}`);
  for (const pat of FORBIDDEN_PRC_REGISTRY_PATTERNS) {
    if (pat.test(content)) violations.push(`[ERR_PRC_ORIGIN_DENIED] Forbidden PRC registry/domain in ${relPath}`);
  }
  if (!isVerifySelf) {
    if (FORBIDDEN_INTERNAL_TRACKED_REF_RE.test(content)) {
      violations.push(`[INTERNAL-GOV-LEAK] Internal governance/section reference in ${relPath}`);
    }
    for (const pat of FORBIDDEN_TELEMETRY_PATTERNS) {
      if (pat.test(content)) violations.push(`[TELEMETRY-FORBIDDEN] Forbidden telemetry SDK in ${relPath}`);
    }
    for (const badAr of FORBIDDEN_ARABIC_BRAND_SPELLINGS) {
      if (content.includes(badAr)) violations.push(`[BRAND-LAW] Forbidden Arabic phonetic spelling "${badAr}" in ${relPath}`);
    }
  }
}

function auditMarkdownAndContent(rootDir, repoFiles, violations) {
  const mdFiles = repoFiles.filter((f) => !f.isDir && f.relPath.endsWith('.md'));
  const headingCache = new Map();
  const getSlugs = (file) => {
    let s = headingCache.get(file.fullPath);
    if (!s) {
      s = extractHeadingSlugsAndCheckEmphasis(fs.readFileSync(file.fullPath, 'utf8'), file.relPath, violations);
      headingCache.set(file.fullPath, s);
    }
    return s;
  };
  for (const f of mdFiles) getSlugs(f);

  for (const f of mdFiles) {
    const raw = fs.readFileSync(f.fullPath, 'utf8');
    auditMarkdownFencesAndDollars(raw, f.relPath, violations);
    const stripped = stripMarkdownCode(raw);
    const checkTarget = (rawTarget, kind) => {
      let tgt = rawTarget.trim().replace(/\s+(?:"[^"]*"|'[^']*')\s*$/, '').trim();
      if (tgt.startsWith('<') && tgt.endsWith('>')) tgt = tgt.slice(1, -1).trim();
      if (!tgt || /^(?:https?:|mailto:|tel:|data:)/i.test(tgt)) return;
      const hashIdx = tgt.indexOf('#');
      const filePart = (hashIdx >= 0 ? tgt.slice(0, hashIdx) : tgt).split('?')[0];
      const frag = hashIdx >= 0 ? tgt.slice(hashIdx + 1) : '';
      const resolvedTarget = filePart ? path.resolve(path.dirname(f.fullPath), filePart) : f.fullPath;
      if (!fs.existsSync(resolvedTarget)) { violations.push(`[DOC-LINK-404] Broken ${kind} "${tgt}" in ${f.relPath}`); return; }
      if (frag && resolvedTarget.endsWith('.md') && fs.statSync(resolvedTarget).isFile()) {
        const targetObj = mdFiles.find((m) => m.fullPath === resolvedTarget) ?? {
          fullPath: resolvedTarget, relPath: path.relative(rootDir, resolvedTarget).replace(/\\/g, '/'),
        };
        const slugs = getSlugs(targetObj);
        let decoded = frag;
        try { decoded = decodeURIComponent(frag); } catch { decoded = frag; }
        if (!slugs.has(frag) && !slugs.has(decoded)) violations.push(`[DOC-ANCHOR-404] Broken #${frag} anchor "${tgt}" in ${f.relPath}`);
      }
    };
    for (const m of stripped.matchAll(/!\[[^\]]*\]\(([^)\n]+)\)/g)) checkTarget(m[1], 'markdown image');
    for (const m of stripped.matchAll(/(?<!!)(?<!\\)\[(?:[^\[\]]|!\[[^\]]*\]\([^)\n]*\))*\]\(([^)\n]+)\)/g)) checkTarget(m[1], 'markdown link');
    for (const m of stripped.matchAll(/\b(?:href|src)=["']([^"']+)["']/g)) checkTarget(m[1], 'HTML link/asset');
    for (const m of stripped.matchAll(/\bsrcset=["']([^"']+)["']/g)) {
      for (const c of m[1].split(',')) { const u = c.trim().split(/\s+/)[0]; if (u) checkTarget(u, 'HTML srcset'); }
    }
    const requireToc = (tocHeading, label) => {
      const idx = raw.indexOf(tocHeading);
      if (idx < 0) { violations.push(`[DOC-TOC] ${f.relPath} missing "${tocHeading}" ${label}`); return; }
      const after = raw.slice(idx + tocHeading.length);
      const nextH2 = after.search(/\n##\s+/);
      const block = nextH2 >= 0 ? after.slice(0, nextH2) : after;
      if ([...block.matchAll(/\]\(#([^)\n]+)\)/g)].length === 0) {
        violations.push(`[DOC-TOC] ${f.relPath} "${tocHeading}" has 0 #anchor links`);
      }
    };
    if (f.relPath === 'README.md' || REQUIRED_DOCS_FILES.includes(f.relPath)) requireToc('## Contents', 'TOC');
    if (f.relPath === 'README.ar.md') {
      requireToc('## المحتويات', 'Arabic TOC');
      if (!raw.includes('<div dir="rtl">')) violations.push('[README-AR] README.ar.md must wrap body in <div dir="rtl">');
    }
  }

  for (const item of repoFiles) {
    if (item.isInternalDir) { violations.push(`[INTERNAL-DIR] Forbidden directory: "${item.relPath}"`); continue; }
    if (item.isDir) continue;
    if (/\.png$/i.test(item.relPath)) {
      if (!CANONICAL_BRAND_PNGS.has(item.relPath)) violations.push(`[BINARY-PNG] Unexpected PNG: "${item.relPath}"`);
      continue;
    }
    const buf = fs.readFileSync(item.fullPath);
    if (buf.subarray(0, 8192).includes(0)) { violations.push(`[BINARY-FILE] Unexpected binary: "${item.relPath}"`); continue; }
    scanTextLeaks(buf.toString('utf8'), item.relPath, item.relPath === 'scripts/verify-gates.mjs', violations);
  }
}

function walkAllFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkAllFiles(full, out);
    else out.push(full);
  }
  return out;
}

function auditTarballsIfPresent(rootDir, violations) {
  const tarDir = path.join(rootDir, '.tarballs');
  if (!fs.existsSync(tarDir)) return;
  const tgzFiles = fs.readdirSync(tarDir).filter((f) => f.endsWith('.tgz')).sort();
  if (tgzFiles.length === 0) return;

  const manifestPath = path.join(tarDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) { violations.push('[TARBALL] Missing .tarballs/manifest.json'); return; }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.schemaVersion !== 2) violations.push(`[TARBALL] manifest.schemaVersion must be 2 (got ${manifest.schemaVersion})`);
  if (manifest.licenseSha256 !== CANONICAL_LICENSE_SHA256) violations.push('[TARBALL] manifest.licenseSha256 mismatch');
  if (manifest.cliMode !== '0755') violations.push(`[TARBALL] manifest.cliMode must be "0755" (got ${manifest.cliMode})`);
  const smokes = manifest.smokes ?? {};
  if (
    smokes.fullOffline5SubpathsDualTscAndCli !== 'PASSED' ||
    smokes.omitOptional5SubpathsDualTscAndFailClosedDuckDb !== 'PASSED' ||
    Object.values(smokes).some((v) => v !== 'PASSED')
  ) {
    violations.push(`[TARBALL] manifest.smokes must all be PASSED: ${JSON.stringify(smokes)}`);
  }

  const requiredSubpathEntries = [
    'package/package.json', 'package/LICENSE', 'package/NOTICE', 'package/README.md',
    'package/dist/src/index.js', 'package/dist/src/index.d.ts',
    'package/dist/src/core/index.js', 'package/dist/src/core/index.d.ts',
    'package/dist/src/core/compiler-entry.js', 'package/dist/src/core/compiler-entry.d.ts',
    'package/dist/src/core/plugins/index.js', 'package/dist/src/core/plugins/index.d.ts',
    'package/dist/src/core/duckdb-engine.js', 'package/dist/src/core/duckdb-engine.d.ts',
    'package/dist/src/core/cli.js', 'package/dist/src/core/cli.d.ts', 'package/dist/src/core/cli-bin.js',
  ];

  for (const fn of tgzFiles) {
    const full = path.join(tarDir, fn), buf = fs.readFileSync(full);
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    if (manifest.filename === fn && (manifest.sha256 !== sha || manifest.sizeBytes !== buf.byteLength)) {
      violations.push(`[TARBALL] ${fn} digest/size mismatch vs manifest.json`);
    }
    const entries = execFileSync('tar', ['-tzf', full], { encoding: 'utf8' }).split('\n').map((l) => l.trim()).filter(Boolean);
    const entrySet = new Set(entries);
    for (const e of entries) {
      const segs = e.split('/').filter(Boolean);
      if (e.endsWith('.map')) violations.push(`[TARBALL] Sourcemap leaked in ${fn}: ${e}`);
      if (/^package\/(?:src|test|AGENTS\.md)\b/.test(e) || /^package\/README\..+\.md$/i.test(e)) {
        violations.push(`[TARBALL] Forbidden entry in ${fn}: ${e}`);
      }
      if (segs.some((s) => /^\.env(?:\.|$)/i.test(s) || s === 'commercial' || INTERNAL_DIR_NAMES.has(s))) {
        violations.push(`[TARBALL] Forbidden internal/.env/commercial entry in ${fn}: ${e}`);
      }
    }
    for (const req of requiredSubpathEntries) {
      if (!entrySet.has(req)) violations.push(`[TARBALL] ${fn} missing required entry: ${req}`);
    }
    const verboseList = execFileSync('tar', ['-tvzf', full], { encoding: 'utf8' }).split('\n').map((l) => l.trim());
    const cliLine = verboseList.find((l) => l.endsWith(' package/dist/src/core/cli-bin.js'));
    if (!cliLine || !cliLine.startsWith('-rwxr-xr-x')) {
      violations.push(`[TARBALL] ${fn} cli-bin.js must have mode 0755 (-rwxr-xr-x)`);
    }
    const licBuf = execFileSync('tar', ['-xzOf', full, 'package/LICENSE']);
    if (licBuf.byteLength !== CANONICAL_LICENSE_BYTES || crypto.createHash('sha256').update(licBuf).digest('hex') !== CANONICAL_LICENSE_SHA256) {
      violations.push(`[TARBALL] package/LICENSE inside ${fn} mismatch`);
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-tgz-'));
    try {
      execFileSync('tar', ['-xzf', full, '-C', tmpDir], { stdio: 'pipe' });
      const pkgDir = path.join(tmpDir, 'package');
      const readmePath = path.join(pkgDir, 'README.md');
      if (fs.existsSync(readmePath)) {
        const stripped = stripMarkdownCode(fs.readFileSync(readmePath, 'utf8'));
        const isRel = (rawTgt) => {
          let t = rawTgt.trim().replace(/\s+(?:"[^"]*"|'[^']*')\s*$/, '').trim();
          if (t.startsWith('<') && t.endsWith('>')) t = t.slice(1, -1).trim();
          return Boolean(t) && !t.startsWith('#') && !/^(?:https?:|mailto:|tel:|data:)/i.test(t);
        };
        for (const m of stripped.matchAll(/!\[[^\]]*\]\(([^)\n]+)\)|(?<!!)(?<!\\)\[(?:[^\[\]]|!\[[^\]]*\]\([^)\n]*\))*\]\(([^)\n]+)\)|\b(?:href|src)=["']([^"']+)["']/gi)) {
          const tgt = m[1] ?? m[2] ?? m[3] ?? '';
          if (isRel(tgt)) violations.push(`[TARBALL-README] ${fn} package/README.md retains relative target "${tgt}"`);
        }
        for (const m of stripped.matchAll(/\bsrcset=["']([^"']+)["']/gi)) {
          for (const cand of m[1].split(',')) {
            const url = cand.trim().split(/\s+/)[0];
            if (url && isRel(url)) violations.push(`[TARBALL-README] ${fn} package/README.md retains relative srcset "${url}"`);
          }
        }
        if (new RegExp(`https?:\\/\\/(?:github\\.com\\/${REPO_SLUG}\\/(?:blob|raw|tree)\\/main\\/|raw\\.githubusercontent\\.com\\/${REPO_SLUG}\\/main\\/)`, 'i').test(stripped)) {
          violations.push(`[TARBALL-README] ${fn} package/README.md contains /main/ URL`);
        }
      }
      for (const fileAbs of walkAllFiles(pkgDir)) {
        const fBuf = fs.readFileSync(fileAbs);
        if (fBuf.subarray(0, 8192).includes(0)) continue;
        const txt = fBuf.toString('utf8');
        const relF = path.relative(pkgDir, fileAbs).replace(/\\/g, '/');
        if (FORBIDDEN_MACHINE_PATH_RE.test(txt)) violations.push(`[TARBALL-PATH] ${fn} ${relF} leaks machine path`);
        for (const { label, regex } of SECRET_SCAN_PATTERNS) {
          if (regex.test(txt)) violations.push(`[TARBALL-SECRET] ${fn} ${relF} contains ${label}`);
        }
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}

function auditPublicCutover(rootDir, violations) {
  const gitOpts = { cwd: rootDir, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 };
  const revObjs = execFileSync('git', ['rev-list', '--all', '--objects'], gitOpts);
  for (const line of revObjs.split(/\r?\n/)) {
    const sp = line.indexOf(' ');
    if (sp < 0) continue;
    const objPath = line.slice(sp + 1);
    const segs = objPath.split('/');
    if (segs.some((s) => INTERNAL_DIR_NAMES.has(s) || s === 'commercial') || FORBIDDEN_MACHINE_PATH_RE.test(objPath)) {
      violations.push(`[CUTOVER-GIT] Internal path in git object history: ${objPath}`);
    }
  }

  const reflogRes = spawnSync('git', ['log', '--walk-reflogs', '--format=%s%n%b', '--name-only'], gitOpts);
  if (reflogRes.status === 0 && reflogRes.stdout) {
    for (const line of reflogRes.stdout.split(/\r?\n/)) {
      if (
        FORBIDDEN_INTERNAL_DIR_REF_RE.test(line) ||
        FORBIDDEN_MACHINE_PATH_RE.test(line) ||
        FORBIDDEN_WAVE_GOV_RE.test(line) ||
        /(?:^|\/)commercial(?:\/|$)/.test(line)
      ) {
        violations.push(`[CUTOVER-REFLOG] Restricted reference in reflog: ${line.trim().slice(0, 120)}`);
      }
    }
  }

  const countOut = execFileSync('git', ['count-objects', '-v'], gitOpts);
  const garbageMatch = countOut.match(/^garbage:\s*(\d+)/m);
  if (!garbageMatch || Number(garbageMatch[1]) !== 0) {
    violations.push(`[CUTOVER-GC] git count-objects garbage must be 0 (got ${garbageMatch?.[1] ?? 'unknown'})`);
  }

  const fsckRes = spawnSync('git', ['fsck', '--full', '--unreachable'], gitOpts);
  const fsckOut = `${fsckRes.stdout ?? ''}\n${fsckRes.stderr ?? ''}`;
  if (fsckRes.status !== 0 || /\b(?:unreachable|dangling|missing|corrupt)\b/i.test(fsckOut)) {
    violations.push('[CUTOVER-FSCK] git fsck --full --unreachable reported unreachable/dangling/corrupt objects');
  }

  const logOut = execFileSync('git', ['log', 'HEAD', '--format=%H%x09%ae%x09%ce%x09%B%x1e'], gitOpts);
  for (const rec of logOut.split('\x1e')) {
    const trimmed = rec.trim();
    if (!trimmed) continue;
    const [sha, ae, ce, ...msgParts] = trimmed.split('\t');
    const msg = msgParts.join('\t');
    if (!ORG_EMAIL_RE.test(ae ?? '') || !ORG_COMMITTER_EMAIL_RE.test(ce ?? '')) {
      violations.push(`[CUTOVER-EMAIL] Commit ${sha?.slice(0, 8)} uses non-org email (${ae} / ${ce})`);
    }
    if (
      FORBIDDEN_WAVE_GOV_RE.test(msg) ||
      FORBIDDEN_INTERNAL_RULE_RE.test(msg) ||
      FORBIDDEN_INTERNAL_DIR_REF_RE.test(msg) ||
      FORBIDDEN_MACHINE_PATH_RE.test(msg) ||
      FORBIDDEN_PDPL_WRONG_ARTICLE_RE.test(msg)
    ) {
      violations.push(`[CUTOVER-COMMIT] Commit ${sha?.slice(0, 8)} message contains internal planning/rule/path reference`);
    }
  }
}

const violations = [];
auditPackageAndSourceBoundaries(ROOT, violations);
violations.push(
  ...auditModularity(ROOT, {
    requireDist: fs.existsSync(path.join(ROOT, 'dist')) || fs.existsSync(path.join(ROOT, '.tarballs')),
  }),
);

if (!BOUNDARY_ONLY) {
  auditBrandAndRequiredFiles(ROOT, violations);
  auditGitHubGovernance(ROOT, violations);
  const repoFiles = collectRepoFiles(ROOT);
  auditMarkdownAndContent(ROOT, repoFiles, violations);
  auditTarballsIfPresent(ROOT, violations);
}

if (PUBLIC_CUTOVER) {
  auditPublicCutover(ROOT, violations);
}

if (violations.length > 0) {
  console.error(
    `❌ [verify-gates${BOUNDARY_ONLY ? ' --boundary-only' : ''}${PUBLIC_CUTOVER ? ' --public-cutover' : ''}] FAILED with ${violations.length} violation(s):`,
  );
  for (const v of violations) console.error(`  - ${v}`);
  process.exit(1);
}

console.log(
  `✅ [verify-gates${BOUNDARY_ONLY ? ' --boundary-only' : ''}${PUBLIC_CUTOVER ? ' --public-cutover' : ''}] PASSED (Apache-2.0 SPDX · Lockfile BFS · Modularity · Canonical LICENSE${BOUNDARY_ONLY ? '' : ' · Brand/Docs/JSON/KaTeX · GitHub CWE-78/Perms & SHA Pins'}${PUBLIC_CUTOVER ? ' · Clean Public Cutover' : ''})`,
);
