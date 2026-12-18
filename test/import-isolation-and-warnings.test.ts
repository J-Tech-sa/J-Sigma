// SPDX-License-Identifier: Apache-2.0
/**
 * Subpath Exports, Lazy SQLite/DuckDB Isolation, Zero ExperimentalWarning,
 * WAN Egress Guard Verification & Apache-2.0 Package Metadata Tests.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import { builtinModules } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import tls from 'node:tls';
import { promisify } from 'node:util';
import ts from 'typescript';
import * as barrel from '@j-tech-sa/sigma';
import * as coreApi from '@j-tech-sa/sigma/core';
import * as dialectsApi from '@j-tech-sa/sigma/dialects';
import * as duckdbApi from '@j-tech-sa/sigma/duckdb';
import * as compilerApi from '../src/core/compiler-entry.js';
import {
  DuckDbSigmaEngine,
  isSigmaError,
  SIGMA_ERROR_CODES,
  SigmaError,
  SqliteSigmaEngine,
} from '../src/index.js';
import { loadNodeSqliteModule } from '../src/core/sqlite-builtin.js';

const execFileAsync = promisify(execFile);

const pkgRoot = path.resolve(import.meta.dirname, '..', '..');
const cliBin = path.join(pkgRoot, 'dist', 'src', 'core', 'cli-bin.js');

interface WanGuardApi {
  readonly active: boolean;
  readonly mode: string;
  getWanEgressBytes(): number;
  getBlockedAttempts(): number;
  resetBlockedAttemptsForTest(): void;
}

function getWanGuard(): WanGuardApi {
  const guard = (globalThis as { __JSIGMA_WAN_GUARD__?: WanGuardApi }).__JSIGMA_WAN_GUARD__;
  assert.ok(guard, 'Expected wan-egress-guard.mjs to register globalThis.__JSIGMA_WAN_GUARD__');
  return guard;
}

function execCliBinWithStdin(
  args: readonly string[],
  stdinText: string,
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      process.execPath,
      [cliBin, ...args],
      { cwd: pkgRoot, encoding: 'utf8' },
      (err, stdout, stderr) => {
        if (err) {
          reject(err);
          return;
        }
        resolve({ stdout, stderr });
      },
    );
    child.stdin?.end(stdinText);
  });
}

let tmpDir = '';
let sampleRulePath = '';
let unmappedRulePath = '';

const sampleRuleYaml = [
  'title: Isolation Test Rule',
  'id: iso-rule-01',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    Image|endswith: "\\\\whoami.exe"',
  '  condition: sel',
].join('\n');

const unmappedRuleYaml = [
  'title: Isolation Unmapped Rule',
  'id: iso-unmapped-01',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    HasFullTrust: true',
  '  condition: sel',
].join('\n');

before(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-isolation-'));
  sampleRulePath = path.join(tmpDir, 'sample.yml');
  unmappedRulePath = path.join(tmpDir, 'unmapped.yml');
  fs.writeFileSync(sampleRulePath, sampleRuleYaml, 'utf8');
  fs.writeFileSync(unmappedRulePath, unmappedRuleYaml, 'utf8');
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('subpath exports expose expected APIs with zero compileCorrelation* symbols', () => {
  assert.equal(typeof barrel.compileSigmaRule, 'function');
  assert.equal(typeof barrel.compileSigma, 'function');
  assert.equal(typeof barrel.createSqlDialectHooks, 'function');
  assert.equal(typeof coreApi.compileSigmaRule, 'function');
  assert.equal(typeof coreApi.compileSigma, 'function');
  assert.equal(typeof compilerApi.compileSigma, 'function');
  assert.equal(typeof compilerApi.compileSigmaRule, 'function');
  assert.equal(typeof compilerApi.createSqlDialectHooks, 'function');
  assert.equal(typeof compilerApi.InMemoryOpenSearchDslEngine, 'function');
  assert.equal(typeof dialectsApi.splunkSplDialectPlugin.compileDetectionRule, 'function');
  assert.equal(typeof dialectsApi.kqlDialectPlugin.compileDetectionRule, 'function');
  assert.equal(typeof dialectsApi.qradarAqlDialectPlugin.compileDetectionRule, 'function');
  assert.equal(typeof dialectsApi.createSqlDialectHooks, 'function');
  assert.equal(typeof duckdbApi.DuckDbSigmaEngine.create, 'function');

  for (const forbidden of [
    'SqliteSigmaEngine',
    'DuckDbSigmaEngine',
    'runSigmaCli',
    'assertSafeSqliteFilePath',
    'loadNodeSqliteModule',
  ]) {
    assert.equal(
      Object.prototype.hasOwnProperty.call(compilerApi, forbidden),
      false,
      `@j-tech-sa/sigma/compiler must not export ${forbidden}`,
    );
  }

  for (const mod of [barrel, coreApi, compilerApi, dialectsApi, duckdbApi]) {
    assert.equal(
      Object.keys(mod).some((k) => k.startsWith('compileCorrelation')),
      false,
      'Open-core entrypoints must never export compileCorrelation* symbols',
    );
  }
});

test('importing all 5 built entrypoints in clean subprocesses emits 0 ExperimentalWarning and empty stderr', async () => {
  const entrypoints = [
    './dist/src/index.js',
    './dist/src/core/index.js',
    './dist/src/core/compiler-entry.js',
    './dist/src/core/plugins/index.js',
    './dist/src/core/duckdb-engine.js',
  ] as const;

  const results = await Promise.all(
    entrypoints.map((spec) =>
      execFileAsync(
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `const m = await import(${JSON.stringify(spec)}); process.stdout.write(String(Object.keys(m).length));`,
        ],
        { cwd: pkgRoot, encoding: 'utf8' },
      ),
    ),
  );

  for (const [idx, res] of results.entries()) {
    const spec = entrypoints[idx]!;
    assert.equal(res.stderr, '', `Expected empty stderr for ${spec}, got: ${res.stderr}`);
    assert.equal(res.stderr.includes('ExperimentalWarning'), false);
    assert.ok(Number(res.stdout) > 0, `Expected non-empty exports from ${spec}`);
  }
});

test('./dialects entrypoint compiles Splunk/KQL/AQL with 0 stderr and never loads node:sqlite or @duckdb/node-api', async () => {
  const script = [
    "const { compileSigmaRuleWithPlugin, splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin } = await import('./dist/src/core/plugins/index.js');",
    `const yaml = ${JSON.stringify(sampleRuleYaml)};`,
    'const spl = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin);',
    'const kql = compileSigmaRuleWithPlugin(yaml, kqlDialectPlugin);',
    'const aql = compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin);',
    "const loaded = process.moduleLoadList.filter((m) => /sqlite|duckdb/i.test(m));",
    'process.stdout.write(JSON.stringify({ ok: spl.valid && kql.valid && aql.valid, spl: spl.query, loaded }));',
  ].join('\n');

  const [normalSub, noSqliteFlagSub] = await Promise.all([
    execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: pkgRoot,
      encoding: 'utf8',
    }),
    execFileAsync(
      process.execPath,
      ['--no-experimental-sqlite', '--input-type=module', '-e', script],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
  ]);

  for (const res of [normalSub, noSqliteFlagSub]) {
    assert.equal(res.stderr, '', `Unexpected stderr from ./dialects subprocess: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; spl: string; loaded: string[] };
    assert.equal(parsed.ok, true);
    assert.match(parsed.spl, /like\(lower\(process_name\)/);
    assert.deepEqual(parsed.loaded, []);
  }
});

test('@j-tech-sa/sigma/dialects exports helper utilities with 0 stderr, 0 sqlite/duckdb modules, and exact wildcard escaping', async () => {
  assert.equal(typeof dialectsApi.assertSafeSqlIdentifier, 'function');
  assert.equal(typeof dialectsApi.assertSafeUnmappedKey, 'function');
  assert.equal(typeof dialectsApi.SigmaError, 'function');
  assert.equal(typeof dialectsApi.SIGMA_ERROR_CODES, 'object');
  assert.equal(typeof dialectsApi.tokenizeSigmaWildcards, 'function');
  assert.equal(typeof dialectsApi.tokensToLikePattern, 'function');
  assert.equal(typeof dialectsApi.tokensToGlobPattern, 'function');

  assert.equal(dialectsApi.assertSafeSqlIdentifier('ocsf_events', 'tableName'), 'ocsf_events');
  assert.throws(
    () => dialectsApi.assertSafeSqlIdentifier('ocsf_events; DROP TABLE x', 'tableName'),
    (err: unknown) => err instanceof Error && /^ERR_SIGMA_INVALID_SQL_IDENTIFIER:/.test(err.message),
  );
  assert.equal(dialectsApi.assertSafeUnmappedKey('CustomField.sub_1'), 'CustomField.sub_1');
  assert.throws(
    () => dialectsApi.assertSafeUnmappedKey('__proto__.polluted'),
    (err: unknown) => err instanceof Error && /^ERR_SIGMA_DISALLOWED_FIELD:/.test(err.message),
  );

  const errObj = new dialectsApi.SigmaError(
    dialectsApi.SIGMA_ERROR_CODES.ERR_SIGMA_PLUGIN_INVALID,
    'bad plugin',
  );
  assert.equal(errObj instanceof dialectsApi.SigmaError, true);
  assert.equal(errObj.code, 'ERR_SIGMA_PLUGIN_INVALID');
  assert.equal(errObj.message, 'ERR_SIGMA_PLUGIN_INVALID: bad plugin');
  assert.equal(barrel.isSigmaError(errObj, SIGMA_ERROR_CODES.ERR_SIGMA_PLUGIN_INVALID), true);

  const esc = dialectsApi.tokenizeSigmaWildcards('a\\*b');
  assert.equal(esc.hasWildcard, false);
  assert.equal(esc.literalString, 'a*b');
  assert.equal(dialectsApi.tokensToGlobPattern(esc.tokens, false, false), 'a[*]b');
  assert.equal(dialectsApi.tokensToGlobPattern(esc.tokens, true, true), '*a[*]b*');
  assert.equal(dialectsApi.tokensToLikePattern(esc.tokens, false, false), 'a*b');
  assert.equal(dialectsApi.tokensToLikePattern(esc.tokens, true, true), '%a*b%');

  const mid = dialectsApi.tokenizeSigmaWildcards('foo*bar');
  assert.equal(mid.hasWildcard, true);
  assert.equal(mid.literalString, 'foo*bar');
  assert.equal(dialectsApi.tokensToGlobPattern(mid.tokens, false, false), 'foo*bar');
  assert.equal(dialectsApi.tokensToGlobPattern(mid.tokens, true, true), '*foo*bar*');
  assert.equal(dialectsApi.tokensToLikePattern(mid.tokens, false, false), 'foo%bar');
  assert.equal(dialectsApi.tokensToLikePattern(mid.tokens, true, true), '%foo%bar%');

  const escLikeMeta = dialectsApi.tokenizeSigmaWildcards('100%_a\\*b');
  assert.equal(dialectsApi.tokensToLikePattern(escLikeMeta.tokens, true, true), '%100\\%\\_a*b%');

  const script = [
    "const d = await import('@j-tech-sa/sigma/dialects');",
    'const exported = [',
    "  typeof d.assertSafeSqlIdentifier === 'function',",
    "  typeof d.assertSafeUnmappedKey === 'function',",
    "  typeof d.SigmaError === 'function',",
    "  typeof d.SIGMA_ERROR_CODES === 'object' && d.SIGMA_ERROR_CODES !== null,",
    "  typeof d.tokenizeSigmaWildcards === 'function',",
    "  typeof d.tokensToLikePattern === 'function',",
    "  typeof d.tokensToGlobPattern === 'function',",
    '];',
    "const loaded = process.moduleLoadList.filter((m) => /sqlite|duckdb/i.test(m));",
    'process.stdout.write(JSON.stringify({ allPresent: exported.every(Boolean), loaded }));',
  ].join('\n');

  const [normalSub, noSqliteSub] = await Promise.all([
    execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: pkgRoot,
      encoding: 'utf8',
    }),
    execFileAsync(
      process.execPath,
      ['--no-experimental-sqlite', '--input-type=module', '-e', script],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
  ]);

  for (const res of [normalSub, noSqliteSub]) {
    assert.equal(res.stderr, '', `Unexpected stderr from @j-tech-sa/sigma/dialects: ${res.stderr}`);
    assert.equal(res.stderr.includes('ExperimentalWarning'), false);
    const parsed = JSON.parse(res.stdout) as { allPresent: boolean; loaded: string[] };
    assert.equal(parsed.allPresent, true);
    assert.deepEqual(parsed.loaded, []);
  }
});

test('cli-bin.js emits 0 ExperimentalWarning and empty stderr across --version, dialects, compile, validate, and explain', async () => {
  const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8')) as {
    version: string;
  };

  const [verRes, dialectsRes, compileRes, validateRes, explainRes] = await Promise.all([
    execFileAsync(process.execPath, [cliBin, '--version'], { cwd: pkgRoot, encoding: 'utf8' }),
    execFileAsync(process.execPath, [cliBin, 'dialects', '--json'], {
      cwd: pkgRoot,
      encoding: 'utf8',
    }),
    execCliBinWithStdin(['compile', '--dialect', 'sqlite', '--stdin', '--json'], sampleRuleYaml),
    execFileAsync(
      process.execPath,
      [cliBin, 'validate', '--rules', sampleRulePath, '--dialect', 'splunk_spl', '--json'],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
    execFileAsync(
      process.execPath,
      [cliBin, 'explain', '--rule', unmappedRulePath, '--dialect', 'opensearch_dsl', '--json'],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
  ]);

  for (const res of [verRes, dialectsRes, compileRes, validateRes, explainRes]) {
    assert.equal(res.stderr, '', `CLI subprocess leaked stderr: ${res.stderr}`);
    assert.equal(res.stderr.includes('ExperimentalWarning'), false);
  }
  assert.equal(verRes.stdout.trim(), pkgJson.version);
  assert.deepEqual(JSON.parse(dialectsRes.stdout).coreDialects, [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
  ]);
  assert.equal(JSON.parse(compileRes.stdout).valid, true);
  assert.equal(JSON.parse(validateRes.stdout).valid, 1);
  assert.equal(JSON.parse(explainRes.stdout).valid, true);
});

test('importing @j-tech-sa/sigma and compiling SQLite rules does not load node:sqlite or @duckdb/node-api', async () => {
  const script = [
    "const { compileSigmaRule } = await import('./dist/src/index.js');",
    `const res = compileSigmaRule(${JSON.stringify(sampleRuleYaml)}, { targetDialect: 'sqlite' });`,
    "const loaded = process.moduleLoadList.filter((m) => /sqlite|duckdb/i.test(m));",
    'process.stdout.write(JSON.stringify({ valid: res.valid, loaded }));',
  ].join('\n');

  const sub = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: pkgRoot,
    encoding: 'utf8',
  });
  assert.equal(sub.stderr, '');
  const parsed = JSON.parse(sub.stdout) as { valid: boolean; loaded: string[] };
  assert.equal(parsed.valid, true);
  assert.deepEqual(parsed.loaded, []);
});

test('loadNodeSqliteModule fails closed with SigmaError ERR_SIGMA_SQLITE_UNAVAILABLE when unavailable', () => {
  assert.throws(
    () => loadNodeSqliteModule(() => undefined),
    (err: unknown) =>
      isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE) &&
      err instanceof SigmaError &&
      err.code === 'ERR_SIGMA_SQLITE_UNAVAILABLE',
  );
  assert.throws(
    () => loadNodeSqliteModule(() => ({}) as never),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE),
  );
  assert.throws(
    () =>
      loadNodeSqliteModule(() => {
        throw new Error('sqlite disabled');
      }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE),
  );
});

test('synchronous new SqliteSigmaEngine() succeeds cleanly and evaluates synthetic events', () => {
  const engine = new SqliteSigmaEngine();
  try {
    engine.loadEvents([
      {
        event_uid: 'sync-sqlite-1',
        time: '2026-12-15T10:00:00Z',
        class_uid: 1007,
        category_uid: 1,
        severity_id: 2,
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_name: 'C:\\Windows\\System32\\whoami.exe',
      },
    ]);
    assert.equal(engine.countEvents(), 1);
  } finally {
    engine.close();
  }
});

test('DuckDbSigmaEngine.create fails closed with SigmaError ERR_SIGMA_DUCKDB_UNAVAILABLE when @duckdb/node-api is missing', async () => {
  await assert.rejects(
    () =>
      DuckDbSigmaEngine.create({
        moduleLoader: async () => {
          throw new Error('Cannot find package @duckdb/node-api');
        },
      }),
    (err: unknown) =>
      isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DUCKDB_UNAVAILABLE) &&
      err instanceof SigmaError &&
      err.message.includes('ERR_SIGMA_DUCKDB_UNAVAILABLE'),
  );
});

test('wan-egress-guard.mjs is active in offline zero-egress mode with zero initial blocked attempts', () => {
  const guard = getWanGuard();
  assert.equal(guard.active, true);
  assert.equal(guard.mode, 'offline_zero_egress');
  assert.equal(guard.getWanEgressBytes(), 0);
  assert.equal(guard.getBlockedAttempts(), 0);
});

test('wan-egress-guard.mjs blocks net.Socket.connect, tls.connect, and dgram.createSocket with ERR_WAN_EGRESS_NONZERO', () => {
  const guard = getWanGuard();
  try {
    const sock = new net.Socket();
    assert.throws(
      () => sock.connect({ host: '192.0.2.1', port: 443 }),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    sock.destroy();

    assert.throws(
      () => tls.connect({ host: 'example.invalid', port: 443 }),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );

    assert.throws(
      () => dgram.createSocket('udp4'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );

    assert.equal(guard.getBlockedAttempts(), 3);
    assert.equal(guard.getWanEgressBytes(), 0);
  } finally {
    guard.resetBlockedAttemptsForTest();
  }
  assert.equal(guard.getBlockedAttempts(), 0);
});

test('wan-egress-guard.mjs blocks http, https, and http2 requests with ERR_WAN_EGRESS_NONZERO', () => {
  const guard = getWanGuard();
  try {
    assert.throws(
      () => http.request('http://example.invalid/check'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    assert.throws(
      () => http.get('http://example.invalid/check'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    assert.throws(
      () => https.request('https://example.invalid/check'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    assert.throws(
      () => https.get('https://example.invalid/check'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    assert.throws(
      () => http2.connect('https://example.invalid'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );

    assert.equal(guard.getBlockedAttempts(), 5);
    assert.equal(guard.getWanEgressBytes(), 0);
  } finally {
    guard.resetBlockedAttemptsForTest();
  }
  assert.equal(guard.getBlockedAttempts(), 0);
});

test('wan-egress-guard.mjs blocks globalThis.fetch and globalThis.WebSocket with ERR_WAN_EGRESS_NONZERO', async () => {
  const guard = getWanGuard();
  try {
    await assert.rejects(
      () => globalThis.fetch('https://example.invalid/api'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    assert.throws(
      () => new globalThis.WebSocket('wss://example.invalid/ws'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );

    assert.equal(guard.getBlockedAttempts(), 2);
    assert.equal(guard.getWanEgressBytes(), 0);
  } finally {
    guard.resetBlockedAttemptsForTest();
  }
  assert.equal(guard.getBlockedAttempts(), 0);
});

test('wan-egress-guard.mjs blocks dns.lookup, dns.resolve4, dns.promises.lookup, and dns.promises.resolve with ERR_WAN_EGRESS_NONZERO', async () => {
  const guard = getWanGuard();
  try {
    assert.throws(
      () => dns.lookup('example.invalid', () => {}),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    assert.throws(
      () => dns.resolve4('example.invalid', () => {}),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    await assert.rejects(
      () => dns.promises.lookup('example.invalid'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );
    await assert.rejects(
      () => dns.promises.resolve('example.invalid'),
      (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
    );

    assert.equal(guard.getBlockedAttempts(), 4);
    assert.equal(guard.getWanEgressBytes(), 0);
  } finally {
    guard.resetBlockedAttemptsForTest();
  }
  assert.equal(guard.getBlockedAttempts(), 0);
});

test('standalone Apache-2.0 package.json enforces public OSS metadata, subpath exports, zero workspace deps, and exact files allowlist', () => {
  assert.equal(
    fs.existsSync(path.join(pkgRoot, 'src', 'commercial')),
    false,
    'src/commercial/ must not exist in @j-tech-sa/sigma',
  );

  const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8')) as {
    name?: string;
    version?: string;
    private?: boolean;
    license?: string;
    publishConfig?: { access?: string };
    exports?: Record<string, unknown>;
    files?: string[];
    bin?: Record<string, string>;
    dependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
  };

  assert.equal(pkgJson.name, '@j-tech-sa/sigma');
  assert.notEqual(pkgJson.private, true);
  assert.equal(pkgJson.license, 'Apache-2.0');
  assert.equal(pkgJson.publishConfig?.access, 'public');
  assert.deepEqual(pkgJson.files, ['dist', 'README.md', 'LICENSE', 'NOTICE']);
  assert.equal(pkgJson.bin?.['j-sigma'], './dist/src/core/cli-bin.js');

  const exportKeys = Object.keys(pkgJson.exports ?? {});
  assert.deepEqual(exportKeys.sort(), ['.', './compiler', './core', './dialects', './duckdb']);
  for (const key of exportKeys) {
    const condObj = (pkgJson.exports ?? {})[key] as Record<string, unknown>;
    assert.deepEqual(
      Object.keys(condObj),
      ['types', 'import', 'default'],
      `Expected types/import/default condition keys in order for ${key}`,
    );
  }
  assert.equal(JSON.stringify(pkgJson.exports ?? {}).includes('commercial'), false);

  for (const depMap of [
    pkgJson.dependencies,
    pkgJson.optionalDependencies,
    pkgJson.devDependencies,
    pkgJson.peerDependencies,
  ]) {
    for (const depName of Object.keys(depMap ?? {})) {
      assert.equal(
        depName.startsWith('@j-tech-sa/') || depName.startsWith('@j-tech/'),
        false,
        `package.json must not depend on ${depName}`,
      );
    }
  }
});

test('root LICENSE matches canonical Apache-2.0 11357-byte SHA-256 digest', () => {
  const licensePath = path.join(pkgRoot, 'LICENSE');
  assert.equal(fs.existsSync(licensePath), true);
  const licenseBuf = fs.readFileSync(licensePath);
  assert.equal(licenseBuf.byteLength, 11357);
  assert.equal(
    crypto.createHash('sha256').update(licenseBuf).digest('hex'),
    'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4',
  );
  assert.match(licenseBuf.toString('utf8'), /Apache License[\s\S]*Version 2\.0/);
});

test('root NOTICE and README.md document J-Tech attribution, SigmaSchemaProfile, and splunk_spl', () => {
  const noticePath = path.join(pkgRoot, 'NOTICE');
  const readmePath = path.join(pkgRoot, 'README.md');
  assert.equal(fs.existsSync(noticePath), true);
  assert.equal(fs.existsSync(readmePath), true);

  const noticeTxt = fs.readFileSync(noticePath, 'utf8');
  assert.match(noticeTxt, /J-Tech/);
  assert.match(noticeTxt, /@j-tech-sa\/sigma/);

  const readmeTxt = fs.readFileSync(readmePath, 'utf8');
  assert.match(readmeTxt, /SigmaSchemaProfile/);
  assert.match(readmeTxt, /splunk_spl/);
  assert.match(readmeTxt, /Apache-2\.0/);
  assert.match(readmeTxt, /0\.0 B/);
});

test('@j-tech-sa/sigma/duckdb re-exports SigmaSchemaRegistry & SigmaSchemaProfile cleanly with 0 stderr and passes --omit=optional tsc (NodeNext & Bundler)', async () => {
  assert.equal(typeof duckdbApi.SigmaSchemaRegistry, 'function');
  const reg = new duckdbApi.SigmaSchemaRegistry().extend({
    id: 'duckdb-subpath-ext-v1',
    extraColumns: [{ name: 'duck_custom_tag', type: 'string' }],
    fieldMappings: { DuckCustomTag: 'duck_custom_tag' },
  });
  const profile: duckdbApi.SigmaSchemaProfile = reg.getProfile();
  assert.equal(profile.id, 'duckdb-subpath-ext-v1');
  assert.equal(reg.resolveField('DuckCustomTag').column, 'duck_custom_tag');

  const subScript = [
    "import { DuckDbSigmaEngine, SigmaSchemaRegistry } from './dist/src/core/duckdb-engine.js';",
    'const reg = new SigmaSchemaRegistry();',
    "const loaded = process.moduleLoadList.filter((m) => /sqlite|duckdb/i.test(m));",
    'process.stdout.write(JSON.stringify({ id: reg.getProfile().id, hasCreate: typeof DuckDbSigmaEngine.create === "function", loaded }));',
  ].join('\n');

  const [subRes, noSqliteRes] = await Promise.all([
    execFileAsync(process.execPath, ['--input-type=module', '-e', subScript], {
      cwd: pkgRoot,
      encoding: 'utf8',
    }),
    execFileAsync(
      process.execPath,
      ['--no-experimental-sqlite', '--input-type=module', '-e', subScript],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
  ]);

  for (const res of [subRes, noSqliteRes]) {
    assert.equal(res.stderr, '', `Unexpected stderr from ./duckdb import: ${res.stderr}`);
    assert.equal(res.stderr.includes('ExperimentalWarning'), false);
    const parsed = JSON.parse(res.stdout) as { id: string; hasCreate: boolean; loaded: string[] };
    assert.equal(parsed.id, 'ocsf-extended-v1');
    assert.equal(parsed.hasCreate, true);
    assert.deepEqual(parsed.loaded, []);
  }

  const tscRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-duckdb-reexport-tsc-'));
  try {
    const nmDir = path.join(tscRoot, 'node_modules');
    const pkgDir = path.join(nmDir, '@j-tech-sa', 'sigma');
    const typesDir = path.join(nmDir, '@types');
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.mkdirSync(typesDir, { recursive: true });

    fs.copyFileSync(path.join(pkgRoot, 'package.json'), path.join(pkgDir, 'package.json'));
    fs.cpSync(path.join(pkgRoot, 'dist'), path.join(pkgDir, 'dist'), { recursive: true });
    for (const dep of ['yaml', 'zod']) {
      fs.symlinkSync(path.join(pkgRoot, 'node_modules', dep), path.join(nmDir, dep), 'dir');
    }
    fs.symlinkSync(
      path.join(pkgRoot, 'node_modules', '@types', 'node'),
      path.join(typesDir, 'node'),
      'dir',
    );

    fs.writeFileSync(
      path.join(tscRoot, 'package.json'),
      JSON.stringify({ name: 'duckdb-reexport-check', private: true, type: 'module' }, null, 2),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tscRoot, 'check.ts'),
      [
        'import {',
        '  DuckDbSigmaEngine,',
        '  SigmaSchemaRegistry,',
        '  type SigmaSchemaProfile,',
        "} from '@j-tech-sa/sigma/duckdb';",
        'const reg = new SigmaSchemaRegistry();',
        'const profile: SigmaSchemaProfile = reg.getProfile();',
        'void DuckDbSigmaEngine.create({ allowInMemory: true, dbPath: ":memory:", schemaProfile: profile });',
      ].join('\n'),
      'utf8',
    );

    const tscBin = path.join(pkgRoot, 'node_modules', 'typescript', 'bin', 'tsc');
    for (const [label, moduleMode] of [
      ['nodenext', 'NodeNext'],
      ['bundler', 'Bundler'],
    ] as const) {
      const tsconfigPath = path.join(tscRoot, `tsconfig.${label}.json`);
      fs.writeFileSync(
        tsconfigPath,
        JSON.stringify(
          {
            compilerOptions: {
              target: 'ES2023',
              module: moduleMode === 'NodeNext' ? 'NodeNext' : 'ESNext',
              moduleResolution: moduleMode,
              strict: true,
              noEmit: true,
              skipLibCheck: false,
              types: ['node'],
            },
            include: ['check.ts'],
          },
          null,
          2,
        ),
        'utf8',
      );
      await execFileAsync(process.execPath, [tscBin, '-p', tsconfigPath], {
        cwd: tscRoot,
        encoding: 'utf8',
      });
    }
  } finally {
    fs.rmSync(tscRoot, { recursive: true, force: true });
  }
});

test('@j-tech-sa/sigma/compiler transitive bundle graph has zero node:*, Buffer, process.*, or storage/CLI modules', () => {
  const entryJs = path.join(pkgRoot, 'dist', 'src', 'core', 'compiler-entry.js');
  const visited = new Set<string>();
  const queue: string[] = [entryJs];
  const forbiddenPaths = [
    '/fs-safety.js',
    '/sqlite-builtin.js',
    '/sqlite-engine.js',
    '/duckdb-engine.js',
    '/engines/',
    '/cli/',
    '/cli.js',
    '/cli-bin.js',
  ];

  while (queue.length > 0) {
    const filePath = queue.pop()!;
    if (visited.has(filePath)) continue;
    visited.add(filePath);

    const rel = path.relative(pkgRoot, filePath).replace(/\\/g, '/');
    for (const badPath of forbiddenPaths) {
      assert.equal(
        `/${rel}`.includes(badPath),
        false,
        `Forbidden storage/CLI module reachable from compiler-entry.js: ${rel}`,
      );
    }

    const code = fs.readFileSync(filePath, 'utf8');
    const sf = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node): void => {
      if (
        (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
        node.moduleSpecifier &&
        ts.isStringLiteral(node.moduleSpecifier)
      ) {
        const spec = node.moduleSpecifier.text;
        assert.equal(
          spec.startsWith('node:'),
          false,
          `Static node:* import '${spec}' forbidden in ${rel}`,
        );
        if (spec.startsWith('.')) {
          queue.push(path.resolve(path.dirname(filePath), spec));
        }
      } else if (ts.isCallExpression(node)) {
        if (
          node.expression.kind === ts.SyntaxKind.ImportKeyword &&
          node.arguments[0] &&
          ts.isStringLiteral(node.arguments[0])
        ) {
          const spec = node.arguments[0].text;
          assert.equal(
            spec.startsWith('node:'),
            false,
            `Literal dynamic node:* import '${spec}' forbidden in ${rel}`,
          );
          if (spec.startsWith('.')) {
            queue.push(path.resolve(path.dirname(filePath), spec));
          }
        } else if (
          ts.isIdentifier(node.expression) &&
          node.expression.text === 'require' &&
          node.arguments[0] &&
          ts.isStringLiteral(node.arguments[0])
        ) {
          assert.fail(`Forbidden require('${node.arguments[0].text}') in ${rel}`);
        }
      } else if (ts.isIdentifier(node) && (node.text === 'Buffer' || node.text === 'process')) {
        const parent = node.parent;
        const isPropName =
          (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
          (ts.isPropertyAssignment(parent) && parent.name === node);
        if (!isPropName) {
          if (node.text === 'Buffer') {
            assert.fail(`Forbidden Buffer global reference in ${rel}`);
          }
          if (ts.isPropertyAccessExpression(parent) && parent.expression === node) {
            assert.fail(`Forbidden process.${parent.name.text} reference in ${rel}`);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  assert.ok(visited.size >= 30, `Expected full transitive compiler graph, got ${visited.size}`);

  // Also verify compiler-entry.d.ts transitive declarations never expose node:* or Buffer
  const entryDts = path.join(pkgRoot, 'dist', 'src', 'core', 'compiler-entry.d.ts');
  const dtsVisited = new Set<string>();
  const dtsQueue: string[] = [entryDts];
  while (dtsQueue.length > 0) {
    const dtsPath = dtsQueue.pop()!;
    if (dtsVisited.has(dtsPath)) continue;
    dtsVisited.add(dtsPath);
    const dtsText = fs.readFileSync(dtsPath, 'utf8');
    const relDts = path.relative(pkgRoot, dtsPath).replace(/\\/g, '/');
    assert.equal(/\bBuffer\b/.test(dtsText), false, `Buffer leaked into ${relDts}`);
    for (const m of dtsText.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
      const spec = m[1]!;
      assert.equal(spec.startsWith('node:'), false, `node:* leaked into ${relDts}`);
      if (spec.startsWith('.')) {
        dtsQueue.push(path.resolve(path.dirname(dtsPath), spec.replace(/\.js$/, '.d.ts')));
      }
    }
  }
});

test('@j-tech-sa/sigma/compiler passes tsc --strict --skipLibCheck false (NodeNext & Bundler) without @types/node and runs with Buffer/process stripped', async () => {
  const tscRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-compiler-no-node-'));
  try {
    const nmDir = path.join(tscRoot, 'node_modules');
    const pkgDir = path.join(nmDir, '@j-tech-sa', 'sigma');
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.copyFileSync(path.join(pkgRoot, 'package.json'), path.join(pkgDir, 'package.json'));
    fs.cpSync(path.join(pkgRoot, 'dist'), path.join(pkgDir, 'dist'), { recursive: true });
    for (const dep of ['yaml', 'zod']) {
      fs.symlinkSync(path.join(pkgRoot, 'node_modules', dep), path.join(nmDir, dep), 'dir');
    }

    fs.writeFileSync(
      path.join(tscRoot, 'package.json'),
      JSON.stringify({ name: 'compiler-browser-edge-check', private: true, type: 'module' }, null, 2),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tscRoot, 'check.ts'),
      [
        'import {',
        '  compileRuleToDialectQuery,',
        '  compileSigma,',
        '  createSqlDialectHooks,',
        '  defineSigmaDialectPlugin,',
        '  InMemoryOpenSearchDslEngine,',
        '  SigmaSchemaRegistry,',
        '  type SqlDialectHooksOptions,',
        '  type UnifiedCompiledSigmaRule,',
        "} from '@j-tech-sa/sigma/compiler';",
        'const hookOpts: SqlDialectHooksOptions = { placeholder: (i) => `$${i}` };',
        'const hooks = createSqlDialectHooks(hookOpts);',
        'const plugin = defineSigmaDialectPlugin({',
        "  id: 'edge_pg',",
        "  displayName: 'Edge PG',",
        "  queryLanguage: 'SQL',",
        '  compileDetectionRule(ctx) {',
        '    const lowered = compileRuleToDialectQuery(ctx, hooks);',
        '    return {',
        "      query: `SELECT * FROM ${ctx.tableName} WHERE ${[...lowered.logsourceClauses, lowered.conditionClause].join(' AND ')}`,",
        '      params: lowered.params,',
        '      referencedFields: lowered.referencedFields,',
        '    };',
        '  },',
        '});',
        'const reg = new SigmaSchemaRegistry();',
        'const compiled: UnifiedCompiledSigmaRule = compileSigma(',
        '  "title: Edge Type Check\\nlogsource:\\n  product: windows\\ndetection:\\n  s:\\n    Image: cmd.exe\\n  condition: s",',
        '  { dialect: plugin, schemaRegistry: reg },',
        ');',
        'const evaluator = new InMemoryOpenSearchDslEngine({ schemaRegistry: reg });',
        'void compiled; void evaluator;',
      ].join('\n'),
      'utf8',
    );

    const tscBin = path.join(pkgRoot, 'node_modules', 'typescript', 'bin', 'tsc');
    for (const [label, moduleMode] of [
      ['nodenext', 'NodeNext'],
      ['bundler', 'Bundler'],
    ] as const) {
      const tsconfigPath = path.join(tscRoot, `tsconfig.${label}.json`);
      fs.writeFileSync(
        tsconfigPath,
        JSON.stringify(
          {
            compilerOptions: {
              target: 'ES2023',
              lib: ['ES2023', 'DOM'],
              module: moduleMode === 'NodeNext' ? 'NodeNext' : 'ESNext',
              moduleResolution: moduleMode,
              strict: true,
              noEmit: true,
              skipLibCheck: false,
              types: [],
            },
            include: ['check.ts'],
          },
          null,
          2,
        ),
        'utf8',
      );
      await execFileAsync(process.execPath, [tscBin, '-p', tsconfigPath], {
        cwd: tscRoot,
        encoding: 'utf8',
      });
    }
  } finally {
    fs.rmSync(tscRoot, { recursive: true, force: true });
  }

  const edgeRuleYaml = [
    'title: Simulated Browser/Edge Global-Strip Rule',
    'id: edge-global-strip-01',
    'logsource:',
    '  product: windows',
    '  category: process_creation',
    'detection:',
    '  sel:',
    "    CommandLine|base64offset|utf16le|contains: 'whoami'",
    "    Image|re|i: '\\\\powershell\\.exe$'",
    "    SourceIp|cidr: '10.0.0.0/8'",
    '  condition: sel',
  ].join('\n');

  const edgeScript = [
    'const proc = process;',
    'const writeOut = proc.stdout.write.bind(proc.stdout);',
    'const getLoaded = () => proc.moduleLoadList.filter((m) => /sqlite|duckdb/i.test(m));',
    'globalThis.Buffer = undefined;',
    'globalThis.process = undefined;',
    "const c = await import('@j-tech-sa/sigma/compiler');",
    "const hooks = c.createSqlDialectHooks({ placeholder: (i) => '$' + i });",
    'const customPg = c.defineSigmaDialectPlugin({',
    "  id: 'edge_pg_sql',",
    "  displayName: 'Edge PG',",
    "  queryLanguage: 'SQL',",
    '  compileDetectionRule(ctx) {',
    '    const r = c.compileRuleToDialectQuery(ctx, hooks);',
    "    return { query: 'SELECT * FROM ' + ctx.tableName + ' WHERE ' + [...r.logsourceClauses, r.conditionClause].join(' AND '), params: r.params, referencedFields: r.referencedFields };",
    '  },',
    '});',
    `const yaml = ${JSON.stringify(edgeRuleYaml)};`,
    "const dialects = ['sqlite', 'duckdb', 'opensearch_dsl', 'splunk_spl', 'sentinel_kql', 'qradar_aql', customPg];",
    'const compiled = dialects.map((dialect) => c.compileSigma(yaml, { dialect }));',
    'const dslCompiled = compiled[2];',
    'const engine = new c.InMemoryOpenSearchDslEngine();',
    'engine.loadEvents([',
    '  {',
    "    event_uid: 'ev-edge-hit',",
    "    logsource_product: 'windows',",
    "    logsource_category: 'process_creation',",
    "    process_name: 'C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe',",
    "    process_cmd_line: 'powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA',",
    "    src_ip: '10.20.30.40',",
    '  },',
    '  {',
    "    event_uid: 'ev-edge-miss',",
    "    logsource_product: 'windows',",
    "    logsource_category: 'process_creation',",
    "    process_name: 'C:\\\\Windows\\\\System32\\\\cmd.exe',",
    "    process_cmd_line: 'cmd.exe /c dir',",
    "    src_ip: '192.168.1.10',",
    '  },',
    ']);',
    'const evalRes = engine.evaluateRule(dslCompiled.coreResult);',
    'writeOut(JSON.stringify({',
    '  allValid: compiled.every((r) => r.valid),',
    '  dialects: compiled.map((r) => r.dialect),',
    '  customParamCount: compiled[6].paramCount,',
    '  matched: evalRes.matchedEventUids,',
    '  loaded: getLoaded(),',
    '}));',
  ].join('\n');

  const sub = await execFileAsync(process.execPath, ['--input-type=module', '-e', edgeScript], {
    cwd: pkgRoot,
    encoding: 'utf8',
  });
  assert.equal(sub.stderr, '', `Unexpected stderr in Browser/Edge global-strip subprocess: ${sub.stderr}`);
  const parsed = JSON.parse(sub.stdout) as {
    allValid: boolean;
    dialects: string[];
    customParamCount: number;
    matched: string[];
    loaded: string[];
  };
  assert.equal(parsed.allValid, true);
  assert.deepEqual(parsed.dialects, [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
    'edge_pg_sql',
  ]);
  assert.ok(parsed.customParamCount >= 5);
  assert.deepEqual(parsed.matched, ['ev-edge-hit']);
  assert.deepEqual(parsed.loaded, []);
});

test('all 5 subpaths pass tsc --strict --noEmit --skipLibCheck false (NodeNext & Bundler, default TS lib) without @types/node or @duckdb/node-api', async () => {
  const tscRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-5subpath-no-node-'));
  try {
    const nmDir = path.join(tscRoot, 'node_modules');
    const pkgDir = path.join(nmDir, '@j-tech-sa', 'sigma');
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.copyFileSync(path.join(pkgRoot, 'package.json'), path.join(pkgDir, 'package.json'));
    fs.cpSync(path.join(pkgRoot, 'dist'), path.join(pkgDir, 'dist'), { recursive: true });
    for (const dep of ['yaml', 'zod']) {
      fs.symlinkSync(path.join(pkgRoot, 'node_modules', dep), path.join(nmDir, dep), 'dir');
    }
    assert.equal(fs.existsSync(path.join(nmDir, '@types')), false);
    assert.equal(fs.existsSync(path.join(nmDir, '@duckdb')), false);

    fs.writeFileSync(
      path.join(tscRoot, 'package.json'),
      JSON.stringify({ name: 'five-subpath-no-node-check', private: true, type: 'module' }, null, 2),
      'utf8',
    );

    const subpathCases = [
      {
        label: 'root',
        file: 'check-root.ts',
        code: [
          'import {',
          '  assertSafeSqliteFilePath,',
          '  compileSigma,',
          '  compileSigmaRule,',
          '  createDefaultSchemaRegistry,',
          '  DEFAULT_OCSF_EXTENDED_PROFILE,',
          '  DuckDbSigmaEngine,',
          '  InMemoryOpenSearchDslEngine,',
          '  isSigmaError,',
          '  runSigmaCli,',
          '  SIGMA_ERROR_CODES,',
          '  SigmaError,',
          '  splunkSplDialectPlugin,',
          '  SqliteSigmaEngine,',
          '  type CliResult,',
          '  type CompiledSigmaRule,',
          '  type DuckDbSigmaEngineOptions,',
          '  type RollingWindowPruneOptions,',
          '  type SigmaErrorCode,',
          '  type SigmaSchemaProfile,',
          '  type SqliteSigmaEngineOptions,',
          '  type UnifiedCompiledSigmaRule,',
          "} from '@j-tech-sa/sigma';",
          'const profile: SigmaSchemaProfile = DEFAULT_OCSF_EXTENDED_PROFILE;',
          'const registry = createDefaultSchemaRegistry();',
          "const yaml = 'title: Root Check\\nlogsource:\\n  product: windows\\ndetection:\\n  s:\\n    Image: cmd.exe\\n  condition: s';",
          "const compiled: CompiledSigmaRule = compileSigmaRule(yaml, { targetDialect: 'sqlite', schemaRegistry: registry });",
          'const unified: UnifiedCompiledSigmaRule = compileSigma(yaml, { dialect: splunkSplDialectPlugin, schemaRegistry: registry });',
          "const safePath: string = assertSafeSqliteFilePath('/tmp/root-check.sqlite');",
          "const sqliteOpts: SqliteSigmaEngineOptions = { allowInMemory: true, dbPath: ':memory:', schemaProfile: profile };",
          'const sqlite = new SqliteSigmaEngine(sqliteOpts);',
          'const pruneOpts: RollingWindowPruneOptions = { maxRows: 100 };',
          "const duckOpts: DuckDbSigmaEngineOptions = { allowInMemory: true, dbPath: ':memory:', schemaProfile: profile };",
          'const duckPromise = DuckDbSigmaEngine.create(duckOpts);',
          'const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: registry });',
          'const code: SigmaErrorCode = SIGMA_ERROR_CODES.ERR_SIGMA_YAML_PARSE;',
          "const err = new SigmaError(code, 'check');",
          'const matchedErr: boolean = isSigmaError(err, code);',
          "const cliPromise: Promise<CliResult> = runSigmaCli(['--version']);",
          'void sqlite.pruneRollingWindow(pruneOpts);',
          'void compiled; void unified; void safePath; void duckPromise; void dsl; void matchedErr; void cliPromise;',
        ].join('\n'),
      },
      {
        label: 'core',
        file: 'check-core.ts',
        code: [
          'import {',
          '  assertSafeSqliteFilePath,',
          '  compileSigma,',
          '  compileSigmaRule,',
          '  createDefaultSchemaRegistry,',
          '  DuckDbSigmaEngine,',
          '  InMemoryOpenSearchDslEngine,',
          '  kqlDialectPlugin,',
          '  qradarAqlDialectPlugin,',
          '  runSigmaCli,',
          '  SIGMA_ERROR_CODES,',
          '  SigmaError,',
          '  SigmaSchemaRegistry,',
          '  SqliteSigmaEngine,',
          '  type CliResult,',
          '  type CompiledSigmaRule,',
          '  type CompileSigmaUnifiedOptions,',
          '  type DuckDbSigmaEngineOptions,',
          '  type OcsfEventRecord,',
          '  type SigmaDialectPlugin,',
          '  type SigmaSchemaProfile,',
          '  type SqliteSigmaEngineOptions,',
          '  type UnifiedCompiledSigmaRule,',
          "} from '@j-tech-sa/sigma/core';",
          'const reg: SigmaSchemaRegistry = createDefaultSchemaRegistry().extend({',
          "  id: 'core-check-v1',",
          "  extraColumns: [{ name: 'core_tag', type: 'string' }],",
          "  fieldMappings: { CoreTag: 'core_tag' },",
          '});',
          'const profile: SigmaSchemaProfile = reg.getProfile();',
          'const plugin: SigmaDialectPlugin = kqlDialectPlugin;',
          'const unifiedOpts: CompileSigmaUnifiedOptions = { dialect: plugin, schemaRegistry: reg };',
          "const yaml = 'title: Core Check\\nlogsource:\\n  product: windows\\ndetection:\\n  s:\\n    Image: whoami.exe\\n  condition: s';",
          "const compiled: CompiledSigmaRule = compileSigmaRule(yaml, { targetDialect: 'sqlite' });",
          'const unified: UnifiedCompiledSigmaRule = compileSigma(yaml, unifiedOpts);',
          'const aql: UnifiedCompiledSigmaRule = compileSigma(yaml, { dialect: qradarAqlDialectPlugin });',
          "const checkedPath: string = assertSafeSqliteFilePath('/tmp/core-check.sqlite', { mustExist: false });",
          "const sqliteOpts: SqliteSigmaEngineOptions = { allowInMemory: true, dbPath: ':memory:', schemaProfile: profile };",
          'const sqlite = new SqliteSigmaEngine(sqliteOpts);',
          "const eventRec: OcsfEventRecord = { event_uid: 'ev-1', process_name: 'whoami.exe' };",
          'sqlite.loadEvents([eventRec]);',
          "const duckOpts: DuckDbSigmaEngineOptions = { allowInMemory: true, dbPath: ':memory:', schemaProfile: profile };",
          'const duckPromise = DuckDbSigmaEngine.create(duckOpts);',
          'const osd = new InMemoryOpenSearchDslEngine({ schemaRegistry: reg });',
          "const err = new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_SOURCE_TABLE_NOT_FOUND, 'missing');",
          "const cliRes: Promise<CliResult> = runSigmaCli(['dialects', '--json']);",
          'void compiled; void unified; void aql; void checkedPath; void duckPromise; void osd; void err; void cliRes;',
        ].join('\n'),
      },
      {
        label: 'compiler',
        file: 'check-compiler.ts',
        code: [
          'import {',
          '  compileRuleToDialectQuery,',
          '  compileSigma,',
          '  compileSigmaRule,',
          '  createDefaultSchemaRegistry,',
          '  createSqlDialectHooks,',
          '  defineSigmaDialectPlugin,',
          '  InMemoryOpenSearchDslEngine,',
          '  LinearRegExp,',
          '  parseCondition,',
          '  SigmaSchemaRegistry,',
          '  splunkSplDialectPlugin,',
          '  type CompiledSigmaRule,',
          '  type ConditionAst,',
          '  type SigmaSchemaProfile,',
          '  type SqlDialectHooksOptions,',
          '  type UnifiedCompiledSigmaRule,',
          "} from '@j-tech-sa/sigma/compiler';",
          'const hookOpts: SqlDialectHooksOptions = { placeholder: (i) => `$${i}` };',
          'const hooks = createSqlDialectHooks(hookOpts);',
          'const plugin = defineSigmaDialectPlugin({',
          "  id: 'compiler_pg',",
          "  displayName: 'Compiler PG',",
          "  queryLanguage: 'SQL',",
          '  compileDetectionRule(ctx) {',
          '    const lowered = compileRuleToDialectQuery(ctx, hooks);',
          '    return {',
          "      query: `SELECT * FROM ${ctx.tableName} WHERE ${[...lowered.logsourceClauses, lowered.conditionClause].join(' AND ')}`,",
          '      params: lowered.params,',
          '      referencedFields: lowered.referencedFields,',
          '    };',
          '  },',
          '});',
          'const reg: SigmaSchemaRegistry = createDefaultSchemaRegistry();',
          'const profile: SigmaSchemaProfile = reg.getProfile();',
          "const yaml = 'title: Compiler Check\\nlogsource:\\n  product: windows\\ndetection:\\n  s:\\n    Image: cmd.exe\\n  condition: s';",
          "const compiledCore: CompiledSigmaRule = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl', schemaRegistry: reg });",
          'const compiledCustom: UnifiedCompiledSigmaRule = compileSigma(yaml, { dialect: plugin, schemaRegistry: reg });',
          'const compiledSpl: UnifiedCompiledSigmaRule = compileSigma(yaml, { dialect: splunkSplDialectPlugin, schemaRegistry: reg });',
          "const ast: ConditionAst = parseCondition('s');",
          "const re = new LinearRegExp('^cmd\\\\.exe$', 'i');",
          'const evaluator = new InMemoryOpenSearchDslEngine({ schemaRegistry: reg });',
          'void profile; void compiledCore; void compiledCustom; void compiledSpl; void ast; void re; void evaluator;',
        ].join('\n'),
      },
      {
        label: 'dialects',
        file: 'check-dialects.ts',
        code: [
          'import {',
          '  assertSafeSqlIdentifier,',
          '  assertSafeUnmappedKey,',
          '  compileRuleToDialectQuery,',
          '  compileSigmaRuleWithPlugin,',
          '  createSqlDialectHooks,',
          '  defineSigmaDialectPlugin,',
          '  getBuiltinDialectPlugin,',
          '  kqlDialectPlugin,',
          '  listBuiltinDialectPlugins,',
          '  qradarAqlDialectPlugin,',
          '  SIGMA_DIALECT_PLUGINS,',
          '  SIGMA_ERROR_CODES,',
          '  SigmaError,',
          '  splunkSplDialectPlugin,',
          '  tokenizeSigmaWildcards,',
          '  tokensToGlobPattern,',
          '  tokensToLikePattern,',
          '  type DialectFieldRenderConfig,',
          '  type SigmaDialectPlugin,',
          '  type SigmaDialectPluginCompileResult,',
          '  type SigmaResolvedFieldTarget,',
          '  type SigmaScalar,',
          '  type SqlDialectHooksOptions,',
          '  type WildcardToken,',
          "} from '@j-tech-sa/sigma/dialects';",
          "const table: string = assertSafeSqlIdentifier('ocsf_events', 'tableName');",
          "const customKey: string = assertSafeUnmappedKey('CustomAttr');",
          'const hookOpts: SqlDialectHooksOptions = { ilikeOperator: "ILIKE" };',
          'const hooks: DialectFieldRenderConfig = createSqlDialectHooks(hookOpts);',
          'const custom: SigmaDialectPlugin = defineSigmaDialectPlugin({',
          "  id: 'dialect_sql',",
          "  displayName: 'Dialect SQL',",
          "  queryLanguage: 'SQL',",
          '  compileDetectionRule(ctx) {',
          '    const r = compileRuleToDialectQuery(ctx, hooks);',
          "    return { query: r.conditionClause, params: r.params, referencedFields: r.referencedFields };",
          '  },',
          '});',
          "const yaml = 'title: Dialect Check\\nlogsource:\\n  product: windows\\ndetection:\\n  s:\\n    Image: cmd.exe\\n  condition: s';",
          'const compiled: SigmaDialectPluginCompileResult = compileSigmaRuleWithPlugin(yaml, custom, { tableName: table });',
          "const builtin = getBuiltinDialectPlugin('splunk_spl') ?? splunkSplDialectPlugin;",
          'const allBuiltins: readonly SigmaDialectPlugin[] = listBuiltinDialectPlugins();',
          'const wildcard = tokenizeSigmaWildcards("foo*bar");',
          'const tokens: readonly WildcardToken[] = wildcard.tokens;',
          'const glob: string = tokensToGlobPattern(tokens, false, false);',
          'const like: string = tokensToLikePattern(tokens, true, true);',
          'const target: SigmaResolvedFieldTarget = { column: "process_name", fieldType: "string", canonicalField: "Image" };',
          'const scalar: SigmaScalar = "cmd.exe";',
          'const err = new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_PLUGIN_INVALID, customKey);',
          'void SIGMA_DIALECT_PLUGINS; void kqlDialectPlugin; void qradarAqlDialectPlugin; void compiled; void builtin; void allBuiltins; void glob; void like; void target; void scalar; void err;',
        ].join('\n'),
      },
      {
        label: 'duckdb',
        file: 'check-duckdb.ts',
        code: [
          'import {',
          '  DuckDbSigmaEngine,',
          '  SigmaSchemaRegistry,',
          '  type BatchEvalResult,',
          '  type DuckDbNodeApiModuleLike,',
          '  type DuckDbSigmaEngineOptions,',
          '  type OcsfEventRecord,',
          '  type RollingWindowPruneOptions,',
          '  type RollingWindowPruneResult,',
          '  type RuleEvalResult,',
          '  type SigmaSchemaProfile,',
          '  type StreamLoadOptions,',
          '  type StreamLoadResult,',
          "} from '@j-tech-sa/sigma/duckdb';",
          'const reg = new SigmaSchemaRegistry();',
          'const profile: SigmaSchemaProfile = reg.getProfile();',
          'const loader: DuckDbSigmaEngineOptions["moduleLoader"] = async (): Promise<DuckDbNodeApiModuleLike> => {',
          '  throw new Error("no optional duckdb");',
          '};',
          "const opts: DuckDbSigmaEngineOptions = { allowInMemory: true, dbPath: ':memory:', schemaProfile: profile, moduleLoader: loader };",
          'const enginePromise: Promise<DuckDbSigmaEngine> = DuckDbSigmaEngine.create(opts);',
          "const ev: OcsfEventRecord = { event_uid: 'duck-ev-1', process_name: 'whoami.exe' };",
          'const pruneOpts: RollingWindowPruneOptions = { maxRows: 500 };',
          'const streamOpts: StreamLoadOptions = { batchSize: 128, rollingWindow: pruneOpts };',
          'type CheckBatch = BatchEvalResult;',
          'type CheckPrune = RollingWindowPruneResult;',
          'type CheckRule = RuleEvalResult;',
          'type CheckStream = StreamLoadResult;',
          'void enginePromise; void ev; void streamOpts;',
          'void (null as unknown as CheckBatch | CheckPrune | CheckRule | CheckStream | null);',
        ].join('\n'),
      },
    ] as const;

    for (const item of subpathCases) {
      fs.writeFileSync(path.join(tscRoot, item.file), item.code, 'utf8');
    }

    const tscBin = path.join(pkgRoot, 'node_modules', 'typescript', 'bin', 'tsc');
    const completed: Array<{ label: string; mode: string }> = [];
    for (const item of subpathCases) {
      for (const [modeLabel, moduleMode] of [
        ['nodenext', 'NodeNext'],
        ['bundler', 'Bundler'],
      ] as const) {
        const tsconfigPath = path.join(tscRoot, `tsconfig.${item.label}.${modeLabel}.json`);
        fs.writeFileSync(
          tsconfigPath,
          JSON.stringify(
            {
              compilerOptions: {
                target: 'ES2023',
                module: moduleMode === 'NodeNext' ? 'NodeNext' : 'ESNext',
                moduleResolution: moduleMode,
                strict: true,
                noEmit: true,
                skipLibCheck: false,
                types: [],
              },
              include: [item.file],
            },
            null,
            2,
          ),
          'utf8',
        );
        await execFileAsync(process.execPath, [tscBin, '-p', tsconfigPath], {
          cwd: tscRoot,
          encoding: 'utf8',
        });
        completed.push({ label: item.label, mode: modeLabel });
      }
    }
    assert.equal(completed.length, 10);
  } finally {
    fs.rmSync(tscRoot, { recursive: true, force: true });
  }
});

test('recursive transitive .d.ts AST walk from all 5 package.json exports has 0 node:*, @duckdb/node-api, Buffer, or lstatSafe leaks', () => {
  assert.equal(Object.prototype.hasOwnProperty.call(barrel, 'lstatSafe'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(coreApi, 'lstatSafe'), false);

  const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8')) as {
    exports?: Record<string, { types?: string }>;
  };
  const exportEntries = Object.entries(pkgJson.exports ?? {});
  assert.deepEqual(
    exportEntries.map(([k]) => k).sort(),
    ['.', './compiler', './core', './dialects', './duckdb'],
  );

  const nodeBuiltinSet = new Set(builtinModules);
  const resolveRelativeDts = (fromDtsPath: string, spec: string): string => {
    const mapped = spec
      .replace(/\.js$/, '.d.ts')
      .replace(/\.mjs$/, '.d.mts')
      .replace(/\.cjs$/, '.d.cts');
    const candidate = path.resolve(path.dirname(fromDtsPath), mapped);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
    if (fs.existsSync(`${candidate}.d.ts`) && fs.statSync(`${candidate}.d.ts`).isFile()) {
      return `${candidate}.d.ts`;
    }
    const indexCandidate = path.join(candidate, 'index.d.ts');
    if (fs.existsSync(indexCandidate) && fs.statSync(indexCandidate).isFile()) {
      return indexCandidate;
    }
    assert.fail(`Broken relative declaration reference '${spec}' from ${path.relative(pkgRoot, fromDtsPath)}`);
  };

  let sawFsSafetyDts = false;
  for (const [subpath, cond] of exportEntries) {
    assert.ok(cond.types, `Missing exports["${subpath}"].types in package.json`);
    const entryDts = path.resolve(pkgRoot, cond.types);
    assert.equal(fs.existsSync(entryDts), true, `Missing declaration entry for ${subpath}: ${cond.types}`);

    const visited = new Set<string>();
    const queue: string[] = [entryDts];
    while (queue.length > 0) {
      const dtsPath = queue.pop()!;
      if (visited.has(dtsPath)) continue;
      visited.add(dtsPath);

      const relDts = path.relative(pkgRoot, dtsPath).replace(/\\/g, '/');
      if (relDts === 'dist/src/core/fs-safety.d.ts') {
        sawFsSafetyDts = true;
      }

      const dtsText = fs.readFileSync(dtsPath, 'utf8');
      const sf = ts.createSourceFile(dtsPath, dtsText, ts.ScriptTarget.Latest, true);

      for (const ref of sf.typeReferenceDirectives) {
        assert.equal(
          ref.fileName === 'node' ||
            ref.fileName.startsWith('node:') ||
            ref.fileName === '@duckdb/node-api' ||
            nodeBuiltinSet.has(ref.fileName),
          false,
          `Forbidden type reference directive '${ref.fileName}' in ${relDts} (via ${subpath})`,
        );
      }

      const checkModuleSpecifier = (spec: string, kind: string): void => {
        const isForbidden =
          spec.startsWith('node:') ||
          spec === '@duckdb/node-api' ||
          spec.startsWith('@duckdb/node-api/') ||
          nodeBuiltinSet.has(spec);
        assert.equal(
          isForbidden,
          false,
          `Forbidden ${kind} specifier '${spec}' leaked into ${relDts} (via ${subpath})`,
        );
        if (spec.startsWith('.')) {
          queue.push(resolveRelativeDts(dtsPath, spec));
        }
      };

      const visit = (node: ts.Node): void => {
        if (
          (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
          node.moduleSpecifier &&
          ts.isStringLiteral(node.moduleSpecifier)
        ) {
          checkModuleSpecifier(node.moduleSpecifier.text, 'import/export');
        } else if (
          ts.isImportEqualsDeclaration(node) &&
          ts.isExternalModuleReference(node.moduleReference) &&
          ts.isStringLiteral(node.moduleReference.expression)
        ) {
          checkModuleSpecifier(node.moduleReference.expression.text, 'import=');
        } else if (
          ts.isImportTypeNode(node) &&
          ts.isLiteralTypeNode(node.argument) &&
          ts.isStringLiteral(node.argument.literal)
        ) {
          checkModuleSpecifier(node.argument.literal.text, 'import()');
        } else if (ts.isIdentifier(node) && node.text === 'Buffer') {
          assert.fail(`Forbidden Buffer identifier AST node leaked into ${relDts} (via ${subpath})`);
        } else if (
          relDts === 'dist/src/core/fs-safety.d.ts' &&
          ts.isFunctionDeclaration(node) &&
          node.name?.text === 'lstatSafe'
        ) {
          assert.fail('Internal helper lstatSafe must remain unexported from dist/src/core/fs-safety.d.ts');
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
    }

    assert.ok(visited.size >= 10, `Expected full transitive .d.ts graph for ${subpath}, got ${visited.size}`);
  }
  assert.equal(sawFsSafetyDts, true, 'Expected dist/src/core/fs-safety.d.ts to be reached from public .d.ts graph');
});
