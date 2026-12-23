// SPDX-License-Identifier: Apache-2.0
/**
 * Pure-JS FIPS 180-4 SHA-256, Single-Hash Reuse, Optional Rule Metadata &
 * Provenance (`tags`, `level`, `schemaProfileId`, `sourceSha256`), Edge `./compiler`
 * Purity, CLI JSON Contract, and Evaluator Backward-Compatibility Tests.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import ts from 'typescript';
import {
  compileRuleToDialectQuery,
  compileSigma,
  compileSigmaRule,
  compileSigmaRuleToOpenSearchDsl,
  compileSigmaRuleToSql,
  compileSigmaRuleWithPlugin,
  compileValidatedDetectionRule,
  createDefaultSchemaRegistry,
  createSqlDialectHooks,
  defineSigmaDialectPlugin,
  InMemoryOpenSearchDslEngine,
  kqlDialectPlugin,
  LEGACY_29COL_OCSF_PROFILE,
  MAX_SIGMA_YAML_BYTES,
  parseYamlDocuments,
  qradarAqlDialectPlugin,
  SIGMA_RULE_LEVELS,
  type SigmaRuleLevel,
  SigmaSchemaRegistry,
  splunkSplDialectPlugin,
  validateDetectionRuleObject,
} from '../src/core/compiler-entry.js';
import { computeBoundedSigmaYamlSha256 } from '../src/core/lowering.js';
import { sha256Hex } from '../src/core/sha256.js';
import {
  DuckDbSigmaEngine,
  extractSigmaErrorCode,
  runSigmaCli,
  SIGMA_ERROR_CODES,
  SqliteSigmaEngine,
} from '../src/index.js';

const execFileAsync = promisify(execFile);
const pkgRoot = path.resolve(import.meta.dirname, '..', '..');

const ALL_DIALECTS = [
  'sqlite',
  'duckdb',
  'opensearch_dsl',
  'splunk_spl',
  'sentinel_kql',
  'qradar_aql',
] as const;

const PLUGIN_DIALECTS = ['splunk_spl', 'sentinel_kql', 'qradar_aql'] as const;

const EXPECTED_LEVELS = ['informational', 'low', 'medium', 'high', 'critical'] as const;

function nodeSha256Hex(input: string | Uint8Array): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function spyTextEncoderCount(target: string, fn: () => void): number {
  const origEncode = TextEncoder.prototype.encode;
  let count = 0;
  TextEncoder.prototype.encode = function (input?: string) {
    if (input === target) count += 1;
    return origEncode.call(this, input);
  };
  try {
    fn();
  } finally {
    TextEncoder.prototype.encode = origEncode;
  }
  return count;
}

async function spyTextEncoderCountAsync(target: string, fn: () => Promise<void>): Promise<number> {
  const origEncode = TextEncoder.prototype.encode;
  let count = 0;
  TextEncoder.prototype.encode = function (input?: string) {
    if (input === target) count += 1;
    return origEncode.call(this, input);
  };
  try {
    await fn();
  } finally {
    TextEncoder.prototype.encode = origEncode;
  }
  return count;
}

const VALID_RULE_WITH_META = [
  'title: Synthetic PowerShell Detection',
  'id: meta-test-001',
  'level: high',
  'tags:',
  '  - attack.execution',
  '  - attack.t1059.001',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    Image|endswith: "\\\\powershell.exe"',
  '    CommandLine|contains: "-EncodedCommand"',
  '  condition: sel',
].join('\n');

const VALID_RULE_NO_META = [
  'title: Synthetic Minimal Rule',
  'id: meta-test-minimal-001',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    Image|endswith: "\\\\whoami.exe"',
  '  condition: sel',
].join('\n');

const VALID_RULE_EMPTY_TAGS = [
  'title: Synthetic Empty Tags Rule',
  'id: meta-test-empty-tags-001',
  'level: low',
  'tags: []',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    Image|endswith: "\\\\cmd.exe"',
  '  condition: sel',
].join('\n');

const WORD_BOUNDARY_RULE_WITH_META = [
  'title: Synthetic Word Boundary Rule',
  'id: meta-test-wb-001',
  'level: critical',
  'tags:',
  '  - attack.discovery',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    CommandLine|re: "\\\\bwhoami\\\\b"',
  '  condition: sel',
].join('\n');

const customSqlPlugin = defineSigmaDialectPlugin({
  id: 'custom_meta_sql',
  displayName: 'Custom Meta SQL',
  queryLanguage: 'SQL',
  compileDetectionRule(ctx) {
    const hooks = createSqlDialectHooks({ placeholder: (i) => `$${i}` });
    const lowered = compileRuleToDialectQuery(ctx, hooks);
    const parts = [...lowered.logsourceClauses, lowered.conditionClause].filter(Boolean);
    return {
      query: `SELECT * FROM ${ctx.tableName}${parts.length > 0 ? ` WHERE ${parts.join(' AND ')}` : ''}`,
      params: lowered.params,
      referencedFields: lowered.referencedFields,
    };
  },
});

test('sha256Hex matches FIPS 180-4 NIST vectors, block boundaries, multibyte UTF-8, CRLF vs LF, and preserves Uint8Array', () => {
  const stringVectors: ReadonlyArray<{ label: string; value: string; known?: string }> = [
    {
      label: 'empty string',
      value: '',
      known: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    },
    {
      label: 'NIST abc',
      value: 'abc',
      known: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    },
    {
      label: 'NIST 448-bit',
      value: 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
      known: '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    },
    { label: '55-byte boundary', value: 'x'.repeat(55) },
    { label: '56-byte boundary', value: 'x'.repeat(56) },
    { label: '63-byte boundary', value: 'x'.repeat(63) },
    { label: '64-byte boundary', value: 'x'.repeat(64) },
    { label: '65-byte boundary', value: 'x'.repeat(65) },
    {
      label: '1M multi-block',
      value: 'a'.repeat(1_000_000),
      known: 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    },
    { label: 'Arabic UTF-8', value: 'قاعدة رصد اصطناعية لاختبار التجزئة' },
    { label: 'Emoji UTF-8', value: 'sigma-check-\u{1F512}-\u{1F6E1}\uFE0F' },
    { label: 'Em-dash UTF-8', value: 'synthetic-rule \u2014 digest-check' },
  ];

  for (const vec of stringVectors) {
    const actual = sha256Hex(vec.value);
    const expected = nodeSha256Hex(vec.value);
    assert.match(actual, /^[0-9a-f]{64}$/, `${vec.label} must produce lowercase 64-char hex`);
    assert.equal(actual, expected, `${vec.label} digest mismatch vs node:crypto`);
    if (vec.known !== undefined) {
      assert.equal(actual, vec.known, `${vec.label} digest mismatch vs FIPS 180-4 constant`);
    }
  }

  const lfDigest = sha256Hex('title: LineCheck\nlogsource:\n  product: windows\n');
  const crlfDigest = sha256Hex('title: LineCheck\r\nlogsource:\r\n  product: windows\r\n');
  assert.notEqual(lfDigest, crlfDigest, 'CRLF and LF inputs must produce distinct digests');
  assert.equal(lfDigest, nodeSha256Hex('title: LineCheck\nlogsource:\n  product: windows\n'));
  assert.equal(crlfDigest, nodeSha256Hex('title: LineCheck\r\nlogsource:\r\n  product: windows\r\n'));

  const backing = new Uint8Array([0xaa, 0xbb, 0, 1, 2, 3, 4, 5, 0xcc, 0xdd]);
  const sliceView = backing.subarray(2, 8);
  const snapshot = Uint8Array.from(backing);
  assert.equal(sha256Hex(sliceView), nodeSha256Hex(sliceView));
  assert.deepEqual(backing, snapshot, 'sha256Hex must not mutate caller Uint8Array or backing buffer');
});

test('sourceSha256 matches across all entrypoints and eliminates double-hashing in unified/CLI plugin paths', async () => {
  const expectedSha = nodeSha256Hex(VALID_RULE_WITH_META);

  for (const dialect of ALL_DIALECTS) {
    const unified = compileSigma(VALID_RULE_WITH_META, { targetDialect: dialect });
    assert.equal(unified.valid, true, `Expected valid compileSigma output for ${dialect}`);
    assert.equal(unified.sourceSha256, expectedSha, `compileSigma(${dialect}) sourceSha256 mismatch`);
    if (unified.kind === 'core') {
      assert.equal(unified.coreResult?.sourceSha256, expectedSha);
    } else {
      assert.equal(unified.pluginResult?.sourceSha256, expectedSha);
    }
  }

  const customUnified = compileSigma(VALID_RULE_WITH_META, { targetDialect: customSqlPlugin });
  assert.equal(customUnified.valid, true);
  assert.equal(customUnified.sourceSha256, expectedSha);
  assert.equal(customUnified.pluginResult?.sourceSha256, expectedSha);

  for (const coreDialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(VALID_RULE_WITH_META, { targetDialect: coreDialect });
    assert.equal(res.valid, true);
    assert.equal(res.sourceSha256, expectedSha);
  }
  assert.equal(
    compileSigmaRuleToSql(VALID_RULE_WITH_META, { targetDialect: 'sqlite' }).sourceSha256,
    expectedSha,
  );
  assert.equal(
    compileSigmaRuleToSql(VALID_RULE_WITH_META, { targetDialect: 'duckdb' }).sourceSha256,
    expectedSha,
  );
  assert.equal(compileSigmaRuleToOpenSearchDsl(VALID_RULE_WITH_META).sourceSha256, expectedSha);
  assert.equal(
    compileSigmaRuleWithPlugin(VALID_RULE_WITH_META, splunkSplDialectPlugin).sourceSha256,
    expectedSha,
  );
  assert.equal(
    compileSigmaRuleWithPlugin(VALID_RULE_WITH_META, kqlDialectPlugin).sourceSha256,
    expectedSha,
  );
  assert.equal(
    compileSigmaRuleWithPlugin(VALID_RULE_WITH_META, qradarAqlDialectPlugin).sourceSha256,
    expectedSha,
  );

  // Direct entrypoints: 1 hash + 1 YAML parse = 2 TextEncoder.encode calls.
  assert.equal(
    spyTextEncoderCount(VALID_RULE_WITH_META, () => {
      const r = compileSigmaRule(VALID_RULE_WITH_META, { targetDialect: 'sqlite' });
      assert.equal(r.valid, true);
    }),
    2,
    'compileSigmaRule should encode rawYaml strictly twice (1 hash + 1 YAML parse)',
  );
  assert.equal(
    spyTextEncoderCount(VALID_RULE_WITH_META, () => {
      const r = compileSigmaRuleWithPlugin(VALID_RULE_WITH_META, splunkSplDialectPlugin);
      assert.equal(r.valid, true);
    }),
    2,
    'compileSigmaRuleWithPlugin should encode rawYaml strictly twice (1 hash + 1 YAML parse)',
  );

  // Unified/CLI plugin paths with regex check: 1 hash + 2 YAML parses = 3 (never 4).
  assert.equal(
    spyTextEncoderCount(VALID_RULE_WITH_META, () => {
      const r = compileSigma(VALID_RULE_WITH_META, {
        targetDialect: 'splunk_spl',
        strictRegexCompatibility: true,
      });
      assert.equal(r.valid, true);
      assert.equal(r.sourceSha256, expectedSha);
    }),
    3,
    'compileSigma(splunk_spl, strictRegexCompatibility) must reuse precomputed SHA-256 once',
  );
  assert.equal(
    await spyTextEncoderCountAsync(VALID_RULE_WITH_META, async () => {
      const cli = await runSigmaCli(
        ['compile', '--dialect', 'splunk_spl', '--strict-regex', '--stdin', '--json'],
        VALID_RULE_WITH_META,
      );
      assert.equal(cli.exitCode, 0);
      assert.equal(JSON.parse(cli.stdout).sourceSha256, expectedSha);
    }),
    3,
    'CLI compile splunk_spl --strict-regex must reuse precomputed SHA-256 once',
  );
  assert.equal(
    await spyTextEncoderCountAsync(VALID_RULE_WITH_META, async () => {
      const cli = await runSigmaCli(
        ['explain', '--dialect', 'splunk_spl', '--stdin', '--json'],
        VALID_RULE_WITH_META,
      );
      assert.equal(cli.exitCode, 0);
      assert.equal(JSON.parse(cli.stdout).sourceSha256, expectedSha);
    }),
    3,
    'CLI explain splunk_spl must reuse precomputed SHA-256 once',
  );
});

test('rule metadata enforces frozen tags, all 5 SIGMA_RULE_LEVELS, 4 schemaProfileId variants, and 2-arg compileValidatedDetectionRule', () => {
  assert.deepEqual(SIGMA_RULE_LEVELS, EXPECTED_LEVELS);

  // tags present, frozen, JSON-serializable, and decoupled from caller mutation
  const coreWithMeta = compileSigmaRule(VALID_RULE_WITH_META, { targetDialect: 'sqlite' });
  const pluginWithMeta = compileSigmaRuleWithPlugin(VALID_RULE_WITH_META, splunkSplDialectPlugin);
  const unifiedWithMeta = compileSigma(VALID_RULE_WITH_META, { targetDialect: 'sentinel_kql' });
  for (const res of [coreWithMeta, pluginWithMeta, unifiedWithMeta]) {
    assert.equal(res.valid, true);
    assert.equal(Object.isFrozen(res.tags), true);
    assert.deepEqual(res.tags, ['attack.execution', 'attack.t1059.001']);
    const roundTripped = JSON.parse(JSON.stringify(res)) as { tags: unknown };
    assert.equal(Array.isArray(roundTripped.tags), true);
    assert.deepEqual(roundTripped.tags, ['attack.execution', 'attack.t1059.001']);
  }

  // tags: [] distinct from omitted
  const emptyTagsCore = compileSigmaRule(VALID_RULE_EMPTY_TAGS, { targetDialect: 'sqlite' });
  const emptyTagsPlugin = compileSigmaRuleWithPlugin(VALID_RULE_EMPTY_TAGS, kqlDialectPlugin);
  const emptyTagsUnified = compileSigma(VALID_RULE_EMPTY_TAGS, { targetDialect: 'qradar_aql' });
  for (const res of [emptyTagsCore, emptyTagsPlugin, emptyTagsUnified]) {
    assert.equal(res.valid, true);
    assert.equal('tags' in res, true);
    assert.equal(Object.isFrozen(res.tags), true);
    assert.deepEqual(res.tags, []);
  }

  // tags & level absent
  const noMetaCore = compileSigmaRule(VALID_RULE_NO_META, { targetDialect: 'sqlite' });
  const noMetaPlugin = compileSigmaRuleWithPlugin(VALID_RULE_NO_META, qradarAqlDialectPlugin);
  const noMetaUnified = compileSigma(VALID_RULE_NO_META, { targetDialect: 'opensearch_dsl' });
  for (const res of [noMetaCore, noMetaPlugin, noMetaUnified]) {
    assert.equal(res.valid, true);
    assert.equal('tags' in res, false);
    assert.equal('level' in res, false);
  }

  // All 5 SIGMA_RULE_LEVELS
  for (const lvl of SIGMA_RULE_LEVELS) {
    const typedLvl: SigmaRuleLevel = lvl;
    const ruleYaml = `${VALID_RULE_NO_META}\nlevel: ${typedLvl}\n`;
    const cRes = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb' });
    const pRes = compileSigmaRuleWithPlugin(ruleYaml, splunkSplDialectPlugin);
    const uRes = compileSigma(ruleYaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(cRes.valid, true);
    assert.equal(pRes.valid, true);
    assert.equal(uRes.valid, true);
    assert.equal(cRes.level, typedLvl);
    assert.equal(pRes.level, typedLvl);
    assert.equal(uRes.level, typedLvl);
  }

  // Invalid level fails closed with ERR_SIGMA_SCHEMA_VALIDATION and omits level/tags
  const invalidLevelYaml = `${VALID_RULE_WITH_META.replace('level: high', 'level: extreme')}\n`;
  const invalidLevelRes = compileSigmaRule(invalidLevelYaml, { targetDialect: 'sqlite' });
  assert.equal(invalidLevelRes.valid, false);
  assert.equal(
    extractSigmaErrorCode(invalidLevelRes.errors[0]),
    SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION,
  );
  assert.equal('level' in invalidLevelRes, false);
  assert.equal('tags' in invalidLevelRes, false);

  // All 4 schemaProfileId variants
  const schemaCases: ReadonlyArray<{
    expectedId: string;
    registry?: SigmaSchemaRegistry;
  }> = [
    { expectedId: 'ocsf-extended-v1' },
    { expectedId: 'ocsf-legacy-29', registry: new SigmaSchemaRegistry(LEGACY_29COL_OCSF_PROFILE) },
    {
      expectedId: 'custom-v1',
      registry: createDefaultSchemaRegistry().extend({
        id: 'custom-v1',
        extraColumns: [{ name: 'tenant_tag', type: 'string' }],
      }),
    },
    {
      expectedId: 'ocsf-extended-v1-custom',
      registry: createDefaultSchemaRegistry().extend({
        extraColumns: [{ name: 'tenant_tag', type: 'string' }],
      }),
    },
  ];
  for (const sc of schemaCases) {
    const opts = sc.registry ? { schemaRegistry: sc.registry } : {};
    assert.equal(
      compileSigmaRule(VALID_RULE_NO_META, { targetDialect: 'sqlite', ...opts }).schemaProfileId,
      sc.expectedId,
    );
    assert.equal(
      compileSigmaRuleWithPlugin(VALID_RULE_NO_META, splunkSplDialectPlugin, opts).schemaProfileId,
      sc.expectedId,
    );
    assert.equal(
      compileSigma(VALID_RULE_NO_META, { targetDialect: 'qradar_aql', ...opts }).schemaProfileId,
      sc.expectedId,
    );
  }

  // Direct compileValidatedDetectionRule preserves 2-arg signature, clones/freezes tags, omits sourceSha256
  assert.equal(compileValidatedDetectionRule.length, 2);
  const docs = parseYamlDocuments(VALID_RULE_WITH_META);
  const validated = validateDetectionRuleObject(docs[0]!);
  const direct = compileValidatedDetectionRule(validated, { targetDialect: 'sqlite' });
  assert.equal(direct.valid, true);
  assert.equal(Object.isFrozen(direct.tags), true);
  assert.deepEqual(direct.tags, ['attack.execution', 'attack.t1059.001']);
  assert.equal(direct.level, 'high');
  assert.equal(direct.schemaProfileId, 'ocsf-extended-v1');
  assert.equal('sourceSha256' in direct, false);

  (validated.tags as string[]).push('caller-mutation');
  assert.deepEqual(direct.tags, ['attack.execution', 'attack.t1059.001']);
});

test('all valid: false failure paths omit tags and level and enforce bounded SHA-256 guards', async () => {
  const correlationYaml = `${VALID_RULE_WITH_META}\ncorrelation:\n  type: event_count\n  rules:\n    - meta-test-001\n`;
  const multiDocYaml = `${VALID_RULE_WITH_META}\n---\n${VALID_RULE_NO_META}\n`;
  const schemaInvalidYaml = [
    'title: Missing Condition',
    'level: medium',
    'tags:',
    '  - attack.execution',
    'logsource:',
    '  product: windows',
    'detection:',
    '  sel:',
    '    Image: cmd.exe',
  ].join('\n');
  const emptyYaml = '   \n\t\n';
  const asciiTooLarge = 'a'.repeat(MAX_SIGMA_YAML_BYTES + 1);
  const multibyteTooLarge = '\u0623'.repeat(140_000); // 140,000 chars < 262,144, 280,000 UTF-8 bytes > 262,144

  assert.ok(multibyteTooLarge.length <= MAX_SIGMA_YAML_BYTES);
  assert.ok(Buffer.byteLength(multibyteTooLarge, 'utf8') > MAX_SIGMA_YAML_BYTES);

  // ASCII > MAX_SIGMA_YAML_BYTES short-circuits before TextEncoder.encode
  assert.equal(
    spyTextEncoderCount(asciiTooLarge, () => {
      assert.equal(computeBoundedSigmaYamlSha256(asciiTooLarge), undefined);
    }),
    0,
  );
  assert.equal(computeBoundedSigmaYamlSha256(multibyteTooLarge), undefined);

  const cases: ReadonlyArray<{
    label: string;
    yaml: string;
    code: string;
    expectSha: string | undefined;
  }> = [
    {
      label: 'correlation',
      yaml: correlationYaml,
      code: SIGMA_ERROR_CODES.ERR_SIGMA_CORRELATION_RULE,
      expectSha: nodeSha256Hex(correlationYaml),
    },
    {
      label: 'multi-doc',
      yaml: multiDocYaml,
      code: SIGMA_ERROR_CODES.ERR_SIGMA_MULTI_DOC,
      expectSha: nodeSha256Hex(multiDocYaml),
    },
    {
      label: 'schema validation',
      yaml: schemaInvalidYaml,
      code: SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION,
      expectSha: nodeSha256Hex(schemaInvalidYaml),
    },
    {
      label: 'empty yaml',
      yaml: emptyYaml,
      code: SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_YAML,
      expectSha: nodeSha256Hex(emptyYaml),
    },
    {
      label: 'ascii too large',
      yaml: asciiTooLarge,
      code: SIGMA_ERROR_CODES.ERR_SIGMA_YAML_TOO_LARGE,
      expectSha: undefined,
    },
    {
      label: 'multibyte too large',
      yaml: multibyteTooLarge,
      code: SIGMA_ERROR_CODES.ERR_SIGMA_YAML_TOO_LARGE,
      expectSha: undefined,
    },
  ];

  for (const c of cases) {
    const core = compileSigmaRule(c.yaml, { targetDialect: 'sqlite' });
    const plugin = compileSigmaRuleWithPlugin(c.yaml, splunkSplDialectPlugin);
    const unified = compileSigma(c.yaml, { targetDialect: 'opensearch_dsl' });
    for (const res of [core, plugin, unified]) {
      assert.equal(res.valid, false, `${c.label} must fail closed`);
      assert.equal(extractSigmaErrorCode(res.errors[0]), c.code, `${c.label} error code mismatch`);
      assert.equal('tags' in res, false, `${c.label} must omit tags on valid: false`);
      assert.equal('level' in res, false, `${c.label} must omit level on valid: false`);
      assert.equal(res.sourceSha256, c.expectSha, `${c.label} sourceSha256 mismatch`);
      if (c.expectSha === undefined) {
        assert.equal('sourceSha256' in res, false, `${c.label} must omit undefined sourceSha256`);
      }
    }
  }

  // Invalid dialect (buildUnifiedFailure)
  const badDialect = compileSigma(VALID_RULE_WITH_META, {
    targetDialect: 'invalid_dialect' as never,
  });
  assert.equal(badDialect.valid, false);
  assert.equal(extractSigmaErrorCode(badDialect.errors[0]), SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH);
  assert.equal('sourceSha256' in badDialect, false);
  assert.equal('tags' in badDialect, false);
  assert.equal('level' in badDialect, false);

  // strictRegexCompatibility: true plugin failure on \b rule carrying tags + level
  const expectedWbSha = nodeSha256Hex(WORD_BOUNDARY_RULE_WITH_META);
  const strictUnified = compileSigma(WORD_BOUNDARY_RULE_WITH_META, {
    targetDialect: 'splunk_spl',
    strictRegexCompatibility: true,
  });
  assert.equal(strictUnified.valid, false);
  assert.equal(
    extractSigmaErrorCode(strictUnified.errors[0]),
    SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE,
  );
  assert.equal('tags' in strictUnified, false);
  assert.equal('level' in strictUnified, false);
  assert.equal(strictUnified.sourceSha256, expectedWbSha);

  for (const cmd of ['compile', 'explain'] as const) {
    const cli = await runSigmaCli(
      [cmd, '--dialect', 'splunk_spl', '--strict-regex', '--stdin', '--json'],
      WORD_BOUNDARY_RULE_WITH_META,
    );
    assert.equal(cli.exitCode, 1);
    const parsed = JSON.parse(cli.stdout) as Record<string, unknown>;
    assert.equal(parsed['valid'], false);
    assert.equal('tags' in parsed, false, `CLI ${cmd} strict-regex failure must omit tags`);
    assert.equal('level' in parsed, false, `CLI ${cmd} strict-regex failure must omit level`);
    assert.equal(parsed['sourceSha256'], expectedWbSha);
  }
});

test('edge ./compiler graph reaches dist/src/core/sha256.js cleanly and runs with Buffer and process stripped', async () => {
  const entryJs = path.join(pkgRoot, 'dist', 'src', 'core', 'compiler-entry.js');
  const sha256Js = path.join(pkgRoot, 'dist', 'src', 'core', 'sha256.js');
  const visited = new Set<string>();
  const queue: string[] = [entryJs];

  while (queue.length > 0) {
    const filePath = queue.pop()!;
    if (visited.has(filePath)) continue;
    visited.add(filePath);

    const rel = path.relative(pkgRoot, filePath).replace(/\\/g, '/');
    const code = fs.readFileSync(filePath, 'utf8');
    const sf = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node): void => {
      if (
        (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
        node.moduleSpecifier &&
        ts.isStringLiteral(node.moduleSpecifier)
      ) {
        const spec = node.moduleSpecifier.text;
        assert.equal(spec.startsWith('node:'), false, `Static node:* import '${spec}' in ${rel}`);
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
          assert.equal(spec.startsWith('node:'), false, `Dynamic node:* import '${spec}' in ${rel}`);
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
            assert.fail(`Forbidden Buffer identifier in ${rel}`);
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

  assert.equal(visited.has(sha256Js), true, 'Expected dist/src/core/sha256.js in ./compiler graph');

  const expectedSha = nodeSha256Hex(VALID_RULE_WITH_META);
  const edgeScript = [
    'const proc = process;',
    'const writeOut = proc.stdout.write.bind(proc.stdout);',
    'globalThis.Buffer = undefined;',
    'globalThis.process = undefined;',
    "const c = await import('./dist/src/core/compiler-entry.js');",
    `const yaml = ${JSON.stringify(VALID_RULE_WITH_META)};`,
    `const dialects = ${JSON.stringify(ALL_DIALECTS)};`,
    'const results = dialects.map((d) => c.compileSigma(yaml, { targetDialect: d }));',
    'writeOut(JSON.stringify({',
    '  levels: c.SIGMA_RULE_LEVELS,',
    '  allValid: results.every((r) => r.valid),',
    '  digests: results.map((r) => r.sourceSha256),',
    '}));',
  ].join('\n');

  const sub = await execFileAsync(process.execPath, ['--input-type=module', '-e', edgeScript], {
    cwd: pkgRoot,
    encoding: 'utf8',
  });
  assert.equal(sub.stderr, '', `Unexpected stderr in stripped-globals subprocess: ${sub.stderr}`);
  const parsed = JSON.parse(sub.stdout) as {
    levels: string[];
    allValid: boolean;
    digests: string[];
  };
  assert.deepEqual(parsed.levels, EXPECTED_LEVELS);
  assert.equal(parsed.allValid, true);
  assert.deepEqual(
    parsed.digests,
    ALL_DIALECTS.map(() => expectedSha),
  );
});

test('CLI compile --json and explain --json propagate and omit metadata/provenance fields across all 6 dialects', async () => {
  const shaWithMeta = nodeSha256Hex(VALID_RULE_WITH_META);
  const shaNoMeta = nodeSha256Hex(VALID_RULE_NO_META);
  const invalidYaml = `${VALID_RULE_WITH_META.replace('level: high', 'level: bogus')}\n`;
  const shaInvalid = nodeSha256Hex(invalidYaml);
  const shaWb = nodeSha256Hex(WORD_BOUNDARY_RULE_WITH_META);

  for (const dialect of ALL_DIALECTS) {
    for (const cmd of ['compile', 'explain'] as const) {
      const withMeta = await runSigmaCli(
        [cmd, '--dialect', dialect, '--stdin', '--json'],
        VALID_RULE_WITH_META,
      );
      assert.equal(withMeta.exitCode, 0);
      const wm = JSON.parse(withMeta.stdout) as Record<string, unknown>;
      assert.equal(wm['valid'], true);
      assert.deepEqual(wm['tags'], ['attack.execution', 'attack.t1059.001']);
      assert.equal(wm['level'], 'high');
      assert.equal(wm['schemaProfileId'], 'ocsf-extended-v1');
      assert.equal(wm['sourceSha256'], shaWithMeta);

      const noMeta = await runSigmaCli(
        [cmd, '--dialect', dialect, '--stdin', '--json'],
        VALID_RULE_NO_META,
      );
      assert.equal(noMeta.exitCode, 0);
      const nm = JSON.parse(noMeta.stdout) as Record<string, unknown>;
      assert.equal(nm['valid'], true);
      assert.equal('tags' in nm, false);
      assert.equal('level' in nm, false);
      assert.equal(nm['schemaProfileId'], 'ocsf-extended-v1');
      assert.equal(nm['sourceSha256'], shaNoMeta);

      const legacy = await runSigmaCli(
        [cmd, '--dialect', dialect, '--schema', 'legacy29', '--stdin', '--json'],
        VALID_RULE_NO_META,
      );
      assert.equal(legacy.exitCode, 0);
      assert.equal(JSON.parse(legacy.stdout).schemaProfileId, 'ocsf-legacy-29');

      const invalid = await runSigmaCli(
        [cmd, '--dialect', dialect, '--stdin', '--json'],
        invalidYaml,
      );
      assert.equal(invalid.exitCode, 1);
      const inv = JSON.parse(invalid.stdout) as Record<string, unknown>;
      assert.equal(inv['valid'], false);
      assert.equal('tags' in inv, false);
      assert.equal('level' in inv, false);
      assert.equal(inv['schemaProfileId'], 'ocsf-extended-v1');
      assert.equal(inv['sourceSha256'], shaInvalid);
    }
  }

  for (const dialect of PLUGIN_DIALECTS) {
    for (const cmd of ['compile', 'explain'] as const) {
      const strictFail = await runSigmaCli(
        [cmd, '--dialect', dialect, '--strict-regex', '--stdin', '--json'],
        WORD_BOUNDARY_RULE_WITH_META,
      );
      assert.equal(strictFail.exitCode, 1);
      const sf = JSON.parse(strictFail.stdout) as Record<string, unknown>;
      assert.equal(sf['valid'], false);
      assert.equal('tags' in sf, false);
      assert.equal('level' in sf, false);
      assert.equal(sf['sourceSha256'], shaWb);
    }
  }
});

test('local evaluators remain backward-compatible with new metadata fields and preserve 5-field extension seam', async () => {
  const sqliteRule = compileSigmaRule(VALID_RULE_WITH_META, { targetDialect: 'sqlite' });
  const duckdbRule = compileSigmaRule(VALID_RULE_WITH_META, { targetDialect: 'duckdb' });
  const dslRule = compileSigmaRule(VALID_RULE_WITH_META, { targetDialect: 'opensearch_dsl' });
  assert.equal(sqliteRule.isCorrelation, false);
  assert.equal(duckdbRule.isCorrelation, false);
  assert.equal(dslRule.isCorrelation, false);

  const syntheticEvents = [
    {
      event_uid: 'ev-meta-hit',
      time: '2026-12-23T12:00:00Z',
      class_uid: 1007,
      category_uid: 1,
      severity_id: 3,
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      process_cmd_line: 'powershell.exe -EncodedCommand ZQBjAGgAbwA=',
    },
    {
      event_uid: 'ev-meta-miss',
      time: '2026-12-23T12:01:00Z',
      class_uid: 1007,
      category_uid: 1,
      severity_id: 1,
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Windows\\System32\\notepad.exe',
      process_cmd_line: 'notepad.exe synthetic.txt',
    },
  ];

  const sqlite = new SqliteSigmaEngine({ allowInMemory: true, dbPath: ':memory:' });
  try {
    sqlite.loadEvents(syntheticEvents);
    const batch = sqlite.evaluateBatch([sqliteRule]);
    assert.deepEqual(batch.matchesByRuleId[sqliteRule.ruleId], ['ev-meta-hit']);
    assert.deepEqual(batch.correlationRowsByRuleId, {});
  } finally {
    sqlite.close();
  }

  const duckdb = await DuckDbSigmaEngine.create({ allowInMemory: true, dbPath: ':memory:' });
  try {
    await duckdb.loadEvents(syntheticEvents);
    const batch = await duckdb.evaluateBatch([duckdbRule]);
    assert.deepEqual(batch.matchesByRuleId[duckdbRule.ruleId], ['ev-meta-hit']);
    assert.deepEqual(batch.correlationRowsByRuleId, {});
  } finally {
    duckdb.close();
  }

  const dslEngine = new InMemoryOpenSearchDslEngine({
    correlationEvaluator: (events, plan) => [{ count: events.length, plan }],
  });
  dslEngine.loadEvents(syntheticEvents);
  const dslBatch = dslEngine.evaluateBatch([
    dslRule,
    {
      ruleId: 'ext-corr-plan',
      title: 'External Plan Seam',
      isCorrelation: true,
      correlationPlan: { mode: 'window' },
      valid: true,
      errors: [],
    },
    {
      ruleId: 'ext-corr-inline',
      title: 'External Inline Seam',
      isCorrelation: true,
      valid: true,
      errors: [],
      evaluateCorrelationInMemory: (events) => [{ inlineCount: events.length }],
    },
  ]);
  assert.deepEqual(dslBatch.matchesByRuleId[dslRule.ruleId], ['ev-meta-hit']);
  assert.deepEqual(dslBatch.correlationRowsByRuleId['ext-corr-plan'], [
    { count: 2, plan: { mode: 'window' } },
  ]);
  assert.deepEqual(dslBatch.correlationRowsByRuleId['ext-corr-inline'], [{ inlineCount: 2 }]);
});
