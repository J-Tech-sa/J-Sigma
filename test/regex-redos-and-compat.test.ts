// SPDX-License-Identifier: Apache-2.0
/**
 * Regex ReDoS Complexity Guard, PCRE-to-Lucene Translation, RE2 Compatibility
 * & Wildcard Hardening Tests.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import {
  assertRegexEngineCompatibility,
  assertSafeJsRegexPattern,
  compileCidrPredicate,
  compileJsRegExp,
  compileSigma,
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  DuckDbSigmaEngine,
  evaluateOpenSearchDslOnEvent,
  InMemoryOpenSearchDslEngine,
  inspectRegexCompatibility,
  isSigmaError,
  kqlDialectPlugin,
  LinearRegExp,
  MAX_NESTED_BOUNDED_REPETITIONS,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  normalizeExtendedRegexPattern,
  type OcsfEventRecord,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  splunkSplDialectPlugin,
  SqliteSigmaEngine,
  translatePcreToLuceneRegexp,
} from '../src/index.js';
import {
  analyzeJsRegexSafety,
  compileLinearOrNativeRegExp,
} from '../src/core/linear-regex.js';
import { parseJsRegexAst } from '../src/core/regex/ast-parser.js';
import { LazyDfaRunner } from '../src/core/regex/lazy-dfa.js';
import { buildMintermPartition } from '../src/core/regex/minterm.js';
import { buildNfa } from '../src/core/regex/nfa-compiler.js';
import {
  CAPTURE_WORK_BASE_WEIGHT,
  MAX_CAPTURE_EFFECTIVE_SPAN,
  MAX_CAPTURE_WORK_BUDGET,
  MAX_DEAD_TRACE_ENTRIES,
  MAX_PIKE_PROGRAM_INSTS,
  MAX_PIKE_SPLIT_JMP_OPS,
  MAX_RUNTIME_CAPTURE_GROUPS,
  MAX_RUNTIME_DFS_OPS,
  MAX_RUNTIME_NFA_STATES,
  MIN_CAPTURE_GUARD,
  MIN_SPAN_GUARD,
} from '../src/core/regex/types.js';

const EXPECTED_MAX_REGEX_GROUP_DEPTH = 16;

const FAST_GUARD_BUDGET_MS = process.env.CI ? 35 : 5;

function makeReRuleYaml(pattern: string, modifiers = 're'): string {
  return `
title: Synthetic Regex Rule
id: synth-re-001
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|${modifiers}: ${JSON.stringify(pattern)}
  condition: sel
`;
}

function makeEvent(overrides: Partial<OcsfEventRecord> & { event_uid: string }): OcsfEventRecord {
  return {
    time: '2026-12-15T10:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'unit-test',
    campaign_id: 'synth-camp-01',
    split: 'test',
    mitre_technique: 'T1059',
    event_code: '1',
    logsource_category: 'process_creation',
    logsource_product: 'windows',
    process_name: 'C:\\Windows\\System32\\cmd.exe',
    process_cmd_line: 'cmd.exe /c whoami',
    parent_process_name: 'C:\\Windows\\explorer.exe',
    parent_cmd_line: 'explorer.exe',
    original_file_name: 'cmd.exe',
    actor_user_name: 'synth_user',
    host_name: 'WS-SYNTH-01',
    src_ip: '192.0.2.10',
    dst_ip: '203.0.113.20',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'synthetic process creation event',
    ...overrides,
  };
}

test('enforces MAX_SIGMA_REGEX_PATTERN_LENGTH (1000) and MAX_SIGMA_EXPANDED_ATOMS (512) boundaries', () => {
  assert.equal(MAX_SIGMA_REGEX_PATTERN_LENGTH, 1000);

  const exactPat = '[a-z]'.repeat(200);
  const overPat = `${'[a-z]'.repeat(200)}a`;
  assert.equal(exactPat.length, 1000);
  assert.equal(overPat.length, 1001);

  assert.doesNotThrow(() => assertSafeJsRegexPattern(exactPat, exactPat));
  assert.doesNotThrow(() => compileJsRegExp(exactPat));
  assert.equal(compileSigmaRule(makeReRuleYaml(exactPat), { targetDialect: 'sqlite' }).valid, true);

  assert.throws(() => assertSafeJsRegexPattern(overPat, overPat), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
  assert.throws(() => compileJsRegExp(overPat), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
  const overCompiled = compileSigmaRule(makeReRuleYaml(overPat), { targetDialect: 'sqlite' });
  assert.equal(overCompiled.valid, false);
  assert.match(overCompiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);

  // Inline flags also count toward rawPattern length limit
  const flagPatAtLimit = `(?i)${'[a-z]'.repeat(199)}b`;
  const flagPatOverLimit = `(?i)${'[a-z]'.repeat(199)}bb`;
  assert.equal(flagPatAtLimit.length, 1000);
  assert.equal(flagPatOverLimit.length, 1001);
  assert.doesNotThrow(() => compileJsRegExp(flagPatAtLimit));
  assert.throws(() => compileJsRegExp(flagPatOverLimit), /ERR_SIGMA_REGEX_REDOS_REJECTED/);

  // MAX_SIGMA_EXPANDED_ATOMS (512 passes vs 513 rejects)
  const exactAtoms = 'a'.repeat(512);
  const overAtoms = 'a'.repeat(513);
  assert.doesNotThrow(() => assertSafeJsRegexPattern(exactAtoms, exactAtoms));
  assert.doesNotThrow(() => compileJsRegExp(exactAtoms));
  assert.equal(compileSigmaRule(makeReRuleYaml(exactAtoms), { targetDialect: 'sqlite' }).valid, true);

  assert.throws(() => assertSafeJsRegexPattern(overAtoms, overAtoms), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
  assert.throws(() => compileJsRegExp(overAtoms), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
  const overAtomsCompiled = compileSigmaRule(makeReRuleYaml(overAtoms), { targetDialect: 'opensearch_dsl' });
  assert.equal(overAtomsCompiled.valid, false);
  assert.match(overAtomsCompiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);

  // Pure capture-free single-class unbounded {m,} exemption vs non-exempted forms
  for (const exemptPat of ['.{1000,}', '^.{1000,}$', 'a{1001,}', '[\\s\\S]{1000,}', '(?:a|b){1000,}']) {
    assert.doesNotThrow(() => compileJsRegExp(exemptPat), `Expected exemption for '${exemptPat}'`);
  }
  for (const nonExemptPat of ['(a{1000,})', 'a{1000,}0', 'a{1000,}b{1000,}']) {
    assert.throws(
      () => compileJsRegExp(nonExemptPat),
      /ERR_SIGMA_REGEX_REDOS_REJECTED/,
      `Expected non-exempt rejection for '${nonExemptPat}'`,
    );
  }
});

test('enforces MAX_REGEX_GROUP_DEPTH boundary (16 passes vs 17 rejects with ERR_SIGMA_REGEX_REDOS_REJECTED)', () => {
  const safeDepthCap = `${'('.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH)}a${')'.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH)}`;
  const overDepthCap = `${'('.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH + 1)}a${')'.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH + 1)}`;
  const safeNonCap = `${'(?:'.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH)}a${')'.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH)}`;
  const overNonCap = `${'(?:'.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH + 1)}a${')'.repeat(EXPECTED_MAX_REGEX_GROUP_DEPTH + 1)}`;

  assert.doesNotThrow(() => compileJsRegExp(safeDepthCap));
  assert.doesNotThrow(() => compileJsRegExp(safeNonCap));
  assert.equal(compileSigmaRule(makeReRuleYaml(safeDepthCap), { targetDialect: 'sqlite' }).valid, true);

  for (const over of [overDepthCap, overNonCap]) {
    assert.throws(() => compileJsRegExp(over), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    const compiled = compileSigmaRule(makeReRuleYaml(over), { targetDialect: 'opensearch_dsl' });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
  }
});

test('rejects classic nested unbounded ReDoS patterns with ERR_SIGMA_REGEX_REDOS_REJECTED in < 50 ms', () => {
  const classicNested = [
    '(a+)+',
    '([a-zA-Z]+)*',
    '(.*)+',
    '(.*)*',
    '(.+)+',
    '((a+)b)+',
    '^(?:a+)+$',
  ];
  for (const pat of classicNested) {
    const t0 = performance.now();
    assert.throws(() => compileJsRegExp(pat), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    const res = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'sqlite' });
    const elapsedMs = performance.now() - t0;
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    assert.ok(elapsedMs < 50, `Pattern '${pat}' took ${elapsedMs}ms (>= 50ms)`);
  }
});

test('rejects unbounded brace quantifiers wrapping unbounded groups in < 50 ms', () => {
  const braceUnbounded = [
    '(a+a){2,}$',
    '(?:.*\\)){1,}',
    '(a+){1,}',
    '([a-z]+\\s*){2,}',
  ];
  for (const pat of braceUnbounded) {
    const t0 = performance.now();
    assert.throws(() => compileJsRegExp(pat), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    const res = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' });
    const elapsedMs = performance.now() - t0;
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    assert.ok(elapsedMs < 50, `Pattern '${pat}' took ${elapsedMs}ms (>= 50ms)`);
  }
});

test('rejects bounded max >= 3 and self-overlapping {2} wrapping unbounded group while allowing safe disjoint {2} patterns', () => {
  const rejected = [
    '(a+){1,30}$',
    '(a+){3}',
    '((a+){2}){2}',
    '(?:a+){2}b',
    '(a+){2}',
    '(a+){1,2}',
    '(\\d+){2}',
    '(?:a+\\s*){2}',
    '(?:a+b?){2}',
  ];
  const allowed = ['\\$env:ComSpec\\[(\\s*\\d{1,3}\\s*,){2}', '(a+,){2}', '(\\d+-){2}'];

  try { compileJsRegExp('(a+)+'); } catch { /* expected warm-up */ }
  for (const pat of rejected) {
    let minMs = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      assert.throws(
        () => compileJsRegExp(pat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        `Expected '${pat}' to reject with ERR_SIGMA_REGEX_REDOS_REJECTED`,
      );
      minMs = Math.min(minMs, performance.now() - t0);
    }
    assert.ok(minMs < FAST_GUARD_BUDGET_MS, `Pattern '${pat}' took ${minMs}ms (>= 5ms)`);
  }
  for (const pat of allowed) {
    assert.doesNotThrow(() => compileJsRegExp(pat), `Expected safe {2} pattern '${pat}' to pass`);
  }
});

test('rejects nested bounded quantifiers whose product > 256 while permitting <= 256', () => {
  assert.equal(MAX_NESTED_BOUNDED_REPETITIONS, 256);

  const rejected = [
    '(a{1,50}){1,50}',
    '(a{1,21}){1,50}',
    '([0-9]{10}){101}',
    '(a{21}){50}',
    '(a{1,10}){1,10}',
    '(a{1,20}){1,50}',
    '(a{17}){17}',
    '(a{20}){50}',
    '(a{20}){16}',
  ];
  const allowed = [
    '(a{10}){10}',
    '(a{16}){16}',
    '(?:a{160}b{150})?',
    '(?:[a-z]{1,16}\\.){1,16}',
    '([0-9]{2,4}){1,4}',
  ];

  for (const pat of rejected) {
    const t0 = performance.now();
    assert.throws(() => compileJsRegExp(pat), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 50, `Pattern '${pat}' took ${elapsedMs}ms (>= 50ms)`);
  }
  for (const pat of allowed) {
    assert.doesNotThrow(() => compileJsRegExp(pat), `Expected bounded product <= 256 '${pat}' to pass`);
  }
});

test('rejects >= 2 adjacent overlapping unbounded quantifiers while permitting disjoint runs and prefixed fixed multi-char groups', () => {
  const rejected = [
    'a+a+a+a+a+b',
    'a+a+a+b',
    'a+a+b',
    '\\w+\\d+\\w+',
    '\\w+\\d+',
    'a+\\s*a+\\s*a+',
    '.*.*',
    'x.*a+y',
    'abcde.*a+y',
    '.*(\\{\\d\\}){2,}x',
  ];
  const allowed = [
    'a+b+c+',
    '^\\d+-\\w+\\.example$',
    '(?i)&&set.*(\\{\\d\\}){2,}\\\\"\\s+?-f.*&&.*cmd.*/c',
  ];

  try { compileJsRegExp('(a+)+'); } catch { /* expected warm-up */ }
  for (const pat of rejected) {
    let minMs = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      assert.throws(
        () => compileJsRegExp(pat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        `Expected adjacent unbounded '${pat}' to reject`,
      );
      minMs = Math.min(minMs, performance.now() - t0);
    }
    assert.ok(minMs < FAST_GUARD_BUDGET_MS, `Pattern '${pat}' took ${minMs}ms (>= 5ms)`);
  }
  for (const pat of allowed) {
    assert.doesNotThrow(() => compileJsRegExp(pat), `Expected safe pattern '${pat}' to pass`);
  }
});

test('rejects empty-matchable, variable-width, sequential optional, and {2}-unbounded bypass families in < 5 ms across compilers and engines', () => {
  const bypassPatterns = [
    // (a) Empty-matchable branch inside unbounded outer group
    '(?:a?)+',
    '(?:[a-z]{0,4})+',
    '^(?:[a-z]{0,4})+[0-9]$',
    // (b) Variable-width bounded repetition & sequential overlapping optional atoms inside unbounded group
    '^(?:[a-z]{1,4})+[0-9]$',
    '^(?:a?a)+[0-9]$',
    '^(?:aa?)+[0-9]$',
    '^(?:a?b?a)+[0-9]$',
    '(?:[a-z]{1,4}a)+',
    '(?:b[a-z]{1,4})+',
    '(?:[a-z]{1,4}|[0-9]{1,4})+',
    '((?:[a-z]{1,4}))+',
    '((?:a?a))+',
    '^(?:(?:ab|a))+[0-9]$',
    // (c) Self-overlapping {2} around unbounded group & adjacent overlapping unbounded runs
    '(?:a+){2}b',
    '(a+){2}',
    '(a+){1,2}',
    '(\\d+){2}',
    '(?:a+\\s*){2}',
    '(?:a+b?){2}',
    'a+a+b',
  ];

  const linearPreserved = [
    '^(?:[a-z]{1,4}\\.)+[0-9]$',
    '^(?:a?b)+[0-9]$',
    '((?:a?b))+',
    '(?:\\{\\d\\})+',
    '(.){200,}',
    '([0-9a-fA-F]{2}\\s?){2,20}',
    '\\$env:ComSpec\\[(\\s*\\d{1,3}\\s*,){2}',
    '(a+,){2}',
    '(\\d+-){2}',
  ];

  const sq = new SqliteSigmaEngine();
  const dsl = new InMemoryOpenSearchDslEngine();
  const sampleEvent = makeEvent({
    event_uid: 'ev-redos-probe',
    process_cmd_line: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!',
  });
  sq.loadEvents([sampleEvent]);
  dsl.loadEvents([sampleEvent]);

  try {
    // Warm up YAML/Zod/SQLite/DSL/charclass paths once before measuring per-call < 5 ms guard latency
    try { compileJsRegExp('(a+)+'); } catch { /* expected */ }
    try { compileJsRegExp('([a-z]{1,4})+'); } catch { /* expected */ }
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'sqlite' });
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'opensearch_dsl' });

    const measureMinMs = (fn: () => void): number => {
      for (let w = 0; w < 5; w += 1) {
        fn();
      }
      let best = Number.POSITIVE_INFINITY;
      for (let k = 0; k < 5; k += 1) {
        const t0 = performance.now();
        fn();
        best = Math.min(best, performance.now() - t0);
      }
      return best;
    };

    for (const pat of bypassPatterns) {
      const compileMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${pat}'`,
        );
      });
      assert.ok(compileMs < FAST_GUARD_BUDGET_MS, `compileJsRegExp('${pat}') took ${compileMs}ms (>= 5ms)`);

      const ruleSqlMs = measureMinMs(() => {
        const compiledSql = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'sqlite' });
        assert.equal(compiledSql.valid, false, `compileSigmaRule(sqlite) should reject '${pat}'`);
        assert.match(compiledSql.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      });
      assert.ok(ruleSqlMs < FAST_GUARD_BUDGET_MS, `compileSigmaRule(sqlite, '${pat}') took ${ruleSqlMs}ms (>= 5ms)`);

      const ruleDslMs = measureMinMs(() => {
        const compiledDsl = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'opensearch_dsl' });
        assert.equal(compiledDsl.valid, false, `compileSigmaRule(opensearch_dsl) should reject '${pat}'`);
        assert.match(compiledDsl.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      });
      assert.ok(ruleDslMs < FAST_GUARD_BUDGET_MS, `compileSigmaRule(opensearch_dsl, '${pat}') took ${ruleDslMs}ms (>= 5ms)`);

      const dslMs = measureMinMs(() => {
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: 'direct-dsl-redos',
              title: 'Direct DSL ReDoS',
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: pat } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `InMemoryOpenSearchDslEngine should reject '${pat}'`,
        );
      });
      assert.ok(dslMs < FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (>= 5ms)`);

      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [pat],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'Direct SQLite ReDoS',
              ruleId: 'direct-sqlite-redos',
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject '${pat}'`,
        );
      });
      assert.ok(sqMs < FAST_GUARD_BUDGET_MS, `sq.evaluateRule('${pat}') took ${sqMs}ms (>= 5ms)`);
    }

    for (const pat of linearPreserved) {
      assert.doesNotThrow(() => compileJsRegExp(pat), `Expected linear pattern '${pat}' to compile`);
      const res = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'sqlite' });
      assert.equal(res.valid, true, `Expected linear pattern '${pat}' to compile in sqlite: ${res.errors.join('; ')}`);
    }
  } finally {
    sq.close();
  }
});

test('rejects ambiguous alternations inside quantified groups while preserving valid IPv4 {4} regexes', () => {
  const rejected = ['(a|aa)+', '(a|a?)+', '(a|ab)+', '(\\w|\\d)+', '(a|aa){5}'];
  const allowedIpv4: ReadonlyArray<readonly [string, string]> = [
    ['https?://(?:(?:25[0-5]|(?:2[0-4]|1\\d|[1-9])?\\d)(?:\\.|\\b)){4}', 'https://192.0.2.10'],
    ['^(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$', '192.0.2.10'],
  ];

  for (const pat of rejected) {
    const t0 = performance.now();
    assert.throws(() => compileJsRegExp(pat), /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 50, `Pattern '${pat}' took ${elapsedMs}ms (>= 50ms)`);
  }
  for (const [pat, sample] of allowedIpv4) {
    const { regex } = compileJsRegExp(pat);
    assert.equal(regex.test(sample), true);
  }
});

test('enforces ReDoS guards uniformly across all 6 dialects (sqlite, duckdb, opensearch_dsl, splunk_spl, sentinel_kql, qradar_aql)', () => {
  const maliciousPatterns = ['(a+)+', '(a+a){2,}$', '(a{1,50}){1,50}', 'a+a+a+a+a+b', '(a|aa)+'];
  for (const pat of maliciousPatterns) {
    const yaml = makeReRuleYaml(pat);
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const compiled = compileSigmaRule(yaml, { targetDialect: dialect });
      assert.equal(compiled.valid, false);
      assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(yaml, plugin);
      assert.equal(res.valid, false);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    }
  }
});

test('enforces luceneRegexpToJsRegex ReDoS guard inside evaluateOpenSearchDslOnEvent', () => {
  const populatedEvent = {
    event_uid: 'ev-dsl-redos',
    command_line: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!',
    process_cmd_line: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!',
  };

  const t0 = performance.now();
  assert.throws(
    () =>
      evaluateOpenSearchDslOnEvent(
        { regexp: { command_line: '(a+)+' } },
        populatedEvent,
      ),
    /ERR_SIGMA_REGEX_REDOS_REJECTED/,
  );
  assert.throws(
    () =>
      evaluateOpenSearchDslOnEvent(
        { regexp: { process_cmd_line: { value: '(a|aa)+', case_insensitive: false } } },
        populatedEvent,
      ),
    /ERR_SIGMA_REGEX_REDOS_REJECTED/,
  );
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `DSL regexp ReDoS rejection took ${elapsedMs}ms (>= 50ms)`);
});

test('collapses consecutive * wildcards in evaluateOpenSearchDslOnEvent wildcard matching in < 50 ms', () => {
  const starBurstPattern = '*'.repeat(12) + 'a';
  const nonMatchingText = 'b'.repeat(40);
  const matchingText = `${'b'.repeat(40)}a`;
  const multilineMatchingText = `${'b'.repeat(20)}\n${'b'.repeat(20)}a`;

  const t0 = performance.now();
  assert.equal(
    evaluateOpenSearchDslOnEvent(
      { wildcard: { process_cmd_line: starBurstPattern } },
      { process_cmd_line: nonMatchingText },
    ),
    false,
  );
  assert.equal(
    evaluateOpenSearchDslOnEvent(
      { wildcard: { process_cmd_line: starBurstPattern } },
      { process_cmd_line: matchingText },
    ),
    true,
  );
  assert.equal(
    evaluateOpenSearchDslOnEvent(
      { wildcard: { process_cmd_line: starBurstPattern } },
      { process_cmd_line: multilineMatchingText },
    ),
    true,
  );
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `Consecutive * wildcard collapse took ${elapsedMs}ms (>= 50ms)`);

  // Escaped literals \* and ? semantics
  const escapedWildcardNode = {
    wildcard: { process_cmd_line: { value: 'a' + '*'.repeat(10) + '\\*b?c', case_insensitive: true } },
  };
  assert.equal(
    evaluateOpenSearchDslOnEvent(escapedWildcardNode, { process_cmd_line: 'aXYZ*bXc' }),
    true,
  );
  assert.equal(
    evaluateOpenSearchDslOnEvent(escapedWildcardNode, { process_cmd_line: 'aXYZbXc' }),
    false,
  );
});

test('strips branch anchors via stripBranchAnchors() in translatePcreToLuceneRegexp and evaluateOpenSearchDslOnEvent', () => {
  const fooRes = translatePcreToLuceneRegexp('(?:^foo$)', []);
  assert.equal(fooRes.lucenePattern, 'foo');
  assert.equal(fooRes.lucenePattern.includes('\\^'), false);
  assert.equal(fooRes.lucenePattern.includes('\\$'), false);

  const abRes = translatePcreToLuceneRegexp('(?:^a$|^b$)', []);
  assert.equal(abRes.lucenePattern, 'a|b');

  const multiBranchRes = translatePcreToLuceneRegexp('(?:^alpha$|beta$|^gamma)', []);
  assert.equal(multiBranchRes.lucenePattern, 'alpha|.*beta|gamma.*');

  const nestedGroupRes = translatePcreToLuceneRegexp('(?:(?:^cmd\\.exe$)|(?:^pwsh\\.exe$))', ['i']);
  assert.equal(nestedGroupRes.caseInsensitive, true);
  assert.equal(nestedGroupRes.lucenePattern, 'cmd\\.exe|pwsh\\.exe');

  const nestedMultiAltRes = translatePcreToLuceneRegexp('(?:\\Aone\\z|(?:^two$|^three$))', []);
  assert.equal(nestedMultiAltRes.lucenePattern, 'one|two|three');

  // Verify compiled OpenSearch DSL evaluates anchored patterns accurately without literalizing ^/$
  const baseEv = { logsource_product: 'windows', logsource_category: 'process_creation' };
  const compiledFoo = compileSigmaRule(makeReRuleYaml('(?:^foo$)'), {
    targetDialect: 'opensearch_dsl',
  });
  assert.equal(compiledFoo.valid, true, compiledFoo.errors.join('; '));
  const fooNode = compiledFoo.compiledQueryJson!;
  assert.equal(evaluateOpenSearchDslOnEvent(fooNode, { ...baseEv, process_cmd_line: 'foo' }), true);
  assert.equal(evaluateOpenSearchDslOnEvent(fooNode, { ...baseEv, process_cmd_line: 'xfoo' }), false);
  assert.equal(evaluateOpenSearchDslOnEvent(fooNode, { ...baseEv, process_cmd_line: 'foox' }), false);
  assert.equal(evaluateOpenSearchDslOnEvent(fooNode, { ...baseEv, process_cmd_line: '^foo$' }), false);

  const compiledAb = compileSigmaRule(makeReRuleYaml('(?:^a$|^b$)'), {
    targetDialect: 'opensearch_dsl',
  });
  assert.equal(compiledAb.valid, true, compiledAb.errors.join('; '));
  const dslNode = compiledAb.compiledQueryJson!;

  assert.equal(evaluateOpenSearchDslOnEvent(dslNode, { ...baseEv, process_cmd_line: 'a' }), true);
  assert.equal(evaluateOpenSearchDslOnEvent(dslNode, { ...baseEv, process_cmd_line: 'b' }), true);
  assert.equal(evaluateOpenSearchDslOnEvent(dslNode, { ...baseEv, process_cmd_line: 'ab' }), false);
  assert.equal(evaluateOpenSearchDslOnEvent(dslNode, { ...baseEv, process_cmd_line: '^a$' }), false);

  const compiledMulti = compileSigmaRule(makeReRuleYaml('(?:^alpha$|beta$|^gamma)'), {
    targetDialect: 'opensearch_dsl',
  });
  const multiNode = compiledMulti.compiledQueryJson!;
  assert.equal(evaluateOpenSearchDslOnEvent(multiNode, { ...baseEv, process_cmd_line: 'alpha' }), true);
  assert.equal(evaluateOpenSearchDslOnEvent(multiNode, { ...baseEv, process_cmd_line: 'xxbeta' }), true);
  assert.equal(evaluateOpenSearchDslOnEvent(multiNode, { ...baseEv, process_cmd_line: 'gammayy' }), true);
  assert.equal(evaluateOpenSearchDslOnEvent(multiNode, { ...baseEv, process_cmd_line: 'xalpha' }), false);
  assert.equal(evaluateOpenSearchDslOnEvent(multiNode, { ...baseEv, process_cmd_line: 'betax' }), false);
  assert.equal(evaluateOpenSearchDslOnEvent(multiNode, { ...baseEv, process_cmd_line: 'xgamma' }), false);
});

test('handles inline regex flags (?i), (?is), (?m), (?-i), and (?x) comments cleanly', () => {
  const ci = compileJsRegExp('(?i)SynthCmd');
  assert.equal(ci.flags, 'i');
  assert.equal(ci.regex.test('synthcmd'), true);

  const isFlag = compileJsRegExp('(?is)^start.*end$');
  assert.equal(isFlag.flags, 'is');
  assert.equal(isFlag.regex.test('START\nmiddle\nEND'), true);

  const negFlag = compileJsRegExp('(?i)(?-i)ExactCase');
  assert.equal(negFlag.flags, '');
  assert.equal(negFlag.regex.test('ExactCase'), true);
  assert.equal(negFlag.regex.test('exactcase'), false);

  // (?x) strips unescaped whitespace and # comments outside [...]
  const xPat = '(?x) ^ alpha \\s+ # comment with (?=ignored_lookahead)\n : [ a-z]+ beta $';
  const xCompat = inspectRegexCompatibility(xPat);
  assert.equal(xCompat.re2Compatible, true);
  assert.equal(xCompat.luceneCompatible, true);

  const xCompiled = compileJsRegExp(xPat);
  assert.equal(xCompiled.flags, '');
  assert.equal(xCompiled.regex.test('alpha   : abeta'), true);
  assert.equal(xCompiled.regex.test('alpha   : beta'), true);
  assert.equal(xCompiled.regex.test('alpha :beta'), false);

  const xLucene = translatePcreToLuceneRegexp(xPat, []);
  assert.equal(xLucene.lucenePattern, 'alpha[ \t\n\r\f\u000b]+:[ a-z]+beta');
  assert.equal(
    evaluateOpenSearchDslOnEvent(
      { regexp: { process_cmd_line: { value: xLucene.lucenePattern, case_insensitive: xLucene.caseInsensitive } } },
      { process_cmd_line: 'alpha   : abeta' },
    ),
    true,
  );
  assert.equal(
    evaluateOpenSearchDslOnEvent(
      { regexp: { process_cmd_line: { value: xLucene.lucenePattern, case_insensitive: xLucene.caseInsensitive } } },
      { process_cmd_line: 'alpha :beta' },
    ),
    false,
  );
});

test('allows \\b and \\B on RE2 (DuckDB) while rejecting them on Lucene (ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE)', () => {
  for (const pat of ['\\bwhoami\\b', '\\Badmin\\B', '(?i)\\bcmd\\.exe\\b']) {
    const rep = inspectRegexCompatibility(pat);
    assert.equal(rep.re2Compatible, true);
    assert.equal(rep.luceneCompatible, false);
    assert.doesNotThrow(() => assertRegexEngineCompatibility(pat, 'duckdb'));
    assert.throws(
      () => assertRegexEngineCompatibility(pat, 'opensearch_dsl'),
      /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/,
    );
    assert.throws(
      () => translatePcreToLuceneRegexp(pat, []),
      /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/,
    );

    const yaml = makeReRuleYaml(pat);
    assert.equal(compileSigmaRule(yaml, { targetDialect: 'duckdb' }).valid, true);
    const dslRes = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(dslRes.valid, false);
    assert.match(dslRes.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);
  }

  // \b inside a character class is a literal backspace, not a word-boundary anchor
  const charClassRep = inspectRegexCompatibility('^[a\\bc]+$');
  assert.equal(charClassRep.re2Compatible, true);
  assert.equal(charClassRep.luceneCompatible, true);
});

test('rejects lookahead, lookbehind, backreferences, possessive quantifiers, atomic groups, conditionals, and recursion on both RE2 and Lucene', () => {
  const unsupportedBoth = [
    '(?=foo)bar',
    '(?!foo)bar',
    '(?<=foo)bar',
    '(?<!foo)bar',
    '(abc)\\1',
    '(?<tok>abc)\\k<tok>',
    "(?<tok>abc)\\k'tok'",
    '(abc)\\g{1}',
    'a++',
    'a*+',
    'a?+',
    'a{1,3}+',
    '(?>abc)d',
    '(?(1)a|b)',
    '(?R)',
    '(?0)',
    '(?&sub)',
    '(?P>sub)',
    '\\g<sub1>',
  ];

  for (const pat of unsupportedBoth) {
    const rep = inspectRegexCompatibility(pat);
    assert.equal(rep.re2Compatible, false, `Expected !re2Compatible for ${pat}`);
    assert.equal(rep.luceneCompatible, false, `Expected !luceneCompatible for ${pat}`);
    assert.throws(() => assertRegexEngineCompatibility(pat, 'duckdb'), /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/);
    assert.throws(() => assertRegexEngineCompatibility(pat, 'opensearch_dsl'), /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);
    assert.throws(() => translatePcreToLuceneRegexp(pat, []), /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);

    const duckRes = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' });
    assert.equal(duckRes.valid, false);
    assert.match(duckRes.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/);

    const dslRes = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'opensearch_dsl' });
    assert.equal(dslRes.valid, false);
    assert.match(dslRes.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);
  }
});

test('enforces KQL RE2 guard rejecting lookahead, lookbehind, and backreferences with ERR_SIGMA_REGEX_UNSUPPORTED_RE2', () => {
  const kqlUnsupported = [
    '(?=admin)user',
    '(?!guest)user',
    '(?<=sudo\\s)whoami',
    '(?<!safe_)exec',
    '(cmd)\\1',
    '(?<bin>cmd)\\k<bin>',
  ];
  for (const pat of kqlUnsupported) {
    const res = compileSigmaRuleWithPlugin(makeReRuleYaml(pat), kqlDialectPlugin);
    assert.equal(res.valid, false, `Expected KQL failure for ${pat}`);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/);
  }

  // Word boundary \b and \B ARE supported by RE2 in KQL
  const kqlWordBoundary = compileSigmaRuleWithPlugin(makeReRuleYaml('\\bwhoami\\b', 're|i'), kqlDialectPlugin);
  assert.equal(kqlWordBoundary.valid, true, kqlWordBoundary.errors.join('; '));
  assert.ok(kqlWordBoundary.query.includes('matches regex'));
});

test('enforces strictRegexCompatibility: true across sqlite, duckdb, and opensearch_dsl', () => {
  const compatibleYaml = makeReRuleYaml('^cmd\\.exe\\s+/c', 're|i');
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(compatibleYaml, {
      targetDialect: dialect,
      strictRegexCompatibility: true,
    });
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.equal(res.regexCompatibilityWarnings?.length ?? 0, 0);
  }

  // Word boundary: sqlite warns by default, fails ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE under strict
  const wbYaml = makeReRuleYaml('\\bwhoami\\b');
  const sqDefault = compileSigmaRule(wbYaml, { targetDialect: 'sqlite' });
  assert.equal(sqDefault.valid, true);
  assert.ok((sqDefault.regexCompatibilityWarnings?.length ?? 0) > 0);

  const sqStrictWb = compileSigmaRule(wbYaml, {
    targetDialect: 'sqlite',
    strictRegexCompatibility: true,
  });
  assert.equal(sqStrictWb.valid, false);
  assert.match(sqStrictWb.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);

  assert.equal(
    compileSigmaRule(wbYaml, { targetDialect: 'duckdb', strictRegexCompatibility: true }).valid,
    true,
  );
  const dslStrictWb = compileSigmaRule(wbYaml, {
    targetDialect: 'opensearch_dsl',
    strictRegexCompatibility: true,
  });
  assert.equal(dslStrictWb.valid, false);
  assert.match(dslStrictWb.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);

  // Lookahead: sqlite warns by default, fails ERR_SIGMA_REGEX_UNSUPPORTED_RE2 under strict
  const laYaml = makeReRuleYaml('(?=cmd)cmd\\.exe');
  const sqDefaultLa = compileSigmaRule(laYaml, { targetDialect: 'sqlite' });
  assert.equal(sqDefaultLa.valid, true);
  assert.ok((sqDefaultLa.regexCompatibilityWarnings?.length ?? 0) > 0);

  const sqStrictLa = compileSigmaRule(laYaml, {
    targetDialect: 'sqlite',
    strictRegexCompatibility: true,
  });
  assert.equal(sqStrictLa.valid, false);
  assert.match(sqStrictLa.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/);

  const duckStrictLa = compileSigmaRule(laYaml, {
    targetDialect: 'duckdb',
    strictRegexCompatibility: true,
  });
  assert.equal(duckStrictLa.valid, false);
  assert.match(duckStrictLa.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/);
});

test('evaluates inline-flag and multi-branch regex rules with 3-engine parity across SQLite, DuckDB, and OpenSearch DSL', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({
      event_uid: 're-hit-1',
      process_cmd_line: 'CMD.EXE /c\nInvoke-SynthCheck',
    }),
    makeEvent({
      event_uid: 're-hit-2',
      process_cmd_line: 'pwsh.exe',
    }),
    makeEvent({
      event_uid: 're-miss-1',
      process_cmd_line: 'pwsh.exe --version',
    }),
    makeEvent({
      event_uid: 're-miss-2',
      process_cmd_line: 'other.exe /c Invoke-SynthCheck',
    }),
  ];

  const ruleYaml = `
title: Compatible Multi-Flag Regex Parity Rule
id: synth-re-parity-001
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|re|i|s: '(?:^cmd\\.exe.*invoke-synthcheck$|^pwsh\\.exe$)'
  condition: sel
`;

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  sq.loadEvents(events);
  await dk.loadEvents(events);
  dsl.loadEvents(events);

  try {
    const sqCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'sqlite', strictRegexCompatibility: true });
    const dkCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb', strictRegexCompatibility: true });
    const dslCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'opensearch_dsl', strictRegexCompatibility: true });

    assert.equal(sqCompiled.valid, true, sqCompiled.errors.join('; '));
    assert.equal(dkCompiled.valid, true, dkCompiled.errors.join('; '));
    assert.equal(dslCompiled.valid, true, dslCompiled.errors.join('; '));

    const sqRes = sq.evaluateRule(sqCompiled).matchedEventUids;
    const dkRes = (await dk.evaluateRule(dkCompiled)).matchedEventUids;
    const dslRes = dsl.evaluateRule(dslCompiled).matchedEventUids;

    assert.deepEqual(sqRes, ['re-hit-1', 're-hit-2']);
    assert.deepEqual(dkRes, sqRes);
    assert.deepEqual(dslRes, sqRes);
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes all 4 ReDoS AST bypass families (minZero leading, (?i) char-class folding, deep ambiguity propagation, nested bounded overlap) in < 5 ms', async () => {
  const fourFamilyBypasses: readonly string[] = [
    // Family 1: minZero leading atoms before overlapping required atom
    '^(?:a?b|b)+c$',
    '^(?:a{0,1}b|b)+c$',
    '^(?:a?b|b){25}c$',
    '^(?:b|a?b){25}c$',
    '^(?:a?b?c|c)+d$',
    '^(?:a*b|b)+c$',
    // Family 2: case-insensitive literal & character-class alternation overlap
    '(?i)^(?:a|A)+c$',
    '(?i)^(?:a|A){25}c$',
    '(?i)^(?:[a-z]|[A-Z])+c$',
    '(?i)^(?:[a-z]b|[A-Z]b)+c$',
    '(?i)^(?:[a-c]|[A-C]){25}c$',
    // Family 3: deep ambiguity preservation across quantified groups
    '^(?:(?:a|aa){1,4}){1,10}c$',
    '^(?:(?:a|aa){1,4}){1,4}c$',
    '^(?:(?:(?:a|aa){1,3}){1,3}){1,3}c$',
    '^(?:(?:a|aa)?){5}c$',
    '^(?:(?:a|aa){1,2}){1,3}c$',
    // Family 4: bounded outer group loop/empty/sequential overlap
    '^(?:[a-z]{1,4}){1,25}[0-9]$',
    '^(?:(?:[a-z]{1,4}){1,4}){1,4}[0-9]$',
    '^(?:a?a){1,34}c$',
    '^(?:a?){1,30}c$',
    '^(?:|a){1,25}c$',
    '(a{1,10}){1,10}',
    '(a{1,20}){1,50}',
    '^(?:(?:a?){1,2}b){1,3}c$',
  ];

  // 2-arg backwards compatibility check on assertSafeJsRegexPattern(rawPattern, normalizedJs)
  assert.throws(
    () => assertSafeJsRegexPattern('(?i)^(?:[a-z]|[A-Z])+c$', '^(?:[a-z]|[A-Z])+c$'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
  );
  assert.doesNotThrow(() => assertSafeJsRegexPattern('^(?:[^a-zA-Z]|[a-z])+$', '^(?:[^a-zA-Z]|[a-z])+$'));

  // Sigma |re|i modifier form must also fail closed across all 6 dialects
  for (const ciPat of ['^(?:a|A)+c$', '^(?:[a-z]|[A-Z])+c$']) {
    const yamlCi = makeReRuleYaml(ciPat, 're|i');
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const res = compileSigmaRule(yamlCi, { targetDialect: dialect });
      assert.equal(res.valid, false, `${dialect} should reject ${ciPat} with |re|i`);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(yamlCi, plugin);
      assert.equal(res.valid, false, `${plugin.id} should reject ${ciPat} with |re|i`);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    }
  }

  const sq = new SqliteSigmaEngine();
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeEvent = makeEvent({
    event_uid: 'ev-four-families-probe',
    process_cmd_line: 'ababababababababababababab!',
  });
  sq.loadEvents([probeEvent]);
  dsl.loadEvents([probeEvent]);

  try {
    // Warm up compilation, SQLite, and DSL evaluation paths before per-pattern latency checks
    try { compileJsRegExp('(a+)+'); } catch { /* expected */ }
    try { compileJsRegExp('^(?:a?b|b)+c$'); } catch { /* expected */ }
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'sqlite' });
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'duckdb' });
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'opensearch_dsl' });
    try {
      dsl.evaluateRule({
        valid: true,
        ruleId: 'warmup-dsl',
        title: 'Warmup',
        errors: [],
        compiledQueryJson: { regexp: { process_cmd_line: '(a+)+' } },
      });
    } catch { /* expected */ }
    try {
      sq.evaluateRule({
        valid: true,
        dialect: 'sqlite',
        targetDialect: 'sqlite',
        tableName: 'ocsf_events',
        sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
        whereClause: 'process_cmd_line REGEXP ?',
        params: ['(a+)+'],
        paramCount: 1,
        referencedColumns: ['process_cmd_line'],
        ocsfClassUid: 1007,
        logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
        title: 'Warmup',
        ruleId: 'warmup-sqlite',
        errors: [],
      });
    } catch { /* expected */ }

    const measureMinMs = (fn: () => void): number => {
      for (let w = 0; w < 5; w += 1) {
        fn();
      }
      let best = Number.POSITIVE_INFINITY;
      for (let k = 0; k < 5; k += 1) {
        const t0 = performance.now();
        fn();
        best = Math.min(best, performance.now() - t0);
      }
      return best;
    };

    for (const pat of fourFamilyBypasses) {
      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${pat}'`,
        );
      });
      assert.ok(jsMs < FAST_GUARD_BUDGET_MS, `compileJsRegExp('${pat}') took ${jsMs}ms (>= 5ms)`);

      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const ruleMs = measureMinMs(() => {
          const compiled = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject '${pat}'`);
          assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        });
        assert.ok(ruleMs < FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, '${pat}') took ${ruleMs}ms (>= 5ms)`);
      }

      const dslPattern = pat.startsWith('(?i)') ? pat.slice(4) : pat;
      const dslMs = measureMinMs(() => {
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: 'bypass-dsl-redos',
              title: 'Bypass DSL ReDoS',
              errors: [],
              compiledQueryJson: {
                regexp: {
                  process_cmd_line: {
                    value: dslPattern,
                    case_insensitive: pat.startsWith('(?i)'),
                  },
                },
              },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `InMemoryOpenSearchDslEngine should reject '${pat}'`,
        );
      });
      assert.ok(dslMs < FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (>= 5ms)`);

      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [pat],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'Bypass SQLite ReDoS',
              ruleId: 'bypass-sqlite-redos',
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject '${pat}'`,
        );
      });
      assert.ok(sqMs < FAST_GUARD_BUDGET_MS, `sq.evaluateRule('${pat}') took ${sqMs}ms (>= 5ms)`);
    }

    // Verify linear patterns, negated char classes, and IPv4 {3}/{4} still compile and match identically across 3 engines
    const preservedCases: ReadonlyArray<{
      readonly pattern: string;
      readonly matchCmd: string;
      readonly missCmd: string;
      readonly luceneStrict: boolean;
    }> = [
      {
        pattern: '^(?:[a-z]{1,4}\\.)+[0-9]$',
        matchCmd: 'ab.cd.9',
        missCmd: 'ab.cd.x',
        luceneStrict: true,
      },
      {
        pattern: '^(?:(?:a?b){1,4}){1,4}c$',
        matchCmd: 'abbc',
        missCmd: 'aac',
        // Anchored at `^`; OpenSearch Lucene strips `^`/`$` before calling assertSafeJsRegexPattern (unanchored loop > 100)
        luceneStrict: false,
      },
      {
        pattern: '^(?:(?:a?b){1,3}){1,3}c$',
        matchCmd: 'abbc',
        missCmd: 'aac',
        luceneStrict: true,
      },
      {
        pattern: '^(?:[^0-9]|\\d)+$',
        matchCmd: 'synth123',
        missCmd: '',
        luceneStrict: true,
      },
      {
        pattern: '^(?:[^a-zA-Z]|[a-z])+$',
        matchCmd: 'abc-123',
        missCmd: '',
        luceneStrict: true,
      },
      {
        pattern: '^(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$',
        matchCmd: '192.0.2.10',
        missCmd: '999.0.2.10',
        luceneStrict: true,
      },
      {
        pattern: 'https?://(?:(?:25[0-5]|(?:2[0-4]|1\\d|[1-9])?\\d)(?:\\.|\\b)){4}',
        matchCmd: 'https://192.0.2.10',
        missCmd: 'https://999.0.2.10',
        luceneStrict: false,
      },
    ];

    for (const tc of preservedCases) {
      const { regex } = compileJsRegExp(tc.pattern);
      assert.equal(regex.test(tc.matchCmd), true, `compileJsRegExp('${tc.pattern}') should match '${tc.matchCmd}'`);
      if (tc.missCmd) {
        assert.equal(regex.test(tc.missCmd), false, `compileJsRegExp('${tc.pattern}') should miss '${tc.missCmd}'`);
      }

      const testEvents: OcsfEventRecord[] = [
        makeEvent({ event_uid: 'ev-hit', process_cmd_line: tc.matchCmd }),
        ...(tc.missCmd ? [makeEvent({ event_uid: 'ev-miss', process_cmd_line: tc.missCmd })] : []),
      ];
      const sqCase = new SqliteSigmaEngine();
      const dkCase = await DuckDbSigmaEngine.create({ threads: 1 });
      const dslCase = new InMemoryOpenSearchDslEngine();
      sqCase.loadEvents(testEvents);
      await dkCase.loadEvents(testEvents);
      dslCase.loadEvents(testEvents);
      try {
        const ruleYaml = makeReRuleYaml(tc.pattern);
        const sqCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'sqlite' });
        const dkCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb' });
        assert.equal(sqCompiled.valid, true, sqCompiled.errors.join('; '));
        assert.equal(dkCompiled.valid, true, dkCompiled.errors.join('; '));
        assert.deepEqual(sqCase.evaluateRule(sqCompiled).matchedEventUids, ['ev-hit']);
        assert.deepEqual((await dkCase.evaluateRule(dkCompiled)).matchedEventUids, ['ev-hit']);

        if (tc.luceneStrict) {
          const dslCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'opensearch_dsl' });
          assert.equal(dslCompiled.valid, true, dslCompiled.errors.join('; '));
          assert.deepEqual(dslCase.evaluateRule(dslCompiled).matchedEventUids, ['ev-hit']);
        }
      } finally {
        sqCase.close();
        dkCase.close();
      }
    }
  } finally {
    sq.close();
  }
});

test('rejects cumulative sequential ambiguity, root-level sequences, separator-bridged and group-bridged unbounded chains in < 5 ms across compilers and engines', async () => {
  const sequentialAmbiguityBypasses: readonly string[] = [
    // Group 1: cumulative sequential bounded ambiguity & root-level sequences
    `^(?:${'(?:a|aa){1,2}'.repeat(6)}){1,2}c$`,
    `^(?:${'a?'.repeat(18)}${'a'.repeat(18)}){2}c$`,
    `^${'a?'.repeat(35)}${'a'.repeat(35)}c$`,
    `^${'(?:a|aa){4}'.repeat(6)}c$`,
    `^${'(?:a?b|b){4}'.repeat(6)}c$`,
    `(?i)^${'(?:a|A){4}'.repeat(6)}c$`,
    `^${'(?:a|aa)'.repeat(25)}c$`,
    // Group 1 nested, case-folded, and {0,1} variants
    `(?i)^${'(?:a?B|b){4}'.repeat(6)}c$`,
    `^(?:(?:a|aa){2}){3}(?:(?:a|aa){2}){3}c$`,
    `^${'[a-z]?'.repeat(16)}${'[a-z]'.repeat(16)}c$`,
    `^${'(?:a|aa){0,1}'.repeat(20)}c$`,
    `^${'(?:a|aa)?'.repeat(20)}c$`,
    // Group 2: separator- & fixed-tail-preserving unbounded chains
    '^(?:a+a){2}(?:a+a){2}(?:a+a){2}c$',
    '^a+aa+aa+aa+aa+aa+aa+aa+c$',
    '^.*a.*a.*a.*a.*a.*a.*a.*a.*x$',
    '^.*a.*a.*a.*a.*a.*a.*x$',
    '^.*a.*a.*x$',
    '^.*ab.*ab.*ab.*x$',
    '^a.*a.*a.*a.*a.*a.*a$',
    // Group 2 unanchored, group-bridged, negated-class, and case-folded variants
    '.*a.*a.*x',
    'abc.*a.*a.*x',
    '^.*a.*a.*a.*x$',
    'a.*a.*a.*x',
    '^a+aa+c$',
    '^(?:a+a)(?:a+a)c$',
    '^(?:a+a)(?:aa+a)c$',
    '^(?:a+a){2}$',
    '^(?:a+b?a){2}$',
    '^(?:.*a){2}$',
    '^[^!]*a[^!]*a[^!]*x$',
    '^[a-z]*a[a-z]*a[a-z]*x$',
    '^(?:.*a)(?:.*a)(?:.*a)x$',
    '^(?:a+a)?(?:a+a)(?:a+a)c$',
    '^.*aa+a.*a.*x$',
    '(?i)^.*A.*a.*A.*a.*A.*a.*x$',
    // P0 Defect 1 regressions: wrapped bounded variable groups propagating trailingVariableSplitFactor
    `^${'(?:[a-z]{1,10})'.repeat(10)}9$`,
    `^${'(?:[a-z]{1,10})'.repeat(8)}9$`,
    `^${'(?:a{1,4})'.repeat(15)}c$`,
    `^${'(?:a{1,10}|b)'.repeat(10)}c$`,
    `^${'(?:[a-z]{1,40})'.repeat(5)}9$`,
    `^${'(?:a{1,10}b?)'.repeat(10)}c$`,
    `^${'(?:a{1,10}){1}'.repeat(10)}c$`,
    '^(?:(?:a{1,10})){4}(?:(?:a{1,10})){4}c$',
    `^${'(?:a{1,5}|b{1,5})'.repeat(10)}c$`,
    `^${'(?:a{1,10})?'.repeat(6)}c$`,
    // P0 Defect 2 regressions: unanchored / $-less 3-4 .* chains with >= 2-char separators
    '.*ab.*ab.*q',
    '.*ab.*ab.*ab.*q',
    '^xyz.*ab.*ab.*ab.*q',
    '^.*ab.*ab.*ab.*q',
    '^xyz.*abc.*abc.*abc.*q',
    '.*abc.*abc.*q',
    '.*ab.*cd.*ef.*q',
    // Round 2 P0 wildcard-chain & grouped-anchor regressions
    '^xyz.*abc.*abc.*abc.*qr',
    '^xyz.*(?:a|b)bc.*(?:a|b)bc.*(?:a|b)bc.*qr',
    '^xyz.*abc.*bac.*cab.*q',
    '^xyz.*abc.*def.*ghi.*qr',
    'xyz.*abc.*bac.*cab.*q',
    'xyz.*abc.*def.*ghi.*qr',
    '^xyz.*abcde.*fghij.*klmno.*qr',
    '^xyz.*abc.*abc.*qr(?:$)',
    'xyz.*abc.*abc.*qr(?:$)',
    'xyz.*abc.*abc.*qr(?=$)',
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const adversarialEvent = makeEvent({
    event_uid: 'ev-seq-ambiguity-probe',
    process_cmd_line: `${'a'.repeat(80)}!`,
  });
  sq.loadEvents([adversarialEvent]);
  await dk.loadEvents([adversarialEvent]);
  dsl.loadEvents([adversarialEvent]);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    // Warm up compilation and all 3 engine evaluation paths once before per-pattern < 5 ms checks
    try { compileJsRegExp('(a+)+'); } catch { /* expected */ }
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'sqlite' });
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'duckdb' });
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'opensearch_dsl' });
    compileSigmaRuleWithPlugin(makeReRuleYaml('(a+)+'), splunkSplDialectPlugin);
    compileSigmaRuleWithPlugin(makeReRuleYaml('(a+)+'), kqlDialectPlugin);
    compileSigmaRuleWithPlugin(makeReRuleYaml('(a+)+'), qradarAqlDialectPlugin);
    try {
      dsl.evaluateRule({
        valid: true,
        ruleId: 'warmup-dsl',
        title: 'Warmup DSL',
        errors: [],
        compiledQueryJson: { regexp: { process_cmd_line: '(a+)+' } },
      });
    } catch { /* expected */ }
    try {
      sq.evaluateRule({
        valid: true,
        dialect: 'sqlite',
        targetDialect: 'sqlite',
        tableName: 'ocsf_events',
        sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
        whereClause: 'process_cmd_line REGEXP ?',
        params: ['(a+)+'],
        paramCount: 1,
        referencedColumns: ['process_cmd_line'],
        ocsfClassUid: 1007,
        logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
        title: 'Warmup SQLite',
        ruleId: 'warmup-sqlite',
        errors: [],
      });
    } catch { /* expected */ }

    for (const pat of sequentialAmbiguityBypasses) {
      const normalized = pat.startsWith('(?i)') ? pat.slice(4) : pat;
      const assertMs = measureMinMs(() => {
        assert.throws(
          () => assertSafeJsRegexPattern(pat, normalized),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `assertSafeJsRegexPattern should reject '${pat}'`,
        );
      });
      assert.ok(assertMs < FAST_GUARD_BUDGET_MS, `assertSafeJsRegexPattern('${pat}') took ${assertMs}ms (>= 5ms)`);

      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${pat}'`,
        );
      });
      assert.ok(jsMs < FAST_GUARD_BUDGET_MS, `compileJsRegExp('${pat}') took ${jsMs}ms (>= 5ms)`);

      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErrPattern =
          pat === 'xyz.*abc.*abc.*qr(?=$)' && (dialect === 'duckdb' || dialect === 'opensearch_dsl')
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_(?:RE2|LUCENE))/
            : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const ruleMs = measureMinMs(() => {
          const compiled = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject '${pat}'`);
          assert.match(compiled.errors[0] ?? '', expectedErrPattern);
        });
        assert.ok(ruleMs < FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, '${pat}') took ${ruleMs}ms (>= 5ms)`);
      }

      const dkRejected = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkRejected),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
        `DuckDbSigmaEngine should refuse invalid compiled rule for '${pat}'`,
      );

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const pluginMs = measureMinMs(() => {
          const res = compileSigmaRuleWithPlugin(makeReRuleYaml(pat), plugin);
          assert.equal(res.valid, false, `${plugin.id} should reject '${pat}'`);
          assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        });
        assert.ok(pluginMs < FAST_GUARD_BUDGET_MS, `compileSigmaRuleWithPlugin(${plugin.id}, '${pat}') took ${pluginMs}ms (>= 5ms)`);
      }

      if (
        pat === '.*a.*a.*x' ||
        pat === '.*ab.*ab.*q' ||
        pat === '.*abc.*abc.*q' ||
        pat === '^xyz.*abcde.*fghij.*klmno.*qr' ||
        pat === '^xyz.*abc.*abc.*qr(?:$)' ||
        pat === 'xyz.*abc.*abc.*qr(?:$)'
      ) {
        // In raw Lucene regexp JSON (bypassing translatePcreToLuceneRegexp), leading .* is stripped
        // and PCRE anchors (^/$) are escaped to literal \^/\$, leaving bounded patterns (< 5 ms).
        const dslMs = measureMinMs(() => {
          const res = dsl.evaluateRule({
            valid: true,
            ruleId: 'seq-ambiguity-dsl-redos',
            title: 'Sequential Ambiguity DSL Bounded Probe',
            errors: [],
            compiledQueryJson: {
              regexp: {
                process_cmd_line: {
                  value: normalized,
                  case_insensitive: pat.startsWith('(?i)'),
                },
              },
            },
          });
          assert.equal(res.matchedCount, 0);
        });
        assert.ok(dslMs < FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (>= 5ms)`);
      } else {
        const dslMs = measureMinMs(() => {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: 'seq-ambiguity-dsl-redos',
                title: 'Sequential Ambiguity DSL ReDoS',
                errors: [],
                compiledQueryJson: {
                  regexp: {
                    process_cmd_line: {
                      value: normalized,
                      case_insensitive: pat.startsWith('(?i)'),
                    },
                  },
                },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine should reject '${pat}'`,
          );
        });
        assert.ok(dslMs < FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (>= 5ms)`);
      }

      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [pat],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'Sequential Ambiguity SQLite ReDoS',
              ruleId: 'seq-ambiguity-sqlite-redos',
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject '${pat}'`,
        );
      });
      assert.ok(sqMs < FAST_GUARD_BUDGET_MS, `sq.evaluateRule('${pat}') took ${sqMs}ms (>= 5ms)`);
    }

    // Direct DSL-stripped [\s\S]* forms must also reject in < 5 ms
    for (const dslStripped of [
      'a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*x',
      'a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*x',
      'a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*a[\\s\\S]*x',
    ]) {
      const strippedMs = measureMinMs(() => {
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: 'seq-ambiguity-dsl-stripped-redos',
              title: 'Sequential Ambiguity DSL Stripped ReDoS',
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: dslStripped } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `InMemoryOpenSearchDslEngine should reject DSL-stripped '${dslStripped}'`,
        );
      });
      assert.ok(strippedMs < FAST_GUARD_BUDGET_MS, `DSL-stripped '${dslStripped}' took ${strippedMs}ms (>= 5ms)`);
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('preserves legitimate SigmaHQ special-character counters, IPFS, rundll32, Copy-Item, obfuscation, and benchmark regexes across 6 dialects and 3 engines in < 5 ms', async () => {
  const preservedRegexes: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly modifiers?: string;
    readonly matchText: string;
    readonly nearMissText: string;
    readonly luceneCompatible: boolean;
  }> = [
    {
      label: 'proc_creation_win_powershell_cmdline_special_characters (+)',
      pattern: '\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+',
      matchText: 'powershell.exe ' + '+a'.repeat(14),
      nearMissText: 'powershell.exe ' + '+'.repeat(13) + 'x'.repeat(200),
      luceneCompatible: true,
    },
    {
      label: 'proc_creation_win_powershell_cmdline_special_characters ({)',
      pattern: '\\{.*\\{.*\\{.*\\{.*\\{.*\\{.*\\{.*\\{.*\\{.*\\{',
      matchText: 'powershell.exe ' + '{0}'.repeat(10),
      nearMissText: 'powershell.exe ' + '{'.repeat(9) + 'x'.repeat(200),
      luceneCompatible: true,
    },
    {
      label: 'proc_creation_win_powershell_cmdline_special_characters (^)',
      pattern: '\\^.*\\^.*\\^.*\\^.*\\^',
      matchText: 'powershell.exe c^m^d^.^e^x^e',
      nearMissText: 'powershell.exe ^^^^' + 'x'.repeat(200),
      luceneCompatible: true,
    },
    {
      label: 'proc_creation_win_powershell_cmdline_special_characters (`)',
      pattern: '`.*`.*`.*`.*`',
      matchText: 'powershell.exe i`n`v`o`k`e',
      nearMissText: 'powershell.exe ````' + 'x'.repeat(200),
      luceneCompatible: true,
    },
    {
      label: 'proxy_susp_ipfs_cred_harvest',
      pattern: '(?i)(ipfs\\.io/|ipfs\\.io\\s).+\\..+@.+\\.[a-z]+',
      matchText: 'https://ipfs.io/v1.0/login?user=analyst@corp.example',
      nearMissText: 'https://ipfs.io/' + '1.1@1.1.'.repeat(25) + '1',
      luceneCompatible: true,
    },
    {
      label: 'posh_pm_invoke_obfuscation_via_var',
      pattern: '(?i)&&set.*(\\{\\d\\}){2,}\\"\\s+?-f.*&&.*cmd.*/c',
      matchText: 'cmd.exe /c &&set x={0}{1}" -f a,b && cmd /c whoami',
      nearMissText: 'cmd.exe /c &&set x={0}{1}" -f a,b && echo ok',
      luceneCompatible: true,
    },
    {
      label: 'posh_ps_copy_item_system_directory',
      pattern: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
      matchText: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Windows\\System32',
      nearMissText: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Temp\\out',
      luceneCompatible: true,
    },
    {
      label: 'proc_creation_win_rundll32_ads_stored_dll_execution',
      pattern: '[Rr][Uu][Nn][Dd][Ll][Ll]32(?:\\.[Ee][Xx][Ee])? \\S+?\\w:\\S+?:',
      matchText: 'rundll32.exe "C:\\ads\\file.txt:ADSDLL.dll",DllMain',
      nearMissText: 'rundll32.exe "C:\\ads\\file.txt",DllMain',
      luceneCompatible: true,
    },
    {
      label: 'allowedIpv4_with_word_boundary',
      pattern: 'https?://(?:(?:25[0-5]|(?:2[0-4]|1\\d|[1-9])?\\d)(?:\\.|\\b)){4}',
      matchText: 'https://192.0.2.10/api',
      nearMissText: 'https://999.0.2.10/api',
      luceneCompatible: false,
    },
    {
      label: 'benchmark_synthetic_profile_alt',
      pattern: '^.*--profile=wpc-(?:00|01)-mode.*$',
      matchText: 'synthproc_00.exe --profile=wpc-00-mode --target=host00.corp.example',
      nearMissText: 'synthproc_02.exe --profile=wpc-02-mode --target=host02.corp.example',
      luceneCompatible: true,
    },
  ];

  // Verify OpenSearch DSL [\s\S]* safe-counter expansion passes assertSafeJsRegexPattern directly
  const dslCounterPlus = Array.from({ length: 14 }, () => '\\+').join('[\\s\\S]*');
  assert.doesNotThrow(() => assertSafeJsRegexPattern(dslCounterPlus, dslCounterPlus));

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();

  const allEvents: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'ev-warmup', process_cmd_line: 'warmup' }),
  ];
  for (const tc of preservedRegexes) {
    allEvents.push(
      makeEvent({ event_uid: `hit-${tc.label}`, process_cmd_line: tc.matchText }),
      makeEvent({ event_uid: `miss-${tc.label}`, process_cmd_line: tc.nearMissText }),
    );
  }
  sq.loadEvents(allEvents);
  await dk.loadEvents(allEvents);
  dsl.loadEvents(allEvents);

  try {
    // Warm up compilation and engines before measuring < 5 ms execution
    compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'sqlite' });
    compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'duckdb' });
    compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'opensearch_dsl' });
    compileSigmaRuleWithPlugin(makeReRuleYaml('^warmup$'), splunkSplDialectPlugin);
    compileSigmaRuleWithPlugin(makeReRuleYaml('^warmup$'), kqlDialectPlugin);
    compileSigmaRuleWithPlugin(makeReRuleYaml('^warmup$'), qradarAqlDialectPlugin);
    sq.evaluateRule(compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'sqlite' }));
    await dk.evaluateRule(compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'duckdb' }));
    dsl.evaluateRule(compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'opensearch_dsl' }));

    for (const tc of preservedRegexes) {
      const yaml = makeReRuleYaml(tc.pattern, tc.modifiers ?? 're');

      let compileMs = Number.POSITIVE_INFINITY;
      let sqCompiled = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
      let dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      let splCompiled = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin);
      let kqlCompiled = compileSigmaRuleWithPlugin(yaml, kqlDialectPlugin);
      let aqlCompiled = compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin);
      for (let k = 0; k < 3; k += 1) {
        const tCompile0 = performance.now();
        sqCompiled = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
        splCompiled = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin);
        kqlCompiled = compileSigmaRuleWithPlugin(yaml, kqlDialectPlugin);
        aqlCompiled = compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin);
        compileMs = Math.min(compileMs, performance.now() - tCompile0);
      }

      assert.equal(sqCompiled.valid, true, `${tc.label} sqlite: ${sqCompiled.errors.join('; ')}`);
      assert.equal(dkCompiled.valid, true, `${tc.label} duckdb: ${dkCompiled.errors.join('; ')}`);
      assert.equal(splCompiled.valid, true, `${tc.label} splunk: ${splCompiled.errors.join('; ')}`);
      assert.equal(kqlCompiled.valid, true, `${tc.label} kql: ${kqlCompiled.errors.join('; ')}`);
      assert.equal(aqlCompiled.valid, true, `${tc.label} aql: ${aqlCompiled.errors.join('; ')}`);
      assert.ok(compileMs < FAST_GUARD_BUDGET_MS, `${tc.label} 5-dialect compile took ${compileMs}ms (>= 5ms)`);

      let sqEvalMs = Number.POSITIVE_INFINITY;
      for (let k = 0; k < 3; k += 1) {
        const tSq0 = performance.now();
        const sqRes = sq.evaluateRule(sqCompiled);
        sqEvalMs = Math.min(sqEvalMs, performance.now() - tSq0);
        assert.deepEqual(sqRes.matchedEventUids, [`hit-${tc.label}`], `${tc.label} sqlite match`);
      }
      assert.ok(sqEvalMs < FAST_GUARD_BUDGET_MS, `${tc.label} sqlite eval took ${sqEvalMs}ms (>= 5ms)`);

      let dkEvalMs = Number.POSITIVE_INFINITY;
      for (let k = 0; k < 5; k += 1) {
        const tDk0 = performance.now();
        const dkRes = await dk.evaluateRule(dkCompiled);
        dkEvalMs = Math.min(dkEvalMs, performance.now() - tDk0);
        assert.deepEqual(dkRes.matchedEventUids, [`hit-${tc.label}`], `${tc.label} duckdb match`);
      }
      assert.ok(dkEvalMs < 15, `${tc.label} duckdb eval took ${dkEvalMs}ms (>= 15ms)`);

      if (tc.luceneCompatible) {
        const dslCompiled = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
        assert.equal(dslCompiled.valid, true, `${tc.label} opensearch_dsl: ${dslCompiled.errors.join('; ')}`);
        let dslEvalMs = Number.POSITIVE_INFINITY;
        for (let k = 0; k < 3; k += 1) {
          const tDsl0 = performance.now();
          const dslRes = dsl.evaluateRule(dslCompiled);
          dslEvalMs = Math.min(dslEvalMs, performance.now() - tDsl0);
          assert.deepEqual(dslRes.matchedEventUids, [`hit-${tc.label}`], `${tc.label} dsl match`);
        }
        assert.ok(dslEvalMs < FAST_GUARD_BUDGET_MS, `${tc.label} dsl eval took ${dslEvalMs}ms (>= 5ms)`);
      }
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes all 4 newly exposed P0 ReDoS AST bypass families (unclosed []/[^], multi-char overlap, lookaround inflation, DAG explosion) in <= 5 ms while executing multi-.* chains linearly via LinearRegExp', async () => {
  const rejectedAcrossAllPaths: readonly string[] = [
    // Family 1: unconditional JS character class closing [] / [^]
    '^[^](a+)+$',
    '^[]?(a+)+$',
    '^[]*(a+)+$',
    '^[^]?(a+)+$',
    '^[^](?:a|aa){20}c$',
    // Family 2: multi-char variable-width self-overlap & bounded-DAG explosion
    '^(?:(?:ab){1,2})+c$',
    '^(?:(?:ab){1,4})+c$',
    '^(?:(?:[a-z][0-9]){1,4})+c$',
    '^(?:(?:ab){1,2}){25}c$',
    '^(?:(?:[a-z][0-9]){1,2}){25}c$',
    '^(?:(?:[a-z][0-9]){1,4}){25}c$',
    `^${'(?:ab)?'.repeat(30)}${'(?:ab)'.repeat(30)}c$`,
    `^${'(?:ab){1,2}'.repeat(25)}c$`,
    `^${'(?:[a-z][0-9]){1,2}'.repeat(25)}c$`,
    '^(?:(?:ab|cd){1,2})+c$',
    '^(?:(?:(?:a|b)c){1,2})+z$',
    '^(?:abc|a|bc){18}z$',
    // Family 4: strict zero-width lookaround handling (quantified, nested, or chained with unbounded/ambiguous)
    '(?!z){3}.*a.*a.*xy',
    '(?!z){3}.*aaaaa.*bbbbb.*ccccc.*xy',
    'xyz.*a(?!z){4}.*b(?!z){4}.*c(?!z){4}.*xy',
    '(?!z).*a.*a.*xy',
    '(?=(?:(?:ab){1,4})+c)',
    '(?:(?!z)){3}.*a.*a.*xy',
    '(?:(?=a)a)+',
    '(?:(?!z)a){20}',
    'xyz.*abc.*abc.*qr(?=$)',
    '(?=a)a|xyz.*ab.*ab.*xy',
    '(foo).*abcde.*fghij.*klmno.*\\1',
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeInput = 'xyz' + 'a'.repeat(40) + '!';
  const probeEvent = makeEvent({
    event_uid: 'ev-four-p0-families',
    process_cmd_line: probeInput,
  });
  sq.loadEvents([probeEvent]);
  await dk.loadEvents([probeEvent]);
  dsl.loadEvents([probeEvent]);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    try { compileJsRegExp('(a+)+'); } catch { /* expected warmup */ }
    compileSigmaRule(makeReRuleYaml('(a+)+'), { targetDialect: 'sqlite' });

    for (const pat of rejectedAcrossAllPaths) {
      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${pat}'`,
        );
      });
      assert.ok(jsMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp('${pat}') took ${jsMs}ms (> 5ms)`);

      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErr =
          dialect === 'duckdb' || dialect === 'opensearch_dsl'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_(?:RE2|LUCENE))/
            : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const ruleMs = measureMinMs(() => {
          const res = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: dialect });
          assert.equal(res.valid, false, `${dialect} should reject '${pat}'`);
          assert.match(res.errors[0] ?? '', expectedErr);
        });
        assert.ok(ruleMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, '${pat}') took ${ruleMs}ms (> 5ms)`);
      }

      const dkBad = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkBad),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const expectedPluginErr =
          plugin.id === 'sentinel_kql'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/
            : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const res = compileSigmaRuleWithPlugin(makeReRuleYaml(pat), plugin);
        assert.equal(res.valid, false, `${plugin.id} should reject '${pat}'`);
        assert.match(res.errors[0] ?? '', expectedPluginErr);
      }

      if (pat === '(foo).*abcde.*fghij.*klmno.*\\1') {
        const dslMs = measureMinMs(() => {
          const res = dsl.evaluateRule({
            valid: true,
            ruleId: 'raw-dsl-p0',
            title: 'Raw DSL P0 Non-Capturing Probe',
            errors: [],
            compiledQueryJson: { regexp: { process_cmd_line: pat } },
          });
          assert.equal(res.matchedCount, 0);
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (> 5ms)`);
      } else {
        const dslMs = measureMinMs(() => {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: 'raw-dsl-p0',
                title: 'Raw DSL P0',
                errors: [],
                compiledQueryJson: { regexp: { process_cmd_line: pat } },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine should reject '${pat}'`,
          );
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (> 5ms)`);
      }

      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [pat],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'SQLite P0',
              ruleId: 'sq-p0',
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject '${pat}'`,
        );
      });
      assert.ok(sqMs <= FAST_GUARD_BUDGET_MS, `sq.evaluateRule('${pat}') took ${sqMs}ms (> 5ms)`);
    }

    // Preserved simple lookarounds work cleanly on non-strict SQLite
    const simpleLookarounds: ReadonlyArray<readonly [string, string, string]> = [
      ['(?=cmd)cmd\\.exe', 'cmd.exe /c whoami', 'pwsh.exe'],
      ['(?=foo)foobar', 'foobar', 'bazbar'],
      ['(?!foo)bar', 'xbar', 'foo'],
      ['(?<=foo)bar', 'foobar', 'bazbar'],
      ['(?<!foo)bar', 'bazbar', 'foobar'],
      ['(?<=sudo\\s)whoami', 'sudo whoami', 'whoami'],
      ['(?<!safe_)exec', 'run_exec', 'safe_exec'],
    ];
    for (const [pat, hit, miss] of simpleLookarounds) {
      const { regex } = compileJsRegExp(pat);
      assert.equal(regex.constructor, RegExp);
      assert.equal(regex.test(hit), true, `${pat} should match ${hit}`);
      assert.equal(regex.test(miss), false, `${pat} should miss ${miss}`);

      const sqComp = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'sqlite' });
      assert.equal(sqComp.valid, true, `${pat} should compile on non-strict sqlite`);
      assert.ok((sqComp.regexCompatibilityWarnings?.length ?? 0) > 0);
      assert.equal(
        compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'sqlite', strictRegexCompatibility: true }).valid,
        false,
      );
      assert.equal(compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' }).valid, false);
    }

    // IDA === 0 linear patterns must stay native RegExp (zero overhead)
    const nativeIdaZeroPatterns = [
      '^cmd\\.exe\\s+/c',
      '^(?:[a-z]{1,4}\\.)+[0-9]$',
      '^(?:a?b)+[0-9]$',
      '([0-9a-fA-F]{2}\\s?){2,20}',
      '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
      'https?://(?:(?:25[0-5]|(?:2[0-4]|1\\d|[1-9])?\\d)(?:\\.|\\b)){4}',
    ];
    for (const pat of nativeIdaZeroPatterns) {
      const { regex } = compileJsRegExp(pat);
      assert.equal(regex.constructor, RegExp, `Expected IDA === 0 native RegExp for '${pat}'`);
      assert.equal(regex instanceof LinearRegExp, false);
    }

    // Layer B: polynomial multi-.* rules execute in < 5 ms on 10 KB inputs via LinearRegExp
    const linear10KbCases: ReadonlyArray<{
      readonly label: string;
      readonly pattern: string;
      readonly miss10Kb: string;
      readonly hitText: string;
    }> = [
      {
        label: 'RT-13',
        pattern: 'xyz.*abcde.*fghij.*klmno.*qr',
        miss10Kb: 'xyz' + 'a'.repeat(10_000),
        hitText: 'xyz_abcde_fghij_klmno_qr',
      },
      {
        label: 'RT-14',
        pattern: 'xyz.*abcde.*fghij.*abcde.*qr',
        miss10Kb: 'xyz' + 'a'.repeat(10_000),
        hitText: 'xyz_abcde_fghij_abcde_qr',
      },
      {
        label: 'RT-15',
        pattern: 'xyz.*ab.*ab.*xy',
        miss10Kb: 'xyz' + 'a'.repeat(10_000),
        hitText: 'xyz_ab_ab_xy',
      },
      {
        label: 'RT-35/45',
        pattern: Array.from({ length: 15 }, () => 'a').join('.*'),
        miss10Kb: 'a'.repeat(14) + 'x'.repeat(10_000),
        hitText: 'a'.repeat(15),
      },
      {
        label: 'SigmaHQ echo-clip',
        pattern: '(?i)echo.*clip.*&&.*(?:Clipboard|i`?n`?v`?o`?k`?e`?)',
        miss10Kb: 'echo ' + 'x'.repeat(10_000) + ' clip && ',
        hitText: 'ECHO foo CLIP && Clipboard',
      },
      {
        label: 'SigmaHQ powershell +',
        pattern: '\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+.*\\+',
        miss10Kb: '+'.repeat(13) + 'x'.repeat(10_000),
        hitText: '+a'.repeat(14),
      },
      {
        label: 'SigmaHQ invoke-obf-var',
        pattern: '(?i)&&set.*(\\{\\d\\}){2,}\\"\\s+?-f.*&&.*cmd.*/c',
        miss10Kb: '&&set {0}{1}" -f ' + 'x'.repeat(10_000),
        hitText: '&&set x={0}{1}" -f a,b && cmd /c whoami',
      },
    ];

    for (const compatPat of ['^[]?!*+]+$', '^[^]?!*+]+$']) {
      const rep = inspectRegexCompatibility(compatPat);
      assert.equal(rep.re2Compatible, true);
      assert.equal(rep.luceneCompatible, true);
    }

    for (const tc of linear10KbCases) {
      const { regex } = compileJsRegExp(tc.pattern);
      assert.equal(regex instanceof RegExp, true);
      assert.equal(regex instanceof LinearRegExp, true, `Expected LinearRegExp for ${tc.label}`);
      assert.equal(regex.test(tc.hitText), true);
      assert.notEqual(regex.exec(tc.hitText), null);

      // Pre-warm and measure 10 KB non-match execution across LinearRegExp, SQLite & OpenSearch DSL
      for (let w = 0; w < 5; w += 1) {
        assert.equal(regex.test(tc.miss10Kb), false);
        assert.equal(regex.exec(tc.miss10Kb), null);
      }
      let jsExecMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tJs0 = performance.now();
        assert.equal(regex.test(tc.miss10Kb), false);
        assert.equal(regex.exec(tc.miss10Kb), null);
        jsExecMs = Math.min(jsExecMs, performance.now() - tJs0);
      }
      assert.ok(jsExecMs < FAST_GUARD_BUDGET_MS, `${tc.label} LinearRegExp 10KB took ${jsExecMs}ms (>= 5ms)`);

      const sqEvMiss = makeEvent({ event_uid: `${tc.label}-miss`, process_cmd_line: tc.miss10Kb });
      const sqEvHit = makeEvent({ event_uid: `${tc.label}-hit`, process_cmd_line: tc.hitText });
      const sqRule = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: 'sqlite' });
      const dslRule = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: 'opensearch_dsl' });
      assert.equal(sqRule.valid, true, sqRule.errors.join('; '));
      assert.equal(dslRule.valid, true, dslRule.errors.join('; '));

      const sqSingle = new SqliteSigmaEngine();
      const dslSingle = new InMemoryOpenSearchDslEngine();
      try {
        sqSingle.loadEvents([sqEvMiss, sqEvHit]);
        dslSingle.loadEvents([sqEvMiss, sqEvHit]);
        for (let w = 0; w < 5; w += 1) {
          assert.deepEqual(sqSingle.evaluateRule(sqRule).matchedEventUids, [`${tc.label}-hit`]);
          assert.deepEqual(dslSingle.evaluateRule(dslRule).matchedEventUids, [`${tc.label}-hit`]);
        }

        let sqMs = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 3; run += 1) {
          const tSq0 = performance.now();
          assert.deepEqual(sqSingle.evaluateRule(sqRule).matchedEventUids, [`${tc.label}-hit`]);
          sqMs = Math.min(sqMs, performance.now() - tSq0);
        }
        assert.ok(sqMs < FAST_GUARD_BUDGET_MS, `${tc.label} SQLite 10KB took ${sqMs}ms (>= 5ms)`);

        let dslMs = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 3; run += 1) {
          const tDsl0 = performance.now();
          assert.deepEqual(dslSingle.evaluateRule(dslRule).matchedEventUids, [`${tc.label}-hit`]);
          dslMs = Math.min(dslMs, performance.now() - tDsl0);
        }
        assert.ok(dslMs < FAST_GUARD_BUDGET_MS, `${tc.label} DSL 10KB took ${dslMs}ms (>= 5ms)`);
      } finally {
        sqSingle.close();
      }
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes all 7 bounded-counter ReDoS bypasses in < 5 ms while preserving bounded SigmaHQ spans up to 256', async () => {
  const boundedReproducers: readonly string[] = [
    '[a-z]{1,1000}[a-z]{1,1000}0',
    '[a-z]{1,30}[a-z]{1,30}[a-z]{1,30}0',
    '.{1,1000}[a-z]{1,1000}0',
    '[a-z]{1,10000}0',
    '(?:a|b){1,1000}0',
    '[a-z]{1,1000}0',
    '(?=[a-z]{1,1000}0)[a-z]{1,1000}0',
  ];

  const extraBoundedRejects: readonly string[] = [
    'a{1001}',
    '(?:a|b){1001}',
    '(?=[a-z]{1001}0)a',
    '^.{0,257}$',
    '^.{1,258}$',
    '[a-z]{1,17}[a-z]{1,17}0',
    '[a-z]{1,200}0?[a-z]{1,200}0',
    '^[a-z]{1,200}[a-z]{1,200}0$',
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const adversarialEvent = makeEvent({
    event_uid: 'ev-bounded-probe',
    process_cmd_line: 'a'.repeat(10_000),
  });
  sq.loadEvents([adversarialEvent]);
  await dk.loadEvents([adversarialEvent]);
  dsl.loadEvents([adversarialEvent]);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    try { compileJsRegExp('[a-z]{1,1000}0'); } catch { /* warm-up */ }
    compileSigmaRule(makeReRuleYaml('[a-z]{1,1000}0'), { targetDialect: 'sqlite' });
    compileSigmaRule(makeReRuleYaml('[a-z]{1,1000}0'), { targetDialect: 'duckdb' });
    compileSigmaRule(makeReRuleYaml('[a-z]{1,1000}0'), { targetDialect: 'opensearch_dsl' });

    for (const pat of [...boundedReproducers, ...extraBoundedRejects]) {
      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${pat}'`,
        );
      });
      assert.ok(jsMs < FAST_GUARD_BUDGET_MS, `compileJsRegExp('${pat}') took ${jsMs}ms (>= 5ms)`);

      const isLookaround = pat.includes('(?=');
      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErr =
          isLookaround && dialect === 'duckdb'
            ? /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/
            : isLookaround && dialect === 'opensearch_dsl'
              ? /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/
              : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const ruleMs = measureMinMs(() => {
          const compiled = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject '${pat}'`);
          assert.match(compiled.errors[0] ?? '', expectedErr);
        });
        assert.ok(ruleMs < FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, '${pat}') took ${ruleMs}ms (>= 5ms)`);
      }

      const dkRejected = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkRejected),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      assert.throws(
        () =>
          dsl.evaluateRule({
            valid: true,
            ruleId: 'direct-dsl-bounded',
            title: 'Direct DSL Bounded',
            errors: [],
            compiledQueryJson: { regexp: { process_cmd_line: pat } },
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );

      assert.throws(
        () =>
          sq.evaluateRule({
            valid: true,
            dialect: 'sqlite',
            targetDialect: 'sqlite',
            tableName: 'ocsf_events',
            sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
            whereClause: 'process_cmd_line REGEXP ?',
            params: [pat],
            paramCount: 1,
            referencedColumns: ['process_cmd_line'],
            ocsfClassUid: 1007,
            logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
            title: 'Direct SQLite Bounded',
            ruleId: 'direct-sqlite-bounded',
            errors: [],
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    }

    // Preserved SigmaHQ-style bounded variable spans <= 256 & anchored pairs evaluate identically across 3 engines
    const preservedBounded: ReadonlyArray<{
      readonly pattern: string;
      readonly matchCmd: string;
      readonly missCmd: string;
    }> = [
      {
        pattern: '^[a-z]{1,256}$',
        matchCmd: 'synthallowed',
        missCmd: 'SYNTH_MISS_123',
      },
      {
        pattern: '^prefix-[a-z]{0,256}-end$',
        matchCmd: 'prefix--end',
        missCmd: 'prefix-123-end',
      },
      {
        pattern: '^cmd .{2,32} --dst .{0,4}$',
        matchCmd: 'cmd alpha --dst beta',
        missCmd: 'cmd x --dst',
      },
      {
        pattern: '^[a-z]{1,9}[a-z]{1,9}0$',
        matchCmd: 'aa0',
        missCmd: 'a'.repeat(500),
      },
      {
        pattern: '^(?:a|b){0,256}$',
        matchCmd: 'abba',
        missCmd: 'abc',
      },
    ];

    // Anchored pairs exceeding unanchored F-3 budget (100*stride) still work in compileJsRegExp, SQLite, and DuckDB
    // (OpenSearch DSL strips leading `^` / trailing `$` when translating PCRE anchors to Lucene regexp)
    const anchoredSqliteDuckdbCases: ReadonlyArray<{
      readonly pattern: string;
      readonly matchCmd: string;
      readonly missCmd: string;
    }> = [
      {
        pattern: '^[a-z]{1,100}[a-z]{1,100}0$',
        matchCmd: 'aa0',
        missCmd: 'a'.repeat(500),
      },
      {
        pattern: '^cmd .{2,128} --dst .{0,64}$',
        matchCmd: 'cmd alpha --dst beta',
        missCmd: 'cmd x --dst',
      },
      {
        pattern: '^[a-z]{1,16}[a-z]{1,16}0$',
        matchCmd: 'aa0',
        missCmd: 'a'.repeat(500),
      },
    ];
    for (const ac of anchoredSqliteDuckdbCases) {
      assert.equal(compileJsRegExp(ac.pattern).regex.test(ac.matchCmd), true);
      assert.equal(compileJsRegExp(ac.pattern).regex.test(ac.missCmd), false);
      const sqAnchored = new SqliteSigmaEngine();
      const dkAnchored = await DuckDbSigmaEngine.create({ threads: 1 });
      const anchoredEvents: OcsfEventRecord[] = [
        makeEvent({ event_uid: 'anch-hit', process_cmd_line: ac.matchCmd }),
        makeEvent({ event_uid: 'anch-miss', process_cmd_line: ac.missCmd }),
      ];
      sqAnchored.loadEvents(anchoredEvents);
      await dkAnchored.loadEvents(anchoredEvents);
      try {
        const y = makeReRuleYaml(ac.pattern);
        const sqComp = compileSigmaRule(y, { targetDialect: 'sqlite' });
        const dkComp = compileSigmaRule(y, { targetDialect: 'duckdb' });
        assert.equal(sqComp.valid, true, `${ac.pattern} sqlite: ${sqComp.errors.join('; ')}`);
        assert.equal(dkComp.valid, true, `${ac.pattern} duckdb: ${dkComp.errors.join('; ')}`);
        assert.deepEqual(sqAnchored.evaluateRule(sqComp).matchedEventUids, ['anch-hit']);
        assert.deepEqual((await dkAnchored.evaluateRule(dkComp)).matchedEventUids, ['anch-hit']);
      } finally {
        sqAnchored.close();
        dkAnchored.close();
      }
    }

    for (const tc of preservedBounded) {
      const { regex } = compileJsRegExp(tc.pattern);
      assert.equal(regex.test(tc.matchCmd), true);
      assert.equal(regex.test(tc.missCmd), false);

      const sqCase = new SqliteSigmaEngine();
      const dkCase = await DuckDbSigmaEngine.create({ threads: 1 });
      const dslCase = new InMemoryOpenSearchDslEngine();
      const evs: OcsfEventRecord[] = [
        makeEvent({ event_uid: 'b-hit', process_cmd_line: tc.matchCmd }),
        makeEvent({ event_uid: 'b-miss', process_cmd_line: tc.missCmd }),
      ];
      sqCase.loadEvents(evs);
      await dkCase.loadEvents(evs);
      dslCase.loadEvents(evs);
      try {
        const yaml = makeReRuleYaml(tc.pattern);
        const sqC = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        const dkC = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
        const dslC = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
        assert.equal(sqC.valid, true, sqC.errors.join('; '));
        assert.equal(dkC.valid, true, dkC.errors.join('; '));
        assert.equal(dslC.valid, true, dslC.errors.join('; '));
        assert.deepEqual(sqCase.evaluateRule(sqC).matchedEventUids, ['b-hit']);
        assert.deepEqual((await dkCase.evaluateRule(dkC)).matchedEventUids, ['b-hit']);
        assert.deepEqual(dslCase.evaluateRule(dslC).matchedEventUids, ['b-hit']);
      } finally {
        sqCase.close();
        dkCase.close();
      }
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('normalizeExtendedRegexPattern strips (?x)/(?-x) cleanly and evaluates (?x) rules identically on DuckDB and SQLite', async () => {
  // Non-x patterns returned verbatim
  assert.equal(normalizeExtendedRegexPattern('(?i)SECRET # literal'), '(?i)SECRET # literal');
  assert.equal(normalizeExtendedRegexPattern('^alpha beta$'), '^alpha beta$');

  // Extended flag stripping and comment/whitespace removal
  assert.equal(normalizeExtendedRegexPattern('(?x)SECRET # comment'), 'SECRET');
  assert.equal(normalizeExtendedRegexPattern('(?ix) SECRET # comment'), '(?i)SECRET');
  assert.equal(normalizeExtendedRegexPattern('(?x-x) SECRET # literal'), ' SECRET # literal');
  assert.equal(normalizeExtendedRegexPattern('(?ix-x) SECRET # literal'), '(?i) SECRET # literal');
  assert.equal(normalizeExtendedRegexPattern('(?-x)SECRET'), 'SECRET');
  assert.equal(normalizeExtendedRegexPattern('(?x)foo\\ bar\\#baz # comment'), 'foo\\ bar\\#baz');
  assert.equal(normalizeExtendedRegexPattern('(?x)[]a #] # comment'), '[]a #]');
  assert.equal(normalizeExtendedRegexPattern('(?x)[^]a #] # comment'), '[^]a #]');

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'x-upper', process_cmd_line: 'SECRET' }),
    makeEvent({ event_uid: 'x-lower', process_cmd_line: 'secret' }),
    makeEvent({ event_uid: 'x-space-hash', process_cmd_line: 'foo bar#baz' }),
    makeEvent({ event_uid: 'x-kv', process_cmd_line: 'alpha: 42' }),
    makeEvent({ event_uid: 'x-miss', process_cmd_line: 'unrelated' }),
  ];
  sq.loadEvents(events);
  await dk.loadEvents(events);

  try {
    const cases: ReadonlyArray<{
      readonly pattern: string;
      readonly modifiers?: string;
      readonly expected: string[];
    }> = [
      { pattern: '(?x)SECRET # comment', expected: ['x-upper'] },
      { pattern: '(?ix) SECRET # comment', expected: ['x-lower', 'x-upper'] },
      { pattern: '(?x) SECRET # comment', modifiers: 're|i', expected: ['x-lower', 'x-upper'] },
      { pattern: '(?x)foo\\ bar\\#baz # escaped', expected: ['x-space-hash'] },
      { pattern: '(?x) ^ [a-z]+ : \\s+ [0-9]+ $ # kv', expected: ['x-kv'] },
      { pattern: '(?x-x)alpha: 42', expected: ['x-kv'] },
    ];

    for (const tc of cases) {
      const yaml = makeReRuleYaml(tc.pattern, tc.modifiers ?? 're');
      const sqC = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
      const dkC = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      assert.equal(sqC.valid, true, sqC.errors.join('; '));
      assert.equal(dkC.valid, true, dkC.errors.join('; '));

      const sqHits = [...sq.evaluateRule(sqC).matchedEventUids].sort();
      const dkHits = [...(await dk.evaluateRule(dkC)).matchedEventUids].sort();
      assert.deepEqual(sqHits, tc.expected, `SQLite mismatch for ${tc.pattern}`);
      assert.deepEqual(dkHits, tc.expected, `DuckDB mismatch for ${tc.pattern}`);
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes Open P0 F-2 parallel bounded-variable alternation and stacked-lookaround amplification in < 5 ms across all 6 dialects and 3 engines while preserving fixed-width lookarounds and SigmaHQ bounds', async () => {
  const makeBranches = (count: number, body: string): string =>
    Array.from({ length: count }, () => body).join('|');
  const distinctAlt20 = `(?:${Array.from(
    { length: 20 },
    (_, idx) => `[a-${String.fromCharCode(102 + idx)}]{1,256}`,
  ).join('|')})0`;
  const disjoint26Body = Array.from(
    { length: 26 },
    (_, idx) => `${String.fromCharCode(97 + idx)}{1,256}`,
  ).join('|');

  const f2RejectedPatterns: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly hasLookaround: boolean;
  }> = [
    { label: 'alt2', pattern: '(?:[a-z]{1,256}|[a-z]{1,256})0', hasLookaround: false },
    { label: 'multiline_anchored_alt2', pattern: '(?m)^(?:[a-z]{1,256}|[a-z]{1,256})0$', hasLookaround: false },
    { label: 'prefixed_anchored_alt2', pattern: '^a(?:[a-z]{1,256}|[a-z]{1,256})0$', hasLookaround: false },
    { label: 'anchored_alt4_over1000', pattern: `^(?:${makeBranches(4, '[a-z]{1,256}')})0$`, hasLookaround: false },
    { label: 'anchored_quantified_alt2', pattern: '^(?:[a-z]{1,200}|[a-z]{1,200}){2}0$', hasLookaround: false },
    { label: 'alt3', pattern: `(?:${makeBranches(3, '[a-z]{1,256}')})0`, hasLookaround: false },
    { label: 'alt10', pattern: `(?:${makeBranches(10, '[a-z]{1,256}')})0`, hasLookaround: false },
    { label: 'distinctAlt20', pattern: distinctAlt20, hasLookaround: false },
    { label: 'alt50', pattern: `(?:${makeBranches(50, '[a-z]{1,256}')})0`, hasLookaround: false },
    { label: 'disjoint26', pattern: `(?:${disjoint26Body})0`, hasLookaround: false },
    { label: 'anchored_disjoint26', pattern: `^(?:${disjoint26Body})0$`, hasLookaround: false },
    { label: 'alt3_120', pattern: `(?:${makeBranches(3, '[a-z]{1,120}')})0`, hasLookaround: false },
    {
      label: 'nested_parallel_alt',
      pattern: '(?:(?:[a-z]{1,150}|[0-9]{1,150})|(?:[a-z]{1,150}|[0-9]{1,150}))0',
      hasLookaround: false,
    },
    { label: 'alt3_fixed330', pattern: `(?:${makeBranches(3, '[a-z]{330}')})0`, hasLookaround: false },
    { label: 'negLook2', pattern: `${'(?![a-z]{1,256}0)'.repeat(2)}[a-z]{1,256}0`, hasLookaround: true },
    { label: 'negLook15', pattern: `${'(?![a-z]{1,256}0)'.repeat(15)}[a-z]{1,256}0`, hasLookaround: true },
    { label: 'negLook80', pattern: `${'(?![a-z]{1,256}0)'.repeat(80)}[a-z]{1,256}0`, hasLookaround: true },
    { label: 'posLook_outer256', pattern: '(?=[a-z]{1,256}0)[a-z]{1,256}0', hasLookaround: true },
    { label: 'anchored_posLook_outer256', pattern: '^(?=[a-z]{1,256}0)[a-z]{1,256}0$', hasLookaround: true },
    { label: 'negLook_fixed200x4', pattern: `${'(?![a-z]{200}0)'.repeat(4)}[a-z]{200}0`, hasLookaround: true },
    {
      label: 'disjoint_literal_lookaround_alt',
      pattern: '(?:(?=[a-z]{1,200}0)a|(?=[a-z]{1,200}0)b)',
      hasLookaround: true,
    },
    { label: 'postvar_lookahead_120', pattern: '[a-z]{1,120}(?=[a-z]{1,120}0)0', hasLookaround: true },
    { label: 'postvar_wrapped_lookahead_120', pattern: '[a-z]{1,120}(?:(?=[a-z]{1,120}0)0)', hasLookaround: true },
    { label: 'postvar_lookahead_literal_a_120', pattern: '[a-z]{1,120}(?=a{1,120}0)0', hasLookaround: true },
    { label: 'postvar_lookbehind_120', pattern: '[a-z]{1,120}(?<=[a-z]{1,120})1', hasLookaround: true },
    { label: 'postvar_lookahead_20_200', pattern: '[a-z]{1,20}(?=[a-z]{1,200}0)0', hasLookaround: true },
    { label: 'postvar_lookahead_40_40', pattern: '[a-z]{1,40}(?=[a-z]{1,40}0)0', hasLookaround: true },
    { label: 'postvar_lookahead_16_16', pattern: '[a-z]{1,16}(?=[a-z]{1,16}0)0', hasLookaround: true },
    { label: 'postvar_lookahead_fixed_200_5', pattern: '[a-z]{1,200}(?=a{5})1', hasLookaround: true },
    { label: 'postvar_lookahead_literal10', pattern: '[a-z]{1,256}(?=aaaaaaaaaa)1', hasLookaround: true },
    { label: 'postvar_lookbehind_fixed_50', pattern: '[a-z]{1,120}(?<=a{50})1', hasLookaround: true },
    { label: 'postvar_sep_literal_lookahead', pattern: '[a-z]{1,120}a(?=[a-z]{1,120}0)0', hasLookaround: true },
    { label: 'postvar_altgroup_lookahead', pattern: '(?:[a-z]{1,120}|b)(?=[a-z]{1,120}0)0', hasLookaround: true },
    { label: 'postvar_altgroup_wrapped_lookahead', pattern: '(?:[a-z]{1,120}|b)(?:(?=[a-z]{1,120}0)0)', hasLookaround: true },
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeEvent = makeEvent({
    event_uid: 'ev-f2-probe',
    process_cmd_line: 'a'.repeat(1024),
  });
  sq.loadEvents([probeEvent]);
  await dk.loadEvents([probeEvent]);
  dsl.loadEvents([probeEvent]);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    try { compileJsRegExp('(a+)+'); } catch { /* warm-up */ }
    compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'sqlite' });
    compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'duckdb' });
    compileSigmaRule(makeReRuleYaml('^warmup$'), { targetDialect: 'opensearch_dsl' });
    compileSigmaRuleWithPlugin(makeReRuleYaml('^warmup$'), splunkSplDialectPlugin);
    compileSigmaRuleWithPlugin(makeReRuleYaml('^warmup$'), kqlDialectPlugin);
    compileSigmaRuleWithPlugin(makeReRuleYaml('^warmup$'), qradarAqlDialectPlugin);

    for (const tc of f2RejectedPatterns) {
      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject ${tc.label}`,
        );
      });
      assert.ok(jsMs < FAST_GUARD_BUDGET_MS, `compileJsRegExp(${tc.label}) took ${jsMs}ms (>= 5ms)`);

      const yaml = makeReRuleYaml(tc.pattern);
      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErr =
          tc.hasLookaround && dialect === 'duckdb'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/
            : tc.hasLookaround && dialect === 'opensearch_dsl'
              ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_LUCENE)/
              : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const ruleMs = measureMinMs(() => {
          const compiled = compileSigmaRule(yaml, { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', expectedErr);
        });
        assert.ok(ruleMs < FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, ${tc.label}) took ${ruleMs}ms (>= 5ms)`);
      }

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const expectedPluginErr =
          tc.hasLookaround && plugin.id === 'sentinel_kql'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/
            : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const pluginMs = measureMinMs(() => {
          const compiled = compileSigmaRuleWithPlugin(yaml, plugin);
          assert.equal(compiled.valid, false, `${plugin.id} should reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', expectedPluginErr);
        });
        assert.ok(pluginMs < FAST_GUARD_BUDGET_MS, `compileSigmaRuleWithPlugin(${plugin.id}, ${tc.label}) took ${pluginMs}ms (>= 5ms)`);
      }

      const dkRejected = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkRejected),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      const dslMs = measureMinMs(() => {
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: `direct-dsl-${tc.label}`,
              title: 'Direct DSL F-2',
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `InMemoryOpenSearchDslEngine should reject ${tc.label}`,
        );
      });
      assert.ok(dslMs < FAST_GUARD_BUDGET_MS, `dsl.evaluateRule(${tc.label}) took ${dslMs}ms (>= 5ms)`);

      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [tc.pattern],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'Direct SQLite F-2',
              ruleId: `direct-sq-${tc.label}`,
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject ${tc.label}`,
        );
      });
      assert.ok(sqMs < FAST_GUARD_BUDGET_MS, `sq.evaluateRule(${tc.label}) took ${sqMs}ms (>= 5ms)`);
    }

    // Unwrapped top-level lookaround alternation rejects via modifiers.ts across compileJsRegExp, 6 dialects, SQLite & DuckDB
    {
      const topLookAlt = '(?=[a-z]{1,200}0)a|(?=[a-z]{1,200}0)b';
      assert.throws(
        () => compileJsRegExp(topLookAlt),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      const topYaml = makeReRuleYaml(topLookAlt);
      assert.match(compileSigmaRule(topYaml, { targetDialect: 'sqlite' }).errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      assert.match(compileSigmaRule(topYaml, { targetDialect: 'duckdb' }).errors[0] ?? '', /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/);
      assert.match(compileSigmaRule(topYaml, { targetDialect: 'opensearch_dsl' }).errors[0] ?? '', /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_LUCENE)/);
      assert.match(compileSigmaRuleWithPlugin(topYaml, splunkSplDialectPlugin).errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      assert.match(compileSigmaRuleWithPlugin(topYaml, kqlDialectPlugin).errors[0] ?? '', /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/);
      assert.match(compileSigmaRuleWithPlugin(topYaml, qradarAqlDialectPlugin).errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      assert.throws(
        () =>
          sq.evaluateRule({
            valid: true,
            dialect: 'sqlite',
            targetDialect: 'sqlite',
            tableName: 'ocsf_events',
            sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
            whereClause: 'process_cmd_line REGEXP ?',
            params: [topLookAlt],
            paramCount: 1,
            referencedColumns: ['process_cmd_line'],
            ocsfClassUid: 1007,
            logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
            title: 'Direct SQLite Top Lookaround Alt',
            ruleId: 'direct-sq-top-look-alt',
            errors: [],
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    }

    // Preserved fixed-width lookarounds must continue working on JS + non-strict SQLite
    const fixedWidthLookarounds: ReadonlyArray<{
      readonly pattern: string;
      readonly hit: string;
      readonly miss: string;
    }> = [
      { pattern: '(?=cmd)cmd\\.exe', hit: 'cmd.exe /c whoami', miss: 'pwsh.exe' },
      { pattern: '(?=foo)foobar', hit: 'foobar', miss: 'bazbar' },
      { pattern: '(?!foo)bar', hit: 'xbar', miss: 'foo' },
      { pattern: '(?<=foo)bar', hit: 'foobar', miss: 'bazbar' },
      { pattern: '(?<!foo)bar', hit: 'bazbar', miss: 'foobar' },
      { pattern: '(?<=sudo\\s)whoami', hit: 'sudo whoami', miss: 'whoami' },
      { pattern: '(?<!safe_)exec', hit: 'run_exec', miss: 'safe_exec' },
    ];
    for (const tc of fixedWidthLookarounds) {
      const { regex } = compileJsRegExp(tc.pattern);
      assert.equal(regex.constructor, RegExp);
      assert.equal(regex.test(tc.hit), true, `${tc.pattern} should match ${tc.hit}`);
      assert.equal(regex.test(tc.miss), false, `${tc.pattern} should miss ${tc.miss}`);

      const sqRule = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: 'sqlite' });
      assert.equal(sqRule.valid, true, `${tc.pattern} should compile on non-strict sqlite`);
      const sqLocal = new SqliteSigmaEngine();
      try {
        sqLocal.loadEvents([
          makeEvent({ event_uid: 'hit', process_cmd_line: tc.hit }),
          makeEvent({ event_uid: 'miss', process_cmd_line: tc.miss }),
        ]);
        assert.deepEqual(sqLocal.evaluateRule(sqRule).matchedEventUids, ['hit']);
      } finally {
        sqLocal.close();
      }
    }

    // Preserved SigmaHQ & boundary bounded patterns must compile across 6 dialects and match identically across engines
    const preservedPatterns: ReadonlyArray<{
      readonly label: string;
      readonly pattern: string;
      readonly hit: string;
      readonly miss: string;
      readonly luceneCompatible: boolean;
    }> = [
      {
        label: 'sigmahq_inode_alt',
        pattern: '(?:\\s-[^-\\s]{0,20}i|\\s--inode\\s)',
        hit: 'find / -maxdepth 1 -i',
        miss: 'find / --name x',
        luceneCompatible: true,
      },
      {
        label: 'sigmahq_copy_item',
        pattern: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
        hit: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Windows\\System32',
        miss: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Temp\\out',
        luceneCompatible: true,
      },
      {
        label: 'allowedIpv4',
        pattern: 'https?://(?:(?:25[0-5]|(?:2[0-4]|1\\d|[1-9])?\\d)(?:\\.|\\b)){4}',
        hit: 'https://192.0.2.10/api',
        miss: 'https://999.0.2.10/api',
        luceneCompatible: false,
      },
      {
        label: 'bounded_16x16',
        pattern: '(a{16}){16}',
        hit: 'a'.repeat(256),
        miss: 'a'.repeat(255),
        luceneCompatible: true,
      },
      {
        label: 'bounded_16_dot_16',
        pattern: '(?:[a-z]{1,16}\\.){1,16}',
        hit: 'sub.example.',
        miss: '12345',
        luceneCompatible: true,
      },
      {
        label: 'hex_bytes_2_20',
        pattern: '([0-9a-fA-F]{2}\\s?){2,20}',
        hit: 'de ad be ef',
        miss: 'zz',
        luceneCompatible: true,
      },
      {
        label: 'anchored_ab_0_256',
        pattern: '^(?:a|b){0,256}$',
        hit: 'abba',
        miss: 'abc',
        luceneCompatible: true,
      },
      {
        label: 'anchored_alt2_150',
        pattern: '^(?:[a-z]{1,150}|[a-z]{1,150})0$',
        hit: 'abc0',
        miss: 'abc1',
        luceneCompatible: false,
      },
    ];

    for (const tc of preservedPatterns) {
      assert.doesNotThrow(() => compileJsRegExp(tc.pattern), `${tc.label} compileJsRegExp`);
      const yaml = makeReRuleYaml(tc.pattern);
      const sqComp = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
      const dkComp = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      assert.equal(sqComp.valid, true, `${tc.label} sqlite: ${sqComp.errors.join('; ')}`);
      assert.equal(dkComp.valid, true, `${tc.label} duckdb: ${dkComp.errors.join('; ')}`);
      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const pComp = compileSigmaRuleWithPlugin(yaml, plugin);
        assert.equal(pComp.valid, true, `${tc.label} ${plugin.id}: ${pComp.errors.join('; ')}`);
      }

      const sqLocal = new SqliteSigmaEngine();
      const dkLocal = await DuckDbSigmaEngine.create({ threads: 1 });
      const dslLocal = new InMemoryOpenSearchDslEngine();
      const evs: OcsfEventRecord[] = [
        makeEvent({ event_uid: 'hit', process_cmd_line: tc.hit }),
        makeEvent({ event_uid: 'miss', process_cmd_line: tc.miss }),
      ];
      sqLocal.loadEvents(evs);
      await dkLocal.loadEvents(evs);
      dslLocal.loadEvents(evs);
      try {
        assert.deepEqual(sqLocal.evaluateRule(sqComp).matchedEventUids, ['hit'], `${tc.label} sqlite eval`);
        assert.deepEqual((await dkLocal.evaluateRule(dkComp)).matchedEventUids, ['hit'], `${tc.label} duckdb eval`);
        if (tc.luceneCompatible) {
          const dslComp = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
          assert.equal(dslComp.valid, true, `${tc.label} dsl: ${dslComp.errors.join('; ')}`);
          assert.deepEqual(dslLocal.evaluateRule(dslComp).matchedEventUids, ['hit'], `${tc.label} dsl eval`);
        }
      } finally {
        sqLocal.close();
        dkLocal.close();
      }
    }

    // Preserve IPv6 CIDR DuckDB compilation & evaluation via direct regexp_matches emit (all /0..128)
    const dkCidr = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      await dkCidr.loadEvents([
        makeEvent({ event_uid: 'v6-hit', src_ip: '::1' }),
        makeEvent({ event_uid: 'v6-miss', src_ip: '2001:db8::1' }),
      ]);
      for (const cidr of ['::/0', '::/74', '::/81', '::/97'] as const) {
        const frag = compileCidrPredicate('src_ip', cidr, 'duckdb');
        assert.match(frag.sql, /regexp_matches/);
        const cidrYaml = `
title: Preserved IPv6 CIDR ${cidr}
id: synth-v6-cidr
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    SourceIp|cidr: ${JSON.stringify(cidr)}
  condition: sel
`;
        const dkCidrComp = compileSigmaRule(cidrYaml, { targetDialect: 'duckdb' });
        assert.equal(dkCidrComp.valid, true, `${cidr} duckdb: ${dkCidrComp.errors.join('; ')}`);
        const res = await dkCidr.evaluateRule(dkCidrComp);
        assert.deepEqual(
          [...res.matchedEventUids].sort(),
          cidr === '::/0' ? ['v6-hit', 'v6-miss'] : ['v6-hit'],
          `${cidr} duckdb evaluation mismatch`,
        );
      }
    } finally {
      dkCidr.close();
    }

    // Preserve a{1001,} brace_unbounded behavior (must not reject with ERR_SIGMA_REGEX_REDOS_REJECTED)
    assert.doesNotThrow(() => compileJsRegExp('a{1001,}'));
    const braceUnboundedYaml = makeReRuleYaml('a{1001,}');
    const braceSq = compileSigmaRule(braceUnboundedYaml, { targetDialect: 'sqlite' });
    assert.equal(braceSq.valid, true, braceSq.errors.join('; '));
    const braceDk = compileSigmaRule(braceUnboundedYaml, { targetDialect: 'duckdb' });
    assert.equal(braceDk.valid, false);
    assert.match(braceDk.errors[0] ?? '', /^ERR_SIGMA_REGEX_UNSUPPORTED_RE2:/);
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes Open P0 F-3 (F-3a bridged separator chains, F-3b multiline ^ & (^|b), F-3c expandedAtoms <= 2048) in <= 5 ms while preserving SigmaHQ guards', async () => {
  const f3RejectPatterns: readonly string[] = [
    // F-3a: Sequential bounded-variable separator chains (including 11..15 boundary & intermediate unbounded overlap)
    '[a-z]{1,180}x[a-z]{1,180}y[a-z]{1,180}0',
    '[a-z]{1,30}x[a-z]{1,30}x[a-z]{1,30}x[a-z]{1,30}0',
    'a{1,250}a{10}a{1,250}0',
    '[a-z]{1,250}x[a-z]{1,250}0',
    '[a-z]{1,250}a[a-z]{1,250}0',
    '[a-z]{1,250}.{1}[a-z]{1,250}0',
    '[a-z]{1,250}[a-z][a-z]{1,250}0',
    '[a-z]{1,250}(?:x|yy)[a-z]{1,250}0',
    '[a-z]{1,125}x[a-z]{1,125}0',
    '(?i)[a-f]{1,125}A[a-f]{1,125}0',
    '[a-z]{1,64}x[a-z]{1,64}0',
    '[a-z]{1,32}x[a-z]{1,32}0',
    '[a-z]{1,15}[a-z]{1,15}0',
    '[a-z]{1,11}[a-z]{1,11}0',
    '[a-z\\s]{1,20}abcdefghij\\s+[a-z\\s]{1,20}0',
    '[a-z\\s]{1,20}abcdefghij(?:x|\\s+)[a-z\\s]{1,20}0',
    // F-3a: Group-wrapped, loop-boundary, prefixStride reset & DAG chains
    '(?:[a-z]{1,125}x)[a-z]{1,125}0',
    '[a-z]{1,125}(?:x[a-z]{1,125}0|b)',
    '(?:[a-z]{1,50}x){1,15}0',
    '(?:[a-z]{1,4}x){1,2}[a-z]{1,10}0',
    'aaaa[a-z]{1,20}x[a-z]{1,20}0',
    '(?:abcd|bcda)[a-z]{1,20}x[a-z]{1,20}0',
    '(Copy-Item|cpi) [a-z]{1,2}\\.[a-z]{1,20}x[a-z]{1,20}0',
    '[a-z]{1,20}x[a-z]{1,20}y[a-z]{1,20}z[a-z]{1,20}0',
    '(?=[a-z]{1,120}x[a-z]{1,120}0)x',
    // F-3b: Multiline (?m)^ chains & partial-anchor alternation (?:^|b)
    '(?m)^[a-z]{1,100}x[a-z]{1,100}y[a-z]{1,100}0',
    '(?m:^[a-z]{1,100}x[a-z]{1,100}y[a-z]{1,100}0)',
    '(?:^|b)[a-z]{1,100}x[a-z]{1,100}0',
    // F-3c: Multi-branch fixed-literal {1000} & multi-lookaround NFA expansion > 2,048
    '(?:aaaaaaaaaa|bbbbbbbbbb|cccccccccc|dddddddddd|eeeeeeeeee|ffffffffff|gggggggggg|hhhhhhhhhh|iiiiiiiiii|jjjjjjjjjj){1000}0',
    '(?:aaaaaaaa|bbbbbbbb|cccccccc|dddddddd|eeeeeeee|ffffffff|gggggggg|hhhhhhhh|iiiiiiii|jjjjjjjj|kkkkkkkk|llllllll|mmmmmmmm|nnnnnnnn|oooooooo|pppppppp|qqqqqqqq|rrrrrrrr|ssssssss|tttttttt|uuuuuuuu|vvvvvvvv|wwwwwwww|xxxxxxxx|yyyyyyyy|zzzzzzzz){1000}0',
    '(?=(?:aaaaaaaaaa|bbbbbbbbbb){100})(?=(?:cccccccccc|dddddddddd){100})e',
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeEvents: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'probe-a', process_cmd_line: 'x'.repeat(2_000) }),
    makeEvent({ event_uid: 'probe-ml', process_cmd_line: `\n${'a'.repeat(500)}x${'a'.repeat(500)}` }),
  ];
  sq.loadEvents(probeEvents);
  await dk.loadEvents(probeEvents);
  dsl.loadEvents(probeEvents);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    // Warm up compilation paths before timing assertions
    for (const pat of f3RejectPatterns) {
      try {
        assertSafeJsRegexPattern(pat, pat);
      } catch {
        // warm-up
      }
    }
    for (const d of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      compileSigmaRule(makeReRuleYaml('[a-z]{1,15}[a-z]{1,15}0'), { targetDialect: d });
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      compileSigmaRuleWithPlugin(makeReRuleYaml('[a-z]{1,15}[a-z]{1,15}0'), plugin);
    }

    for (const pat of f3RejectPatterns) {
      const safeMs = measureMinMs(() => {
        assert.throws(
          () => assertSafeJsRegexPattern(pat, pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `assertSafeJsRegexPattern should reject '${pat}'`,
        );
      });
      assert.ok(safeMs <= FAST_GUARD_BUDGET_MS, `assertSafeJsRegexPattern('${pat}') took ${safeMs}ms (> 5ms)`);

      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${pat}'`,
        );
      });
      assert.ok(jsMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp('${pat}') took ${jsMs}ms (> 5ms)`);

      const hasLookaround = pat.includes('(?=');
      const hasScopedMod = /\(\?[ims-]+:/.test(pat);
      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErr =
          hasLookaround && dialect === 'duckdb'
            ? /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/
            : hasLookaround && dialect === 'opensearch_dsl'
              ? /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/
              : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const ruleMs = measureMinMs(() => {
          const compiled = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject '${pat}'`);
          assert.match(compiled.errors[0] ?? '', expectedErr, `${dialect} error mismatch for '${pat}'`);
        });
        assert.ok(ruleMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, '${pat}') took ${ruleMs}ms (> 5ms)`);
      }

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const pluginMs = measureMinMs(() => {
          const compiled = compileSigmaRuleWithPlugin(makeReRuleYaml(pat), plugin);
          assert.equal(compiled.valid, false, `${plugin.id} should reject '${pat}'`);
          assert.match(
            compiled.errors[0] ?? '',
            /ERR_SIGMA_REGEX_REDOS_REJECTED/,
            `${plugin.id} error mismatch for '${pat}'`,
          );
        });
        assert.ok(pluginMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRuleWithPlugin(${plugin.id}, '${pat}') took ${pluginMs}ms (> 5ms)`);
      }

      const sqEvalMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [pat],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'F-3 SQLite Reject',
              ruleId: 'f3-sq-reject',
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject '${pat}'`,
        );
      });
      assert.ok(sqEvalMs <= FAST_GUARD_BUDGET_MS, `sq.evaluateRule('${pat}') took ${sqEvalMs}ms (> 5ms)`);

      const dkRejected = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkRejected),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      // Direct Lucene regexp engine guard (skip lookaround/scoped flags invalid in Lucene syntax)
      if (!hasLookaround && !hasScopedMod) {
        const dslMs = measureMinMs(() => {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: 'f3-dsl-reject',
                title: 'F-3 DSL Reject',
                errors: [],
                compiledQueryJson: { regexp: { process_cmd_line: pat } },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine should reject '${pat}'`,
          );
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `dsl.evaluateRule('${pat}') took ${dslMs}ms (> 5ms)`);
      }
    }

    // F-3b via Sigma |re|m modifier form
    const multilineModYaml = makeReRuleYaml('^[a-z]{1,100}x[a-z]{1,100}y[a-z]{1,100}0', 're|m');
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const res = compileSigmaRule(multilineModYaml, { targetDialect: dialect });
      assert.equal(res.valid, false, `${dialect} should reject |re|m multiline chain`);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    }

    // Preserved SigmaHQ & boundary patterns across compilers and 3 execution engines
    const preservedF3Cases: ReadonlyArray<{
      readonly pattern: string;
      readonly matchCmd: string;
      readonly missCmd: string;
      readonly requireNativeRegExp?: boolean;
      readonly allowDuckDb?: boolean;
      readonly allowOpenSearch?: boolean;
    }> = [
      {
        pattern: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
        matchCmd: 'cpi C:\\temp\\payload.dll -Destination C:\\Windows\\System32\\payload.dll',
        missCmd: 'cpi C:\\temp\\payload.dll -Destination C:\\Users\\Public\\payload.dll',
        requireNativeRegExp: true,
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '(?i)\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
        matchCmd: 'runner.exe /dump werfaultsecure.exe 1234',
        missCmd: 'runner.exe /dump other.exe 1234',
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '(a{16}){16}',
        matchCmd: 'a'.repeat(256),
        missCmd: 'a'.repeat(255),
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '(?:[a-z]{1,16}\\.){1,16}',
        matchCmd: 'alpha.beta.',
        missCmd: '12345',
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '([0-9a-fA-F]{2}\\s?){2,20}',
        matchCmd: '0a1b 2c3d',
        missCmd: 'zzzz',
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '^(?:a|b){0,256}$',
        matchCmd: 'abba',
        missCmd: 'abc',
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '[46DdknrtuUvz]{0,10}l',
        matchCmd: '4Dl',
        missCmd: '4D',
        allowDuckDb: true,
        allowOpenSearch: true,
      },
      {
        pattern: '^(?:^foo|^bar)[a-z]{1,100}[a-z]{1,100}0$',
        matchCmd: 'fooaa0',
        missCmd: `foo${'a'.repeat(300)}`,
        allowDuckDb: true,
        allowOpenSearch: false,
      },
    ];

    for (const pc of preservedF3Cases) {
      const compiledJs = compileJsRegExp(pc.pattern);
      if (pc.requireNativeRegExp) {
        assert.equal(
          compiledJs.regex.constructor,
          RegExp,
          `Expected native RegExp (useLinearNfa: false) for '${pc.pattern}'`,
        );
        assert.equal(compiledJs.regex instanceof LinearRegExp, false);
      }
      assert.equal(compiledJs.regex.test(pc.matchCmd), true, `match failed for '${pc.pattern}'`);
      assert.equal(compiledJs.regex.test(pc.missCmd), false, `miss failed for '${pc.pattern}'`);

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const pluginComp = compileSigmaRuleWithPlugin(makeReRuleYaml(pc.pattern), plugin);
        assert.equal(pluginComp.valid, true, `${plugin.id} '${pc.pattern}': ${pluginComp.errors.join('; ')}`);
      }

      const sqCase = new SqliteSigmaEngine();
      const dkCase = await DuckDbSigmaEngine.create({ threads: 1 });
      const dslCase = new InMemoryOpenSearchDslEngine();
      const evs: OcsfEventRecord[] = [
        makeEvent({ event_uid: 'f3-hit', process_cmd_line: pc.matchCmd }),
        makeEvent({ event_uid: 'f3-miss', process_cmd_line: pc.missCmd }),
      ];
      sqCase.loadEvents(evs);
      await dkCase.loadEvents(evs);
      dslCase.loadEvents(evs);
      try {
        const yaml = makeReRuleYaml(pc.pattern);
        const sqComp = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        assert.equal(sqComp.valid, true, `sqlite '${pc.pattern}': ${sqComp.errors.join('; ')}`);
        assert.deepEqual(sqCase.evaluateRule(sqComp).matchedEventUids, ['f3-hit']);

        if (pc.allowDuckDb) {
          const dkComp = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
          assert.equal(dkComp.valid, true, `duckdb '${pc.pattern}': ${dkComp.errors.join('; ')}`);
          assert.deepEqual((await dkCase.evaluateRule(dkComp)).matchedEventUids, ['f3-hit']);
        }
        if (pc.allowOpenSearch) {
          const dslComp = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
          assert.equal(dslComp.valid, true, `opensearch_dsl '${pc.pattern}': ${dslComp.errors.join('; ')}`);
          assert.deepEqual(dslCase.evaluateRule(dslComp).matchedEventUids, ['f3-hit']);
        }
      } finally {
        sqCase.close();
        dkCase.close();
      }
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes Open P0 F-4a/F-4b/F-4c and Sipser RE2 probes <= 5 ms across compileJsRegExp, all 6 dialects, and engines while preserving Copy-Item native guard', async () => {
  const escapeLiteralChar = (ch: string): string =>
    /[\\^$.*+?()[\]{}|/]/.test(ch) ? `\\${ch}` : ch;
  const punct32Branches = Array.from(
    { length: 32 },
    (_, idx) => `${escapeLiteralChar(String.fromCharCode(33 + idx))}{1,22}`,
  ).join('|');
  const upper32Branches = [
    ...Array.from({ length: 26 }, (_, idx) => `${String.fromCharCode(65 + idx)}{1,22}`),
    ...Array.from({ length: 6 }, (_, idx) => `${idx}{1,22}`),
  ].join('|');
  const uni32Branches = Array.from(
    { length: 32 },
    (_, idx) => `${String.fromCharCode(0x0100 + idx)}{1,22}`,
  ).join('|');
  const hex32Branches = Array.from(
    { length: 32 },
    (_, idx) => `\\x${(idx + 1).toString(16).padStart(2, '0')}{1,22}`,
  ).join('|');
  const activeChain40Branches = Array.from(
    { length: 40 },
    (_, idx) => `${String.fromCharCode(65 + (idx % 26))}${Math.floor(idx / 26)}`,
  )
    .map((prefix) => `${prefix}[a-z]{1,21}`)
    .join('|');

  const f4RejectPatterns: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly hasLookaround?: boolean;
    readonly hasHexEscape?: boolean;
  }> = [
    // F-4a: Overflow eviction probes (> 32 branches before or after [a-z]{1,21})
    { label: 'H2_evictTrail_punct', pattern: `(?:${punct32Branches}|[a-z]{1,21})[a-z]{1,250}0` },
    { label: 'H2_evictTrail_upper', pattern: `(?:${upper32Branches}|[a-z]{1,21})[a-z]{1,250}0` },
    { label: 'H2_evictTrail_uni', pattern: `(?:${uni32Branches}|[a-z]{1,21})[a-z]{1,250}0` },
    { label: 'H2_evictLead_punct', pattern: `[a-z]{1,250}(?:${punct32Branches}|[a-z]{1,21})1` },
    { label: 'H2_evictLead_upper', pattern: `[a-z]{1,250}(?:${upper32Branches}|[a-z]{1,21})1` },
    { label: 'H2_evictHex_100k', pattern: `(?:${hex32Branches}|[a-z]{1,21})[a-z]{1,250}0`, hasHexEscape: true },
    { label: 'F4a_40_active_chain', pattern: `(?:${activeChain40Branches}|[a-z]{1,21})[a-z]{1,250}0` },
    // F-4b: Outer variable-repeat lead/trail emission & tighter DAG cap
    { label: 'H4_250_10', pattern: '[b-z]{1,250}(?:0a{1,2}0|[b-z]){1,10}1' },
    { label: 'H4_trailing_sym', pattern: '(?:[b-z]x|0a{1,2}0){1,10}[b-z]{1,250}1' },
    { label: 'H4_trailing_sym_plain', pattern: '(?:0a{1,2}0|[b-z]){1,10}[b-z]{1,250}1' },
    { label: 'H4_outerLead_120_120', pattern: '[b-z]{1,120}(?:0a{1,2}0|[b-z]){1,120}1' },
    // F-4c Layer 3.2: Unanchored non-NFA atom cap
    { label: 'F4c_nonNfa_lookahead', pattern: '(?=.)a{1000}0', hasLookaround: true },
    // F-4c: Unanchored multi-char alternation / overlapping multi-item bounded repeats (LazyDFA / RE2 defense)
    { label: 'F4c_alt_aabb_500', pattern: '(?:aa|bb){500}0' },
    { label: 'F4c_factor_aabb_2_250', pattern: '(?:(?:aa|bb){2}){250}0' },
    { label: 'F4c_factor_aabb_32_2', pattern: '(?:(?:aa|bb){32}){2}0' },
    { label: 'F4c_nested_c_aabb_250', pattern: '(?:c(?:aa|bb)){250}0' },
    { label: 'F4c_a_alt_aa_ab_500', pattern: 'a(?:aa|ab){500}0' },
    { label: 'F4c_seq_a_ab_500', pattern: '(a[ab]){500}0' },
    { label: 'F4c_factor_a_ab_2_125', pattern: '(?:(?:a[ab]){2}){125}0' },
    // F-4c Layer 3.3: Sipser exponential-DFA RE2 probes & unbounded/nullable prefix variants
    { label: 'Sipser_a_ab_1000', pattern: 'a[ab]{1000}0' },
    { label: 'Sipser_b_plus_ab_1000', pattern: 'b+[ab]{1000}0' },
    { label: 'Sipser_a_plus_ab_1000', pattern: 'a+[ab]{1000}0' },
    { label: 'Sipser_alt_b_plus_ab_1000', pattern: '(?:a|b+)[ab]{1000}0' },
    { label: 'Sipser_start_or_a_ab_1000', pattern: '(?:^|a)[ab]{1000}0' },
    { label: 'Sipser_a_opt_ab_1000', pattern: 'a?[ab]{1000}0' },
    { label: 'Sipser_b_plus_ab_0_200', pattern: 'b+[ab]{0,200}0' },
    { label: 'Sipser_b_plus_ab_1_200', pattern: 'b+[ab]{1,200}0' },
    { label: 'Sipser_a_abcd_500', pattern: 'a(?:a|b|c|d){500}0' },
    { label: 'Sipser_a_dot_200', pattern: 'a.{200}0' },
    { label: 'Sipser_a_ab_250', pattern: 'a[ab]{250}0' },
    { label: 'Sipser_a_dot_128', pattern: 'a.{128}0' },
    { label: 'Sipser_a_alt_128', pattern: 'a(?:a|b){128}0' },
    { label: 'Sipser_a_dot_64', pattern: 'a.{64}0' },
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const adv100kA = 'a'.repeat(100_000);
  const adv100kB = 'b'.repeat(100_000);
  let prngSeed = 0x9e3779b9;
  const rand100kAB = Array.from({ length: 100_000 }, () => {
    prngSeed = (Math.imul(prngSeed, 1664525) + 1013904223) >>> 0;
    return (prngSeed & 1) === 0 ? 'a' : 'b';
  }).join('');
  const ml100kA = (`\n${'a'.repeat(999)}`).repeat(100);
  const probeEvents: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'adv-a', process_cmd_line: adv100kA }),
    makeEvent({ event_uid: 'adv-b', process_cmd_line: adv100kB }),
    makeEvent({ event_uid: 'adv-rand', process_cmd_line: rand100kAB }),
  ];
  sq.loadEvents(probeEvents);
  await dk.loadEvents(probeEvents);
  dsl.loadEvents(probeEvents);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 5; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    // Un-warmed first-call rejection check on (?:aa|bb){500}0, factor-splits, & Sipser bypasses
    for (const pat of [
      '(?:aa|bb){500}0',
      '(?:(?:aa|bb){2}){250}0',
      '(?:c(?:aa|bb)){250}0',
      'b+[ab]{1000}0',
      '(?:a|b+)[ab]{1000}0',
      '(?:^|a)[ab]{1000}0',
    ]) {
      const t0 = performance.now();
      assert.throws(
        () => compileJsRegExp(pat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      assert.ok(performance.now() - t0 <= 15, `Un-warmed reject '${pat}' exceeded 15ms`);
    }

    // Warm up paths before timing assertions
    for (const tc of f4RejectPatterns) {
      try {
        compileJsRegExp(tc.pattern);
      } catch {
        // expected
      }
    }
    for (const d of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      compileSigmaRule(makeReRuleYaml('a.{64}0'), { targetDialect: d });
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      compileSigmaRuleWithPlugin(makeReRuleYaml('a.{64}0'), plugin);
    }

    for (const tc of f4RejectPatterns) {
      const assertMs = measureMinMs(() => {
        assert.throws(
          () => assertSafeJsRegexPattern(tc.pattern, tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `assertSafeJsRegexPattern should reject ${tc.label}`,
        );
      });
      assert.ok(assertMs <= FAST_GUARD_BUDGET_MS, `assertSafeJsRegexPattern(${tc.label}) took ${assertMs}ms (> 5ms)`);

      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject ${tc.label}`,
        );
      });
      assert.ok(jsMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp(${tc.label}) took ${jsMs}ms (> 5ms)`);

      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErr =
          tc.hasLookaround && dialect === 'duckdb'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/
            : tc.hasLookaround && dialect === 'opensearch_dsl'
              ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_LUCENE)/
              : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const ruleMs = measureMinMs(() => {
          const compiled = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', expectedErr);
        });
        assert.ok(ruleMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, ${tc.label}) took ${ruleMs}ms (> 5ms)`);
      }

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const expectedPluginErr =
          tc.hasLookaround && plugin.id === 'sentinel_kql'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_RE2)/
            : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const pluginMs = measureMinMs(() => {
          const compiled = compileSigmaRuleWithPlugin(makeReRuleYaml(tc.pattern), plugin);
          assert.equal(compiled.valid, false, `${plugin.id} should reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', expectedPluginErr);
        });
        assert.ok(pluginMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRuleWithPlugin(${plugin.id}, ${tc.label}) took ${pluginMs}ms (> 5ms)`);
      }

      const sqEvalMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [tc.pattern],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: `F-4 SQLite ${tc.label}`,
              ruleId: `f4-sq-${tc.label}`,
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject ${tc.label}`,
        );
      });
      assert.ok(sqEvalMs <= FAST_GUARD_BUDGET_MS, `sq.evaluateRule(${tc.label}) took ${sqEvalMs}ms (> 5ms)`);

      const dkRejected = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkRejected),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      if (!tc.hasLookaround && !tc.hasHexEscape) {
        const dslEvalMs = measureMinMs(() => {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: `f4-dsl-${tc.label}`,
                title: `F-4 DSL ${tc.label}`,
                errors: [],
                compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine should reject ${tc.label}`,
          );
        });
        assert.ok(dslEvalMs <= FAST_GUARD_BUDGET_MS, `dsl.evaluateRule(${tc.label}) took ${dslEvalMs}ms (> 5ms)`);
      }
    }

    // F-4c Layer 3.1/3.2: High-atom linear patterns route to LinearRegExp and execute un-warmed & multi-row 100 KB <= 5 ms
    const f4cLinear100KbCases: ReadonlyArray<{
      readonly label: string;
      readonly pattern: string;
      readonly hitText: string;
      readonly skipDsl?: boolean;
      readonly duckdbMultiRowSafe?: boolean;
      readonly expectNative?: boolean;
    }> = [
      { label: 'alt_ab_250', pattern: '(?:a|b){250}0', hitText: `${'ab'.repeat(125)}0` },
      { label: 'alt_ab_220', pattern: '(?:a|b){220}0', hitText: `${'ab'.repeat(110)}0`, duckdbMultiRowSafe: true },
      { label: 'alt_ab_150', pattern: '(?:a|b){150}0', hitText: `${'ab'.repeat(75)}0`, duckdbMultiRowSafe: true },
      { label: 'alt_abcd_120', pattern: '(?:a|b|c|d){120}0', hitText: `${'abcd'.repeat(30)}0`, duckdbMultiRowSafe: true },
      { label: 'group_16x16_0', pattern: '(a{16}){16}0', hitText: `${'a'.repeat(256)}0`, duckdbMultiRowSafe: true },
      { label: 'lit_a_256_0', pattern: 'a{256}0', hitText: `${'a'.repeat(256)}0`, duckdbMultiRowSafe: true },
      { label: 'class_ab_256_0', pattern: '[ab]{256}0', hitText: `${'ab'.repeat(128)}0` },
      { label: 'seq_ab_200_0', pattern: '(?:ab){200}0', hitText: `${'ab'.repeat(200)}0`, duckdbMultiRowSafe: true },
      { label: 'ml_alt_ab_250', pattern: '(?m)^(?:a|b){250}0', hitText: `foo\n${'ab'.repeat(125)}0`, skipDsl: true },
      { label: 'anch_aabb_120', pattern: '^(?:aa|bb){120}0$', hitText: `${'aabb'.repeat(60)}0`, skipDsl: true, duckdbMultiRowSafe: true, expectNative: true },
    ];

    const advRows100k = [adv100kA, adv100kB, rand100kAB, ml100kA] as const;

    for (const tc of f4cLinear100KbCases) {
      // Un-warmed first compile + multi-row 100 KB test without pre-warming
      const tCold0 = performance.now();
      const { regex } = compileJsRegExp(tc.pattern);
      assert.equal(regex instanceof LinearRegExp, !tc.expectNative, `Unexpected engine routing for ${tc.label}`);
      assert.equal(regex.test(rand100kAB), false, `${tc.label} should miss 100KB randAB`);
      const coldMs = performance.now() - tCold0;
      assert.ok(coldMs <= 15, `${tc.label} un-warmed compile+test took ${coldMs}ms (> 15ms)`);

      assert.equal(regex.test(tc.hitText), true, `${tc.label} should match hitText`);
      for (const [idx, rowText] of advRows100k.entries()) {
        const rowMs = measureMinMs(() => {
          assert.equal(regex.test(rowText), false, `${tc.label} row ${idx} should miss`);
        });
        assert.ok(rowMs <= FAST_GUARD_BUDGET_MS, `${tc.label} LinearRegExp row ${idx} 100KB took ${rowMs}ms (> 5ms)`);
      }

      const yaml = makeReRuleYaml(tc.pattern);
      const dialectsToTest = tc.skipDsl
        ? (['sqlite', 'duckdb'] as const)
        : (['sqlite', 'duckdb', 'opensearch_dsl'] as const);
      for (const dialect of dialectsToTest) {
        const comp = compileSigmaRule(yaml, { targetDialect: dialect });
        assert.equal(comp.valid, true, `${tc.label} ${dialect} should compile: ${comp.errors.join('; ')}`);
      }
      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const comp = compileSigmaRuleWithPlugin(yaml, plugin);
        assert.equal(comp.valid, true, `${tc.label} ${plugin.id} should compile: ${comp.errors.join('; ')}`);
      }

      const sqCase = new SqliteSigmaEngine();
      const dkCase = await DuckDbSigmaEngine.create({ threads: 1 });
      const dslCase = new InMemoryOpenSearchDslEngine();
      const multiEvs: OcsfEventRecord[] = [
        makeEvent({ event_uid: `${tc.label}-miss-a`, process_cmd_line: adv100kA }),
        makeEvent({ event_uid: `${tc.label}-miss-b`, process_cmd_line: adv100kB }),
        makeEvent({ event_uid: `${tc.label}-miss-rand`, process_cmd_line: rand100kAB }),
        makeEvent({ event_uid: `${tc.label}-miss-ml`, process_cmd_line: ml100kA }),
        makeEvent({ event_uid: `${tc.label}-hit`, process_cmd_line: tc.hitText }),
      ];
      const dkEvs: OcsfEventRecord[] = tc.duckdbMultiRowSafe
        ? [
            makeEvent({ event_uid: `${tc.label}-miss-a`, process_cmd_line: adv100kA }),
            makeEvent({ event_uid: `${tc.label}-miss-b`, process_cmd_line: adv100kB }),
            makeEvent({ event_uid: `${tc.label}-miss-rand`, process_cmd_line: rand100kAB }),
            makeEvent({ event_uid: `${tc.label}-hit`, process_cmd_line: tc.hitText }),
          ]
        : [
            makeEvent({
              event_uid: `${tc.label}-miss`,
              process_cmd_line: tc.label === 'ml_alt_ab_1000' ? ml100kA : rand100kAB,
            }),
            makeEvent({ event_uid: `${tc.label}-hit`, process_cmd_line: tc.hitText }),
          ];
      sqCase.loadEvents(multiEvs);
      await dkCase.loadEvents(dkEvs);
      dslCase.loadEvents(multiEvs);
      try {
        const sqRule = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        const dkRule = compileSigmaRule(yaml, { targetDialect: 'duckdb' });

        // Warm up once, then assert multi-row 400 KB evaluation stays linear
        assert.deepEqual(sqCase.evaluateRule(sqRule).matchedEventUids, [`${tc.label}-hit`]);
        const sqMs = measureMinMs(() => {
          assert.deepEqual(sqCase.evaluateRule(sqRule).matchedEventUids, [`${tc.label}-hit`]);
        });
        assert.ok(sqMs <= 20, `${tc.label} SQLite multi-row 400KB took ${sqMs}ms (> 20ms)`);

        const tDk0 = performance.now();
        const dkRes = await dkCase.evaluateRule(dkRule);
        const dkMs = performance.now() - tDk0;
        assert.deepEqual(dkRes.matchedEventUids, [`${tc.label}-hit`]);
        assert.ok(dkMs <= 50, `${tc.label} DuckDB 100KB took ${dkMs}ms (> 50ms)`);

        if (!tc.skipDsl) {
          const dslRule = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
          assert.deepEqual(dslCase.evaluateRule(dslRule).matchedEventUids, [`${tc.label}-hit`]);
          const dslMs = measureMinMs(() => {
            assert.deepEqual(dslCase.evaluateRule(dslRule).matchedEventUids, [`${tc.label}-hit`]);
          });
          assert.ok(dslMs <= 20, `${tc.label} OpenSearch DSL multi-row 400KB took ${dslMs}ms (> 20ms)`);
        }
      } finally {
        sqCase.close();
        dkCase.close();
      }
    }

    // Preserved SigmaHQ Copy-Item guard must remain native RegExp (useLinearNfa: false) and <= 4.37 ms
    const copyItemPat = '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)';
    const copyItemMinMs = measureMinMs(() => {
      const compiled = compileJsRegExp(copyItemPat);
      assert.equal(compiled.regex.constructor, RegExp);
      assert.equal(compiled.regex instanceof LinearRegExp, false);
      assert.equal(compiled.regex.test('Copy-Item C:\\Tools\\mod.dll -Destination C:\\Windows\\System32'), true);
      assert.equal(compiled.regex.test('Copy-Item C:\\Tools\\mod.dll -Destination C:\\Temp\\out'), false);
    });
    assert.ok(copyItemMinMs <= 4.37, `Copy-Item native compile/test took ${copyItemMinMs}ms (> 4.37ms)`);
  } finally {
    sq.close();
    dk.close();
  }
});

test('closes Open P0 F-5a/F-5b/F-5c ReDoS bypasses <= 5 ms across all 7 surfaces and evaluates Lazy-DFA assertions <= 5 ms', async () => {
  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  let prng = 0x51a7b391;
  const randAbc100k = Array.from({ length: 100_000 }, () => {
    prng = (Math.imul(prng, 1664525) + 1013904223) >>> 0;
    return 'abc'[prng % 3]!;
  }).join('');
  const nlA100k = `\n${'a'}`.repeat(50_000);
  const evs: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'f5-abc', process_cmd_line: randAbc100k }),
    makeEvent({ event_uid: 'f5-nl', process_cmd_line: nlA100k }),
  ];
  sq.loadEvents(evs);
  await dk.loadEvents(evs);
  dsl.loadEvents(evs);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 5; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  const f5Cases: ReadonlyArray<{ readonly label: string; readonly pattern: string; readonly isWordBoundary?: boolean; readonly isMultiline?: boolean }> = [
    { label: 'F5a_alt_1000', pattern: 'a(?:[ab]{1000}|0+)0' },
    { label: 'F5a_alt_250', pattern: 'a(?:[ab]{250}|0+)0' },
    { label: 'F5a_alt_dot_200', pattern: 'a(?:.{200}|0+)0' },
    { label: 'F5a_alt_ab_200', pattern: 'a(?:[ab]{200}|0+)0' },
    { label: 'F5a_alt_dot_64', pattern: 'a(?:.{64}|0+)0' },
    { label: 'F5a_alt_ab_128', pattern: 'a(?:[ab]{128}|0+)0' },
    { label: 'F5a_seq_32_32_alt', pattern: 'a(?:[ab]{32}[ab]{32}|0+)0' },
    { label: 'F5a_plus_ab_1000', pattern: 'a(?:[ab]{1000})+0' },
    { label: 'F5b_nonword_dot_1000', pattern: '\\B.{1000}0', isWordBoundary: true },
    { label: 'F5b_word_dot_1000', pattern: '\\b.{1000}0', isWordBoundary: true },
    { label: 'F5b_word_az_space_1000', pattern: '\\b[a-z ]{1000}0', isWordBoundary: true },
    { label: 'F5b_word_dot_500', pattern: '\\b.{500}0', isWordBoundary: true },
    { label: 'F5b_word_dot_250', pattern: '\\b.{250}0', isWordBoundary: true },
    { label: 'F5b_word_dot_200', pattern: '\\b.{200}0', isWordBoundary: true },
    { label: 'F5b_ml_start_1000', pattern: '(?m)^[a-z\\n]{1000}0', isMultiline: true },
    { label: 'F5b_ml_end_1000', pattern: '(?m)$[a-z\\n]{1000}0', isMultiline: true },
    { label: 'F5b_nonword_absorbed_1000', pattern: '\\B[a-z ].[a-z ]{1000}0', isWordBoundary: true },
    { label: 'F5b_word_absorbed_azsp_1000', pattern: '\\b[a-z ][a-z ]{1000}0', isWordBoundary: true },
    { label: 'F5b_word_absorbed_dot_1000', pattern: '\\b.[a-z ]{1000}0', isWordBoundary: true },
    { label: 'F5b_word_absorbed_azsp_dot_1000', pattern: '\\b[a-z ].[a-z ]{1000}0', isWordBoundary: true },
    { label: 'F5b_word_absorbed_alt_1000', pattern: '\\b[a-z ](?:[a-z ]{1000}|0+)0', isWordBoundary: true },
    { label: 'F5b_ml_absorbed_1000', pattern: '(?m)^[a-z\\n][a-z\\n]{1000}0', isMultiline: true },
    { label: 'F5b_ml_absorbed_alt_1000', pattern: '(?m)^[a-z\\n](?:[a-z\\n]{1000}|0+)0', isMultiline: true },
    { label: 'F5a_absorbed_a_ab_1000', pattern: 'a[ab][ab]{1000}0' },
    { label: 'F5a_absorbed_a_dot_200', pattern: 'a..{200}0' },
    { label: 'F5a_absorbed_a_dot_alt_200', pattern: 'a.(?:.{200}|0+)0' },
    { label: 'F5c_alt_aabbcc', pattern: '(?:aa|bb|cc)[abc]{990,1000}0' },
    { label: 'F5c_alt_abc_acb', pattern: '(?:abc|acb)[abc]{990,1000}0' },
    { label: 'F5c_lit_abc', pattern: 'abc[abc]{990,1000}0' },
    { label: 'F5c_grp_abc', pattern: '(?:abc)[abc]{990,1000}0' },
    { label: 'F5c_lit_abcd_200', pattern: 'abcd[abcd]{200,1000}0' },
  ];

  try {
    // Warm paths first
    for (const tc of f5Cases) {
      try {
        compileJsRegExp(tc.pattern);
      } catch {
        // expected
      }
    }

    for (const tc of f5Cases) {
      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
      });
      assert.ok(jsMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp(${tc.label}) took ${jsMs}ms (> 5ms)`);

      for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
        const expectedErr =
          tc.isWordBoundary && dialect === 'opensearch_dsl'
            ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_LUCENE)/
            : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
        const dMs = measureMinMs(() => {
          const compiled = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} must reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', expectedErr);
        });
        assert.ok(dMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRule(${dialect}, ${tc.label}) took ${dMs}ms (> 5ms)`);
      }

      for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
        const pMs = measureMinMs(() => {
          const compiled = compileSigmaRuleWithPlugin(makeReRuleYaml(tc.pattern), plugin);
          assert.equal(compiled.valid, false, `${plugin.id} must reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        });
        assert.ok(pMs <= FAST_GUARD_BUDGET_MS, `compileSigmaRuleWithPlugin(${plugin.id}, ${tc.label}) took ${pMs}ms (> 5ms)`);
      }

      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [tc.pattern],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: `F5 SQLite ${tc.label}`,
              ruleId: `f5-sq-${tc.label}`,
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
      });
      assert.ok(sqMs <= FAST_GUARD_BUDGET_MS, `sq.evaluateRule(${tc.label}) took ${sqMs}ms (> 5ms)`);

      const dkRejected = compileSigmaRule(makeReRuleYaml(tc.pattern), { targetDialect: 'duckdb' });
      await assert.rejects(
        () => dk.evaluateRule(dkRejected),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      const dslMs = measureMinMs(() => {
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: `f5-dsl-${tc.label}`,
              title: `F5 DSL ${tc.label}`,
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
      });
      assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `dsl.evaluateRule(${tc.label}) took ${dslMs}ms (> 5ms)`);

      if (!tc.isMultiline) {
        const assertMs = measureMinMs(() => {
          assert.throws(
            () => assertSafeJsRegexPattern(tc.pattern, tc.pattern),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          );
        });
        assert.ok(assertMs <= FAST_GUARD_BUDGET_MS, `assertSafeJsRegexPattern(${tc.label}) took ${assertMs}ms (> 5ms)`);
      }
    }

    // Assertion-aware Lazy-DFA 100 KB multi-row engine parity & speed (<= 5 ms)
    for (const pat of [
      '(?m)[a-z\\n]{250}$0',
      '(?m)[a-z\\n]{200}$0',
      '(?m)[a-z\\n]{250}(?:$1|0)',
      '(?m)[a\\n]{250}(?:^0|0)',
      '\\b\\w{250}0',
    ]) {
      const rx = compileJsRegExp(pat).regex;
      assert.ok(rx instanceof LinearRegExp, `${pat} must use LinearRegExp`);
      rx.test('warmup');
      const ms = measureMinMs(() => {
        assert.equal(rx.test(nlA100k), false);
      });
      assert.ok(ms <= FAST_GUARD_BUDGET_MS, `${pat} 100 KB test took ${ms}ms (> 5ms)`);

      const sqRule = compileSigmaRule(makeReRuleYaml(pat), { targetDialect: 'sqlite' });
      assert.equal(sqRule.valid, true);
      assert.deepEqual(sq.evaluateRule(sqRule).matchedEventUids, []);
      const sqEvalMs = measureMinMs(() => {
        assert.deepEqual(sq.evaluateRule(sqRule).matchedEventUids, []);
      });
      assert.ok(sqEvalMs <= 10, `SQLite ${pat} 200KB took ${sqEvalMs}ms (> 10ms)`);
    }
  } finally {
    sq.close();
    await dk.close();
  }
});

const buildBitSplitMultiRangePattern = (): {
  readonly pattern: string;
  readonly prefixSample: string;
  readonly cycleChunk: string;
} => {
  const numCodes = 520;
  const baseCode = 0x0101;
  const classParts: string[] = [];
  for (let bit = 0; bit < 10; bit += 1) {
    let cls = '[';
    let runStart = -1;
    let runEnd = -1;
    for (let idx = 0; idx < numCodes; idx += 1) {
      const code = baseCode + idx;
      if (((idx + 1) & (1 << bit)) !== 0) {
        if (runStart < 0) {
          runStart = code;
          runEnd = code;
        } else if (code === runEnd + 1) {
          runEnd = code;
        } else {
          cls +=
            runEnd === runStart
              ? String.fromCharCode(runStart)
              : runEnd === runStart + 1
                ? `${String.fromCharCode(runStart)}${String.fromCharCode(runEnd)}`
                : `${String.fromCharCode(runStart)}-${String.fromCharCode(runEnd)}`;
          runStart = code;
          runEnd = code;
        }
      }
    }
    if (runStart >= 0) {
      cls +=
        runEnd === runStart
          ? String.fromCharCode(runStart)
          : runEnd === runStart + 1
            ? `${String.fromCharCode(runStart)}${String.fromCharCode(runEnd)}`
            : `${String.fromCharCode(runStart)}-${String.fromCharCode(runEnd)}`;
    }
    cls += ']';
    classParts.push(cls);
  }
  const prefixSample = Array.from({ length: 10 }, (_, bit) =>
    String.fromCharCode(baseCode + (1 << bit) - 1),
  ).join('');
  const allCodes = Array.from({ length: numCodes }, (_, idx) =>
    String.fromCharCode(baseCode + idx),
  ).join('');
  return {
    pattern: `[ab]+${classParts.join('')}[ab]{40}0`,
    prefixSample,
    cycleChunk: `ab${prefixSample}${'ab'.repeat(21)}${allCodes}`,
  };
};

test('closes Open P0 F-8 minterm-class explosion & capture-prefix amplification <= 5 ms across all 7 surfaces while executing 600+-class SparseDfaTransCache linearly', async () => {
  const makeAltBranches = (
    count: number,
    baseCode: number,
    capture: boolean,
    suffix = '',
  ): string =>
    Array.from({ length: count }, (_, idx) => {
      const ch = String.fromCharCode(baseCode + idx);
      const branch = `${ch}${suffix}`;
      return capture ? `(${branch})` : branch;
    }).join('|');

  const makeAsciiDupCapBranches = (count: number): string =>
    Array.from({ length: count }, (_, idx) => `(${String.fromCharCode(99 + (idx % 16))})`).join('|');

  const pat11Len2094 = `(?:${makeAltBranches(520, 0x0100, true)})?[ab]{480}0`;
  assert.equal(pat11Len2094.length, 2094);

  const asciiDup200CapPat = `(?:${makeAsciiDupCapBranches(200)})?[ab]{999}0`;
  const asciiDupParsed = parseJsRegexAst(asciiDup200CapPat, '');
  const asciiDupPart = buildMintermPartition(asciiDupParsed.ast);
  assert.ok(
    asciiDupPart.numRuntimeClasses <= 32,
    `Expected ASCII-dup 200-cap minterms <= 32, got ${asciiDupPart.numRuntimeClasses}`,
  );
  assert.equal(asciiDupParsed.captureCount, 200);

  const f8RejectCases: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly isMultiline?: boolean;
  }> = [
    // 11 minterm-class explosion & capture-prefix amplification reproducers
    { label: 'f8_01_post_ab800_1000_cap260', pattern: `[ab]{800,1000}(?:${makeAltBranches(260, 0x0100, true)})0` },
    { label: 'f8_02_opt_cap260_ab999', pattern: `(?:${makeAltBranches(260, 0x0100, true)})?[ab]{999}0` },
    { label: 'f8_03_cap200_opt_ab999', pattern: `(?:${makeAltBranches(200, 0x0100, true)})?[ab]{999}0` },
    { label: 'f8_04_u800_cap200_opt_ab999', pattern: `(?:${makeAltBranches(200, 0x0800, true)})?[ab]{999}0` },
    { label: 'f8_05_opt_cap150_ab999', pattern: `(?:${makeAltBranches(150, 0x0100, true)})?[ab]{999}0` },
    { label: 'f8_06_opt_2char150_ab999', pattern: `(?:${makeAltBranches(150, 0x0100, false, 'x')})?[ab]{999}0` },
    { label: 'f8_07_ml_opt_150_anl999', pattern: `(?m)(?:${makeAltBranches(150, 0x0100, false)})?[a\\n]{999}$0`, isMultiline: true },
    { label: 'f8_08a_opt_150_ab999', pattern: `(?:${makeAltBranches(150, 0x0100, false)})?[ab]{999}0` },
    { label: 'f8_08b_latin1_opt_150_ab999', pattern: `(?:${makeAltBranches(150, 0x00a1, false)})?[ab]{999}0` },
    { label: 'f8_09a_post_ab900_1000_150', pattern: `[ab]{900,1000}(?:${makeAltBranches(150, 0x0100, false)})0` },
    { label: 'f8_09b_ml_post_anl900_1000_150', pattern: `(?m)[a\\n]{900,1000}(?:${makeAltBranches(150, 0x0100, false)})$0`, isMultiline: true },
    { label: 'f8_10_post_ab350_450_400', pattern: `[ab]{350,450}(?:${makeAltBranches(400, 0x0100, false)})0` },
    { label: 'f8_11_cap520_ab480_len2094', pattern: pat11Len2094 },
    // Adversarial variants
    { label: 'adv_ascii_dup_200cap_ab999', pattern: asciiDup200CapPat },
    { label: 'adv_600cls_63rep', pattern: `(?:${makeAltBranches(600, 0x0100, false)})?[ab]{63}0` },
    { label: 'adv_600cls_50rep_guard', pattern: `(?:${makeAltBranches(600, 0x0100, false)})?[ab]{50}0` },
  ];

  const allSixDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ] as const;

  let prng = 0x73f19a2d;
  const randAb100k = Array.from({ length: 100_000 }, () => {
    prng = (Math.imul(prng, 1664525) + 1013904223) >>> 0;
    return (prng & 1) === 0 ? 'a' : 'b';
  }).join('');

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeEvs: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'f8-ab-100k', process_cmd_line: randAb100k }),
  ];
  sq.loadEvents(probeEvs);
  await dk.loadEvents(probeEvs);
  dsl.loadEvents(probeEvs);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 5; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  try {
    // Warm up compilation paths before timing assertions
    for (const tc of f8RejectCases) {
      try {
        compileJsRegExp(tc.pattern);
      } catch {
        // expected
      }
      const jsPat = tc.isMultiline ? tc.pattern.slice(4) : tc.pattern;
      const jsFlags = tc.isMultiline ? 'm' : '';
      try {
        new LinearRegExp(jsPat, jsFlags);
      } catch {
        // expected
      }
      try {
        compileLinearOrNativeRegExp(jsPat, jsFlags);
      } catch {
        // expected
      }
    }
    for (const d of allSixDialects) {
      compileSigma(makeReRuleYaml('a.{64}0'), { dialect: d });
    }

    for (const tc of f8RejectCases) {
      const jsPat = tc.isMultiline ? tc.pattern.slice(4) : tc.pattern;
      const jsFlags = tc.isMultiline ? 'm' : '';
      const yaml = makeReRuleYaml(tc.pattern);

      // Surface 1: compileJsRegExp ('sigma')
      const jsSigmaMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp must reject ${tc.label}`,
        );
      });
      assert.ok(jsSigmaMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp(${tc.label}) took ${jsSigmaMs}ms (> 5ms)`);

      // Surface 2: LinearRegExp ('runtime')
      const linearMs = measureMinMs(() => {
        assert.throws(
          () => new LinearRegExp(jsPat, jsFlags),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `LinearRegExp must reject ${tc.label}`,
        );
      });
      assert.ok(linearMs <= FAST_GUARD_BUDGET_MS, `LinearRegExp(${tc.label}) took ${linearMs}ms (> 5ms)`);

      // Surface 3: compileLinearOrNativeRegExp ('runtime' & 'sigma')
      const adaptiveMs = measureMinMs(() => {
        assert.throws(
          () => compileLinearOrNativeRegExp(jsPat, jsFlags),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileLinearOrNativeRegExp('runtime') must reject ${tc.label}`,
        );
        assert.throws(
          () => compileLinearOrNativeRegExp(jsPat, jsFlags, { policy: 'sigma' }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileLinearOrNativeRegExp('sigma') must reject ${tc.label}`,
        );
      });
      assert.ok(adaptiveMs <= FAST_GUARD_BUDGET_MS, `compileLinearOrNativeRegExp(${tc.label}) took ${adaptiveMs}ms (> 5ms)`);

      // Surface 4: SqliteSigmaEngine
      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [tc.pattern],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: `F8 SQLite ${tc.label}`,
              ruleId: `f8-sq-${tc.label}`,
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine must reject ${tc.label}`,
        );
      });
      assert.ok(sqMs <= FAST_GUARD_BUDGET_MS, `SqliteSigmaEngine(${tc.label}) took ${sqMs}ms (> 5ms)`);

      // Surface 5: DuckDbSigmaEngine (compilation fail-closed + reject on invalid rule evaluation)
      const dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      assert.equal(dkCompiled.valid, false, `duckdb compilation must reject ${tc.label}`);
      assert.match(dkCompiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      await assert.rejects(
        () => dk.evaluateRule(dkCompiled),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      // Surface 6: InMemoryOpenSearchDslEngine
      const dslMs = measureMinMs(() => {
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: `f8-dsl-${tc.label}`,
              title: `F8 DSL ${tc.label}`,
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `InMemoryOpenSearchDslEngine must reject ${tc.label}`,
        );
      });
      assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `InMemoryOpenSearchDslEngine(${tc.label}) took ${dslMs}ms (> 5ms)`);

      // Surface 7: compileSigma across all 6 dialects
      for (const dialect of allSixDialects) {
        const compMs = measureMinMs(() => {
          const unified = compileSigma(yaml, { dialect });
          assert.equal(unified.valid, false, `compileSigma(${dialect}) must reject ${tc.label}`);
          assert.match(unified.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        });
        assert.ok(compMs <= FAST_GUARD_BUDGET_MS, `compileSigma(${dialect}, ${tc.label}) took ${compMs}ms (> 5ms)`);
      }
    }

    // 600-class 50-rep SparseDfaTransCache direct LazyDfaRunner execution (<= 5 ms 100 KB miss, no fallback)
    const pat600x50 = `(?:${makeAltBranches(600, 0x0100, false)})?[ab]{50}0`;
    const parsed600x50 = parseJsRegexAst(pat600x50, '');
    const part600x50 = buildMintermPartition(parsed600x50.ast);
    assert.equal(part600x50.numRuntimeClasses, 603);
    const nfa600x50 = buildNfa(parsed600x50.ast, part600x50, 'runtime', MAX_RUNTIME_NFA_STATES + 1);
    const pOff600x50 = new Int32Array(nfa600x50.numStates);
    for (let s = 0; s < nfa600x50.numStates; s += 1) {
      const pid = nfa600x50.predId[s]!;
      pOff600x50[s] = pid >= 0 ? pid * part600x50.predWords : 0;
    }
    const runner600x50 = new LazyDfaRunner(nfa600x50, part600x50, pOff600x50, true);
    const miss600x50_100k = `${Array.from({ length: 600 }, (_, i) => String.fromCharCode(0x0100 + i)).join('')}${'ab'.repeat(25)}`.repeat(155).slice(0, 100_000);
    assert.equal(runner600x50.hasMatch(miss600x50_100k, 0), false);
    assert.equal(runner600x50.hasActiveDfa(), true, '600-class 50-rep LazyDfaRunner must stay active via SparseDfaTransCache');
    const runner600Ms = measureMinMs(() => {
      assert.equal(runner600x50.hasMatch(miss600x50_100k, 0), false);
    });
    assert.ok(runner600Ms <= FAST_GUARD_BUDGET_MS, `600-class 50-rep LazyDfaRunner 100KB miss took ${runner600Ms}ms (> 5ms)`);
    assert.equal(runner600x50.hasMatch(`${String.fromCharCode(0x0250)}${'ab'.repeat(25)}0`, 0), true);

    // End-to-end 600+-minterm pattern with effectiveSpan < 64 through LinearRegExp, compileJsRegExp & all 6 dialects
    const bitSplit = buildBitSplitMultiRangePattern();
    const bitParsed = parseJsRegexAst(bitSplit.pattern, '');
    const bitPart = buildMintermPartition(bitParsed.ast);
    assert.ok(bitPart.numRuntimeClasses > 512, `Expected > 512 minterms, got ${bitPart.numRuntimeClasses}`);
    const bitLinear = compileLinearOrNativeRegExp(bitSplit.pattern);
    assert.ok(bitLinear instanceof LinearRegExp, '611-class [ab]+[ab]{40}0 must route to LinearRegExp');
    const bitSigmaCompiled = compileJsRegExp(bitSplit.pattern).regex;
    assert.ok(bitSigmaCompiled instanceof LinearRegExp);

    const bitMiss100k = bitSplit.cycleChunk.repeat(Math.ceil(100_000 / bitSplit.cycleChunk.length)).slice(0, 100_000);
    const bitHitText = `ab${bitSplit.prefixSample}${'ab'.repeat(20)}0`;
    bitLinear.test('warmup');
    const bitMissMs = measureMinMs(() => {
      assert.equal(bitLinear.test(bitMiss100k), false);
    });
    assert.ok(bitMissMs <= FAST_GUARD_BUDGET_MS, `611-class LinearRegExp 100KB miss took ${bitMissMs}ms (> 5ms)`);
    assert.equal(bitLinear.test(bitHitText), true);
    assert.equal(bitLinear.exec(bitHitText)?.[0], bitHitText);
    assert.equal(bitSigmaCompiled.test(bitMiss100k), false);
    assert.equal(bitSigmaCompiled.test(bitHitText), true);

    for (const dialect of allSixDialects) {
      const comp = compileSigma(makeReRuleYaml(bitSplit.pattern), { dialect });
      assert.equal(comp.valid, true, `611-class effectiveSpan<64 must compile in ${dialect}: ${comp.errors.join('; ')}`);
    }
    const sqBit = new SqliteSigmaEngine();
    const dkBit = await DuckDbSigmaEngine.create({ threads: 1 });
    const dslBit = new InMemoryOpenSearchDslEngine();
    const bitEvs: OcsfEventRecord[] = [
      makeEvent({ event_uid: 'bit-miss-100k', process_cmd_line: bitMiss100k }),
      makeEvent({ event_uid: 'bit-hit', process_cmd_line: bitHitText }),
    ];
    sqBit.loadEvents(bitEvs);
    await dkBit.loadEvents(bitEvs);
    dslBit.loadEvents(bitEvs);
    try {
      const sqBitRule = compileSigmaRule(makeReRuleYaml(bitSplit.pattern), { targetDialect: 'sqlite' });
      const dkBitRule = compileSigmaRule(makeReRuleYaml(bitSplit.pattern), { targetDialect: 'duckdb' });
      const dslBitRule = compileSigmaRule(makeReRuleYaml(bitSplit.pattern), { targetDialect: 'opensearch_dsl' });
      assert.deepEqual(sqBit.evaluateRule(sqBitRule).matchedEventUids, ['bit-hit']);
      assert.deepEqual((await dkBit.evaluateRule(dkBitRule)).matchedEventUids, ['bit-hit']);
      assert.deepEqual(dslBit.evaluateRule(dslBitRule).matchedEventUids, ['bit-hit']);
    } finally {
      sqBit.close();
      await dkBit.close();
    }

    // Preserved patterns remain valid and fast
    const preservedCases: ReadonlyArray<{
      readonly label: string;
      readonly pattern: string;
      readonly jsPat: string;
      readonly jsFlags: string;
      readonly expectLinear: boolean;
      readonly hitText: string;
      readonly missText: string;
      readonly skipDsl?: boolean;
    }> = [
      {
        label: 'Copy-Item',
        pattern: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
        jsPat: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
        jsFlags: '',
        expectLinear: false,
        hitText: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Windows\\System32',
        missText: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Temp\\out',
      },
      {
        label: 'wsass',
        pattern: '(?i)\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
        jsPat: '\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
        jsFlags: 'i',
        expectLinear: true,
        hitText: 'runner.exe /dump werfaultsecure.exe 1234',
        missText: 'runner.exe /dump svchost.exe 1234',
      },
      {
        label: 'ProgramData',
        pattern: '(?:[Pp]rogram[Dd]ata|%(?:[Ll]ocal)?[Aa]pp[Dd]ata%|\\\\[Aa]pp[Dd]ata\\\\(?:[Ll]ocal(?:[Ll]ow)?|[Rr]oaming))\\\\[^\\\\]{1,256}$',
        jsPat: '(?:[Pp]rogram[Dd]ata|%(?:[Ll]ocal)?[Aa]pp[Dd]ata%|\\\\[Aa]pp[Dd]ata\\\\(?:[Ll]ocal(?:[Ll]ow)?|[Rr]oaming))\\\\[^\\\\]{1,256}$',
        jsFlags: '',
        expectLinear: true,
        hitText: 'C:\\ProgramData\\payload.exe',
        missText: 'C:\\Windows\\System32\\cmd.exe',
      },
      {
        label: 'ab_plus_ab256',
        pattern: '[ab]+[ab]{256}0',
        jsPat: '[ab]+[ab]{256}0',
        jsFlags: '',
        expectLinear: true,
        hitText: `${'ab'.repeat(129)}0`,
        missText: randAb100k,
      },
      {
        label: 'ml_anchor_ab250',
        pattern: '(?m)^(?:a|b){250}0',
        jsPat: '^(?:a|b){250}0',
        jsFlags: 'm',
        expectLinear: true,
        hitText: `prefix\n${'ab'.repeat(125)}0`,
        missText: `prefix\n${randAb100k}`,
        skipDsl: true,
      },
    ];

    for (const pc of preservedCases) {
      assert.equal(analyzeJsRegexSafety(pc.jsPat, pc.jsFlags, { policy: 'sigma' }).safe, true);
      const rx = compileJsRegExp(pc.pattern).regex;
      assert.equal(rx instanceof LinearRegExp, pc.expectLinear, `Unexpected engine for ${pc.label}`);
      const adaptRx = compileLinearOrNativeRegExp(pc.jsPat, pc.jsFlags);
      assert.equal(adaptRx instanceof LinearRegExp, pc.expectLinear);
      const minMs = measureMinMs(() => {
        assert.equal(rx.test(pc.hitText), true);
        assert.equal(rx.test(pc.missText), false);
      });
      const limitMs = pc.label === 'Copy-Item' ? 4.37 : 5;
      assert.ok(minMs <= limitMs, `Preserved ${pc.label} took ${minMs}ms (> ${limitMs}ms)`);

      const yaml = makeReRuleYaml(pc.pattern);
      for (const dialect of allSixDialects) {
        if (pc.skipDsl && dialect === 'opensearch_dsl') continue;
        const comp = compileSigma(yaml, { dialect });
        assert.equal(comp.valid, true, `Preserved ${pc.label} failed in ${dialect}: ${comp.errors.join('; ')}`);
      }
    }
  } finally {
    sq.close();
    await dk.close();
  }
});

test('enforces D-6 SIEM envelope, F-9b, and F10-B/E Sipser >= 12 guards <= 5 ms across all 7 surfaces', async () => {
  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeEv = makeEvent({
    event_uid: 'env-probe-100k',
    process_cmd_line: 'ab'.repeat(50_000),
  });
  sq.loadEvents([probeEv]);
  await dk.loadEvents([probeEv]);
  dsl.loadEvents([probeEv]);

  const measureMinMs = (fn: () => void): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 5; k += 1) {
      const t0 = performance.now();
      fn();
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  };

  const allSixDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ] as const;

  const sevenSurfaceRejects: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly expectRuntimeReject: boolean;
    readonly skipDslDirect?: boolean;
  }> = [
    { label: 'F9b_alt_ab200_0plus', pattern: '(?:a|b)(?:[ab]{200}|0+)0', expectRuntimeReject: true },
    { label: 'F9b_alt_ab1000_0plus', pattern: '(?:a|b)(?:[ab]{1000}|0+)0', expectRuntimeReject: true },
    { label: 'F9b_alt_ab200_cplus', pattern: '(?:a|b)(?:[ab]{200}|c+)0', expectRuntimeReject: true },
    { label: 'F10B_ab_plus_256_a_12', pattern: '[ab]+[ab]{256}a[ab]{12}0', expectRuntimeReject: true },
    { label: 'F10B_ab_plus_256_a_63', pattern: '[ab]+[ab]{256}a[ab]{63}0', expectRuntimeReject: true },
    { label: 'F10E_neg0_1000', pattern: '[^0]{1000}0', expectRuntimeReject: true },
    { label: 'F10E_a_neg0_12', pattern: 'a[^0]{12}0', expectRuntimeReject: true },
    { label: 'F10E_a_neg0_63', pattern: 'a[^0]{63}0', expectRuntimeReject: true },
    { label: 'ab_plus_ab1000', pattern: '[ab]+[ab]{1000}0', expectRuntimeReject: true },
    { label: 'single_a_257', pattern: 'a{257}', expectRuntimeReject: true },
    { label: 'cumul_a200_b121', pattern: 'a{200}b{121}', expectRuntimeReject: true },
    { label: 'over_1000_chars', pattern: `${'[a-z]'.repeat(200)}a`, expectRuntimeReject: false },
    { label: 'over_16_captures', pattern: '(a)'.repeat(17), expectRuntimeReject: false, skipDslDirect: true },
  ];

  try {
    for (const tc of sevenSurfaceRejects) {
      try { compileJsRegExp(tc.pattern); } catch { /* warmup */ }
      try { assertSafeJsRegexPattern(tc.pattern, tc.pattern); } catch { /* warmup */ }
      if (tc.expectRuntimeReject) {
        try { new LinearRegExp(tc.pattern); } catch { /* warmup */ }
      }
    }
    for (const d of allSixDialects) {
      compileSigma(makeReRuleYaml('a{257}'), { dialect: d });
    }

    for (const tc of sevenSurfaceRejects) {
      const yaml = makeReRuleYaml(tc.pattern);

      // 1. compileJsRegExp ('sigma')
      const jsMs = measureMinMs(() => {
        assert.throws(
          () => compileJsRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject ${tc.label}`,
        );
      });
      assert.ok(jsMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp(${tc.label}) took ${jsMs}ms (> 5ms)`);

      // 2. assertSafeJsRegexPattern ('sigma')
      const safeMs = measureMinMs(() => {
        assert.throws(
          () => assertSafeJsRegexPattern(tc.pattern, tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `assertSafeJsRegexPattern should reject ${tc.label}`,
        );
      });
      assert.ok(safeMs <= FAST_GUARD_BUDGET_MS, `assertSafeJsRegexPattern(${tc.label}) took ${safeMs}ms (> 5ms)`);

      // 3. compileLinearOrNativeRegExp ('sigma' and optionally 'runtime')
      const adaptiveMs = measureMinMs(() => {
        assert.throws(
          () => compileLinearOrNativeRegExp(tc.pattern, '', { policy: 'sigma' }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileLinearOrNativeRegExp('sigma') should reject ${tc.label}`,
        );
        if (tc.expectRuntimeReject) {
          assert.throws(
            () => compileLinearOrNativeRegExp(tc.pattern, '', { policy: 'runtime' }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `compileLinearOrNativeRegExp('runtime') should reject ${tc.label}`,
          );
        }
      });
      assert.ok(adaptiveMs <= FAST_GUARD_BUDGET_MS, `compileLinearOrNativeRegExp(${tc.label}) took ${adaptiveMs}ms (> 5ms)`);

      // 4. compileSigma across all 6 dialects
      for (const dialect of allSixDialects) {
        const compMs = measureMinMs(() => {
          const compiled = compileSigma(yaml, { dialect });
          assert.equal(compiled.valid, false, `compileSigma(${dialect}) must reject ${tc.label}`);
          assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        });
        assert.ok(compMs <= FAST_GUARD_BUDGET_MS, `compileSigma(${dialect}, ${tc.label}) took ${compMs}ms (> 5ms)`);
      }

      // 5. SqliteSigmaEngine
      const sqMs = measureMinMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [tc.pattern],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: `Env SQLite ${tc.label}`,
              ruleId: `env-sq-${tc.label}`,
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine must reject ${tc.label}`,
        );
      });
      assert.ok(sqMs <= FAST_GUARD_BUDGET_MS, `SqliteSigmaEngine(${tc.label}) took ${sqMs}ms (> 5ms)`);

      // 6. DuckDbSigmaEngine (compilation fail-closed + refusal on invalid rule evaluation)
      const dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      assert.equal(dkCompiled.valid, false);
      await assert.rejects(
        () => dk.evaluateRule(dkCompiled),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      // 7. InMemoryOpenSearchDslEngine
      if (!tc.skipDslDirect) {
        const dslMs = measureMinMs(() => {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: `env-dsl-${tc.label}`,
                title: `Env DSL ${tc.label}`,
                errors: [],
                compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine must reject ${tc.label}`,
          );
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `InMemoryOpenSearchDslEngine(${tc.label}) took ${dslMs}ms (> 5ms)`);
      } else {
        const dslMs = measureMinMs(() => {
          const res = dsl.evaluateRule({
            valid: true,
            ruleId: `env-dsl-${tc.label}`,
            title: `Env DSL ${tc.label}`,
            errors: [],
            compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
          });
          assert.equal(res.matchedCount, 0);
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `InMemoryOpenSearchDslEngine(${tc.label}) took ${dslMs}ms (> 5ms)`);
      }
    }

    // Lucene expansion > 1000 chars (branch-dot expansion and multi-branch .* expansion) rejects <= 5 ms
    for (const luceneExpandPat of ['.'.repeat(167), `${'a|'.repeat(250)}a`]) {
      const transMs = measureMinMs(() => {
        assert.throws(
          () => translatePcreToLuceneRegexp(luceneExpandPat, []),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
        const compiled = compileSigmaRule(makeReRuleYaml(luceneExpandPat), {
          targetDialect: 'opensearch_dsl',
        });
        assert.equal(compiled.valid, false);
        assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      });
      assert.ok(transMs <= FAST_GUARD_BUDGET_MS, `Lucene >1000 expansion reject took ${transMs}ms (> 5ms)`);
    }
    const rawLuceneOver1000 = 'a'.repeat(1001);
    const dslRawOverMs = measureMinMs(() => {
      assert.throws(
        () =>
          dsl.evaluateRule({
            valid: true,
            ruleId: 'env-dsl-1001',
            title: 'Raw Lucene > 1000',
            errors: [],
            compiledQueryJson: { regexp: { process_cmd_line: rawLuceneOver1000 } },
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    });
    assert.ok(dslRawOverMs <= FAST_GUARD_BUDGET_MS, `Raw Lucene > 1000 took ${dslRawOverMs}ms (> 5ms)`);
  } finally {
    sq.close();
    await dk.close();
  }
});

test('preserves .{1000,}, a{1001,}, wsass, Copy-Item, ProgramData, abcd[abcd]{128}0, D-7 capture stripping, IPv6 CIDRs, and SigmaHQ parity', async () => {
  const allSixDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ] as const;

  let prng = 0x2468ace1;
  const randAbcd100k = Array.from({ length: 100_000 }, () => {
    prng = (Math.imul(prng, 1664525) + 1013904223) >>> 0;
    return 'abcd'[prng & 3]!;
  }).join('');
  const randAb100k = Array.from({ length: 100_000 }, (_, i) => (i % 2 === 0 ? 'a' : 'b')).join('');

  // D-7 boolean capture stripping & escape/class preservation in compileJsRegExp
  for (const capPat of [
    '([ab]+)([ab]{200})0',
    '(?<p>[ab]+)(?<q>[ab]{200})0',
    '(?:^)?([ab]+)([ab]{200})0',
  ]) {
    const { regex } = compileJsRegExp(capPat);
    regex.test('warmup');
    const t0 = performance.now();
    assert.equal(regex.test(randAb100k), false);
    const ms = performance.now() - t0;
    assert.ok(ms <= 25, `D-7 capture-stripped boolean 100KB for ${capPat} took ${ms}ms (> 25ms)`);
    assert.equal(regex.test(`${'ab'.repeat(101)}0`), true);
  }
  assert.equal(compileJsRegExp('([ab])\\1').regex.test('aa'), true);
  assert.equal(compileJsRegExp('([ab])\\1').regex.test('ab'), false);
  assert.equal(compileJsRegExp('(?<tok>[ab])\\k<tok>').regex.test('bb'), true);
  assert.equal(compileJsRegExp('(?<tok>[ab])\\k<tok>').regex.test('ba'), false);
  assert.equal(compileJsRegExp('[a(b)c](d)').regex.test('(d'), true);
  assert.equal(compileJsRegExp('[a\\]b](c)').regex.test(']c'), true);
  assert.doesNotThrow(() => compileJsRegExp('(a)'.repeat(16)));

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();

  const preservedSuite: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly hit: string;
    readonly miss: string;
  }> = [
    {
      label: 'dot_1000_unbounded',
      pattern: '.{1000,}',
      hit: 'x'.repeat(1_000),
      miss: 'x'.repeat(999),
    },
    {
      label: 'wsass',
      pattern: '(?i)\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
      hit: 'runner.exe /dump werfaultsecure.exe 1234',
      miss: 'runner.exe /dump other.exe 1234',
    },
    {
      label: 'Copy-Item',
      pattern: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
      hit: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Windows\\System32',
      miss: 'Copy-Item C:\\Tools\\mod.dll -Destination C:\\Temp\\out',
    },
    {
      label: 'ProgramData',
      pattern: '(?:[Pp]rogram[Dd]ata|%(?:[Ll]ocal)?[Aa]pp[Dd]ata%|\\\\[Aa]pp[Dd]ata\\\\(?:[Ll]ocal(?:[Ll]ow)?|[Rr]oaming))\\\\[^\\\\]{1,256}$',
      hit: 'C:\\ProgramData\\payload.exe',
      miss: 'C:\\Windows\\System32\\cmd.exe',
    },
    {
      label: 'abcd_stride4_128',
      pattern: 'abcd[abcd]{128}0',
      hit: `${'abcd'.repeat(33)}0`,
      miss: randAbcd100k,
    },
  ];

  const evs: OcsfEventRecord[] = [];
  for (const tc of preservedSuite) {
    evs.push(
      makeEvent({ event_uid: `${tc.label}-hit`, process_cmd_line: tc.hit }),
      makeEvent({ event_uid: `${tc.label}-miss`, process_cmd_line: tc.miss }),
    );
  }
  const v6Events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'v6-loopback', src_ip: '::1' }),
    makeEvent({ event_uid: 'v6-doc', src_ip: '2001:db8::1' }),
  ];
  sq.loadEvents([...evs, ...v6Events]);
  await dk.loadEvents([...evs, ...v6Events]);
  dsl.loadEvents([...evs, ...v6Events]);

  try {
    for (const tc of preservedSuite) {
      const yaml = makeReRuleYaml(tc.pattern);
      for (const dialect of allSixDialects) {
        const comp = compileSigma(yaml, { dialect });
        assert.equal(comp.valid, true, `${tc.label} failed in ${dialect}: ${comp.errors.join('; ')}`);
      }
      const rx = compileJsRegExp(tc.pattern).regex;
      assert.equal(rx.test(tc.hit), true, `${tc.label} JS hit`);
      assert.equal(rx.test(tc.miss), false, `${tc.label} JS miss`);

      const sqHits = sq.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'sqlite' })).matchedEventUids;
      const dkHits = (await dk.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'duckdb' }))).matchedEventUids;
      const dslHits = dsl.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' })).matchedEventUids;
      assert.ok(sqHits.includes(`${tc.label}-hit`) && !sqHits.includes(`${tc.label}-miss`), `${tc.label} sqlite eval`);
      assert.ok(dkHits.includes(`${tc.label}-hit`) && !dkHits.includes(`${tc.label}-miss`), `${tc.label} duckdb eval`);
      assert.ok(dslHits.includes(`${tc.label}-hit`) && !dslHits.includes(`${tc.label}-miss`), `${tc.label} dsl eval`);
    }

    // a{1001,} preserved across non-RE2 dialects and cleanly flagged as RE2-unsupported on DuckDB & Sentinel KQL
    const a1001Yaml = makeReRuleYaml('a{1001,}');
    for (const dialect of ['sqlite', 'opensearch_dsl', 'splunk_spl', 'qradar_aql'] as const) {
      assert.equal(compileSigma(a1001Yaml, { dialect }).valid, true, `a{1001,} must compile in ${dialect}`);
    }
    for (const re2Dialect of ['duckdb', 'sentinel_kql'] as const) {
      const a1001Re2 = compileSigma(a1001Yaml, { dialect: re2Dialect });
      assert.equal(a1001Re2.valid, false);
      assert.match(a1001Re2.errors[0] ?? '', /^ERR_SIGMA_REGEX_UNSUPPORTED_RE2:/);
    }

    // IPv6 CIDRs ::/0, ::/74, ::/81, ::/97 preserved with SQLite/DuckDB/DSL parity
    for (const cidr of ['::/0', '::/74', '::/81', '::/97'] as const) {
      const cidrYaml = `
title: Preserved IPv6 CIDR ${cidr}
id: synth-v6-${cidr.replace(/[^a-z0-9]/gi, '_')}
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    SourceIp|cidr: ${JSON.stringify(cidr)}
  condition: sel
`;
      const sqC = compileSigmaRule(cidrYaml, { targetDialect: 'sqlite' });
      const dkC = compileSigmaRule(cidrYaml, { targetDialect: 'duckdb' });
      const dslC = compileSigmaRule(cidrYaml, { targetDialect: 'opensearch_dsl' });
      assert.equal(sqC.valid, true, sqC.errors.join('; '));
      assert.equal(dkC.valid, true, dkC.errors.join('; '));
      assert.equal(dslC.valid, true, dslC.errors.join('; '));
      const expected = cidr === '::/0' ? ['v6-doc', 'v6-loopback'] : ['v6-loopback'];
      assert.deepEqual([...sq.evaluateRule(sqC).matchedEventUids].sort(), expected);
      assert.deepEqual([...(await dk.evaluateRule(dkC)).matchedEventUids].sort(), expected);
      assert.deepEqual([...dsl.evaluateRule(dslC).matchedEventUids].sort(), expected);
    }

    // Conditional SigmaHQ corpus compilation parity when .bench-cache/sigmahq/rules exists
    const sigmahqRulesDir = path.resolve('.bench-cache/sigmahq/rules');
    if (fs.existsSync(sigmahqRulesDir) && fs.statSync(sigmahqRulesDir).isDirectory()) {
      const yamlPaths: string[] = [];
      const walk = (dir: string): void => {
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, ent.name);
          if (ent.isDirectory()) walk(full);
          else if (ent.isFile() && (ent.name.endsWith('.yml') || ent.name.endsWith('.yaml'))) {
            yamlPaths.push(full);
          }
        }
      };
      walk(sigmahqRulesDir);
      assert.equal(yamlPaths.length, 3163, `Expected 3163 SigmaHQ rules, got ${yamlPaths.length}`);
      const ruleYamls = yamlPaths.map((p) => fs.readFileSync(p, 'utf8'));
      const expectedCounts: Record<(typeof allSixDialects)[number], number> = {
        sqlite: 3154,
        duckdb: 3154,
        splunk_spl: 3154,
        sentinel_kql: 3154,
        qradar_aql: 3154,
        opensearch_dsl: 3149,
      };
      for (const dialect of allSixDialects) {
        let validCount = 0;
        for (const y of ruleYamls) {
          if (compileSigma(y, { dialect }).valid) validCount += 1;
        }
        assert.equal(
          validCount,
          expectedCounts[dialect],
          `SigmaHQ valid count mismatch for ${dialect}: got ${validCount}, expected ${expectedCounts[dialect]}`,
        );
      }
    }
  } finally {
    sq.close();
    await dk.close();
  }
});

const mkNonSipserCaptureSpanPattern = (k: number, n: number): string =>
  `([ab]+)${'([ab])'.repeat(k - 2)}([ab]{${n}})0`;

const measureMinAfterWarmupMs = (fn: () => void): number => {
  for (let w = 0; w < 5; w += 1) {
    fn();
  }
  let best = Number.POSITIVE_INFINITY;
  for (let r = 0; r < 5; r += 1) {
    const t0 = performance.now();
    fn();
    best = Math.min(best, performance.now() - t0);
  }
  return best;
};

test('enforces D-9 compiled-bytecode PikeVM bounds (<= 2600 work, minCap 0, base 4, span 328, dfs 80, insts 1200, jmp+split 400) <= 5 ms across all 7 surfaces', async () => {
  assert.equal(MAX_CAPTURE_WORK_BUDGET, 2_600);
  assert.equal(MIN_CAPTURE_GUARD, 0);
  assert.equal(CAPTURE_WORK_BASE_WEIGHT, 4);
  assert.equal(MAX_CAPTURE_EFFECTIVE_SPAN, 328);
  assert.equal(MAX_RUNTIME_DFS_OPS, 80);
  assert.equal(MAX_PIKE_PROGRAM_INSTS, 1_200);
  assert.equal(MAX_PIKE_SPLIT_JMP_OPS, 400);
  assert.equal(MAX_DEAD_TRACE_ENTRIES, 32_768);
  assert.equal(MAX_RUNTIME_CAPTURE_GROUPS, 32);
  assert.equal(MIN_SPAN_GUARD, 64);

  const allSixDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ] as const;

  const captureBudgetVectors: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly skipDslDirect?: boolean;
    readonly allowLuceneCompileReject?: boolean;
  }> = [
    { label: '6cap_256', pattern: mkNonSipserCaptureSpanPattern(6, 256), skipDslDirect: true },
    { label: '8cap_256', pattern: mkNonSipserCaptureSpanPattern(8, 256), skipDslDirect: true },
    { label: '9cap_256', pattern: mkNonSipserCaptureSpanPattern(9, 256), skipDslDirect: true },
    { label: '10cap_256', pattern: mkNonSipserCaptureSpanPattern(10, 256), skipDslDirect: true },
    { label: '12cap_256', pattern: mkNonSipserCaptureSpanPattern(12, 256), skipDslDirect: true },
    { label: '16cap_150', pattern: mkNonSipserCaptureSpanPattern(16, 150), skipDslDirect: true },
    { label: '16cap_200', pattern: mkNonSipserCaptureSpanPattern(16, 200), skipDslDirect: true },
    { label: '16cap_256', pattern: mkNonSipserCaptureSpanPattern(16, 256), skipDslDirect: true },
    { label: '32cap_120', pattern: mkNonSipserCaptureSpanPattern(32, 120), skipDslDirect: true },
    { label: '32cap_200', pattern: mkNonSipserCaptureSpanPattern(32, 200), skipDslDirect: true },
    { label: '33cap_120', pattern: mkNonSipserCaptureSpanPattern(33, 120), skipDslDirect: true },
    { label: '48cap_span60', pattern: mkNonSipserCaptureSpanPattern(48, 12), skipDslDirect: true },
    { label: '60cap_span61', pattern: `([ab]+)${'([ab])'.repeat(59)}0`, skipDslDirect: true },
    { label: 'empty_200_ab0', pattern: `${'()'.repeat(200)}[ab]+0`, skipDslDirect: true },
    { label: 'cqa2a_opt_0_256', pattern: '([ab]+)([ab]){0,256}0', skipDslDirect: true },
    { label: 'cqa2a_opt_1_200', pattern: '([ab]+)(?:(a)){1,200}0', skipDslDirect: true },
    { label: 'cqa2a_3cap_rep150', pattern: '(?:(a)[bc]){150}(?:(d)|(e))[fg]{50}0', skipDslDirect: true },
    { label: 'cqa2b_4cap_unrolled_250', pattern: `([ab]+)([ab])([ab])([ab]{256})${'.'.repeat(250)}0` },
    { label: 'cqa2b_1cap_unrolled_510', pattern: `([ab]+)${'.'.repeat(510)}0` },
    { label: 'cqa2b_4cap_unrolled_970', pattern: `([ab]+)([ab])([ab])([ab])${'.'.repeat(970)}0` },
    { label: 'jmp_amp_brace_1900', pattern: '([ab]+)(?:){1900}0' },
    { label: 'jmp_amp_brace_450', pattern: '([ab]+)(?:){450}0' },
    { label: '0cap_zerowidth_330', pattern: `[ab]+(?:a?){0,1}${'.'.repeat(330)}0` },
    { label: '0cap_nonword_chain_81', pattern: `[ab]+${'a\\B'.repeat(81)}0`, allowLuceneCompileReject: true },
    { label: '0cap_unrolled_513', pattern: `[ab]+${'.'.repeat(513)}0` },
    { label: 'unbounded_min_2049', pattern: 'a{2049,}' },
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const probeEv = makeEvent({
    event_uid: 'cap-span-probe-100k',
    process_cmd_line: 'ab'.repeat(50_000),
  });
  sq.loadEvents([probeEv]);
  await dk.loadEvents([probeEv]);
  dsl.loadEvents([probeEv]);

  try {
    for (const tc of captureBudgetVectors) {
      const yaml = makeReRuleYaml(tc.pattern);

      // 1. compileJsRegExp ('sigma')
      const jsSigmaMs = measureMinAfterWarmupMs(() => {
        assert.throws(
          () => compileJsRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject ${tc.label}`,
        );
      });
      assert.ok(jsSigmaMs <= FAST_GUARD_BUDGET_MS, `compileJsRegExp(${tc.label}) took ${jsSigmaMs}ms (> 5ms)`);

      // 2. assertSafeJsRegexPattern ('sigma')
      const safePatMs = measureMinAfterWarmupMs(() => {
        assert.throws(
          () => assertSafeJsRegexPattern(tc.pattern, tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `assertSafeJsRegexPattern should reject ${tc.label}`,
        );
      });
      assert.ok(safePatMs <= FAST_GUARD_BUDGET_MS, `assertSafeJsRegexPattern(${tc.label}) took ${safePatMs}ms (> 5ms)`);

      // 3. new LinearRegExp ('runtime') + compileLinearOrNativeRegExp ('sigma' and 'runtime')
      const linearRuntimeMs = measureMinAfterWarmupMs(() => {
        assert.throws(
          () => new LinearRegExp(tc.pattern),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `new LinearRegExp should reject ${tc.label}`,
        );
        assert.throws(
          () => compileLinearOrNativeRegExp(tc.pattern, '', { policy: 'sigma' }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileLinearOrNativeRegExp('sigma') should reject ${tc.label}`,
        );
        assert.throws(
          () => compileLinearOrNativeRegExp(tc.pattern, '', { policy: 'runtime' }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileLinearOrNativeRegExp('runtime') should reject ${tc.label}`,
        );
      });
      assert.ok(linearRuntimeMs <= FAST_GUARD_BUDGET_MS, `LinearRegExp/adaptive(${tc.label}) took ${linearRuntimeMs}ms (> 5ms)`);

      // 4. compileSigma across all 6 dialects
      for (const dialect of allSixDialects) {
        const compMs = measureMinAfterWarmupMs(() => {
          const compiled = compileSigma(yaml, { dialect });
          assert.equal(compiled.valid, false, `compileSigma(${dialect}) must reject ${tc.label}`);
          const expectedCodeRe =
            tc.allowLuceneCompileReject && dialect === 'opensearch_dsl'
              ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_LUCENE)/
              : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
          assert.match(compiled.errors[0] ?? '', expectedCodeRe);
        });
        assert.ok(compMs <= FAST_GUARD_BUDGET_MS, `compileSigma(${dialect}, ${tc.label}) took ${compMs}ms (> 5ms)`);
      }

      // 5. SqliteSigmaEngine.evaluateRule
      const sqMs = measureMinAfterWarmupMs(() => {
        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [tc.pattern],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: `Capture Span SQLite ${tc.label}`,
              ruleId: `cap-sq-${tc.label}`,
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine must reject ${tc.label}`,
        );
      });
      assert.ok(sqMs <= FAST_GUARD_BUDGET_MS, `SqliteSigmaEngine(${tc.label}) took ${sqMs}ms (> 5ms)`);

      // 6. DuckDbSigmaEngine (compile fail-closed ERR_SIGMA_REGEX_REDOS_REJECTED + evaluateRule ERR_SIGMA_EVAL_INVALID_RULE)
      let dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      const dkCompileMs = measureMinAfterWarmupMs(() => {
        dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
        assert.equal(dkCompiled.valid, false, `DuckDB compileSigmaRule must reject ${tc.label}`);
        assert.match(dkCompiled.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      });
      assert.ok(dkCompileMs <= FAST_GUARD_BUDGET_MS, `DuckDb compileSigmaRule(${tc.label}) took ${dkCompileMs}ms (> 5ms)`);
      await assert.rejects(
        () => dk.evaluateRule(dkCompiled),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
      );

      // 7. InMemoryOpenSearchDslEngine.evaluateRule
      if (tc.skipDslDirect) {
        const dslMs = measureMinAfterWarmupMs(() => {
          const res = dsl.evaluateRule({
            valid: true,
            ruleId: `cap-dsl-${tc.label}`,
            title: `Capture Span DSL ${tc.label}`,
            errors: [],
            compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
          });
          assert.equal(res.matchedCount, 0);
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `InMemoryOpenSearchDslEngine(${tc.label}) took ${dslMs}ms (> 5ms)`);
      } else {
        const dslMs = measureMinAfterWarmupMs(() => {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: `cap-dsl-${tc.label}`,
                title: `Capture Span DSL ${tc.label}`,
                errors: [],
                compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine must reject ${tc.label}`,
          );
        });
        assert.ok(dslMs <= FAST_GUARD_BUDGET_MS, `InMemoryOpenSearchDslEngine(${tc.label}) took ${dslMs}ms (> 5ms)`);
      }
    }
  } finally {
    sq.close();
    await dk.close();
  }
});

test('preserves accepted multi-capture boundaries (4cap_256, 16cap_80, 16x(a)), >32-minterm short spans, and native SyntaxError behavior', async () => {
  const allSixDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ] as const;

  const preservedMultiCaps: ReadonlyArray<{
    readonly label: string;
    readonly pattern: string;
    readonly captureCount: number;
    readonly hit: string;
    readonly miss: string;
    readonly expectLinear: boolean;
  }> = [
    {
      label: '4cap_256',
      pattern: mkNonSipserCaptureSpanPattern(4, 256),
      captureCount: 4,
      hit: `${'ab'.repeat(130)}0`,
      miss: 'ab'.repeat(5_000),
      expectLinear: true,
    },
    {
      label: '16cap_80',
      pattern: mkNonSipserCaptureSpanPattern(16, 80),
      captureCount: 16,
      hit: `${'ab'.repeat(48)}0`,
      miss: 'ab'.repeat(5_000),
      expectLinear: true,
    },
    {
      label: '16x_single_cap_a',
      pattern: '(a)'.repeat(16),
      captureCount: 16,
      hit: 'a'.repeat(16),
      miss: 'a'.repeat(15),
      expectLinear: false,
    },
    {
      label: 'cqa2a_mandatory_prefix_256',
      pattern: '([ab]+)([ab]){256}0',
      captureCount: 2,
      hit: `${'ab'.repeat(130)}0`,
      miss: 'ab'.repeat(5_000),
      expectLinear: true,
    },
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  const evs: OcsfEventRecord[] = [];
  for (const tc of preservedMultiCaps) {
    evs.push(
      makeEvent({ event_uid: `${tc.label}-hit`, process_cmd_line: tc.hit }),
      makeEvent({ event_uid: `${tc.label}-miss`, process_cmd_line: tc.miss }),
    );
  }
  const bitSplit = buildBitSplitMultiRangePattern();
  const bitHit = `ab${bitSplit.prefixSample}${'ab'.repeat(20)}0`;
  const bitMiss100k = bitSplit.cycleChunk
    .repeat(Math.ceil(100_000 / bitSplit.cycleChunk.length))
    .slice(0, 100_000);
  evs.push(
    makeEvent({ event_uid: 'bit611-shortspan-hit', process_cmd_line: bitHit }),
    makeEvent({ event_uid: 'bit611-shortspan-miss', process_cmd_line: bitMiss100k }),
  );
  sq.loadEvents(evs);
  await dk.loadEvents(evs);
  dsl.loadEvents(evs);

  try {
    for (const tc of preservedMultiCaps) {
      assert.equal(analyzeJsRegexSafety(tc.pattern, '', { policy: 'sigma' }).safe, true);
      assert.equal(analyzeJsRegexSafety(tc.pattern, '', { policy: 'runtime' }).safe, true);

      const compiledJs = compileJsRegExp(tc.pattern).regex;
      assert.equal(compiledJs instanceof LinearRegExp, tc.expectLinear, `${tc.label} compileJsRegExp engine`);
      assert.equal(compiledJs.test(tc.hit), true);
      assert.equal(compiledJs.test(tc.miss), false);

      const adaptive = compileLinearOrNativeRegExp(tc.pattern, '', { policy: 'sigma' });
      assert.equal(adaptive instanceof LinearRegExp, tc.expectLinear, `${tc.label} adaptive engine`);
      const linear = new LinearRegExp(tc.pattern);
      assert.equal(linear.test(tc.hit), true);
      assert.equal(linear.test(tc.miss), false);
      const execMatch = linear.exec(tc.hit);
      assert.ok(execMatch !== null, `${tc.label} LinearRegExp.exec must match hit`);
      assert.equal(execMatch[0], tc.hit);
      assert.equal(execMatch.length, tc.captureCount + 1);
      for (let c = 1; c <= tc.captureCount; c += 1) {
        const capVal = execMatch[c];
        assert.ok(typeof capVal === 'string' && capVal.length >= 1, `${tc.label} cap ${c}`);
      }

      const yaml = makeReRuleYaml(tc.pattern);
      for (const dialect of allSixDialects) {
        const comp = compileSigma(yaml, { dialect });
        assert.equal(comp.valid, true, `${tc.label} failed in ${dialect}: ${comp.errors.join('; ')}`);
      }
      const sqHits = sq.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'sqlite' })).matchedEventUids;
      const dkHits = (await dk.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'duckdb' }))).matchedEventUids;
      const dslHits = dsl.evaluateRule(compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' })).matchedEventUids;
      assert.ok(sqHits.includes(`${tc.label}-hit`) && !sqHits.includes(`${tc.label}-miss`), `${tc.label} sqlite`);
      assert.ok(dkHits.includes(`${tc.label}-hit`) && !dkHits.includes(`${tc.label}-miss`), `${tc.label} duckdb`);
      assert.ok(dslHits.includes(`${tc.label}-hit`) && !dslHits.includes(`${tc.label}-miss`), `${tc.label} dsl`);
    }

    // 611-class [ab]+[ab]{40}0 (effectiveSpan < 64) remains accepted across all 6 dialects and 3 engines
    const bitPart = buildMintermPartition(parseJsRegexAst(bitSplit.pattern, '').ast);
    assert.ok(bitPart.numRuntimeClasses > 512, `Expected > 512 minterms, got ${bitPart.numRuntimeClasses}`);
    const bitRx = new LinearRegExp(bitSplit.pattern);
    const bitMissMs = measureMinAfterWarmupMs(() => {
      assert.equal(bitRx.test(bitMiss100k), false);
    });
    assert.ok(bitMissMs <= FAST_GUARD_BUDGET_MS, `611-class 100KB miss took ${bitMissMs}ms (> 5ms)`);
    assert.equal(bitRx.test(bitHit), true);
    const bitYaml = makeReRuleYaml(bitSplit.pattern);
    for (const dialect of allSixDialects) {
      assert.equal(compileSigma(bitYaml, { dialect }).valid, true, `611-class failed in ${dialect}`);
    }
    assert.ok(sq.evaluateRule(compileSigmaRule(bitYaml, { targetDialect: 'sqlite' })).matchedEventUids.includes('bit611-shortspan-hit'));
    assert.ok((await dk.evaluateRule(compileSigmaRule(bitYaml, { targetDialect: 'duckdb' }))).matchedEventUids.includes('bit611-shortspan-hit'));
    assert.ok(dsl.evaluateRule(compileSigmaRule(bitYaml, { targetDialect: 'opensearch_dsl' })).matchedEventUids.includes('bit611-shortspan-hit'));

    // Native SyntaxError preserved on unclosed groups and unsupported inline-flag modifiers under new LinearRegExp & adaptive compiler
    assert.throws(() => new LinearRegExp('('.repeat(40)), SyntaxError);
    assert.throws(() => compileLinearOrNativeRegExp('('.repeat(40)), SyntaxError);
    assert.throws(() => compileLinearOrNativeRegExp(`(?i)${'(a)'.repeat(35)}`), SyntaxError);
    assert.equal(analyzeJsRegexSafety('('.repeat(40)).supportedForNfa, false);

    let supportsScopedModifiers = true;
    try {
      new RegExp('(?i:a)');
    } catch {
      supportsScopedModifiers = false;
    }
    const scopedHighCap = `(?i:${'(a)'.repeat(35)})`;
    if (supportsScopedModifiers) {
      assert.throws(
        () => new LinearRegExp(scopedHighCap),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    } else {
      assert.throws(() => new LinearRegExp(scopedHighCap), SyntaxError);
    }

    // D-9: Unrolled OP_JMP amplification (> 1200 insts / > 400 split+jmp) and 0-cap runtime > 512 reject <= 5 ms
    for (const [label, pat] of [
      ['jmp_amp_repeat_1900', `([ab]+)${'(?:)'.repeat(1900)}0`],
      ['jmp_amp_repeat_450', `([ab]+)${'(?:)'.repeat(450)}0`],
      ['0cap_runtime_a513', 'a'.repeat(513)],
    ] as const) {
      for (const invoke of [
        () => analyzeJsRegexSafety(pat, '', { policy: 'runtime' }),
        () => analyzeJsRegexSafety(pat, '', { policy: 'sigma' }),
        () => compileLinearOrNativeRegExp(pat, '', { policy: 'runtime' }),
        () => new LinearRegExp(pat),
      ]) {
        const ms = measureMinAfterWarmupMs(() => {
          assert.throws(
            invoke,
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `Expected ERR_SIGMA_REGEX_REDOS_REJECTED for ${label}`,
          );
        });
        assert.ok(ms <= FAST_GUARD_BUDGET_MS, `${label} took ${ms}ms (> 5ms)`);
      }
    }

    // D-9: V8-valid /u & /v fail-closed rejections across runtime & sigma + invalid /u SyntaxError preservation
    for (const uFlag of ['u', 'v'] as const) {
      for (const validUnicodePat of [
        '^(?:a|\\p{ASCII_Hex_Digit})+b',
        '^(?:a|\\u{61}+)+b',
        '^(?:[😀-🤖]|😀)+b',
      ]) {
        for (const invoke of [
          () => analyzeJsRegexSafety(validUnicodePat, uFlag, { policy: 'runtime' }),
          () => analyzeJsRegexSafety(validUnicodePat, uFlag, { policy: 'sigma' }),
          () => compileLinearOrNativeRegExp(validUnicodePat, uFlag, { policy: 'runtime' }),
          () => compileLinearOrNativeRegExp(validUnicodePat, uFlag, { policy: 'sigma' }),
          () => new LinearRegExp(validUnicodePat, uFlag),
        ]) {
          const ms = measureMinAfterWarmupMs(() => {
            assert.throws(
              invoke,
              (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
              `Expected /${uFlag} rejection for ${validUnicodePat}`,
            );
          });
          assert.ok(ms <= FAST_GUARD_BUDGET_MS, `/${uFlag} reject for ${validUnicodePat} took ${ms}ms (> 5ms)`);
        }
      }
      assert.throws(() => new LinearRegExp('^(?:a|\\p{Invalid_Prop_XYZ})+b', uFlag), SyntaxError);
      assert.throws(() => compileLinearOrNativeRegExp('^(?:a|\\p{Invalid_Prop_XYZ})+b', uFlag), SyntaxError);
      assert.throws(() => compileLinearOrNativeRegExp('^(?:a|\\p{Invalid_Prop_XYZ})+b', uFlag, { policy: 'sigma' }), SyntaxError);
    }

    // D-9: 'sigma' Unicode property escape rejections (\p{...}, \p{sc:Latin}, \pL, \PL, [\p{sc:Latin}])
    for (const sigmaPropPat of [
      '^(?:a|\\p{ASCII_Hex_Digit})+b',
      '\\p{sc:Latin}',
      '\\pL',
      '\\PL',
      '[\\p{sc:Latin}]',
      '(?i)\\pL',
    ]) {
      assert.throws(
        () => compileJsRegExp(sigmaPropPat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      assert.throws(
        () => assertSafeJsRegexPattern(sigmaPropPat, sigmaPropPat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      assert.throws(
        () => analyzeJsRegexSafety(sigmaPropPat, '', { policy: 'sigma' }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      for (const dialect of allSixDialects) {
        const comp = compileSigma(makeReRuleYaml(sigmaPropPat), { dialect });
        assert.equal(comp.valid, false, `Expected sigma property reject on ${dialect} for ${sigmaPropPat}`);
        assert.match(comp.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
      }
    }

    // Preserved \p{1,2} quantifier syntax, non-/u 'runtime' \pL literal semantics, and a{2048,} Shift-And boundary
    const pQuant = compileJsRegExp('\\p{1,2}').regex;
    assert.equal(pQuant.test('p'), true);
    assert.equal(pQuant.test('pp'), true);
    assert.equal(pQuant.test('q'), false);
    const nonUnicodePropRuntime = new LinearRegExp('(?:\\pL)+');
    assert.equal(nonUnicodePropRuntime.test('pLpL'), true);
    assert.equal(nonUnicodePropRuntime.test('a'), false);
    const a2048 = compileJsRegExp('a{2048,}').regex;
    assert.equal(a2048.test('a'.repeat(2048)), true);
    assert.equal(a2048.test('a'.repeat(2047)), false);
  } finally {
    sq.close();
    await dk.close();
  }
});
