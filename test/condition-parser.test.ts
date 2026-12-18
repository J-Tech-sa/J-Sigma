// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic Sigma Condition AST Parser, Quantifier Glob, Nesting Depth
 * & Multi-Engine Lowering Tests.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  compileRuleToDialectQuery,
  compileSigmaRule,
  compileSigmaRuleToOpenSearchDsl,
  compileSigmaRuleToSql,
  compileSigmaRuleWithPlugin,
  compileValidatedDetectionRule,
  compileValidatedDetectionRuleToOpenSearchDsl,
  type ConditionAst,
  DuckDbSigmaEngine,
  InMemoryOpenSearchDslEngine,
  isSigmaError,
  kqlDialectPlugin,
  matchSelectionGlob,
  MAX_CONDITION_DEPTH,
  MAX_CONDITION_TOKENS,
  type OcsfEventRecord,
  parseCondition,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  splunkSplDialectPlugin,
  SqliteSigmaEngine,
  tokenizeCondition,
} from '../src/index.js';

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
    logsource_product: 'linux',
    process_name: '/usr/bin/bash',
    process_cmd_line: 'bash -c id',
    parent_process_name: '/usr/sbin/sshd',
    parent_cmd_line: 'sshd: synth_user',
    original_file_name: 'bash',
    actor_user_name: 'synth_user',
    host_name: 'LIN-SYNTH-01',
    src_ip: '198.51.100.10',
    dst_ip: '203.0.113.50',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'synthetic linux process creation',
    ...overrides,
  };
}

test('enforces operator precedence (not > and > or) and parenthesized grouping', () => {
  assert.deepEqual(parseCondition('a or b and not c'), {
    kind: 'or',
    left: { kind: 'ident', name: 'a' },
    right: {
      kind: 'and',
      left: { kind: 'ident', name: 'b' },
      right: { kind: 'not', operand: { kind: 'ident', name: 'c' } },
    },
  });

  assert.deepEqual(parseCondition('not a and b'), {
    kind: 'and',
    left: { kind: 'not', operand: { kind: 'ident', name: 'a' } },
    right: { kind: 'ident', name: 'b' },
  });

  assert.deepEqual(parseCondition('not (a and b)'), {
    kind: 'not',
    operand: {
      kind: 'and',
      left: { kind: 'ident', name: 'a' },
      right: { kind: 'ident', name: 'b' },
    },
  });

  assert.deepEqual(parseCondition('(a or b) and not (c or d)'), {
    kind: 'and',
    left: {
      kind: 'or',
      left: { kind: 'ident', name: 'a' },
      right: { kind: 'ident', name: 'b' },
    },
    right: {
      kind: 'not',
      operand: {
        kind: 'or',
        left: { kind: 'ident', name: 'c' },
        right: { kind: 'ident', name: 'd' },
      },
    },
  });
});

test('parses case-insensitive keywords (AND, OR, NOT, OF, THEM, ALL) and array conditions', () => {
  assert.deepEqual(parseCondition('sel_a AND NOT sel_b OR sel_c'), {
    kind: 'or',
    left: {
      kind: 'and',
      left: { kind: 'ident', name: 'sel_a' },
      right: { kind: 'not', operand: { kind: 'ident', name: 'sel_b' } },
    },
    right: { kind: 'ident', name: 'sel_c' },
  });

  assert.deepEqual(parseCondition('sel_a AnD nOt sel_b'), {
    kind: 'and',
    left: { kind: 'ident', name: 'sel_a' },
    right: { kind: 'not', operand: { kind: 'ident', name: 'sel_b' } },
  });

  assert.deepEqual(parseCondition('1 OF THEM'), {
    kind: 'quantifier',
    count: 1,
    target: 'them',
  });
  assert.deepEqual(parseCondition('ALL OF SEL*'), {
    kind: 'quantifier',
    count: 'all',
    target: 'SEL*',
  });

  assert.deepEqual(parseCondition(['sel_1 and sel_2', 'sel_3']), {
    kind: 'or',
    left: {
      kind: 'and',
      left: { kind: 'ident', name: 'sel_1' },
      right: { kind: 'ident', name: 'sel_2' },
    },
    right: { kind: 'ident', name: 'sel_3' },
  });
});

test('parses quantifier AST nodes for 1/2/all of them and sel*', () => {
  assert.deepEqual(parseCondition('1 of them'), {
    kind: 'quantifier',
    count: 1,
    target: 'them',
  });
  assert.deepEqual(parseCondition('all of them'), {
    kind: 'quantifier',
    count: 'all',
    target: 'them',
  });
  assert.deepEqual(parseCondition('2 of them'), {
    kind: 'quantifier',
    count: 2,
    target: 'them',
  });
  assert.deepEqual(parseCondition('1 of sel*'), {
    kind: 'quantifier',
    count: 1,
    target: 'sel*',
  });
  assert.deepEqual(parseCondition('all of sel*'), {
    kind: 'quantifier',
    count: 'all',
    target: 'sel*',
  });
  assert.deepEqual(parseCondition('2 of sel*'), {
    kind: 'quantifier',
    count: 2,
    target: 'sel*',
  });
});

test('matches single-character ? selection globs accurately in matchSelectionGlob, parseCondition, and compiled rules', () => {
  const candidates = ['sel1', 'sel2', 'selA', 'sel10', 'sel', 'sel_1'];
  assert.deepEqual(matchSelectionGlob('sel?', candidates), ['sel1', 'sel2', 'selA']);
  assert.deepEqual(matchSelectionGlob('sel_?', candidates), ['sel_1']);
  assert.deepEqual(matchSelectionGlob('s?l*', ['sal_1', 'sbl_22', 's_1']), ['sal_1', 'sbl_22']);
  // Literal '.' inside glob pattern must be escaped properly (does not match arbitrary char)
  assert.deepEqual(matchSelectionGlob('sel.?', ['sel.1', 'selX1', 'sel.10']), ['sel.1']);

  assert.deepEqual(parseCondition('1 of sel?'), {
    kind: 'quantifier',
    count: 1,
    target: 'sel?',
  });

  const globRuleYaml = `
title: Single-Char Question Glob Rule
logsource:
  product: linux
  category: process_creation
detection:
  sel1:
    CommandLine|contains: id
  sel2:
    CommandLine|contains: uname
  sel10:
    CommandLine|contains: echo
  condition: 1 of sel?
`;
  const compiled = compileSigmaRule(globRuleYaml, { targetDialect: 'sqlite' });
  assert.equal(compiled.valid, true, compiled.errors.join('; '));
  // sel10 must NOT be included in '1 of sel?'
  assert.deepEqual(compiled.detectionParams, ['%id%', '%uname%']);
});

test('accepts dotted selection identifiers (filter_main_mdadm.conf) while rejecting .., trailing ., and leading . fail-closed', () => {
  const validIdents = ['filter_main_mdadm.conf', 'sel.v1.part_a', 'filter_1.cfg'];
  for (const id of validIdents) {
    assert.deepEqual(parseCondition(id), { kind: 'ident', name: id });
  }
  assert.deepEqual(parseCondition('1 of filter_main_*.conf'), {
    kind: 'quantifier',
    count: 1,
    target: 'filter_main_*.conf',
  });

  const dottedRuleYaml = `
title: Dotted Selection Identifier Rule
logsource:
  product: linux
  category: process_creation
detection:
  sel_main:
    CommandLine|contains: mdadm
  filter_main_mdadm.conf:
    ParentImage|endswith: /systemd
  condition: sel_main and not filter_main_mdadm.conf
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(dottedRuleYaml, { targetDialect: dialect });
    assert.equal(res.valid, true, res.errors.join('; '));
  }

  for (const badIdent of ['..', 'sel..bad', 'sel.', '.sel', '.']) {
    assert.throws(
      () => tokenizeCondition(badIdent),
      /ERR_SIGMA_CONDITION_SYNTAX/,
      `tokenizeCondition must reject '${badIdent}'`,
    );
    assert.throws(
      () => parseCondition(badIdent),
      /ERR_SIGMA_CONDITION_SYNTAX/,
      `parseCondition must reject '${badIdent}'`,
    );
    const badCondYaml = `
title: Bad Dotted Condition
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(badIdent)}
`;
    assert.equal(compileSigmaRule(badCondYaml, { targetDialect: 'sqlite' }).valid, false);
  }
});

test('enforces MAX_CONDITION_DEPTH = 64 boundary for parenthesized nesting (64 passes vs 65 and 100 fail)', () => {
  assert.equal(MAX_CONDITION_DEPTH, 64);

  const depth64 = `${'('.repeat(64)}sel${')'.repeat(64)}`;
  const depth65 = `${'('.repeat(65)}sel${')'.repeat(65)}`;
  const depth100 = `${'('.repeat(100)}sel${')'.repeat(100)}`;

  assert.deepEqual(parseCondition(depth64), { kind: 'ident', name: 'sel' });
  assert.throws(() => parseCondition(depth65), /ERR_SIGMA_CONDITION_SYNTAX/);
  assert.throws(() => parseCondition(depth100), /ERR_SIGMA_CONDITION_SYNTAX/);

  const okCompiled = compileSigmaRule(
    `
title: Depth 64 Parens
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(depth64)}
`,
    { targetDialect: 'sqlite' },
  );
  assert.equal(okCompiled.valid, true, okCompiled.errors.join('; '));

  for (const over of [depth65, depth100]) {
    const overCompiled = compileSigmaRule(
      `
title: Over Depth Parens
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(over)}
`,
      { targetDialect: 'sqlite' },
    );
    assert.equal(overCompiled.valid, false);
    assert.match(overCompiled.errors[0] ?? '', /ERR_SIGMA_CONDITION_SYNTAX/);
  }
});

test('enforces MAX_CONDITION_DEPTH = 64 boundary for chained not nesting (64 passes vs 65 and 100 fail)', () => {
  const not64 = `${'not '.repeat(64)}sel`;
  const not65 = `${'not '.repeat(65)}sel`;
  const not100 = `${'not '.repeat(100)}sel`;

  const ast64 = parseCondition(not64);
  assert.equal(ast64.kind, 'not');

  assert.throws(() => parseCondition(not65), /ERR_SIGMA_CONDITION_SYNTAX/);
  assert.throws(() => parseCondition(not100), /ERR_SIGMA_CONDITION_SYNTAX/);

  const okCompiled = compileSigmaRule(
    `
title: Depth 64 Chained Not
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(not64)}
`,
    { targetDialect: 'opensearch_dsl' },
  );
  assert.equal(okCompiled.valid, true, okCompiled.errors.join('; '));

  for (const over of [not65, not100]) {
    const overCompiled = compileSigmaRule(
      `
title: Over Depth Chained Not
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(over)}
`,
      { targetDialect: 'opensearch_dsl' },
    );
    assert.equal(overCompiled.valid, false);
    assert.match(overCompiled.errors[0] ?? '', /ERR_SIGMA_CONDITION_SYNTAX/);
  }
});

test('enforces MAX_CONDITION_DEPTH = 64 boundary for mixed parentheses and not nesting (64 passes vs 65 and 100 fail)', () => {
  const mixed64 = `${'not ('.repeat(32)}sel${')'.repeat(32)}`;
  const mixed65WithNot = `${'not ('.repeat(32)}not sel${')'.repeat(32)}`;
  const mixed65WithParen = `${'not ('.repeat(32)}(sel)${')'.repeat(32)}`;
  const mixed100 = `${'not ('.repeat(50)}sel${')'.repeat(50)}`;

  const ast64 = parseCondition(mixed64);
  assert.equal(ast64.kind, 'not');

  assert.throws(() => parseCondition(mixed65WithNot), /ERR_SIGMA_CONDITION_SYNTAX/);
  assert.throws(() => parseCondition(mixed65WithParen), /ERR_SIGMA_CONDITION_SYNTAX/);
  assert.throws(() => parseCondition(mixed100), /ERR_SIGMA_CONDITION_SYNTAX/);

  const okCompiled = compileSigmaRule(
    `
title: Depth 64 Mixed Not + Paren
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(mixed64)}
`,
    { targetDialect: 'duckdb' },
  );
  assert.equal(okCompiled.valid, true, okCompiled.errors.join('; '));

  for (const over of [mixed65WithNot, mixed65WithParen, mixed100]) {
    const overCompiled = compileSigmaRule(
      `
title: Over Depth Mixed
logsource:
  product: linux
detection:
  sel:
    CommandLine: id
  condition: ${JSON.stringify(over)}
`,
      { targetDialect: 'duckdb' },
    );
    assert.equal(overCompiled.valid, false);
    assert.match(overCompiled.errors[0] ?? '', /ERR_SIGMA_CONDITION_SYNTAX/);
  }
});

test('rejects glob quantifiers matching zero selections with ERR_SIGMA_QUANTIFIER_EMPTY', () => {
  const emptyQuantifierYaml = `
title: Empty Glob Quantifier
logsource:
  product: linux
detection:
  sel_alpha:
    CommandLine: id
  condition: 1 of nonexistent_*
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(emptyQuantifierYaml, { targetDialect: dialect });
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_QUANTIFIER_EMPTY/);
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(emptyQuantifierYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_QUANTIFIER_EMPTY/);
  }
});

test('rejects quantifier counts exceeding matched selections with ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES', () => {
  const exceedsYaml = `
title: Quantifier Exceeds Matches
logsource:
  product: linux
detection:
  sel_1:
    CommandLine|contains: id
  sel_2:
    CommandLine|contains: uname
  other:
    Image|endswith: /bash
  condition: 5 of sel_*
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(exceedsYaml, { targetDialect: dialect });
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES/);
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(exceedsYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES/);
  }
});

test('rejects zero-count quantifiers (0 of them, 0 of sel*) with ERR_SIGMA_CONDITION_SYNTAX', () => {
  assert.throws(() => parseCondition('0 of them'), /ERR_SIGMA_CONDITION_SYNTAX/);
  assert.throws(() => parseCondition('0 of sel*'), /ERR_SIGMA_CONDITION_SYNTAX/);

  for (const zeroCond of ['0 of them', '0 of sel*']) {
    const res = compileSigmaRule(
      `
title: Zero Quantifier
logsource:
  product: linux
detection:
  sel1:
    CommandLine: id
  condition: ${zeroCond}
`,
      { targetDialect: 'sqlite' },
    );
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_CONDITION_SYNTAX/);
  }
});

test('rejects bare wildcard identifiers without <N|all> of quantifier syntax', () => {
  for (const bareWildcard of ['sel*', 'sel?', '1 of them and filter_*']) {
    assert.throws(() => parseCondition(bareWildcard), /ERR_SIGMA_CONDITION_SYNTAX/);
  }
});

test('rejects malformed condition syntax (unclosed parens, trailing tokens, empty inputs, bare operators, invalid characters)', () => {
  const invalidConditions: Array<string | string[]> = [
    '',
    '   \t\n  ',
    [],
    '(sel1 and sel2',
    '((sel1)',
    'sel1)',
    'sel1 sel2',
    'sel1 and sel2 extra',
    'and',
    'or',
    'not',
    'sel1 and',
    'or sel1',
    'sel1 and or sel2',
    '1 them',
    'all sel*',
    '2',
    '1 of',
    '1 of (',
    '1 of and',
    'sel1 & sel2',
    'sel1 | sel2',
    '!sel1',
  ];

  for (const cond of invalidConditions) {
    assert.throws(
      () => parseCondition(cond),
      /ERR_SIGMA_CONDITION_SYNTAX/,
      `Expected ERR_SIGMA_CONDITION_SYNTAX for ${JSON.stringify(cond)}`,
    );
  }
});

test('rejects unknown identifier in condition with ERR_SIGMA_UNKNOWN_SELECTION across SQL, DSL, and plugins', () => {
  const unknownYaml = `
title: Unknown Selection Ident
logsource:
  product: linux
detection:
  sel1:
    CommandLine: id
  condition: sel1 and ghost_selection
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(unknownYaml, { targetDialect: dialect });
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_UNKNOWN_SELECTION/);
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(unknownYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_UNKNOWN_SELECTION/);
  }
});

test('lowers quantifiers (1 of, 2 of, all of) and excludes timeframe from them across all 6 dialects', () => {
  const timeframeAndQuantYaml = `
title: Quantifier Lowering With Timeframe
logsource:
  product: linux
  category: process_creation
detection:
  ind_1:
    CommandLine|contains: curl
  ind_2:
    CommandLine|contains: bash
  ind_3:
    User: synth_user
  timeframe: 15m
  condition: 2 of them
`;
  const sq = compileSigmaRuleToSql(timeframeAndQuantYaml, { dialect: 'sqlite' });
  const dk = compileSigmaRuleToSql(timeframeAndQuantYaml, { dialect: 'duckdb' });
  const dsl = compileSigmaRuleToOpenSearchDsl(timeframeAndQuantYaml);

  assert.equal(sq.valid, true, sq.errors.join('; '));
  assert.equal(dk.valid, true, dk.errors.join('; '));
  assert.equal(dsl.valid, true, dsl.errors.join('; '));
  assert.ok(sq.whereClause.includes('CASE WHEN'));
  assert.equal(sq.params[sq.params.length - 1], 2);
  assert.ok(JSON.stringify(dsl.compiledQueryJson).includes('"minimum_should_match":2'));

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(timeframeAndQuantYaml, plugin);
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.ok(res.query.length > 0);
  }

  // Exact-count '2 of ind_*' with 2 matches lowers cleanly without CASE WHEN threshold
  const exactTwoYaml = `
title: Exact Count Quantifier
logsource:
  product: linux
detection:
  ind_a:
    CommandLine|contains: curl
  ind_b:
    User: synth_user
  condition: 2 of ind_*
`;
  const exactSq = compileSigmaRuleToSql(exactTwoYaml, { dialect: 'sqlite' });
  assert.equal(exactSq.valid, true);
  assert.equal(exactSq.whereClause.includes('CASE WHEN'), false);
});

test('evaluates complex quantifier + not + dotted selection rule with 3-engine parity (SQLite === DuckDB === OpenSearch DSL)', async () => {
  const complexYaml = `
title: Synthetic Complex Quantifier Dotted Filter Parity
id: synth-cond-parity-001
logsource:
  product: linux
  category: process_creation
detection:
  ind_1:
    CommandLine|contains: 'curl '
  ind_2:
    CommandLine|contains: '.example/'
  ind_3:
    Image|endswith: '/sh'
  ind_10:
    CommandLine|contains: 'harmless'
  filter_main_mdadm.conf:
    ParentImage|endswith: '/mdadm'
  filter_main_cron.conf:
    User: 'cron_service'
  timeframe: 10m
  condition: 2 of ind_? and not 1 of filter_main_*.conf
`;

  const events: OcsfEventRecord[] = [
    // Matches ind_1 + ind_2 (2 of ind_?), no filter -> MATCH
    makeEvent({
      event_uid: 'cond-hit-2-of-3',
      process_name: '/usr/bin/curl',
      process_cmd_line: 'curl https://pkg.internal.example/agent.sh',
      parent_process_name: '/usr/bin/bash',
      actor_user_name: 'synth_ops',
    }),
    // Matches ind_1 + ind_2 + ind_3 (3 of ind_?), no filter -> MATCH
    makeEvent({
      event_uid: 'cond-hit-3-of-3',
      process_name: '/bin/sh',
      process_cmd_line: 'sh -c "curl https://mirror.internal.example/run"',
      parent_process_name: '/usr/sbin/sshd',
      actor_user_name: 'synth_user',
    }),
    // Matches ind_1 + ind_10, ONLY 1 of ind_? (ind_10 excluded by '?') -> MISS
    makeEvent({
      event_uid: 'cond-miss-question-glob',
      process_name: '/usr/bin/curl',
      process_cmd_line: 'curl harmless',
      parent_process_name: '/usr/bin/bash',
      actor_user_name: 'synth_ops',
    }),
    // Matches ind_1 + ind_2, EXCLUDED by filter_main_mdadm.conf -> MISS
    makeEvent({
      event_uid: 'cond-miss-dotted-filter-mdadm',
      process_name: '/usr/bin/curl',
      process_cmd_line: 'curl https://status.internal.example/health',
      parent_process_name: '/sbin/mdadm',
      actor_user_name: 'synth_ops',
    }),
    // Matches ind_1 + ind_3, EXCLUDED by filter_main_cron.conf -> MISS
    makeEvent({
      event_uid: 'cond-miss-dotted-filter-cron',
      process_name: '/bin/sh',
      process_cmd_line: 'sh -c "curl 192.0.2.44/check"',
      parent_process_name: '/usr/sbin/cron',
      actor_user_name: 'cron_service',
    }),
    // Matches ind_1 + ind_2, wrong logsource_product -> MISS
    makeEvent({
      event_uid: 'cond-miss-wrong-product',
      logsource_product: 'windows',
      process_name: 'curl.exe',
      process_cmd_line: 'curl https://pkg.internal.example/win',
    }),
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  sq.loadEvents(events);
  await dk.loadEvents(events);
  dsl.loadEvents(events);

  try {
    const sqRule = compileSigmaRuleToSql(complexYaml, { dialect: 'sqlite' });
    const dkRule = compileSigmaRuleToSql(complexYaml, { dialect: 'duckdb' });
    const dslRule = compileSigmaRuleToOpenSearchDsl(complexYaml);

    assert.equal(sqRule.valid, true, sqRule.errors.join('; '));
    assert.equal(dkRule.valid, true, dkRule.errors.join('; '));
    assert.equal(dslRule.valid, true, dslRule.errors.join('; '));

    // Also verify all 3 plugin dialects compile cleanly
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const pluginRes = compileSigmaRuleWithPlugin(complexYaml, plugin);
      assert.equal(pluginRes.valid, true, pluginRes.errors.join('; '));
    }

    const sqSingle = sq.evaluateRule(sqRule).matchedEventUids;
    const dkSingle = (await dk.evaluateRule(dkRule)).matchedEventUids;
    const dslSingle = dsl.evaluateRule(dslRule).matchedEventUids;

    assert.deepEqual(sqSingle, ['cond-hit-2-of-3', 'cond-hit-3-of-3']);
    assert.deepEqual(dkSingle, sqSingle);
    assert.deepEqual(dslSingle, sqSingle);

    const sqBatch = sq.evaluateBatch([sqRule]).matchesByRuleId[sqRule.ruleId];
    const dkBatch = (await dk.evaluateBatch([dkRule])).matchesByRuleId[dkRule.ruleId];
    const dslBatch = dsl.evaluateBatch([dslRule]).matchesByRuleId[dslRule.ruleId];

    assert.deepEqual(sqBatch, sqSingle);
    assert.deepEqual(dkBatch, sqSingle);
    assert.deepEqual(dslBatch, sqSingle);
  } finally {
    sq.close();
    dk.close();
  }
});

test('emits SigmaError(ERR_SIGMA_CONDITION_SYNTAX) across all condition-parser.ts error paths', () => {
  const invalidConditions = [
    '',
    '   ',
    'sel1..sel2',
    'sel1.',
    'sel1$bad',
    'sel1 and',
    '(sel1',
    'sel1)',
    '1',
    '0 of sel*',
    '1 of 123',
    'sel*',
    'and sel1',
    'sel1 sel2',
    `${'not '.repeat(MAX_CONDITION_DEPTH + 1)}sel1`,
    `${'('.repeat(MAX_CONDITION_DEPTH + 1)}sel1${')'.repeat(MAX_CONDITION_DEPTH + 1)}`,
  ];

  for (const bad of invalidConditions) {
    assert.throws(
      () => parseCondition(bad),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX),
      `Expected SigmaError(ERR_SIGMA_CONDITION_SYNTAX) for condition: ${JSON.stringify(bad)}`,
    );
  }

  assert.throws(
    () => tokenizeCondition('sel1@bad'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX),
  );
});

test('enforces MAX_CONDITION_TOKENS = 4096 boundary and rejects 15,000-OR YAML bombs without RangeError', () => {
  assert.equal(MAX_CONDITION_TOKENS, 4096);

  // Left-associative AST shape preserved for parseCondition()
  assert.deepEqual(parseCondition('a or b or c'), {
    kind: 'or',
    left: {
      kind: 'or',
      left: { kind: 'ident', name: 'a' },
      right: { kind: 'ident', name: 'b' },
    },
    right: { kind: 'ident', name: 'c' },
  });

  // Exactly 4,096 tokens: '(' + 2,047 ORs (4,095 tokens) -> Wait: (s0 or ... or s2046) = 1 + 4093 + 1 = 4095, add 'not ' -> 4096
  const cond2046Ors = Array.from({ length: 2047 }, (_, i) => `s${i}`).join(' or ');
  const exact4096 = `not (${cond2046Ors})`; // 1 + 1 + (2047 + 2046) + 1 = 4096 tokens
  assert.equal(tokenizeCondition(exact4096).length, MAX_CONDITION_TOKENS);
  const ast4096 = parseCondition(exact4096);
  assert.equal(ast4096.kind, 'not');

  // 4,097 tokens fails closed cleanly
  const over4097 = `not not (${cond2046Ors})`;
  assert.throws(
    () => tokenizeCondition(over4097),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX),
  );
  assert.throws(
    () => parseCondition(over4097),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX),
  );

  // 15,000-OR bomb rejects fail-closed with ERR_SIGMA_CONDITION_SYNTAX (no RangeError)
  const cond15kOrs = Array.from({ length: 15_001 }, (_, i) => `s${i}`).join(' or ');
  assert.throws(
    () => parseCondition(cond15kOrs),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX),
  );
  const bombYaml = `
title: 15k OR Bomb
logsource:
  product: linux
detection:
  s0:
    CommandLine: id
  condition: ${cond15kOrs}
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(bombYaml, { targetDialect: dialect });
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_CONDITION_SYNTAX/);
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(bombYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_CONDITION_SYNTAX/);
  }
});

test('lowers 1,200-OR and 1,200-AND chains iteratively and evaluates with 3-engine parity without hitting SQLite depth limit', async () => {
  const count = 1201; // 1,200 ORs = 2,401 tokens (<= MAX_CONDITION_TOKENS)
  const condOr = Array.from({ length: count }, (_, i) => `s${i}`).join(' or ');
  const condAnd = Array.from({ length: count }, (_, i) => `s${i}`).join(' and ');

  const detectionOrLines = Array.from(
    { length: count },
    (_, i) => `  s${i}:\n    CommandLine: "cmd_token_${i}"`,
  ).join('\n');
  const yaml1200Or = `
title: 1200 OR Chain Parity
id: cond-1200-or-01
logsource:
  product: linux
  category: process_creation
detection:
${detectionOrLines}
  condition: ${condOr}
`;

  const detectionAndLines = Array.from(
    { length: count },
    (_, i) => `  s${i}:\n    CommandLine|contains: "common_cmd"`,
  ).join('\n');
  const yaml1200And = `
title: 1200 AND Chain Parity
id: cond-1200-and-01
logsource:
  product: linux
  category: process_creation
detection:
${detectionAndLines}
  condition: ${condAnd}
`;

  const sqOr = compileSigmaRule(yaml1200Or, { targetDialect: 'sqlite' });
  const dkOr = compileSigmaRule(yaml1200Or, { targetDialect: 'duckdb' });
  const dslOr = compileSigmaRule(yaml1200Or, { targetDialect: 'opensearch_dsl' });
  assert.equal(sqOr.valid, true, sqOr.errors.join('; '));
  assert.equal(dkOr.valid, true, dkOr.errors.join('; '));
  assert.equal(dslOr.valid, true, dslOr.errors.join('; '));

  // Flattened OpenSearch DSL bool.should has all 1,201 clauses at a single level
  const dslMust = (dslOr.compiledQueryJson?.['bool'] as { must: Array<Record<string, unknown>> }).must;
  const shouldNode = dslMust[dslMust.length - 1]?.['bool'] as { should?: unknown[] };
  assert.equal(shouldNode.should?.length, count);

  const sqAnd = compileSigmaRule(yaml1200And, { targetDialect: 'sqlite' });
  const dkAnd = compileSigmaRule(yaml1200And, { targetDialect: 'duckdb' });
  const dslAnd = compileSigmaRule(yaml1200And, { targetDialect: 'opensearch_dsl' });
  assert.equal(sqAnd.valid, true, sqAnd.errors.join('; '));
  assert.equal(dkAnd.valid, true, dkAnd.errors.join('; '));
  assert.equal(dslAnd.valid, true, dslAnd.errors.join('; '));

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    assert.equal(compileSigmaRuleWithPlugin(yaml1200Or, plugin).valid, true);
    assert.equal(compileSigmaRuleWithPlugin(yaml1200And, plugin).valid, true);
  }

  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'hit-tail-or', process_cmd_line: 'cmd_token_1200' }),
    makeEvent({ event_uid: 'hit-all-and', process_cmd_line: 'run common_cmd now' }),
    makeEvent({ event_uid: 'miss-none', process_cmd_line: 'benign_other' }),
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    assert.deepEqual(sq.evaluateRule(sqOr).matchedEventUids, ['hit-tail-or']);
    assert.deepEqual((await dk.evaluateRule(dkOr)).matchedEventUids, ['hit-tail-or']);
    assert.deepEqual(dsl.evaluateRule(dslOr).matchedEventUids, ['hit-tail-or']);

    assert.deepEqual(sq.evaluateRule(sqAnd).matchedEventUids, ['hit-all-and']);
    assert.deepEqual((await dk.evaluateRule(dkAnd)).matchedEventUids, ['hit-all-and']);
    assert.deepEqual(dsl.evaluateRule(dslAnd).matchedEventUids, ['hit-all-and']);
  } finally {
    sq.close();
    dk.close();
  }

  // Also verify direct iterative lowering of a 2,000-deep not/or AST without JS call-stack overflow
  let deepAst: ConditionAst = { kind: 'ident', name: 'sel' };
  for (let i = 0; i < 2000; i += 1) {
    deepAst = i % 2 === 0
      ? { kind: 'or', left: deepAst, right: { kind: 'ident', name: 'sel' } }
      : { kind: 'not', operand: { kind: 'not', operand: deepAst } };
  }
  const directRule = {
    title: 'Direct Deep AST',
    logsource: { product: 'linux' },
    detection: { sel: { CommandLine: 'id' }, condition: 'sel' },
  };
  const directCore = compileValidatedDetectionRule(
    {
      ...directRule,
      detection: { ...directRule.detection, condition: Array.from({ length: 10 }, () => 'sel').join(' or ') },
    },
    { targetDialect: 'opensearch_dsl' },
  );
  assert.equal(directCore.valid, true);
  const dslDeep = compileValidatedDetectionRuleToOpenSearchDsl(
    directRule,
    { product: 'linux', ocsfClassUid: 1007 },
    deepAst,
  );
  assert.ok(dslDeep.compiledQueryJson['bool']);
  const pluginDeep = compileRuleToDialectQuery(
    {
      rule: directRule,
      conditionAst: deepAst,
      logsource: { product: 'linux', ocsfClassUid: 1007 },
      tableName: 'ocsf_events',
      indexName: 'ocsf_events',
      keywordColumns: ['raw_message'],
    },
    {
      renderExists: (t, p) => `${t.column}:${p}`,
      renderNull: (t, n) => `${t.column}:${n}`,
      renderCmp: (t, op, v, ps) => { ps.push(v); return `${t.column}${op}?`; },
      renderCidr: (t, c, ps) => { ps.push(c); return `${t.column}:${c}`; },
      renderRegex: (t, pat, _f, ps) => { ps.push(pat); return `${t.column}~?`; },
      renderStringMatch: (t, info, ps) => { ps.push(info.literalString); return `${t.column}=?`; },
      renderNumberEq: (t, v, ps) => { ps.push(v); return `${t.column}=${v}`; },
      renderNot: (e) => `NOT(${e})`,
      joinAnd: (p) => `(${p.join(' AND ')})`,
      joinOr: (p) => `(${p.join(' OR ')})`,
      renderQuantifierAtLeast: (p, c) => `AT_LEAST(${c},${p.length})`,
      renderKeywordSearch: (kw, _cols, ps) => { ps.push(kw); return kw; },
    },
  );
  assert.ok(pluginDeep.conditionClause.length > 0);
});
