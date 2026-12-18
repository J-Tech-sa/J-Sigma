// SPDX-License-Identifier: Apache-2.0
/**
 * Focused Tests for Sigma Field Modifiers, Validation Conflicts, Encodings,
 * IPv4/IPv6 CIDR Predicates, `|neq` / `|exists` Null Semantics, and
 * Negative/Float Numeric Comparisons across SQLite, DuckDB, OpenSearch DSL,
 * and Built-In SIEM Dialect Plugins.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  compileCidrPredicate,
  compileIpv4CidrPredicate,
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  DuckDbSigmaEngine,
  type EncodedByteView,
  encodeBase64Offsets,
  encodeStringWithEncoding,
  expandWindashVariants,
  InMemoryOpenSearchDslEngine,
  isSigmaError,
  kqlDialectPlugin,
  matchIpCidr,
  type OcsfEventRecord,
  parseFieldAndModifiers,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  splunkSplDialectPlugin,
  SqliteSigmaEngine,
  validateModifierCombination,
} from '../src/index.js';

function makeEvent(overrides: Partial<OcsfEventRecord> & { event_uid: string }): OcsfEventRecord {
  return {
    time: '2026-12-14T08:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'synthetic-unit',
    campaign_id: 'camp-mod-01',
    split: 'test',
    mitre_technique: 'T1059',
    event_code: '1',
    logsource_category: 'process_creation',
    logsource_product: 'windows',
    process_name: 'C:\\Windows\\System32\\cmd.exe',
    process_cmd_line: 'cmd.exe /c echo ok',
    parent_process_name: 'C:\\Windows\\explorer.exe',
    parent_cmd_line: 'C:\\Windows\\explorer.exe',
    original_file_name: 'cmd.exe',
    actor_user_name: 'alice',
    host_name: 'WS-MOD-01',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'Synthetic process creation event',
    ...overrides,
  };
}

function makeFieldRuleYaml(fieldKey: string, yamlValue: string, id = 'mod-test-rule'): string {
  return `title: Modifier Validation Check
id: ${id}
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ${fieldKey}: ${yamlValue}
  condition: sel
`;
}

async function evaluateAcrossAllThreeEngines(
  events: readonly OcsfEventRecord[],
  yaml: string,
): Promise<{
  sqliteUids: string[];
  duckdbUids: string[];
  dslUids: string[];
}> {
  const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
  const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
  const cDsl = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
  assert.equal(cSq.valid, true, `SQLite compile error: ${cSq.errors.join('; ')}`);
  assert.equal(cDk.valid, true, `DuckDB compile error: ${cDk.errors.join('; ')}`);
  assert.equal(cDsl.valid, true, `OpenSearch DSL compile error: ${cDsl.errors.join('; ')}`);

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    return {
      sqliteUids: [...sq.evaluateRule(cSq).matchedEventUids].sort(),
      duckdbUids: [...(await dk.evaluateRule(cDk)).matchedEventUids].sort(),
      dslUids: [...dsl.evaluateRule(cDsl).matchedEventUids].sort(),
    };
  } finally {
    sq.close();
    dk.close();
  }
}

function assertAllCompiledInvalidWithCode(yaml: string, expectedCode: string): void {
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(yaml, { targetDialect: dialect });
    assert.equal(res.valid, false, `Expected invalid ${dialect} for ${yaml}`);
    assert.ok(
      res.errors.some((e) => e.includes(expectedCode)),
      `Expected ${expectedCode} on ${dialect}, got: ${res.errors.join('; ')}`,
    );
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(yaml, plugin);
    assert.equal(res.valid, false, `Expected invalid ${plugin.id} for ${yaml}`);
    assert.ok(
      res.errors.some((e) => e.includes(expectedCode)),
      `Expected ${expectedCode} on ${plugin.id}, got: ${res.errors.join('; ')}`,
    );
  }
}

test('validateModifierCombination rejects conflicting modifier pairs and invalid null combinations directly', () => {
  const conflictCalls: ReadonlyArray<readonly [readonly string[], readonly (string | null)[] | undefined]> = [
    [['re', 'contains'], undefined],
    [['re', 'startswith'], undefined],
    [['re', 'endswith'], undefined],
    [['startswith', 'endswith'], undefined],
    [['gt', 'lt'], undefined],
    [['gte', 'lte'], undefined],
    [['base64', 'base64offset'], undefined],
    [['utf16le', 'utf16be'], undefined],
    [['utf16', 'wide'], undefined],
    [['cidr', 'contains'], undefined],
    [['exists', 'contains'], undefined],
    [['contains', 'neq'], [null]],
    [['contains'], [null]],
    [['startswith'], [null]],
    [['re'], [null]],
    [['gt'], [null]],
    [['cidr'], [null]],
    [['i'], undefined],
  ];

  for (const [mods, vals] of conflictCalls) {
    assert.throws(
      () => validateModifierCombination(mods, `CommandLine|${mods.join('|')}`, vals),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT),
      `Expected ERR_SIGMA_MODIFIER_CONFLICT for [${mods.join(',')}]`,
    );
  }

  // Valid null combinations and compatible modifiers must pass
  assert.doesNotThrow(() => validateModifierCombination([], 'User', [null]));
  assert.doesNotThrow(() => validateModifierCombination(['all'], 'User', [null]));
  assert.doesNotThrow(() => validateModifierCombination(['neq'], 'User', [null]));
  assert.doesNotThrow(() => validateModifierCombination(['all', 'neq'], 'User', [null]));
  assert.doesNotThrow(() => validateModifierCombination(['exists', 'neq'], 'User', [true]));
  assert.doesNotThrow(() => validateModifierCombination(['re', 'i', 'm', 's'], 'CommandLine', ['^a$']));
});

test('all 3 compilation paths fail closed with ERR_SIGMA_MODIFIER_CONFLICT on conflicting modifiers', () => {
  const conflictSpecs: ReadonlyArray<readonly [string, string]> = [
    ['CommandLine|re|contains', "'whoami'"],
    ['CommandLine|re|startswith', "'whoami'"],
    ['CommandLine|re|endswith', "'whoami'"],
    ['CommandLine|startswith|endswith', "'whoami'"],
    ['DestinationPort|gt|lt', '100'],
    ['DestinationPort|gte|lte', '100'],
    ['CommandLine|base64|base64offset', "'whoami'"],
    ['CommandLine|utf16le|utf16be', "'whoami'"],
    ['CommandLine|utf16|wide', "'whoami'"],
    ['SourceIp|cidr|contains', "'192.0.2.0/24'"],
    ['ParentImage|exists|contains', 'true'],
    ['CommandLine|contains|neq', 'null'],
    ['CommandLine|contains', 'null'],
    ['CommandLine|startswith', 'null'],
    ['CommandLine|re', 'null'],
    ['DestinationPort|gt', 'null'],
    ['SourceIp|cidr', 'null'],
  ];

  for (const [fieldKey, val] of conflictSpecs) {
    assertAllCompiledInvalidWithCode(
      makeFieldRuleYaml(fieldKey, val, `conflict-${fieldKey.replace(/[^a-z0-9]/gi, '_')}`),
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
    );
  }

  // Verify null with |all and |neq compiles cleanly across all 6 dialects
  for (const okNullKey of ['ParentImage|all', 'ParentImage|neq', 'ParentImage|all|neq']) {
    const yaml = makeFieldRuleYaml(okNullKey, 'null');
    for (const d of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      assert.equal(compileSigmaRule(yaml, { targetDialect: d }).valid, true);
    }
    for (const p of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      assert.equal(compileSigmaRuleWithPlugin(yaml, p).valid, true);
    }
  }
});

test('all compilation paths reject unknown modifiers with ERR_SIGMA_UNKNOWN_MODIFIER', () => {
  assert.throws(
    () => validateModifierCombination(['not_a_modifier'], 'CommandLine|not_a_modifier'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER),
  );
  assert.throws(
    () => parseFieldAndModifiers('Image|'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER),
  );

  assertAllCompiledInvalidWithCode(
    makeFieldRuleYaml('CommandLine|bogus_mod', "'whoami'"),
    SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER,
  );
  assertAllCompiledInvalidWithCode(
    makeFieldRuleYaml('Image|contains|unknown_extra', "'cmd.exe'"),
    SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER,
  );
});

test('all compilation paths reject invalid modifier value types with ERR_SIGMA_MODIFIER_VALUE', () => {
  const badValues: ReadonlyArray<readonly [string, string]> = [
    ['ParentImage|exists', "'yes'"],
    ['ParentImage|exists', '1'],
    ['ParentImage|exists', '[true, false]'],
    ['DestinationPort|gt', 'true'],
    ['SourceIp|cidr', '12345'],
    ['CommandLine|re', '999'],
  ];

  for (const [fieldKey, val] of badValues) {
    assertAllCompiledInvalidWithCode(
      makeFieldRuleYaml(fieldKey, val),
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
    );
  }
});

test('all compilation paths reject empty base64offset value with ERR_SIGMA_BASE64OFFSET_EMPTY', () => {
  assert.deepEqual(encodeBase64Offsets(''), []);
  assertAllCompiledInvalidWithCode(
    makeFieldRuleYaml('CommandLine|base64offset', "''"),
    SIGMA_ERROR_CODES.ERR_SIGMA_BASE64OFFSET_EMPTY,
  );
});

test('compiles and evaluates |base64 (UTF-8) exact and substring matches across SQLite, DuckDB, and OpenSearch DSL', async () => {
  const exactPayload = Buffer.from('Invoke-Check', 'utf8').toString('base64');
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'b64-exact', process_cmd_line: exactPayload }),
    makeEvent({ event_uid: 'b64-sub', process_cmd_line: `powershell -enc ${exactPayload} --ok` }),
    makeEvent({ event_uid: 'b64-miss', process_cmd_line: 'Invoke-Check' }),
  ];

  const exactYaml = makeFieldRuleYaml('CommandLine|base64', "'Invoke-Check'");
  const exactRes = await evaluateAcrossAllThreeEngines(events, exactYaml);
  assert.deepEqual(exactRes.sqliteUids, ['b64-exact']);
  assert.deepEqual(exactRes.duckdbUids, ['b64-exact']);
  assert.deepEqual(exactRes.dslUids, ['b64-exact']);

  const containsYaml = makeFieldRuleYaml('CommandLine|base64|contains', "'Invoke-Check'");
  const containsRes = await evaluateAcrossAllThreeEngines(events, containsYaml);
  assert.deepEqual(containsRes.sqliteUids, ['b64-exact', 'b64-sub']);
  assert.deepEqual(containsRes.duckdbUids, ['b64-exact', 'b64-sub']);
  assert.deepEqual(containsRes.dslUids, ['b64-exact', 'b64-sub']);
});

test('compiles and evaluates |base64offset across all 3 byte offsets (0, 1, 2) identically on 3 engines', async () => {
  const offsets = encodeBase64Offsets('whoami /all', 'utf8');
  assert.equal(offsets.length, 3);

  const events: OcsfEventRecord[] = [
    makeEvent({
      event_uid: 'off-0',
      process_cmd_line: Buffer.from('whoami /all', 'utf8').toString('base64'),
    }),
    makeEvent({
      event_uid: 'off-1',
      process_cmd_line: Buffer.from('Awhoami /all', 'utf8').toString('base64'),
    }),
    makeEvent({
      event_uid: 'off-2',
      process_cmd_line: Buffer.from('ABwhoami /all', 'utf8').toString('base64'),
    }),
    makeEvent({
      event_uid: 'off-miss',
      process_cmd_line: Buffer.from('hostname', 'utf8').toString('base64'),
    }),
  ];

  const yaml = makeFieldRuleYaml('CommandLine|base64offset', "'whoami /all'");
  const res = await evaluateAcrossAllThreeEngines(events, yaml);
  const expected = ['off-0', 'off-1', 'off-2'];
  assert.deepEqual(res.sqliteUids, expected);
  assert.deepEqual(res.duckdbUids, expected);
  assert.deepEqual(res.dslUids, expected);
});

test('evaluates standalone |utf16le, |utf16be, |utf16, and |wide modifiers consistently across 3 engines', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'enc-match', process_cmd_line: 'cmd.exe /c net user' }),
    makeEvent({ event_uid: 'enc-miss', process_cmd_line: 'cmd.exe /c dir' }),
  ];

  for (const mod of ['utf16le', 'utf16be', 'utf16', 'wide'] as const) {
    const yaml = makeFieldRuleYaml(`CommandLine|${mod}|contains`, "'net user'");
    const res = await evaluateAcrossAllThreeEngines(events, yaml);
    assert.deepEqual(res.sqliteUids, ['enc-match'], `SQLite mismatch for |${mod}`);
    assert.deepEqual(res.duckdbUids, ['enc-match'], `DuckDB mismatch for |${mod}`);
    assert.deepEqual(res.dslUids, ['enc-match'], `DSL mismatch for |${mod}`);
  }
});

test('compiles and evaluates |base64 combined with |utf16le, |utf16be, |utf16, and |wide across 3 engines', async () => {
  const secret = 'whoami';
  const b64Le = encodeStringWithEncoding(secret, 'utf16le').toString('base64');
  const b64Be = encodeStringWithEncoding(secret, 'utf16be').toString('base64');
  const b64Utf8 = encodeStringWithEncoding(secret, 'utf8').toString('base64');

  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'ev-le', process_cmd_line: `powershell -e ${b64Le}` }),
    makeEvent({ event_uid: 'ev-be', process_cmd_line: `powershell -e ${b64Be}` }),
    makeEvent({ event_uid: 'ev-u8', process_cmd_line: `powershell -e ${b64Utf8}` }),
  ];

  for (const mod of ['base64|utf16le', 'base64|utf16', 'base64|wide'] as const) {
    const res = await evaluateAcrossAllThreeEngines(
      events,
      makeFieldRuleYaml(`CommandLine|${mod}|contains`, `'${secret}'`),
    );
    assert.deepEqual(res.sqliteUids, ['ev-le']);
    assert.deepEqual(res.duckdbUids, ['ev-le']);
    assert.deepEqual(res.dslUids, ['ev-le']);
  }

  const beRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('CommandLine|base64|utf16be|contains', `'${secret}'`),
  );
  assert.deepEqual(beRes.sqliteUids, ['ev-be']);
  assert.deepEqual(beRes.duckdbUids, ['ev-be']);
  assert.deepEqual(beRes.dslUids, ['ev-be']);
});

test('compiles and evaluates |base64offset|wide and |base64offset|utf16be across all 3 offsets on 3 engines', async () => {
  const term = '⌘Test';
  const wideOffsets = encodeBase64Offsets(term, 'utf16le');
  const beOffsets = encodeBase64Offsets(term, 'utf16be');
  assert.equal(wideOffsets.length, 3);
  assert.equal(beOffsets.length, 3);

  const encodeWithLeadPad = (padBytes: number, enc: 'utf16le' | 'utf16be'): string => {
    const raw = encodeStringWithEncoding(term, enc);
    return Buffer.concat([Buffer.alloc(padBytes, 0x41), raw]).toString('base64');
  };

  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'w-off0', process_cmd_line: encodeWithLeadPad(0, 'utf16le') }),
    makeEvent({ event_uid: 'w-off1', process_cmd_line: encodeWithLeadPad(1, 'utf16le') }),
    makeEvent({ event_uid: 'w-off2', process_cmd_line: encodeWithLeadPad(2, 'utf16le') }),
    makeEvent({ event_uid: 'be-off0', process_cmd_line: encodeWithLeadPad(0, 'utf16be') }),
    makeEvent({ event_uid: 'be-off1', process_cmd_line: encodeWithLeadPad(1, 'utf16be') }),
    makeEvent({ event_uid: 'be-off2', process_cmd_line: encodeWithLeadPad(2, 'utf16be') }),
  ];

  const wideRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('CommandLine|base64offset|wide', `'${term}'`),
  );
  assert.deepEqual(wideRes.sqliteUids, ['w-off0', 'w-off1', 'w-off2']);
  assert.deepEqual(wideRes.duckdbUids, ['w-off0', 'w-off1', 'w-off2']);
  assert.deepEqual(wideRes.dslUids, ['w-off0', 'w-off1', 'w-off2']);

  const beRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('CommandLine|base64offset|utf16be', `'${term}'`),
  );
  assert.deepEqual(beRes.sqliteUids, ['be-off0', 'be-off1', 'be-off2']);
  assert.deepEqual(beRes.duckdbUids, ['be-off0', 'be-off1', 'be-off2']);
  assert.deepEqual(beRes.dslUids, ['be-off0', 'be-off1', 'be-off2']);
});

test('expands and evaluates |windash across all 5 dash characters (-, /, en-dash, em-dash, horizontal bar) on 3 engines', async () => {
  const dashChars = ['-', '/', '\u2013', '\u2014', '\u2015'] as const;
  const variants = expandWindashVariants(' -nop');
  assert.equal(variants.length, 5);
  for (const d of dashChars) {
    assert.ok(variants.includes(` ${d}nop`), `Missing windash variant for U+${d.charCodeAt(0).toString(16)}`);
  }

  const events: OcsfEventRecord[] = dashChars.map((d, idx) =>
    makeEvent({
      event_uid: `wd-${idx}`,
      process_cmd_line: `powershell.exe ${d}nop ${d}enc ZWNobyAx`,
    }),
  );
  events.push(makeEvent({ event_uid: 'wd-miss', process_cmd_line: 'powershell.exe +nop' }));

  const yaml = makeFieldRuleYaml('CommandLine|windash|contains|all', "['-nop', '-enc']");
  const res = await evaluateAcrossAllThreeEngines(events, yaml);
  const expected = ['wd-0', 'wd-1', 'wd-2', 'wd-3', 'wd-4'];
  assert.deepEqual(res.sqliteUids, expected);
  assert.deepEqual(res.duckdbUids, expected);
  assert.deepEqual(res.dslUids, expected);
});

test('combines |windash with |base64 and |base64offset|wide across all 3 engines', async () => {
  const slashWideB64 = encodeStringWithEncoding('/enc', 'utf16le').toString('base64');
  const emDashUtf8Padded = Buffer.concat([
    Buffer.from('X'),
    Buffer.from('\u2014enc', 'utf8'),
  ]).toString('base64');

  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'wd-b64-wide', process_cmd_line: slashWideB64 }),
    makeEvent({ event_uid: 'wd-b64off-em', process_cmd_line: emDashUtf8Padded }),
    makeEvent({ event_uid: 'wd-miss', process_cmd_line: 'plain-text' }),
  ];

  const b64WideRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('CommandLine|windash|base64|wide|contains', "'-enc'"),
  );
  assert.deepEqual(b64WideRes.sqliteUids, ['wd-b64-wide']);
  assert.deepEqual(b64WideRes.duckdbUids, ['wd-b64-wide']);
  assert.deepEqual(b64WideRes.dslUids, ['wd-b64-wide']);

  const b64OffRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('CommandLine|windash|base64offset', "'-enc'"),
  );
  assert.deepEqual(b64OffRes.sqliteUids, ['wd-b64off-em']);
  assert.deepEqual(b64OffRes.duckdbUids, ['wd-b64off-em']);
  assert.deepEqual(b64OffRes.dslUids, ['wd-b64off-em']);
});

test('evaluates |neq including NULL user and NULL column semantics identically across SQLite, DuckDB, and OpenSearch DSL', async () => {
  const generalNeqYaml = `
title: Non-System User Command Execution
id: rule-general-neq
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\cmd.exe'
    User|neq:
      - 'NT AUTHORITY\\SYSTEM'
      - 'LOCAL SERVICE'
  condition: sel
`;

  const events: OcsfEventRecord[] = [
    makeEvent({
      event_uid: 'ev-null-parent-alice',
      parent_process_name: null,
      actor_user_name: 'alice',
    }),
    makeEvent({
      event_uid: 'ev-present-parent-system',
      parent_process_name: 'C:\\Windows\\services.exe',
      actor_user_name: 'NT AUTHORITY\\SYSTEM',
    }),
    makeEvent({
      event_uid: 'ev-present-parent-null-user',
      parent_process_name: 'C:\\Windows\\explorer.exe',
      actor_user_name: null,
    }),
  ];

  const res = await evaluateAcrossAllThreeEngines(events, generalNeqYaml);
  const expected = ['ev-null-parent-alice', 'ev-present-parent-null-user'];
  assert.deepEqual(res.sqliteUids, expected);
  assert.deepEqual(res.duckdbUids, expected);
  assert.deepEqual(res.dslUids, expected);
});

test('evaluates |exists: true, |exists: false, |exists|neq: true, and |exists|neq: false on direct and unmapped fields across 3 engines', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({
      event_uid: 'ev-null-parent',
      parent_process_name: null,
      unmapped: { HasFullTrust: 'true' },
    }),
    makeEvent({
      event_uid: 'ev-has-parent',
      parent_process_name: 'C:\\Windows\\explorer.exe',
    }),
  ];

  const existsTrueYaml = makeFieldRuleYaml('ParentImage|exists', 'true', 'rule-ex-true');
  const existsFalseYaml = makeFieldRuleYaml('ParentImage|exists', 'false', 'rule-ex-false');
  const existsNeqTrueYaml = `
title: Missing Parent via exists|neq:true
id: rule-exists-neq-true
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\cmd.exe'
    ParentImage|exists|neq: true
  condition: sel
`;
  const existsNeqFalseYaml = makeFieldRuleYaml('ParentImage|exists|neq', 'false', 'rule-ex-neq-false');
  const unmappedExistsTrue = makeFieldRuleYaml('HasFullTrust|exists', 'true', 'rule-unm-ex-true');
  const unmappedExistsFalse = makeFieldRuleYaml('HasFullTrust|exists', 'false', 'rule-unm-ex-false');

  for (const [yaml, expected] of [
    [existsTrueYaml, ['ev-has-parent']],
    [existsFalseYaml, ['ev-null-parent']],
    [existsNeqTrueYaml, ['ev-null-parent']],
    [existsNeqFalseYaml, ['ev-has-parent']],
    [unmappedExistsTrue, ['ev-null-parent']],
    [unmappedExistsFalse, ['ev-has-parent']],
  ] as const) {
    const res = await evaluateAcrossAllThreeEngines(events, yaml);
    assert.deepEqual(res.sqliteUids, [...expected]);
    assert.deepEqual(res.duckdbUids, [...expected]);
    assert.deepEqual(res.dslUids, [...expected]);
  }
});

test('evaluates IPv4 CIDR /0, /8, /16, /24, /25, and /32 identically across SQLite, DuckDB, and OpenSearch DSL', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'v4-10', src_ip: '10.20.30.40' }),
    makeEvent({ event_uid: 'v4-172', src_ip: '172.16.42.99' }),
    makeEvent({ event_uid: 'v4-192-low', src_ip: '192.0.2.100' }),
    makeEvent({ event_uid: 'v4-192-high', src_ip: '192.0.2.200' }),
    makeEvent({ event_uid: 'v4-exact', src_ip: '203.0.113.7' }),
    makeEvent({ event_uid: 'v4-nonip', src_ip: 'not-an-ip' }),
    makeEvent({ event_uid: 'v4-v6', src_ip: '2001:db8::1' }),
  ];

  const cases: ReadonlyArray<readonly [string, string[]]> = [
    ['0.0.0.0/0', ['v4-10', 'v4-172', 'v4-192-low', 'v4-192-high', 'v4-exact']],
    ['10.0.0.0/8', ['v4-10']],
    ['172.16.0.0/16', ['v4-172']],
    ['192.0.2.0/24', ['v4-192-high', 'v4-192-low']],
    ['192.0.2.0/25', ['v4-192-low']],
    ['203.0.113.7/32', ['v4-exact']],
  ];

  for (const [cidr, expectedRaw] of cases) {
    const expected = [...expectedRaw].sort();
    const res = await evaluateAcrossAllThreeEngines(
      events,
      makeFieldRuleYaml('SourceIp|cidr', `'${cidr}'`),
    );
    assert.deepEqual(res.sqliteUids, expected, `SQLite mismatch for ${cidr}`);
    assert.deepEqual(res.duckdbUids, expected, `DuckDB mismatch for ${cidr}`);
    assert.deepEqual(res.dslUids, expected, `DSL mismatch for ${cidr}`);
  }
});

test('evaluates non-octet IPv4 CIDR /10, /20, and /29 boundaries identically across 3 engines', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'p10-in', src_ip: '10.63.255.254' }),
    makeEvent({ event_uid: 'p10-out', src_ip: '10.64.0.1' }),
    makeEvent({ event_uid: 'p20-in', src_ip: '172.16.31.255' }),
    makeEvent({ event_uid: 'p20-out', src_ip: '172.16.32.0' }),
    makeEvent({ event_uid: 'p29-in-a', src_ip: '198.51.100.8' }),
    makeEvent({ event_uid: 'p29-in-b', src_ip: '198.51.100.15' }),
    makeEvent({ event_uid: 'p29-out', src_ip: '198.51.100.16' }),
  ];

  for (const [cidr, expected] of [
    ['10.0.0.0/10', ['p10-in']],
    ['172.16.16.0/20', ['p20-in']],
    ['198.51.100.8/29', ['p29-in-a', 'p29-in-b']],
  ] as const) {
    const res = await evaluateAcrossAllThreeEngines(
      events,
      makeFieldRuleYaml('SourceIp|cidr', `'${cidr}'`),
    );
    assert.deepEqual(res.sqliteUids, [...expected], `SQLite mismatch for ${cidr}`);
    assert.deepEqual(res.duckdbUids, [...expected], `DuckDB mismatch for ${cidr}`);
    assert.deepEqual(res.dslUids, [...expected], `DSL mismatch for ${cidr}`);
  }
});

test('rejects malformed IPv4 CIDRs and masks with ERR_SIGMA_INVALID_CIDR across all targets', () => {
  const badV4Cidrs = ['10.1.2.3.4/24', '256.0.0.1/24', '10.0.0.0/33', '10.0.0.0/-1', '10.0.0.0/abc', '10.0.0.0'];
  for (const cidr of badV4Cidrs) {
    assert.throws(
      () => compileCidrPredicate('src_ip', cidr, 'sqlite'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR),
    );
    assertAllCompiledInvalidWithCode(
      makeFieldRuleYaml('SourceIp|cidr', `'${cidr}'`),
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR,
    );
  }
});

test('preserves compileCidrPredicate and deprecated compileIpv4CidrPredicate parity for IPv4 and IPv6', () => {
  assert.deepEqual(
    compileCidrPredicate('src_ip', '10.0.0.0/8', 'sqlite'),
    compileIpv4CidrPredicate('src_ip', '10.0.0.0/8', 'sqlite'),
  );
  assert.deepEqual(
    compileCidrPredicate('src_ip', 'fe80::/64', 'duckdb'),
    compileIpv4CidrPredicate('src_ip', 'fe80::/64', 'duckdb'),
  );
});

test('evaluates IPv6 CIDR ::/0 and ::1/128 identically across SQLite, DuckDB, and OpenSearch DSL', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'v6-loop-short', src_ip: '::1' }),
    makeEvent({ event_uid: 'v6-loop-full', src_ip: '0000:0000:0000:0000:0000:0000:0000:0001' }),
    makeEvent({ event_uid: 'v6-other', src_ip: '2001:db8::1' }),
    makeEvent({ event_uid: 'v6-bad', src_ip: '::1:2:3:4:5:6:7:8' }),
    makeEvent({ event_uid: 'v4-plain', src_ip: '192.0.2.1' }),
  ];

  const allV6 = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('SourceIp|cidr', "'::/0'"));
  assert.deepEqual(allV6.sqliteUids, ['v6-loop-full', 'v6-loop-short', 'v6-other']);
  assert.deepEqual(allV6.duckdbUids, ['v6-loop-full', 'v6-loop-short', 'v6-other']);
  assert.deepEqual(allV6.dslUids, ['v6-loop-full', 'v6-loop-short', 'v6-other']);

  const loopRes = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('SourceIp|cidr', "'::1/128'"));
  assert.deepEqual(loopRes.sqliteUids, ['v6-loop-full', 'v6-loop-short']);
  assert.deepEqual(loopRes.duckdbUids, ['v6-loop-full', 'v6-loop-short']);
  assert.deepEqual(loopRes.dslUids, ['v6-loop-full', 'v6-loop-short']);
});

test('evaluates IPv6 CIDR ::/64 and rejects ::1:2:3:4:5 across all 3 engines', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'z64-loop', src_ip: '::1' }),
    makeEvent({ event_uid: 'z64-zero', src_ip: '::' }),
    makeEvent({ event_uid: 'z64-low', src_ip: '0:0:0:0:abcd::1' }),
    makeEvent({ event_uid: 'z64-reject-shifted', src_ip: '::1:2:3:4:5' }),
    makeEvent({ event_uid: 'z64-reject-global', src_ip: '2001:db8::1' }),
  ];

  const res = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('SourceIp|cidr', "'::/64'"));
  const expected = ['z64-loop', 'z64-low', 'z64-zero'];
  assert.deepEqual(res.sqliteUids, expected);
  assert.deepEqual(res.duckdbUids, expected);
  assert.deepEqual(res.dslUids, expected);
  assert.equal(res.sqliteUids.includes('z64-reject-shifted'), false);
  assert.equal(res.duckdbUids.includes('z64-reject-shifted'), false);
  assert.equal(res.dslUids.includes('z64-reject-shifted'), false);
});

test('evaluates compressed and mixed-case IPv6 FE80::1 against fe80::/64, fe80::/10, and 2001:db8::/32 across 3 engines', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'll-upper', src_ip: 'FE80::1' }),
    makeEvent({ event_uid: 'll-expanded', src_ip: 'fe80:0:0:0:202:b3ff:fe1e:8329' }),
    makeEvent({ event_uid: 'll-zone', src_ip: 'FE80::1%eth0' }),
    makeEvent({ event_uid: 'll-slash10-edge', src_ip: 'febf::dead:beef' }),
    makeEvent({ event_uid: 'll-out', src_ip: 'fec0::1' }),
    makeEvent({ event_uid: 'doc-match', src_ip: '2001:DB8:1234::5' }),
    makeEvent({ event_uid: 'doc-miss', src_ip: '2001:db9::1' }),
  ];

  const r64 = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('SourceIp|cidr', "'fe80::/64'"));
  assert.deepEqual(r64.sqliteUids, ['ll-expanded', 'll-upper', 'll-zone']);
  assert.deepEqual(r64.duckdbUids, ['ll-expanded', 'll-upper', 'll-zone']);
  assert.deepEqual(r64.dslUids, ['ll-expanded', 'll-upper', 'll-zone']);

  const r10 = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('SourceIp|cidr', "'fe80::/10'"));
  assert.deepEqual(r10.sqliteUids, ['ll-expanded', 'll-slash10-edge', 'll-upper', 'll-zone']);
  assert.deepEqual(r10.duckdbUids, ['ll-expanded', 'll-slash10-edge', 'll-upper', 'll-zone']);
  assert.deepEqual(r10.dslUids, ['ll-expanded', 'll-slash10-edge', 'll-upper', 'll-zone']);

  const r32 = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('SourceIp|cidr', "'2001:db8::/32'"));
  assert.deepEqual(r32.sqliteUids, ['doc-match']);
  assert.deepEqual(r32.duckdbUids, ['doc-match']);
  assert.deepEqual(r32.dslUids, ['doc-match']);
});

test('evaluates IPv4-mapped IPv6 CIDR ::ffff:192.0.2.1/128 and ::ffff:10.0.0.0/104 across 3 engines', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'v4m-exact-dot', src_ip: '::ffff:192.0.2.1' }),
    makeEvent({ event_uid: 'v4m-exact-hex', src_ip: '0:0:0:0:0:ffff:c000:0201' }),
    makeEvent({ event_uid: 'v4m-net-in', src_ip: '::ffff:10.20.30.40' }),
    makeEvent({ event_uid: 'v4m-net-hex', src_ip: '::FFFF:0a01:0203' }),
    makeEvent({ event_uid: 'v4m-net-out', src_ip: '::ffff:198.51.100.1' }),
  ];

  const exactRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('SourceIp|cidr', "'::ffff:192.0.2.1/128'"),
  );
  assert.deepEqual(exactRes.sqliteUids, ['v4m-exact-dot', 'v4m-exact-hex']);
  assert.deepEqual(exactRes.duckdbUids, ['v4m-exact-dot', 'v4m-exact-hex']);
  assert.deepEqual(exactRes.dslUids, ['v4m-exact-dot', 'v4m-exact-hex']);

  const netRes = await evaluateAcrossAllThreeEngines(
    events,
    makeFieldRuleYaml('SourceIp|cidr', "'::ffff:10.0.0.0/104'"),
  );
  assert.deepEqual(netRes.sqliteUids, ['v4m-net-hex', 'v4m-net-in']);
  assert.deepEqual(netRes.duckdbUids, ['v4m-net-hex', 'v4m-net-in']);
  assert.deepEqual(netRes.dslUids, ['v4m-net-hex', 'v4m-net-in']);
});

test('rejects invalid IPv6 CIDRs and masks with ERR_SIGMA_INVALID_CIDR across all targets', () => {
  const badV6Cidrs = ['::/129', '::/-1', 'gggg::/64', '::1::2/64', 'fe80::', '2001:db8::/abc'];
  for (const cidr of badV6Cidrs) {
    assert.throws(
      () => compileCidrPredicate('src_ip', cidr, 'duckdb'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR),
    );
    assertAllCompiledInvalidWithCode(
      makeFieldRuleYaml('SourceIp|cidr', `'${cidr}'`),
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR,
    );
  }
});

test('evaluates negative and float numeric comparisons (|gt, |gte, |lt, |lte) identically across SQLite, DuckDB, and OpenSearch DSL', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'num-neg2', unmapped: { Value: '-2' } }),
    makeEvent({ event_uid: 'num-float-neg35', unmapped: { Value: '-3.5' } }),
    makeEvent({ event_uid: 'num-float-pos15', unmapped: { Value: 1.5 } }),
    makeEvent({ event_uid: 'num-neg10', unmapped: { Value: '-10' } }),
    makeEvent({ event_uid: 'num-empty', unmapped: { Value: '' } }),
    makeEvent({ event_uid: 'num-false', unmapped: { Value: false } }),
    makeEvent({ event_uid: 'num-alpha', unmapped: { Value: '100abc' } }),
    makeEvent({ event_uid: 'num-null', unmapped: {} }),
  ];

  // '-2' > -5 matches while '-10', '', false, '100abc', null fail identically
  const gtRes = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('Value|gt', '-5'));
  assert.deepEqual(gtRes.sqliteUids, ['num-float-neg35', 'num-float-pos15', 'num-neg2']);
  assert.deepEqual(gtRes.duckdbUids, ['num-float-neg35', 'num-float-pos15', 'num-neg2']);
  assert.deepEqual(gtRes.dslUids, ['num-float-neg35', 'num-float-pos15', 'num-neg2']);

  const gteRes = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('Value|gte', '-3.5'));
  assert.deepEqual(gteRes.sqliteUids, ['num-float-neg35', 'num-float-pos15', 'num-neg2']);
  assert.deepEqual(gteRes.duckdbUids, ['num-float-neg35', 'num-float-pos15', 'num-neg2']);
  assert.deepEqual(gteRes.dslUids, ['num-float-neg35', 'num-float-pos15', 'num-neg2']);

  const ltRes = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('Value|lt', '-2.5'));
  assert.deepEqual(ltRes.sqliteUids, ['num-float-neg35', 'num-neg10']);
  assert.deepEqual(ltRes.duckdbUids, ['num-float-neg35', 'num-neg10']);
  assert.deepEqual(ltRes.dslUids, ['num-float-neg35', 'num-neg10']);

  const lteRes = await evaluateAcrossAllThreeEngines(events, makeFieldRuleYaml('Value|lte', '-2'));
  assert.deepEqual(lteRes.sqliteUids, ['num-float-neg35', 'num-neg10', 'num-neg2']);
  assert.deepEqual(lteRes.duckdbUids, ['num-float-neg35', 'num-neg10', 'num-neg2']);
  assert.deepEqual(lteRes.dslUids, ['num-float-neg35', 'num-neg10', 'num-neg2']);
});

test('encodeStringWithEncoding returns Uint8Array-compatible EncodedByteView with encoding and slice .toString()', () => {
  const utf8View: EncodedByteView = encodeStringWithEncoding('Whoami', 'utf8');
  const utf16LeView: EncodedByteView = encodeStringWithEncoding('Whoami', 'utf16le');
  const utf16BeView: EncodedByteView = encodeStringWithEncoding('Whoami', 'utf16be');

  assert.equal(utf8View instanceof Uint8Array, true);
  assert.equal(utf16LeView instanceof Uint8Array, true);
  assert.equal(utf16BeView instanceof Uint8Array, true);

  assert.equal(utf8View.toString('utf8'), 'Whoami');
  assert.equal(utf8View.toString('base64'), 'V2hvYW1p');
  assert.equal(utf8View.toString('hex', 0, 3), '57686f');
  assert.equal(utf16LeView.toString('utf16le'), 'Whoami');
  assert.equal(utf16BeView.toString('hex'), '00570068006f0061006d0069');
});

test('compiles and matches all /0../128 IPv6 CIDRs on DuckDB accurately vs matchIpCidr() and evaluates live DuckDbSigmaEngine', async () => {
  const baseAddresses = [
    '::',
    'fe80::1',
    '2001:db8::1',
    '::ffff:192.0.2.1',
    'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
  ] as const;

  const probeAddresses = [
    '::',
    '::1',
    '0:0:0:0:0:0:0:0',
    '0000:0000:0000:0000:0000:0000:0000:0001',
    '0000:0000:0000:0000:0000:0000:007f:ffff',
    '0000:0000:0000:0000:0000:0000:0080:0000',
    '::127.255.255.255',
    '::128.0.0.0',
    '::ffff:192.0.2.1',
    '::ffff:192.0.2.2',
    '0:0:0:0:0:ffff:c000:0201',
    'fe80::1',
    'fe80::1%eth0',
    'fe80::7fff:ffff',
    'fe80::8000:0',
    'fe80:0:0:0:0:0:7f.255.255.255',
    'fe80:0:0:0:0:0:80.0.0.0',
    '2001:db8::1',
    '2001:db8:ffff::1',
    '2001:db9::1',
    '00ff::1',
    '0100::1',
    '000f::1',
    '0010::1',
    '7fff::1',
    '8000::1',
    'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    'not-an-ip',
    '192.0.2.1',
  ] as const;

  for (const base of baseAddresses) {
    for (let prefix = 0; prefix <= 128; prefix += 1) {
      const cidr = `${base}/${prefix}`;
      const frag = compileCidrPredicate('src_ip', cidr, 'duckdb');
      const pat = String(frag.params[0] ?? '');
      const body = pat.startsWith('(?i)') ? pat.slice(4) : pat;
      const rx = new RegExp(body, pat.startsWith('(?i)') ? 'i' : '');
      for (const ip of probeAddresses) {
        assert.equal(
          rx.test(ip),
          matchIpCidr(ip, cidr),
          `Regex mismatch vs matchIpCidr for ${cidr} on ${ip}`,
        );
      }
    }
  }

  // Live DuckDB vs SQLite parity across all 9 previously failing CIDRs and boundary prefixes
  const liveCidrs = [
    '::/9',
    '::/10',
    '::/11',
    '::/12',
    '::/13',
    '::/14',
    '::/15',
    '::/74',
    '::/85',
    '::/97',
    'fe80::1/97',
    'fe80::1/10',
    '::ffff:192.0.2.1/97',
  ] as const;

  const events: OcsfEventRecord[] = probeAddresses.map((ip, idx) =>
    makeEvent({ event_uid: `v6-probe-${idx}`, src_ip: ip }),
  );

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  sq.loadEvents(events);
  await dk.loadEvents(events);

  try {
    for (const cidr of liveCidrs) {
      const yaml = makeFieldRuleYaml('SourceIp|cidr', `'${cidr}'`, `cidr-${cidr.replace(/[^a-z0-9]/gi, '_')}`);
      const sqC = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
      const dkC = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      assert.equal(sqC.valid, true, sqC.errors.join('; '));
      assert.equal(dkC.valid, true, `DuckDB failed to compile ${cidr}: ${dkC.errors.join('; ')}`);

      const expected = probeAddresses
        .map((ip, idx) => (matchIpCidr(ip, cidr) ? `v6-probe-${idx}` : null))
        .filter((uid): uid is string => uid !== null)
        .sort();
      const sqHits = [...sq.evaluateRule(sqC).matchedEventUids].sort();
      const dkHits = [...(await dk.evaluateRule(dkC)).matchedEventUids].sort();
      assert.deepEqual(sqHits, expected, `SQLite mismatch for ${cidr}`);
      assert.deepEqual(dkHits, expected, `DuckDB mismatch for ${cidr}`);
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('EncodedByteView.toString() matches Buffer across all 12 encodings, case insensitivity, slice clamping, surrogate pairs, and hidden Buffer', () => {
  const encodings = [
    'ascii',
    'utf8',
    'utf-8',
    'utf16le',
    'utf-16le',
    'ucs2',
    'ucs-2',
    'base64',
    'base64url',
    'latin1',
    'binary',
    'hex',
  ] as const;

  const samples = [
    '',
    'Whoami',
    '\uFEFFAlpha+Beta/Gamma=123',
    '⌘Test🚀🔐',
    'a',
    'ab',
    'abc',
    'abcd',
  ] as const;

  for (const sample of samples) {
    for (const sourceEnc of ['utf8', 'utf16le', 'utf16be'] as const) {
      const view = encodeStringWithEncoding(sample, sourceEnc);
      assert.equal(view instanceof Uint8Array, true);

      const refBytes =
        sourceEnc === 'utf8'
          ? Buffer.from(sample, 'utf8')
          : sourceEnc === 'utf16le'
            ? Buffer.from(sample, 'utf16le')
            : (() => {
                const le = Buffer.from(sample, 'utf16le');
                const be = Buffer.alloc(le.length);
                for (let i = 0; i + 1 < le.length; i += 2) {
                  be[i] = le[i + 1]!;
                  be[i + 1] = le[i]!;
                }
                return be;
              })();

      assert.deepEqual(Array.from(view), Array.from(refBytes), `Byte mismatch for ${sourceEnc} on ${sample}`);
      assert.equal(view.toString(), refBytes.toString(), `Default toString() mismatch for ${sourceEnc}`);

      for (const enc of encodings) {
        assert.equal(
          view.toString(enc),
          refBytes.toString(enc),
          `Encoding '${enc}' mismatch for ${sourceEnc} on ${sample}`,
        );
        const callCaseInsensitive = view.toString.bind(view) as (
          e?: string,
          s?: number,
          en?: number,
        ) => string;
        assert.equal(
          callCaseInsensitive(enc.toUpperCase()),
          refBytes.toString(enc),
          `Uppercase encoding '${enc.toUpperCase()}' mismatch for ${sourceEnc}`,
        );
      }

      const sliceBounds: ReadonlyArray<readonly [number | undefined, number | undefined]> = [
        [undefined, undefined],
        [0, 3],
        [1, 5],
        [-3, undefined],
        [2, -1],
        [5, 2],
        [Number.NaN, 4],
        [1.9, 4.9],
        [100, 200],
        [-100, 3],
        [Number.NEGATIVE_INFINITY, Number.POSITIVE_INFINITY],
      ];
      for (const [start, end] of sliceBounds) {
        for (const enc of ['utf8', 'ascii', 'latin1', 'utf16le', 'ucs2', 'hex', 'base64', 'base64url'] as const) {
          assert.equal(
            view.toString(enc, start, end),
            refBytes.toString(enc, start, end),
            `Slice (${String(start)}, ${String(end)}) '${enc}' mismatch on ${sample}`,
          );
        }
      }

      if (view.length >= 4) {
        const sub = view.subarray(1, 4) as EncodedByteView;
        const slc = view.slice(1, 4) as EncodedByteView;
        assert.equal(sub.toString('hex'), refBytes.subarray(1, 4).toString('hex'));
        assert.equal(slc.toString('base64url'), refBytes.subarray(1, 4).toString('base64url'));
      }
    }
  }

  // Unknown encoding fails closed with TypeError
  const checkView = encodeStringWithEncoding('Hi', 'utf8');
  assert.throws(
    () => (checkView.toString as (e: string) => string)('unknown-enc'),
    TypeError,
  );

  // Compute Buffer reference offsets before hiding globalThis.Buffer
  const encodeOffsetsWithBuffer = (input: string, enc: 'utf8' | 'utf16le' | 'utf16be'): string[] => {
    const raw =
      enc === 'utf8'
        ? Buffer.from(input, 'utf8')
        : enc === 'utf16le'
          ? Buffer.from(input, 'utf16le')
          : (() => {
              const le = Buffer.from(input, 'utf16le');
              const be = Buffer.alloc(le.length);
              for (let i = 0; i + 1 < le.length; i += 2) {
                be[i] = le[i + 1]!;
                be[i + 1] = le[i]!;
              }
              return be;
            })();
    if (raw.length === 0) return [];
    const out: string[] = [];
    for (let offset = 0; offset < 3; offset += 1) {
      const b64 = Buffer.concat([Buffer.alloc(offset, 0), raw]).toString('base64');
      const startDrop = offset === 0 ? 0 : offset === 1 ? 2 : 3;
      const mod = (offset + raw.length) % 3;
      const endDrop = mod === 0 ? 0 : mod === 1 ? 3 : 2;
      const endIdx = b64.length - endDrop;
      if (endIdx > startDrop) {
        const slice = b64.slice(startDrop, endIdx);
        if (slice.length > 0 && !out.includes(slice)) out.push(slice);
      }
    }
    return out;
  };
  const offsetInputs = ['', 'a', 'ab', 'abc', 'whoami /all', '⌘Test🚀'] as const;
  const expectedOffsets = new Map<string, string[]>();
  for (const input of offsetInputs) {
    for (const enc of ['utf8', 'utf16le', 'utf16be'] as const) {
      const refOffsets = encodeOffsetsWithBuffer(input, enc);
      assert.deepEqual(encodeBase64Offsets(input, enc), refOffsets);
      expectedOffsets.set(`${enc}:${input}`, refOffsets);
    }
  }

  // Verify zero runtime reliance on globalThis.Buffer
  const originalBuffer = (globalThis as { Buffer?: unknown }).Buffer;
  (globalThis as { Buffer?: unknown }).Buffer = undefined;
  try {
    const portableUtf8 = encodeStringWithEncoding('⌘Test🚀', 'utf8');
    const portableLe = encodeStringWithEncoding('⌘Test🚀', 'utf16le');
    const portableBe = encodeStringWithEncoding('⌘Test🚀', 'utf16be');
    assert.equal(portableUtf8.toString(), '⌘Test🚀');
    assert.equal(portableLe.toString('utf16le'), '⌘Test🚀');
    assert.equal(portableLe.toString('ucs-2'), '⌘Test🚀');
    assert.equal(portableBe.toString('hex'), '23180054006500730074d83dde80');

    for (const input of offsetInputs) {
      for (const enc of ['utf8', 'utf16le', 'utf16be'] as const) {
        assert.deepEqual(
          encodeBase64Offsets(input, enc),
          expectedOffsets.get(`${enc}:${input}`),
          `Buffer-free encodeBase64Offsets mismatch for ${enc}:${input}`,
        );
      }
    }
  } finally {
    (globalThis as { Buffer?: unknown }).Buffer = originalBuffer;
  }
});
