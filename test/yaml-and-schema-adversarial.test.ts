// SPDX-License-Identifier: Apache-2.0
/**
 * Adversarial YAML, Prototype-Pollution, SQL/Key Injection & Schema Hardening Tests.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  assertSafeSqlIdentifier,
  assertSafeUnmappedKey,
  compileFieldConditionWithRegistry,
  compileFieldlessSqlCondition,
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  compileValidatedDetectionRule,
  createDefaultSchemaRegistry,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  defineSchemaProfile,
  enrichOcsfEventExtendedFields,
  evaluateOpenSearchDslOnEvent,
  isSigmaError,
  kqlDialectPlugin,
  LEGACY_29COL_OCSF_PROFILE,
  MAX_SIGMA_YAML_ALIAS_COUNT,
  MAX_SIGMA_YAML_BYTES,
  parseYamlDocuments,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  type SigmaDetectionRule,
  type SigmaLogsourceColumns,
  SigmaSchemaRegistry,
  splunkSplDialectPlugin,
  validateDetectionRuleObject,
} from '../src/index.js';

function makeValidRuleYaml(extra = ''): string {
  return `
title: Synthetic Baseline Rule
id: synth-yaml-001
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: whoami
  condition: sel
${extra}`;
}

test('enforces YAML alias limit (>50 fails ERR_SIGMA_YAML_PARSE while <=50 succeeds)', () => {
  assert.equal(MAX_SIGMA_YAML_ALIAS_COUNT, 50);

  // 49 aliases + 1 anchor definition = 50 total references to &base (at boundary)
  const atBoundaryLines = Array.from({ length: 49 }, (_, i) => `  k${i}: *base`).join('\n');
  const validSingleAnchorYaml = makeValidRuleYaml(
    `custom_attributes:\n  anchor: &base "synth-value"\n${atBoundaryLines}\n`,
  );
  const parsedBoundary = parseYamlDocuments(validSingleAnchorYaml);
  assert.equal(parsedBoundary.length, 1);
  assert.equal(compileSigmaRule(validSingleAnchorYaml, { targetDialect: 'sqlite' }).valid, true);

  // 50 aliases split across two independent anchors (25 + 25) also succeed cleanly
  const splitA = Array.from({ length: 25 }, (_, i) => `  a${i}: *ancA`).join('\n');
  const splitB = Array.from({ length: 25 }, (_, i) => `  b${i}: *ancB`).join('\n');
  const validSplitYaml = makeValidRuleYaml(
    `custom_attributes:\n  x: &ancA "v1"\n  y: &ancB "v2"\n${splitA}\n${splitB}\n`,
  );
  assert.equal(parseYamlDocuments(validSplitYaml).length, 1);
  assert.equal(compileSigmaRule(validSplitYaml, { targetDialect: 'sqlite' }).valid, true);

  // >50 aliases on a single anchor must fail closed with ERR_SIGMA_YAML_PARSE
  const overSingleLines = Array.from({ length: 51 }, (_, i) => `  k${i}: *base`).join('\n');
  const overSingleYaml = makeValidRuleYaml(
    `custom_attributes:\n  anchor: &base "synth-value"\n${overSingleLines}\n`,
  );
  assert.throws(() => parseYamlDocuments(overSingleYaml), /ERR_SIGMA_YAML_PARSE/);
  const overCompiled = compileSigmaRule(overSingleYaml, { targetDialect: 'sqlite' });
  assert.equal(overCompiled.valid, false);
  assert.match(overCompiled.errors[0] ?? '', /ERR_SIGMA_YAML_PARSE/);

  // Exponential billion-laughs style nested alias bomb must reject quickly
  const aliasBombYaml = `
title: Alias Bomb Test
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
custom_attributes:
  l0: &l0 ["s1", "s2", "s3"]
  l1: &l1 [*l0, *l0, *l0]
  l2: &l2 [*l1, *l1, *l1]
  l3: &l3 [*l2, *l2, *l2]
  l4: &l4 [*l3, *l3, *l3]
  l5: &l5 [*l4, *l4, *l4]
  l6: &l6 [*l5, *l5, *l5]
  payload: [*l6, *l6]
`;
  const t0 = performance.now();
  assert.throws(() => parseYamlDocuments(aliasBombYaml), /ERR_SIGMA_YAML_PARSE/);
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `Alias bomb rejection took ${elapsedMs}ms (>= 50ms)`);
});

test('enforces MAX_SIGMA_YAML_BYTES boundary (262144 passes vs 262145 fails ERR_SIGMA_YAML_TOO_LARGE)', () => {
  assert.equal(MAX_SIGMA_YAML_BYTES, 262_144);
  const baseYaml = makeValidRuleYaml('description: "');
  const suffix = '"\n';
  const baseBytes = Buffer.byteLength(baseYaml, 'utf8') + Buffer.byteLength(suffix, 'utf8');

  // Exact 262,144 bytes succeeds cleanly
  const exactAsciiYaml = `${baseYaml}${'a'.repeat(MAX_SIGMA_YAML_BYTES - baseBytes)}${suffix}`;
  assert.equal(Buffer.byteLength(exactAsciiYaml, 'utf8'), MAX_SIGMA_YAML_BYTES);
  const parsedExact = parseYamlDocuments(exactAsciiYaml);
  assert.equal(parsedExact.length, 1);

  // 262,145 ASCII bytes fails with ERR_SIGMA_YAML_TOO_LARGE
  const overAsciiYaml = `${baseYaml}${'a'.repeat(MAX_SIGMA_YAML_BYTES + 1 - baseBytes)}${suffix}`;
  assert.equal(Buffer.byteLength(overAsciiYaml, 'utf8'), MAX_SIGMA_YAML_BYTES + 1);
  assert.throws(() => parseYamlDocuments(overAsciiYaml), /ERR_SIGMA_YAML_TOO_LARGE/);
  const compiledOverAscii = compileSigmaRule(overAsciiYaml, { targetDialect: 'sqlite' });
  assert.equal(compiledOverAscii.valid, false);
  assert.match(compiledOverAscii.errors[0] ?? '', /ERR_SIGMA_YAML_TOO_LARGE/);

  // Multi-byte UTF-8 check: character length < 262,144 but UTF-8 byte length === 262,145 must fail
  const multiBytePrefix = makeValidRuleYaml('# ');
  const prefixBytes = Buffer.byteLength(multiBytePrefix, 'utf8');
  const neededBytes = MAX_SIGMA_YAML_BYTES + 1 - prefixBytes;
  // '\u00e9' is 2 bytes in UTF-8, 1 UTF-16 code unit
  const twoByteCount = Math.floor(neededBytes / 2);
  const remByte = neededBytes % 2;
  const overUtf8Yaml = `${multiBytePrefix}${'\u00e9'.repeat(twoByteCount)}${'x'.repeat(remByte)}`;
  assert.ok(overUtf8Yaml.length < MAX_SIGMA_YAML_BYTES);
  assert.equal(Buffer.byteLength(overUtf8Yaml, 'utf8'), MAX_SIGMA_YAML_BYTES + 1);
  assert.throws(() => parseYamlDocuments(overUtf8Yaml), /ERR_SIGMA_YAML_TOO_LARGE/);
});

test('rejects empty, whitespace-only, comment-only, and null-document YAML with ERR_SIGMA_EMPTY_YAML', () => {
  const emptyInputs = ['', '   \n\t  \n', '# just a comment\n# second line', '---\nnull\n', '---\n~\n'];
  for (const raw of emptyInputs) {
    assert.throws(() => parseYamlDocuments(raw), /ERR_SIGMA_EMPTY_YAML/);
    const compiled = compileSigmaRule(raw, { targetDialect: 'sqlite' });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_EMPTY_YAML/);
  }
  // Non-string defensive check
  assert.throws(() => parseYamlDocuments(null as unknown as string), /ERR_SIGMA_EMPTY_YAML/);
});

test('rejects non-object YAML root values with ERR_SIGMA_YAML_ROOT', () => {
  const nonObjectRoots = [
    '- item1\n- item2\n',
    '"just a scalar string"\n',
    '42\n',
    'true\n',
  ];
  for (const raw of nonObjectRoots) {
    assert.throws(() => parseYamlDocuments(raw), /ERR_SIGMA_YAML_ROOT/);
    const compiled = compileSigmaRule(raw, { targetDialect: 'duckdb' });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_YAML_ROOT/);
  }
});

test('rejects duplicate YAML keys across root, logsource, and detection with ERR_SIGMA_YAML_PARSE', () => {
  const dupCases = [
    `
title: First Title
title: Second Title
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
`,
    `
title: Duplicate Detection Selection
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  sel:
    CommandLine: hostname
  condition: sel
`,
    `
title: Duplicate Field Key
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
    CommandLine: ipconfig
  condition: sel
`,
  ];

  for (const yaml of dupCases) {
    assert.throws(() => parseYamlDocuments(yaml), /ERR_SIGMA_YAML_PARSE/);
    const compiled = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_YAML_PARSE/);
  }
});

test('rejects multi-document YAML streams (---) with ERR_SIGMA_MULTI_DOC in core and plugin compilers', () => {
  const multiDocYaml = `
title: Rule One
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine: whoami
  condition: sel
---
title: Rule Two
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine: hostname
  condition: sel
`;
  const docs = parseYamlDocuments(multiDocYaml);
  assert.equal(docs.length, 2);

  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const compiled = compileSigmaRule(multiDocYaml, { targetDialect: dialect });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_MULTI_DOC/);
  }

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(multiDocYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_MULTI_DOC/);
  }
});

test('rejects correlation blocks with ERR_SIGMA_CORRELATION_RULE in core and plugin compilers', () => {
  const correlationYaml = `
title: Multiple Failed Logons
id: synth-corr-001
correlation:
  type: event_count
  rules:
    - synth-base-001
  group-by:
    - TargetUserName
  timespan: 5m
  condition:
    gte: 5
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const compiled = compileSigmaRule(correlationYaml, { targetDialect: dialect });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_CORRELATION_RULE/);
  }

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(correlationYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_CORRELATION_RULE/);
  }
});

test('blocks __proto__, constructor, and prototype recursively across YAML mappings, arrays, anchors, aliases, and merge keys', () => {
  const unsafeYamlCases = [
    // Inside detection map
    `
title: Nested Proto In Detection
logsource:
  product: windows
detection:
  sel:
    __proto__:
      polluted: true
  condition: sel
`,
    // Inside detection array
    `
title: Nested Constructor In Array
logsource:
  product: windows
detection:
  sel:
    - constructor:
        prototype:
          polluted: true
  condition: sel
`,
    // Inside logsource
    `
title: Nested Prototype In Logsource
logsource:
  product: windows
  prototype: bad
detection:
  sel:
    CommandLine: whoami
  condition: sel
`,
    // Inside custom_attributes nested map + array
    `
title: Nested Proto In Custom Attributes
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
custom_attributes:
  outer:
    - inner:
        __proto__:
          polluted: true
`,
    // Inside simulation nested object
    `
title: Nested Constructor In Simulation
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
simulation:
  nested:
    constructor:
      evil: true
`,
    // YAML alias referencing __proto__ key
    `
title: Alias Unsafe Key
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
custom_attributes:
  anchorHolder: &k __proto__
  nested:
    *k : bad
`,
    // Quoted prototype key variants
    `
title: Quoted Prototype Key
logsource:
  product: windows
detection:
  sel:
    "prototype":
      polluted: true
  condition: sel
`,
    // YAML merge key << referencing anchor containing __proto__
    `
title: Merge Key Anchor Proto
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
custom_attributes:
  base: &evilBase
    __proto__:
      polluted: true
  merged:
    <<: *evilBase
`,
    // YAML merge key << with inline constructor / prototype mapping and sequence
    `
title: Merge Key Seq Constructor
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: sel
custom_attributes:
  base: &evilSeq
    constructor:
      prototype:
        polluted: true
  merged:
    <<:
      - *evilSeq
`,
  ];

  for (const yaml of unsafeYamlCases) {
    assert.throws(() => parseYamlDocuments(yaml), /ERR_SIGMA_UNSAFE_KEY/);
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const compiled = compileSigmaRule(yaml, { targetDialect: dialect });
      assert.equal(compiled.valid, false);
      assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_UNSAFE_KEY/);
    }
    const splRes = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin);
    assert.equal(splRes.valid, false);
    assert.match(splRes.errors[0] ?? '', /ERR_SIGMA_UNSAFE_KEY/);
  }

  assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
});

test('blocks __proto__, constructor, and prototype in validateDetectionRuleObject for JSON.parse, literal __proto__, and non-plain prototypes', () => {
  const jsonUnsafePayloads = [
    '{"title":"JS Proto","logsource":{"product":"windows"},"detection":{"sel":{"CommandLine":"whoami"},"condition":"sel"},"custom_attributes":{"nested":{"__proto__":{"polluted":true}}}}',
    '{"title":"JS Constructor In Array","logsource":{"product":"windows"},"detection":{"sel":[{"CommandLine":"whoami"}],"condition":"sel"},"simulation":[{"inner":{"constructor":{"x":1}}}]}',
    '{"title":"JS Prototype In Detection","logsource":{"product":"windows"},"detection":{"sel":{"prototype":"bad"},"condition":"sel"}}',
  ];
  for (const rawJson of jsonUnsafePayloads) {
    const obj = JSON.parse(rawJson) as Record<string, unknown>;
    assert.throws(() => validateDetectionRuleObject(obj), /ERR_SIGMA_UNSAFE_KEY/);
  }

  // JS literal __proto__ mutating prototype chain in nested object
  const literalProtoObj = {
    title: 'Literal Proto',
    logsource: { product: 'windows' },
    detection: { sel: { CommandLine: 'whoami' }, condition: 'sel' },
    custom_attributes: {
      nested: { __proto__: { polluted: true } },
    },
  } as Record<string, unknown>;
  assert.throws(() => validateDetectionRuleObject(literalProtoObj), /ERR_SIGMA_UNSAFE_KEY/);

  // Non-plain prototype object inside custom_attributes must also fail closed
  const customProtoNested = Object.create({ polluted: true }) as Record<string, unknown>;
  const customProtoRule = {
    title: 'Non-Plain Proto',
    logsource: { product: 'windows' },
    detection: { sel: { CommandLine: 'whoami' }, condition: 'sel' },
    custom_attributes: {
      nested: customProtoNested,
    },
  } as Record<string, unknown>;
  assert.throws(() => validateDetectionRuleObject(customProtoRule), /ERR_SIGMA_UNSAFE_KEY/);

  assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
});

test('rejects dotted/segment prototype keys across assertSafeUnmappedKey, arbitrary-unmapped registry, and compileSigmaRule', () => {
  const badKeys = [
    '__proto__',
    'foo.__proto__',
    'foo.constructor',
    'foo.prototype',
    'foo..bar',
    'foo.',
    '.foo',
    '1digit',
    '-lead',
  ];

  const arbitraryRegistry = createDefaultSchemaRegistry().extend({
    id: 'ocsf-arbitrary-test',
    allowArbitraryUnmappedKeys: true,
  });

  for (const key of badKeys) {
    assert.throws(
      () => assertSafeUnmappedKey(key),
      /ERR_SIGMA_DISALLOWED_FIELD/,
      `assertSafeUnmappedKey must reject '${key}'`,
    );
    assert.throws(
      () => arbitraryRegistry.resolveField(key),
      /ERR_SIGMA_DISALLOWED_FIELD/,
      `arbitraryRegistry.resolveField must reject '${key}'`,
    );
    assert.throws(
      () => arbitraryRegistry.extend({ unmappedFields: [key] }),
      /ERR_SIGMA_DISALLOWED_FIELD/,
      `registry.extend must reject '${key}'`,
    );

    const yaml = `
title: Bad Unmapped Key Test
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ${JSON.stringify(key)}: synth_val
  condition: sel
`;
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const compiled = compileSigmaRule(yaml, {
        targetDialect: dialect,
        schemaRegistry: arbitraryRegistry,
      });
      assert.equal(compiled.valid, false, `compileSigmaRule(${dialect}) must reject '${key}'`);
      assert.match(
        compiled.errors[0] ?? '',
        key === '__proto__' ? /ERR_SIGMA_UNSAFE_KEY/ : /ERR_SIGMA_SCHEMA_VALIDATION/,
      );
    }

    // Even if passed directly to enrichment, unsafe keys are dropped from unmapped_attrs
    const rawEvent: Record<string, unknown> = {
      event_uid: 'ev-unsafe-bag',
      unmapped: Object.fromEntries([[key, 'bad-value']]),
    };
    const enriched = enrichOcsfEventExtendedFields(rawEvent, arbitraryRegistry.getProfile());
    assert.equal(enriched['unmapped_attrs'], undefined);
  }
});

test('protects evaluateOpenSearchDslOnEvent from prototype keys and inherited Object.prototype properties', () => {
  const event: Record<string, unknown> = {
    event_uid: 'ev-dsl-proto-01',
    process_name: 'whoami.exe',
    unmapped: {
      safeKey: 'ok',
      deep: {
        nestedSafe: 'fine',
      },
    },
    unmapped_attrs: JSON.stringify({
      safeKey: 'ok',
      deep: { nestedSafe: 'fine' },
    }),
  };

  const forbiddenFieldPaths = [
    'constructor',
    'toString',
    'valueOf',
    'hasOwnProperty',
    '__proto__',
    'prototype',
    'unmapped.__proto__',
    'unmapped.constructor',
    'unmapped.prototype',
    'unmapped.toString',
    'unmapped.deep.__proto__',
    'unmapped.deep.constructor',
    'unmapped.deep.prototype',
    'unmapped.deep.toString',
    'unmapped..safeKey',
    'unmapped.',
    '.unmapped',
  ];

  for (const field of forbiddenFieldPaths) {
    assert.equal(
      evaluateOpenSearchDslOnEvent({ exists: { field } }, event),
      false,
      `exists on '${field}' must return false`,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent({ term: { [field]: 'function' } }, event),
      false,
      `term on '${field}' must return false`,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent({ prefix: { [field]: 'func' } }, event),
      false,
      `prefix on '${field}' must return false`,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent({ wildcard: { [field]: '*func*' } }, event),
      false,
      `wildcard on '${field}' must return false`,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent({ regexp: { [field]: '.*' } }, event),
      false,
      `regexp on '${field}' must return false`,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent({ range: { [field]: { gte: 0 } } }, event),
      false,
      `range on '${field}' must return false`,
    );
  }

  // Also test JSON-parsed event carrying literal "__proto__" key in unmapped_attrs
  const jsonProtoBagEvent: Record<string, unknown> = {
    event_uid: 'ev-dsl-proto-json',
    unmapped_attrs: '{"__proto__":{"polluted":"yes"},"deep":{"__proto__":"evil","constructor":"evil"}}',
  };
  assert.equal(evaluateOpenSearchDslOnEvent({ exists: { field: 'unmapped.__proto__' } }, jsonProtoBagEvent), false);
  assert.equal(evaluateOpenSearchDslOnEvent({ term: { 'unmapped.deep.__proto__': 'evil' } }, jsonProtoBagEvent), false);
  assert.equal(evaluateOpenSearchDslOnEvent({ term: { 'unmapped.deep.constructor': 'evil' } }, jsonProtoBagEvent), false);
  // Sanity: legitimate unmapped dotted path works
  assert.equal(evaluateOpenSearchDslOnEvent({ term: { 'unmapped.deep.nestedSafe': 'fine' } }, event), true);
});

test('rejects SQL injection payloads in field names, tableName, indexName, and condition expressions fail-closed', () => {
  const sqliFieldNames = [
    'CommandLine; DROP TABLE ocsf_events; --',
    "Image' OR '1'='1",
    'User" UNION SELECT * FROM sqlite_master --',
    'CommandLine; PRAGMA table_info(ocsf_events)',
    'field name with spaces',
  ];
  const arbitraryRegistry = createDefaultSchemaRegistry().extend({
    allowArbitraryUnmappedKeys: true,
  });

  for (const badField of sqliFieldNames) {
    assert.throws(() => arbitraryRegistry.resolveField(badField), /ERR_SIGMA_DISALLOWED_FIELD/);
    const yaml = `
title: SQLi Field Name Rule
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ${JSON.stringify(badField)}: whoami
  condition: sel
`;
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const compiled = compileSigmaRule(yaml, {
        targetDialect: dialect,
        schemaRegistry: arbitraryRegistry,
      });
      assert.equal(compiled.valid, false);
      assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_SCHEMA_VALIDATION/);
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(yaml, plugin, { schemaRegistry: arbitraryRegistry });
      assert.equal(res.valid, false);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_SCHEMA_VALIDATION/);
    }
  }

  // Unsafe SQL tableName & indexName
  assert.throws(
    () => assertSafeSqlIdentifier('ocsf_events; DROP TABLE x', 'tableName'),
    /ERR_SIGMA_INVALID_SQL_IDENTIFIER/,
  );
  const badTableCompiled = compileSigmaRule(makeValidRuleYaml(), {
    targetDialect: 'sqlite',
    tableName: 'ocsf_events; DROP TABLE x',
  });
  assert.equal(badTableCompiled.valid, false);
  assert.match(badTableCompiled.errors[0] ?? '', /ERR_SIGMA_INVALID_SQL_IDENTIFIER/);

  const badIndexRes = compileSigmaRuleWithPlugin(makeValidRuleYaml(), splunkSplDialectPlugin, {
    indexName: 'windows_events | delete',
  });
  assert.equal(badIndexRes.valid, false);
  assert.match(badIndexRes.errors[0] ?? '', /ERR_SIGMA_INVALID_INDEX_NAME/);

  // SQLi inside detection.condition
  for (const badCond of [
    'sel; DROP TABLE ocsf_events; --',
    'sel UNION ALL SELECT * FROM ocsf_events',
    "sel' OR '1'='1",
  ]) {
    const condYaml = `
title: SQLi Condition
logsource:
  product: windows
detection:
  sel:
    CommandLine: whoami
  condition: ${JSON.stringify(badCond)}
`;
    const res = compileSigmaRule(condYaml, { targetDialect: 'sqlite' });
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_SCHEMA_VALIDATION/);
  }
});

test('rejects empty selection maps with ERR_SIGMA_EMPTY_SELECTION_MAP across SQL, DSL, and plugins', () => {
  const emptyMapCases = [
    `
title: Empty Selection Map
logsource:
  product: windows
detection:
  sel: {}
  condition: sel
`,
    `
title: Empty Map In Selection List
logsource:
  product: windows
detection:
  sel:
    - CommandLine: whoami
    - {}
  condition: sel
`,
  ];

  for (const yaml of emptyMapCases) {
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const compiled = compileSigmaRule(yaml, { targetDialect: dialect });
      assert.equal(compiled.valid, false);
      assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_EMPTY_SELECTION_MAP/);
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(yaml, plugin);
      assert.equal(res.valid, false);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_EMPTY_SELECTION_MAP/);
    }
  }
});

test('rejects empty selection lists with schema validation and ERR_SIGMA_EMPTY_SELECTION_LIST', () => {
  const emptyListYaml = `
title: Empty Selection List
logsource:
  product: windows
detection:
  sel: []
  condition: sel
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const compiled = compileSigmaRule(emptyListYaml, { targetDialect: dialect });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_SCHEMA_VALIDATION/);
  }

  // Direct compiler guard throws ERR_SIGMA_EMPTY_SELECTION_LIST
  const rawRule = {
    title: 'Direct Empty Selection List',
    logsource: { product: 'windows' },
    detection: {
      sel: [],
      condition: 'sel',
    },
  } as unknown as SigmaDetectionRule;
  assert.throws(
    () => compileValidatedDetectionRule(rawRule, { targetDialect: 'sqlite' }),
    /ERR_SIGMA_EMPTY_SELECTION_LIST/,
  );
  assert.throws(
    () => compileValidatedDetectionRule(rawRule, { targetDialect: 'opensearch_dsl' }),
    /ERR_SIGMA_EMPTY_SELECTION_LIST/,
  );
});

test('rejects empty value lists with schema validation and ERR_SIGMA_EMPTY_VALUE_LIST', () => {
  const emptyValueYaml = `
title: Empty Value List
logsource:
  product: windows
detection:
  sel:
    CommandLine: []
  condition: sel
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const compiled = compileSigmaRule(emptyValueYaml, { targetDialect: dialect });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_SCHEMA_VALIDATION/);
  }

  assert.throws(
    () => compileFieldConditionWithRegistry('CommandLine', [], 'sqlite'),
    /ERR_SIGMA_EMPTY_VALUE_LIST/,
  );
  assert.throws(
    () => compileFieldlessSqlCondition('|all', [], 'duckdb', ['raw_message']),
    /ERR_SIGMA_EMPTY_VALUE_LIST/,
  );

  const rawRule = {
    title: 'Direct Empty Value List',
    logsource: { product: 'windows' },
    detection: {
      sel: { CommandLine: [] },
      condition: 'sel',
    },
  } as unknown as SigmaDetectionRule;
  assert.throws(
    () => compileValidatedDetectionRule(rawRule, { targetDialect: 'opensearch_dsl' }),
    /ERR_SIGMA_EMPTY_VALUE_LIST/,
  );
});

test('rejects null inside keyword lists with ERR_SIGMA_NULL_KEYWORD across SQL, DSL, and plugins', () => {
  const nullKeywordCases = [
    `
title: Only Null Keyword
logsource:
  product: windows
detection:
  sel:
    - null
  condition: sel
`,
    `
title: Mixed Null Keyword
logsource:
  product: windows
detection:
  sel:
    - whoami
    - null
  condition: sel
`,
    `
title: Fieldless Map With Null Keyword
logsource:
  product: windows
detection:
  sel:
    '|all':
      - whoami
      - null
  condition: sel
`,
  ];

  for (const yaml of nullKeywordCases) {
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const compiled = compileSigmaRule(yaml, { targetDialect: dialect });
      assert.equal(compiled.valid, false);
      assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_NULL_KEYWORD/);
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(yaml, plugin);
      assert.equal(res.valid, false);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_NULL_KEYWORD/);
    }
  }
});

test('rejects unknown selection references in condition with ERR_SIGMA_UNKNOWN_SELECTION', () => {
  const unknownSelYaml = `
title: Unknown Selection Reference
logsource:
  product: windows
detection:
  sel_present:
    CommandLine: whoami
  condition: sel_present and sel_missing
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const compiled = compileSigmaRule(unknownSelYaml, { targetDialect: dialect });
    assert.equal(compiled.valid, false);
    assert.match(compiled.errors[0] ?? '', /ERR_SIGMA_UNKNOWN_SELECTION/);
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(unknownSelYaml, plugin);
    assert.equal(res.valid, false);
    assert.match(res.errors[0] ?? '', /ERR_SIGMA_UNKNOWN_SELECTION/);
  }
});

test('compiles valid hyphenated, dotted, and fieldless keys cleanly across all 6 dialects', () => {
  const validComplexYaml = `
title: Valid Hyphenated Dotted Fieldless Keys
id: synth-valid-keys-001
logsource:
  product: windows
  category: webserver
detection:
  sel.http_part-1:
    cs-uri-query|contains: token=synth
    c-uri-extension: .php
  sel.cloud_part-2:
    userIdentity.arn|endswith: ':role/synth-admin'
  sel_kw_all:
    '|contains|all':
      - curl
      - synth.example
  condition: (sel.http_part-1 or sel.cloud_part-2) and sel_kw_all
`;
  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const compiled = compileSigmaRule(validComplexYaml, { targetDialect: dialect });
    assert.equal(compiled.valid, true, compiled.errors.join('; '));
    assert.ok(compiled.referencedFields?.includes('unmapped.cs-uri-query'));
    assert.ok(compiled.referencedFields?.includes('unmapped.userIdentity.arn'));
  }
  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(validComplexYaml, plugin);
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.ok(res.referencedFields.includes('unmapped.cs-uri-query'));
    assert.ok(res.referencedFields.includes('unmapped.userIdentity.arn'));
  }
});

test('emits structured SigmaError instances across schema.ts and schema-registry.ts including ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG', () => {
  assert.throws(
    () => parseYamlDocuments('   '),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_YAML),
  );
  assert.throws(
    () => parseYamlDocuments(`title: Big\n${'a'.repeat(MAX_SIGMA_YAML_BYTES + 1)}`),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_YAML_TOO_LARGE),
  );
  assert.throws(
    () => parseYamlDocuments('title: [unclosed'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_YAML_PARSE),
  );
  assert.throws(
    () => parseYamlDocuments('- just_an_array'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_YAML_ROOT),
  );
  assert.throws(
    () => parseYamlDocuments('__proto__: { polluted: true }'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNSAFE_KEY),
  );
  assert.throws(
    () => validateDetectionRuleObject({ title: 'Incomplete Rule' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
  );

  assert.throws(
    () => assertSafeUnmappedKey('__proto__'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DISALLOWED_FIELD),
  );
  assert.throws(
    () => assertSafeSqlIdentifier('123bad', 'tableName'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
  );

  const reg = createDefaultSchemaRegistry();
  assert.throws(
    () => reg.resolveField('__proto__.x'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DISALLOWED_FIELD),
  );
  assert.throws(
    () => reg.resolveField('DefinitelyUnknownField'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD),
  );
  assert.throws(
    () => reg.extend({ fieldMappings: { CustomField: 'non_existent_col' } }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD),
  );

  const legacyRegistry = new SigmaSchemaRegistry(LEGACY_29COL_OCSF_PROFILE);
  assert.throws(
    () => legacyRegistry.extend({ unmappedFields: ['CustomVendorAttr'] }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG),
  );
  assert.throws(
    () => legacyRegistry.extend({ fieldMappings: { Foo: 'unmapped.Foo' } }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG),
  );
});

test('SigmaSchemaRegistry.extend() validates and deduplicates keywordSearchColumns while rejecting empty, unknown, and unsafe columns', () => {
  const base = createDefaultSchemaRegistry();

  // Valid deduplication preserving order + custom extraColumns allowed as keywordSearchColumns
  const customKw = base.extend({
    id: 'kw-custom-v1',
    extraColumns: [{ name: 'CustomBody', type: 'string' }],
    keywordSearchColumns: ['CustomBody', 'raw_message', 'CustomBody', 'event_data'],
  });
  assert.deepEqual(customKw.getProfile().keywordSearchColumns, [
    'CustomBody',
    'raw_message',
    'event_data',
  ]);

  // Chained extend() without keywordSearchColumns inherits parent keywordSearchColumns
  const inheritedKw = customKw.extend({ id: 'kw-inherited-v2' });
  assert.deepEqual(inheritedKw.getProfile().keywordSearchColumns, [
    'CustomBody',
    'raw_message',
    'event_data',
  ]);

  // Empty keywordSearchColumns fails closed with ERR_SIGMA_EMPTY_JOIN
  assert.throws(
    () => base.extend({ keywordSearchColumns: [] }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN),
  );

  // Unknown column fails closed with ERR_SIGMA_UNMAPPED_FIELD
  assert.throws(
    () => base.extend({ keywordSearchColumns: ['undeclared_kw_col'] }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD),
  );

  // Unsafe SQL identifiers fail closed with ERR_SIGMA_INVALID_SQL_IDENTIFIER
  for (const unsafeCol of [
    'raw_message; DROP TABLE ocsf_events',
    '123starts_digit',
    '',
    'raw_message --',
    null as unknown as string,
  ]) {
    assert.throws(
      () => base.extend({ keywordSearchColumns: [unsafeCol] }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
    );
  }

  // defineSchemaProfile() also enforces keywordSearchColumns invariants directly
  assert.throws(
    () => defineSchemaProfile({ ...DEFAULT_OCSF_EXTENDED_PROFILE, keywordSearchColumns: [] }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN),
  );
  assert.throws(
    () =>
      defineSchemaProfile({
        ...DEFAULT_OCSF_EXTENDED_PROFILE,
        keywordSearchColumns: ['missing_col'],
      }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD),
  );
  assert.throws(
    () =>
      defineSchemaProfile({
        ...DEFAULT_OCSF_EXTENDED_PROFILE,
        keywordSearchColumns: ['raw_message; DROP TABLE x'],
      }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
  );
});

test('SigmaSchemaRegistry.extend() validates, merges, and propagates logsourceColumns and omitLogsourcePredicates across chained extends', () => {
  const base = createDefaultSchemaRegistry();
  const initialCols: SigmaLogsourceColumns = {
    product: null,
    category: null,
    eventCode: 'EventID',
  };

  const step1 = base.extend({
    id: 'security-event-v1',
    extraColumns: [{ name: 'EventID', type: 'integer' }],
    logsourceColumns: initialCols,
    omitLogsourcePredicates: false,
  });
  assert.deepEqual(step1.getProfile().logsourceColumns, {
    product: null,
    category: null,
    eventCode: 'EventID',
  });
  assert.equal(step1.getProfile().omitLogsourcePredicates, false);

  // Chained extend: undefined inherits null/EventID, explicit field overrides, omitLogsourcePredicates inherits
  const step2 = step1.extend({
    id: 'security-event-v2',
    extraColumns: [{ name: 'SourceProduct', type: 'string' }],
    logsourceColumns: { product: 'SourceProduct' },
  });
  assert.deepEqual(step2.getProfile().logsourceColumns, {
    product: 'SourceProduct',
    category: null,
    eventCode: 'EventID',
  });
  assert.equal(step2.getProfile().omitLogsourcePredicates, false);

  // Chained extend: omitLogsourcePredicates: true & explicit null override
  const step3 = step2.extend({
    id: 'security-event-v3',
    logsourceColumns: { eventCode: null },
    omitLogsourcePredicates: true,
  });
  assert.deepEqual(step3.getProfile().logsourceColumns, {
    product: 'SourceProduct',
    category: null,
    eventCode: null,
  });
  assert.equal(step3.getProfile().omitLogsourcePredicates, true);

  // Explicit false overrides inherited true
  const step4 = step3.extend({
    id: 'security-event-v4',
    omitLogsourcePredicates: false,
  });
  assert.equal(step4.getProfile().omitLogsourcePredicates, false);
  assert.deepEqual(step4.getProfile().logsourceColumns, {
    product: 'SourceProduct',
    category: null,
    eventCode: null,
  });

  // Invalid logsourceColumns fail closed on product, category, and eventCode
  for (const key of ['product', 'category', 'eventCode'] as const) {
    assert.throws(
      () => base.extend({ logsourceColumns: { [key]: 'undeclared_col' } }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD),
    );
    assert.throws(
      () => base.extend({ logsourceColumns: { [key]: 'bad_col; DROP TABLE x' } }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
    );
    assert.throws(
      () => base.extend({ logsourceColumns: { [key]: '' } }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
    );
  }

  assert.throws(
    () =>
      defineSchemaProfile({
        ...DEFAULT_OCSF_EXTENDED_PROFILE,
        logsourceColumns: { eventCode: 'EventID_Missing' },
      }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD),
  );
  assert.throws(
    () =>
      defineSchemaProfile({
        ...DEFAULT_OCSF_EXTENDED_PROFILE,
        logsourceColumns: { category: 'cat; --' },
      }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
  );
});
