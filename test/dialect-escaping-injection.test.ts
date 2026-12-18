// SPDX-License-Identifier: Apache-2.0
/**
 * Focused Tests for 6-Dialect Compilation, Custom Plugins, SQL Parameterization,
 * OpenSearch Scriptless DSL Invariant, Splunk SPL / Sentinel KQL / QRadar AQL Escaping,
 * Keyword Wildcards, and Fieldless Keyword Modifier Maps.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  compileRuleToDialectQuery,
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  createDefaultSchemaRegistry,
  defineSigmaDialectPlugin,
  type DialectFieldRenderConfig,
  DuckDbSigmaEngine,
  InMemoryOpenSearchDslEngine,
  isSigmaError,
  kqlDialectPlugin,
  type OcsfEventRecord,
  parseCondition,
  parseFieldlessModifiers,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  type SigmaDetectionRule,
  splunkSplDialectPlugin,
  SqliteSigmaEngine,
} from '../src/index.js';

function makeEvent(overrides: Partial<OcsfEventRecord> & { event_uid: string }): OcsfEventRecord {
  return {
    time: '2026-12-14T09:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'synthetic-dialect',
    campaign_id: 'camp-dial-01',
    split: 'test',
    mitre_technique: 'T1059',
    event_code: '1',
    logsource_category: 'process_creation',
    logsource_product: 'windows',
    process_name: 'C:\\Windows\\System32\\cmd.exe',
    process_cmd_line: 'cmd.exe /c echo baseline',
    parent_process_name: 'C:\\Windows\\explorer.exe',
    parent_cmd_line: 'C:\\Windows\\explorer.exe',
    original_file_name: 'cmd.exe',
    actor_user_name: 'alice',
    host_name: 'WS-DIAL-01',
    src_ip: '192.0.2.15',
    dst_ip: '198.51.100.30',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'Synthetic baseline log message',
    event_data: null,
    ...overrides,
  };
}

function assertNoScriptKeys(obj: unknown, trail = '$'): void {
  if (obj === null || obj === undefined || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      assertNoScriptKeys(obj[i], `${trail}[${i}]`);
    }
    return;
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    assert.notEqual(k, 'script', `Unexpected OpenSearch "script" key at ${trail}.${k}`);
    assertNoScriptKeys(v, `${trail}.${k}`);
  }
}

async function evalParityAllThree(events: readonly OcsfEventRecord[], yaml: string): Promise<string[]> {
  const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
  const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
  const cDsl = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
  assert.equal(cSq.valid, true, `SQLite compile error: ${cSq.errors.join('; ')}`);
  assert.equal(cDk.valid, true, `DuckDB compile error: ${cDk.errors.join('; ')}`);
  assert.equal(cDsl.valid, true, `DSL compile error: ${cDsl.errors.join('; ')}`);

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    const sqUids = [...sq.evaluateRule(cSq).matchedEventUids].sort();
    const dkUids = [...(await dk.evaluateRule(cDk)).matchedEventUids].sort();
    const dslUids = [...dsl.evaluateRule(cDsl).matchedEventUids].sort();
    assert.deepEqual(dkUids, sqUids, `DuckDB vs SQLite mismatch for '${cSq.title}'`);
    assert.deepEqual(dslUids, sqUids, `OpenSearch DSL vs SQLite mismatch for '${cSq.title}'`);
    return sqUids;
  } finally {
    sq.close();
    dk.close();
  }
}

test('compiles complex rule across all 6 built-in dialects and custom defineSigmaDialectPlugin', () => {
  const complexYaml = `
title: Multi Dialect Plugin Rule
id: plugin-rule-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_proc:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains|all:
      - '-enc'
      - "bob's"
    IntegrityLevel|neq: Low
    HasFullTrust: true
  sel_cased_exact:
    User|cased: 'SecAdmin'
  sel_net:
    SourceIp|cidr: '10.10.0.0/16'
  sel_regex:
    CommandLine|re: 'Invoke-(WebRequest|RestMethod)'
  sel_keywords:
    - '100%_a\\b'
  condition: sel_proc and sel_cased_exact and not (sel_net or sel_regex) or sel_keywords
`;

  const sqlite = compileSigmaRule(complexYaml, { targetDialect: 'sqlite' });
  const duckdb = compileSigmaRule(complexYaml, { targetDialect: 'duckdb' });
  const opensearch = compileSigmaRule(complexYaml, { targetDialect: 'opensearch_dsl' });
  assert.equal(sqlite.valid, true, sqlite.errors.join('; '));
  assert.equal(duckdb.valid, true, duckdb.errors.join('; '));
  assert.equal(opensearch.valid, true, opensearch.errors.join('; '));
  assertNoScriptKeys(opensearch.compiledQueryJson);

  const spl = compileSigmaRuleWithPlugin(complexYaml, splunkSplDialectPlugin, { indexName: 'win_sec' });
  assert.equal(spl.valid, true, spl.errors.join('; '));
  assert.match(spl.query, /^index="win_sec" \| where /);
  assert.equal(spl.query.includes('CASE('), false, `Unexpected CASE() in SPL | where: ${spl.query}`);
  assert.match(spl.query, /logsource_product="windows"/);
  assert.match(spl.query, /logsource_category="process_creation"/);
  assert.ok(
    spl.query.includes('like(lower(process_name), lower("%\\\\powershell.exe"))'),
    `Unexpected SPL query: ${spl.query}`,
  );
  assert.match(spl.query, /like\(lower\(process_cmd_line\), lower\("%-enc%"\)\)/);
  assert.match(spl.query, /cidrmatch\("10\.10\.0\.0\/16", src_ip\)/);
  assert.match(spl.query, /lower\(unmapped\.HasFullTrust\)=lower\("true"\)/);
  assert.match(spl.query, /actor_user_name="SecAdmin"/);
  assert.match(spl.query, /match\(process_cmd_line, "Invoke-\(WebRequest\|RestMethod\)"\)/);
  assert.ok(
    spl.query.includes('match(raw_message, "(?is).*100%_a\\\\\\\\b.*")'),
    `Unexpected keyword SPL query: ${spl.query}`,
  );

  const kql = compileSigmaRuleWithPlugin(complexYaml, kqlDialectPlugin, { tableName: 'SecurityEvent' });
  assert.equal(kql.valid, true, kql.errors.join('; '));
  assert.match(kql.query, /^SecurityEvent\s*\|\s*where /);
  assert.match(kql.query, /process_name endswith "\\\\powershell\.exe"/);
  assert.match(kql.query, /ipv4_is_in_range\(src_ip, "10\.10\.0\.0\/16"\)/);
  assert.match(kql.query, /tostring\(parse_json\(unmapped_attrs\)\["HasFullTrust"\]\) =~ "true"/);

  const aql = compileSigmaRuleWithPlugin(complexYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.match(aql.query, /^SELECT \* FROM events WHERE /);
  assert.match(aql.query, /INCIDR\('10\.10\.0\.0\/16', src_ip\)/);
  assert.match(aql.query, /"unmapped_attrs\.HasFullTrust"/);
  assert.match(aql.query, /bob''s/);

  const customPlugin = defineSigmaDialectPlugin({
    id: 'custom_json_echo',
    displayName: 'Custom Echo',
    queryLanguage: 'ECHO',
    compileDetectionRule: (ctx) => ({
      query: `ECHO(${ctx.logsource.product ?? 'any'}:${ctx.conditionAst.kind})`,
      params: [],
      referencedFields: [],
    }),
  });
  const customRes = compileSigmaRuleWithPlugin(complexYaml, customPlugin);
  assert.equal(customRes.valid, true);
  assert.equal(customRes.query, 'ECHO(windows:or)');
});

test('rejects invalid custom dialect plugin definitions with ERR_SIGMA_PLUGIN_INVALID', () => {
  assert.throws(
    () =>
      defineSigmaDialectPlugin({
        id: 'bad id with space',
        displayName: 'Bad',
        queryLanguage: 'BAD',
        compileDetectionRule: () => ({ query: '', params: [], referencedFields: [] }),
      }),
    /ERR_SIGMA_PLUGIN_INVALID/,
  );
  assert.throws(
    () =>
      defineSigmaDialectPlugin({
        id: 'missing_fn',
        displayName: 'Missing',
        queryLanguage: 'BAD',
      } as unknown as Parameters<typeof defineSigmaDialectPlugin>[0]),
    /ERR_SIGMA_PLUGIN_INVALID/,
  );
});

test('binds SQL injection payloads strictly in ? params for SQLite and DuckDB without SQL execution', async () => {
  const injectionPayloads = [
    `' OR 1=1 --`,
    `"; DROP TABLE ocsf_events; --`,
    `') UNION SELECT 1,2,3 --`,
  ] as const;

  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'ev-benign', process_cmd_line: 'cmd.exe /c dir' }),
    makeEvent({ event_uid: 'ev-inj-sqli', process_cmd_line: `cmd.exe /c "; DROP TABLE ocsf_events; --` }),
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);

    for (const payload of injectionPayloads) {
      const yaml = `
title: Injection Binding Check
id: inj-bind-check
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: ${JSON.stringify(payload)}
  condition: sel
`;
      const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
      const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      assert.equal(cSq.valid, true);
      assert.equal(cDk.valid, true);
      assert.equal(cSq.sql.includes(payload), false, 'SQLite SQL must never interpolate raw payload');
      assert.equal(cDk.sql.includes(payload), false, 'DuckDB SQL must never interpolate raw payload');
      assert.ok(cSq.params.some((p) => typeof p === 'string' && p.includes(payload.replace(/[%_\\]/g, (m) => `\\${m}`))));
      assert.ok(cDk.params.some((p) => typeof p === 'string' && p.includes(payload.replace(/[%_\\]/g, (m) => `\\${m}`))));

      const sqRes = sq.evaluateRule(cSq);
      const dkRes = await dk.evaluateRule(cDk);
      assert.deepEqual(sqRes.matchedEventUids, payload.includes('DROP TABLE') ? ['ev-inj-sqli'] : []);
      assert.deepEqual(dkRes.matchedEventUids, sqRes.matchedEventUids);
      assert.equal(sq.countEvents(), 2, 'SQLite table must remain intact after injection payload eval');
      assert.equal(await dk.countEvents(), 2, 'DuckDB table must remain intact after injection payload eval');
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('rejects unsafe tableName, indexName, condition syntax, and field names fail-closed', () => {
  const simpleYaml = `
title: Simple Valid Rule
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\cmd.exe'
  condition: sel
`;

  for (const badTable of ['ocsf_events; DROP TABLE x', 'bad-table', '123events', '']) {
    const sqBad = compileSigmaRule(simpleYaml, { targetDialect: 'sqlite', tableName: badTable });
    assert.equal(sqBad.valid, false);
    assert.match(sqBad.errors[0] ?? '', /ERR_SIGMA_INVALID_SQL_IDENTIFIER/);

    const kqlBad = compileSigmaRuleWithPlugin(simpleYaml, kqlDialectPlugin, { tableName: badTable });
    assert.equal(kqlBad.valid, false);
    assert.match(kqlBad.errors[0] ?? '', /ERR_SIGMA_INVALID_SQL_IDENTIFIER/);
  }

  for (const badIndex of ['win"; | delete', 'sec idx', '']) {
    const splBad = compileSigmaRuleWithPlugin(simpleYaml, splunkSplDialectPlugin, { indexName: badIndex });
    assert.equal(splBad.valid, false);
    assert.match(splBad.errors[0] ?? '', /ERR_SIGMA_INVALID_INDEX_NAME/);
  }

  const unsafeFieldYaml = `
title: Unsafe Field Check
logsource:
  product: windows
detection:
  sel:
    "CommandLine; DROP TABLE ocsf_events": "whoami"
  condition: sel
`;
  const unsafeRes = compileSigmaRule(unsafeFieldYaml, { targetDialect: 'sqlite' });
  assert.equal(unsafeRes.valid, false);
  assert.match(unsafeRes.errors[0] ?? '', /ERR_SIGMA_SCHEMA_VALIDATION/);
});

test('enforces scriptless OpenSearch Query DSL invariant with zero script keys across all query constructs', () => {
  const allConstructsYaml = `
title: OpenSearch Scriptless Invariant Suite
id: os-scriptless-01
logsource:
  product: windows
  category: process_creation
detection:
  sel1:
    Image|endswith: '\\powershell.exe'
    CommandLine|re: 'Invoke-[A-Za-z]+'
    SourceIp|cidr:
      - '192.0.2.0/24'
      - '2001:db8::/32'
    DestinationPort|gte: 1024
    ParentImage|exists: true
    HasFullTrust|neq: 'false'
  sel2:
    User: null
  sel3:
    - 'kw*wildcard'
  sel4:
    '|contains|all':
      - 'alpha'
      - 'beta'
  condition: (1 of sel*) and not sel2
`;
  const compiled = compileSigmaRule(allConstructsYaml, { targetDialect: 'opensearch_dsl' });
  assert.equal(compiled.valid, true, compiled.errors.join('; '));
  assert.ok(compiled.compiledQueryJson);
  assertNoScriptKeys(compiled.compiledQueryJson);
  assert.equal(JSON.stringify(compiled.compiledQueryJson).includes('"script"'), false);
});

test('escapes Splunk SPL pipe injection, quotes, backslashes, and control chars safely', () => {
  const splYaml = `
title: Splunk Escaping And Pipe Injection
id: spl-ctrl-pipe-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: "arg\\" | delete\\nline2\\r\\t\\0"
    Image|endswith|cased: "\\\\tool\\"quote.exe"
  condition: sel
`;
  const spl = compileSigmaRuleWithPlugin(splYaml, splunkSplDialectPlugin, { indexName: 'sec_idx' });
  assert.equal(spl.valid, true, spl.errors.join('; '));
  assert.match(spl.query, /^index="sec_idx" \| where /);
  // Strip quoted string literals (honoring backslash escapes) to verify ZERO unquoted SPL pipes after "| where"
  const unquotedStructure = spl.query.replace(/"(?:\\.|[^"\\])*"/g, '""');
  assert.equal(
    unquotedStructure.split('|').length - 1,
    1,
    `Unexpected unescaped SPL pipeline stage in: ${unquotedStructure}`,
  );
  assert.ok(spl.query.includes('"%arg\\" | delete\\nline2\\r\\t\\0%"'), spl.query);
  assert.ok(spl.query.includes('"%\\\\tool\\"quote.exe"'), spl.query);
});

test('emits single-level backslash in Splunk SPL like() and falls back to match() when literal % or _ appears', () => {
  const splEscapeYaml = `
title: SPL Cased Match Fallback For Like Metachars
id: spl-escape-test
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains|cased: '100%_a\\b*c?d'
  condition: sel
`;
  const splOut = compileSigmaRuleWithPlugin(splEscapeYaml, splunkSplDialectPlugin, { indexName: 'sec' });
  assert.equal(splOut.valid, true, splOut.errors.join('; '));
  assert.ok(splOut.params.includes('(?s).*100%_a\\\\b.*c.d.*'), `Unexpected params: ${JSON.stringify(splOut.params)}`);
  assert.ok(
    splOut.query.includes('match(process_cmd_line, "(?s).*100%_a\\\\\\\\b.*c.d.*")'),
    `Unexpected SPL match() query: ${splOut.query}`,
  );

  const splUncasedWildYaml = `
title: SPL Uncased Match Fallback For Like Metachars
id: spl-uncased-like
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: '100%_a*b'
  condition: sel
`;
  const splUncased = compileSigmaRuleWithPlugin(splUncasedWildYaml, splunkSplDialectPlugin, {
    indexName: 'sec',
  });
  assert.equal(splUncased.valid, true, splUncased.errors.join('; '));
  assert.ok(
    splUncased.query.includes('match(process_cmd_line, "(?is).*100%_a.*b.*")'),
    `Unexpected uncased SPL query: ${splUncased.query}`,
  );
});

test('single-quotes hyphenated unmapped fields and omits CASE() in Splunk SPL | where', () => {
  const splFieldYaml = `
title: Splunk Hyphenated Unmapped And Quantifier
id: spl-hyphen-01
logsource:
  product: windows
  category: process_creation
detection:
  sel1:
    cs-uri-query|contains: 'token=1'
  sel2:
    HasFullTrust: true
  sel3:
    User: 'secadmin'
  condition: 2 of sel*
`;
  const spl = compileSigmaRuleWithPlugin(splFieldYaml, splunkSplDialectPlugin, { indexName: 'web_ocsf' });
  assert.equal(spl.valid, true, spl.errors.join('; '));
  assert.equal(spl.query.includes('CASE('), false, `CASE() must never appear in SPL | where: ${spl.query}`);
  assert.ok(spl.query.includes(`'unmapped.cs-uri-query'`), `Expected single-quoted hyphenated unmapped field: ${spl.query}`);
  assert.ok(spl.query.includes('unmapped.HasFullTrust'), `Expected unquoted unmapped field: ${spl.query}`);
  assert.equal(spl.query.includes(`'unmapped.HasFullTrust'`), false);
  assert.ok(spl.query.includes('if(('), `Expected if() quantifier summation in SPL: ${spl.query}`);
});

test('emits Sentinel KQL isnull(parse_json(unmapped_attrs)[...]) without tostring() on exists:false, null, and neq', () => {
  const kqlNullYaml = `
title: Sentinel KQL Unmapped Null Semantics
id: kql-unmapped-null-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_ex_false:
    HasFullTrust|exists: false
  sel_null:
    ErrorCode: null
  sel_neq:
    Target|neq: 'benign'
  sel_ex_true:
    AppName|exists: true
  condition: sel_ex_false and sel_null and sel_neq and sel_ex_true
`;
  const kql = compileSigmaRuleWithPlugin(kqlNullYaml, kqlDialectPlugin, { tableName: 'SecurityEvent' });
  assert.equal(kql.valid, true, kql.errors.join('; '));
  assert.equal(
    kql.query.includes('isnull(tostring('),
    false,
    `KQL must NEVER wrap parse_json(...) inside isnull(tostring(...)): ${kql.query}`,
  );
  assert.ok(
    kql.query.includes('isnull(parse_json(unmapped_attrs)["HasFullTrust"])'),
    `Missing isnull(parse_json(...)) for exists:false: ${kql.query}`,
  );
  assert.ok(
    kql.query.includes('isnull(parse_json(unmapped_attrs)["ErrorCode"])'),
    `Missing isnull(parse_json(...)) for null: ${kql.query}`,
  );
  assert.ok(
    kql.query.includes('isnull(parse_json(unmapped_attrs)["Target"]) or not ('),
    `Missing null-safe isnull(parse_json(...)) on neq: ${kql.query}`,
  );
  assert.ok(
    kql.query.includes('isnotnull(parse_json(unmapped_attrs)["AppName"])'),
    `Missing isnotnull(parse_json(...)) for exists:true: ${kql.query}`,
  );
});

test('compiles Sentinel KQL (?s) wildcard regexes, ipv4/ipv6_is_in_range, and quote/backslash escaping', () => {
  const kqlYaml = `
title: Sentinel KQL Wildcards CIDR Escaping
id: kql-wild-cidr-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'foo*bar?baz'
    Image|cased: 'C:\\\\Tools\\\\"app".exe'
    SourceIp|cidr: '192.0.2.0/24'
    DestinationIp|cidr: '2001:db8::/32'
  condition: sel
`;
  const kql = compileSigmaRuleWithPlugin(kqlYaml, kqlDialectPlugin, { tableName: 'DeviceEvents' });
  assert.equal(kql.valid, true, kql.errors.join('; '));
  assert.ok(kql.query.includes('matches regex "(?is).*foo.*bar.baz.*"'), `Unexpected KQL wildcard regex: ${kql.query}`);
  assert.ok(kql.query.includes('ipv4_is_in_range(src_ip, "192.0.2.0/24")'), kql.query);
  assert.ok(kql.query.includes('ipv6_is_in_range(dst_ip, "2001:db8::/32")'), kql.query);
  assert.ok(kql.query.includes('\\\\"app\\\\".exe') || kql.query.includes('\\"app\\"'), kql.query);
});

test('doubles single quotes in QRadar AQL string, comparison, regex, and keyword literals', () => {
  const aqlQuotesYaml = `
title: QRadar AQL Quote Doubling
id: aql-quotes-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: "bob's 'quoted' arg"
    User|gt: "o'malley"
    ParentImage|re: "admin's\\\\path"
  kw:
    - "alice's token"
  condition: sel or kw
`;
  const aql = compileSigmaRuleWithPlugin(aqlQuotesYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes("bob''s ''quoted'' arg"), aql.query);
  assert.ok(aql.query.includes("actor_user_name > 'o''malley'"), aql.query);
  assert.ok(aql.query.includes("admin''s\\path"), aql.query);
  assert.ok(aql.query.includes("alice''s token"), aql.query);
});

test('preserves QRadar AQL LIKE/ILIKE with single literal backslash when no % or _ appears', () => {
  const aqlBackslashYaml = `
title: QRadar AQL Single Backslash Like
id: aql-bs-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_uncased:
    Image|endswith: '\\powershell.exe'
  sel_cased:
    ParentImage|endswith|cased: '\\Explorer.EXE'
  condition: sel_uncased and sel_cased
`;
  const aql = compileSigmaRuleWithPlugin(aqlBackslashYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes(`process_name ILIKE '%\\powershell.exe'`), `Expected single backslash ILIKE: ${aql.query}`);
  assert.ok(aql.query.includes(`parent_process_name LIKE '%\\Explorer.EXE'`), `Expected single backslash LIKE: ${aql.query}`);
  assert.equal(aql.query.includes(`\\\\%`) || aql.query.includes(`\\\\powershell`), false);
});

test('falls back to QRadar AQL MATCHES/IMATCHES only when literal % or _ appears', () => {
  const aqlFallbackYaml = `
title: QRadar AQL Percent And Underscore Fallback
id: aql-fallback-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_pct:
    CommandLine|contains: '100%'
  sel_us_cased:
    CommandLine|contains|cased: 'foo_bar'
  sel_plain_wild:
    Image|endswith: '\\cmd?.exe'
  condition: sel_pct and sel_us_cased and sel_plain_wild
`;
  const aql = compileSigmaRuleWithPlugin(aqlFallbackYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes(`process_cmd_line IMATCHES '(?s).*100%.*'`), aql.query);
  assert.ok(aql.query.includes(`process_cmd_line MATCHES '(?s).*foo_bar.*'`), aql.query);
  assert.ok(aql.query.includes(`process_name ILIKE '%\\cmd_.exe'`), aql.query);
});

test('wraps unanchored QRadar AQL regexes with [\\s\\S]*(?:...)[\\s\\S]* and strips redundant (?i) on IMATCHES', () => {
  const aqlRegexYaml = `
title: QRadar AQL Regex Anchoring And IMATCHES Flags
id: aql-rx-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_unanchored:
    CommandLine|re|i: 'Invoke-(?:Web|Rest)'
  sel_anchored:
    Image|re: '^C:\\\\Windows\\\\cmd\\.exe$'
  sel_inline_is:
    CommandLine|re: '(?is)line1.*line2'
  condition: sel_unanchored and sel_anchored and sel_inline_is
`;
  const aql = compileSigmaRuleWithPlugin(aqlRegexYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes(`process_cmd_line IMATCHES '[\\s\\S]*(?:Invoke-(?:Web|Rest))[\\s\\S]*'`), aql.query);
  assert.ok(aql.query.includes(`process_name MATCHES '^C:\\\\Windows\\\\cmd\\.exe$'`), aql.query);
  assert.ok(aql.query.includes(`process_cmd_line IMATCHES '(?s)[\\s\\S]*(?:line1.*line2)[\\s\\S]*'`), aql.query);
  assert.equal(aql.query.includes('(?i)'), false, `Redundant (?i) must not appear on IMATCHES: ${aql.query}`);
});

test('emits QRadar AQL INCIDR() for both IPv4 and IPv6 CIDRs', () => {
  const aqlCidrYaml = `
title: QRadar AQL IPv4 And IPv6 CIDR
id: aql-cidr-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    SourceIp|cidr: '192.0.2.0/24'
    DestinationIp|cidr: '2001:db8::/32'
  condition: sel
`;
  const aql = compileSigmaRuleWithPlugin(aqlCidrYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes("INCIDR('192.0.2.0/24', src_ip)"), aql.query);
  assert.ok(aql.query.includes("INCIDR('2001:db8::/32', dst_ip)"), aql.query);
});

test('compiles keyword wildcards [\'foo*bar\', \'a?b\'] across all 6 dialects', () => {
  const kwYaml = `
title: Keyword Wildcard Multi-Dialect
id: kw-wild-6d
logsource:
  product: windows
  category: process_creation
detection:
  keywords:
    - 'foo*bar'
    - 'a?b'
  condition: keywords
`;
  const sq = compileSigmaRule(kwYaml, { targetDialect: 'sqlite' });
  const dk = compileSigmaRule(kwYaml, { targetDialect: 'duckdb' });
  const os = compileSigmaRule(kwYaml, { targetDialect: 'opensearch_dsl' });
  const spl = compileSigmaRuleWithPlugin(kwYaml, splunkSplDialectPlugin, { indexName: 'sec' });
  const kql = compileSigmaRuleWithPlugin(kwYaml, kqlDialectPlugin, { tableName: 'SecEvent' });
  const aql = compileSigmaRuleWithPlugin(kwYaml, qradarAqlDialectPlugin, { tableName: 'events' });

  assert.equal(sq.valid, true);
  assert.equal(dk.valid, true);
  assert.equal(os.valid, true);
  assert.ok(sq.params.includes('%foo%bar%'));
  assert.ok(sq.params.includes('%a_b%'));
  assert.ok(dk.params.includes('%foo%bar%'));
  assert.ok(dk.params.includes('%a_b%'));
  const osStr = JSON.stringify(os.compiledQueryJson);
  assert.match(osStr, /"\*foo\*bar\*"/);
  assert.match(osStr, /"\*a\?b\*"/);

  assert.equal(spl.valid, true);
  assert.ok(spl.query.includes('like(lower(raw_message), lower("%foo%bar%"))'), spl.query);
  assert.ok(spl.query.includes('like(lower(event_data), lower("%a_b%"))'), spl.query);

  assert.equal(kql.valid, true);
  assert.ok(kql.query.includes('raw_message matches regex "(?is).*foo.*bar.*"'), kql.query);
  assert.ok(kql.query.includes('event_data matches regex "(?is).*a.b.*"'), kql.query);

  assert.equal(aql.valid, true);
  assert.ok(aql.query.includes(`raw_message ILIKE '%foo%bar%'`), aql.query);
  assert.ok(aql.query.includes(`event_data ILIKE '%a_b%'`), aql.query);
});

test('evaluates keyword wildcards [\'foo*bar\', \'a?b\'] with exact 3-engine parity across raw_message and event_data', async () => {
  const kwYaml = `
title: Keyword Wildcard Parity Eval
id: kw-wild-eval
logsource:
  product: windows
  category: process_creation
detection:
  keywords:
    - 'foo*bar'
    - 'a?b'
  condition: keywords
`;
  const events: OcsfEventRecord[] = [
    makeEvent({ event_uid: 'kw-raw-star', raw_message: 'prefix FOO-mid-BAR suffix' }),
    makeEvent({ event_uid: 'kw-ed-single', raw_message: 'clean', event_data: 'hit A9B end' }),
    makeEvent({ event_uid: 'kw-empty-star', raw_message: 'foobar' }),
    makeEvent({ event_uid: 'kw-miss-ab', raw_message: 'ab foobaz', event_data: 'none' }),
  ];

  const matched = await evalParityAllThree(events, kwYaml);
  assert.deepEqual(matched, ['kw-ed-single', 'kw-empty-star', 'kw-raw-star']);
});

test('compiles fieldless |all, |re, and |contains|all keyword maps across all 6 dialects', () => {
  const fieldlessYaml = `
title: Fieldless Keyword Maps Multi-Dialect
id: fieldless-6d
logsource:
  product: windows
  category: process_creation
detection:
  sel_all:
    '|all':
      - 'alpha'
      - 'beta'
  sel_re:
    '|re': 'tok-[0-9]+'
  sel_ca:
    '|contains|all':
      - 'first'
      - 'second'
  condition: sel_all or sel_re or sel_ca
`;
  const sq = compileSigmaRule(fieldlessYaml, { targetDialect: 'sqlite' });
  const dk = compileSigmaRule(fieldlessYaml, { targetDialect: 'duckdb' });
  const os = compileSigmaRule(fieldlessYaml, { targetDialect: 'opensearch_dsl' });
  const spl = compileSigmaRuleWithPlugin(fieldlessYaml, splunkSplDialectPlugin, { indexName: 'sec' });
  const kql = compileSigmaRuleWithPlugin(fieldlessYaml, kqlDialectPlugin, { tableName: 'SecEvent' });
  const aql = compileSigmaRuleWithPlugin(fieldlessYaml, qradarAqlDialectPlugin, { tableName: 'events' });

  for (const res of [sq, dk, os]) {
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.ok(res.referencedColumns.includes('raw_message'));
    assert.ok(res.referencedColumns.includes('event_data'));
  }
  assertNoScriptKeys(os.compiledQueryJson);

  for (const res of [spl, kql, aql]) {
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.ok(res.referencedFields.includes('raw_message'));
    assert.ok(res.referencedFields.includes('event_data'));
  }
  assert.ok(spl.query.includes('match(raw_message, "tok-[0-9]+")'), spl.query);
  assert.ok(kql.query.includes('raw_message matches regex "tok-[0-9]+"'), kql.query);
  assert.ok(aql.query.includes(`raw_message MATCHES '[\\s\\S]*(?:tok-[0-9]+)[\\s\\S]*'`), aql.query);
});

test('evaluates fieldless |all, |re, |re|i, |contains|all, and |all|neq keyword maps with 3-engine parity', async () => {
  const events: OcsfEventRecord[] = [
    makeEvent({
      event_uid: 'fl-split-cols',
      raw_message: 'stage ALPHA complete',
      event_data: 'stage BETA complete',
    }),
    makeEvent({
      event_uid: 'fl-single-only',
      raw_message: 'stage ALPHA only',
      event_data: 'nothing here',
    }),
    makeEvent({
      event_uid: 'fl-regex-hit',
      raw_message: 'unrelated',
      event_data: 'bearer TOK-42 issued',
    }),
  ];

  const allRes = await evalParityAllThree(
    events,
    `
title: Fieldless All Parity
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    '|all':
      - 'alpha'
      - 'beta'
  condition: sel
`,
  );
  assert.deepEqual(allRes, ['fl-split-cols']);

  const containsAllRes = await evalParityAllThree(
    events,
    `
title: Fieldless Contains All Parity
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    '|contains|all':
      - 'ALPHA'
      - 'BETA'
  condition: sel
`,
  );
  assert.deepEqual(containsAllRes, ['fl-split-cols']);

  const reRes = await evalParityAllThree(
    events,
    `
title: Fieldless Regex Case-Insensitive Parity
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    '|re|i': 'tok-[0-9]+'
  condition: sel
`,
  );
  assert.deepEqual(reRes, ['fl-regex-hit']);

  const neqAllRes = await evalParityAllThree(
    events,
    `
title: Fieldless All Neq Parity
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    '|all|neq':
      - 'alpha'
      - 'beta'
  condition: sel
`,
  );
  assert.deepEqual(neqAllRes, ['fl-regex-hit', 'fl-single-only']);
});

test('rejects invalid fieldless keyword modifiers and null keyword values fail-closed', () => {
  assert.throws(
    () => parseFieldlessModifiers('|'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER),
  );

  const badFieldlessCases: ReadonlyArray<readonly [string, string, string]> = [
    ['|exists', 'true', SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT],
    ['|cidr', "'192.0.2.0/24'", SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT],
    ['|gt', '10', SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT],
    ['|all', '[null]', SIGMA_ERROR_CODES.ERR_SIGMA_NULL_KEYWORD],
    ['|bogus', "['x']", SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER],
    ['|all|unknown_mod', "['x']", SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER],
    ['|', "['x']", SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION],
  ];

  for (const [key, val, code] of badFieldlessCases) {
    const yaml = `
title: Invalid Fieldless Map
logsource:
  product: windows
detection:
  sel:
    '${key}': ${val}
  condition: sel
`;
    for (const d of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const res = compileSigmaRule(yaml, { targetDialect: d });
      assert.equal(res.valid, false, `Expected invalid ${d} for ${key}`);
      assert.ok(res.errors.some((e) => e.includes(code)), `Expected ${code} on ${d}, got ${res.errors.join('; ')}`);
    }
    for (const p of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(yaml, p);
      assert.equal(res.valid, false, `Expected invalid ${p.id} for ${key}`);
      assert.ok(res.errors.some((e) => e.includes(code)), `Expected ${code} on ${p.id}, got ${res.errors.join('; ')}`);
    }
  }
});

test('coerces numeric-string relational bounds on direct integer fields and compiles IPv6 CIDR across SPL/KQL/AQL', () => {
  const customRegistry = createDefaultSchemaRegistry().extend({
    unmappedFields: ['CustomPort'],
  });

  const yaml = `
title: Relational Numeric String Coercion And IPv6 CIDR
id: dial-rel-ipv6-01
logsource:
  product: windows
  category: network_connection
detection:
  sel:
    DestinationPort|gt: "1024"
    DestinationPort|lte: "-5"
    DestinationPort|gte: "10.5"
    DestinationPort|lt: "non-numeric"
    CustomPort|gt: "1024"
    SourceIp|cidr: "2001:db8::/32"
  condition: sel
`;

  const spl = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin, { schemaRegistry: customRegistry });
  assert.equal(spl.valid, true, spl.errors.join('; '));
  assert.match(spl.query, /dst_port>1024\b/);
  assert.match(spl.query, /dst_port<=-5\b/);
  assert.match(spl.query, /dst_port>=10\.5\b/);
  assert.match(spl.query, /dst_port<"non-numeric"/);
  assert.match(spl.query, /unmapped\.CustomPort>"1024"/);
  assert.match(spl.query, /cidrmatch\("2001:db8::\/32", src_ip\)/);
  assert.equal(spl.params.includes(1024), true);
  assert.equal(spl.params.includes(-5), true);
  assert.equal(spl.params.includes(10.5), true);
  assert.equal(spl.params.includes('1024'), true);

  const kql = compileSigmaRuleWithPlugin(yaml, kqlDialectPlugin, { schemaRegistry: customRegistry });
  assert.equal(kql.valid, true, kql.errors.join('; '));
  assert.match(kql.query, /dst_port > 1024\b/);
  assert.match(kql.query, /dst_port <= -5\b/);
  assert.match(kql.query, /dst_port >= 10\.5\b/);
  assert.match(kql.query, /tostring\(dst_port\) < "non-numeric"/);
  assert.match(kql.query, /tostring\(parse_json\(unmapped_attrs\)\["CustomPort"\]\) > "1024"/);
  assert.match(kql.query, /ipv6_is_in_range\(src_ip, "2001:db8::\/32"\)/);

  const aql = compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin, { schemaRegistry: customRegistry });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.match(aql.query, /dst_port > 1024\b/);
  assert.match(aql.query, /dst_port <= -5\b/);
  assert.match(aql.query, /dst_port >= 10\.5\b/);
  assert.match(aql.query, /STR\(dst_port\) < 'non-numeric'/);
  assert.match(aql.query, /"unmapped_attrs\.CustomPort" > '1024'/);
  assert.match(aql.query, /INCIDR\('2001:db8::\/32', src_ip\)/);
});

test('allows omitting optional DialectFieldRenderConfig.renderFieldExpr and emits SigmaError across dialect-plugin.ts', () => {
  const minimalRenderConfig: DialectFieldRenderConfig = {
    renderExists: (t, wantPresent) => `${t.column}:${wantPresent ? 'exists' : 'missing'}`,
    renderNull: (t, wantNull) => `${t.column}:${wantNull ? 'null' : 'not_null'}`,
    renderCmp: (t, op, val, params) => {
      params.push(val);
      return `${t.column}${op}?`;
    },
    renderCidr: (t, cidr, params) => {
      params.push(cidr);
      return `CIDR(${t.column}, ?)`;
    },
    renderRegex: (t, pat, _flags, params) => {
      params.push(pat);
      return `RE(${t.column}, ?)`;
    },
    renderStringMatch: (t, info, params) => {
      params.push(info.literalString);
      return `${t.column}=?`;
    },
    renderNumberEq: (t, val, params) => {
      params.push(val);
      return `${t.column}=?`;
    },
    renderNot: (expr) => `NOT(${expr})`,
    joinAnd: (parts) => `(${parts.join(' AND ')})`,
    joinOr: (parts) => `(${parts.join(' OR ')})`,
    renderQuantifierAtLeast: (parts, count, params) => {
      params.push(count);
      return `AT_LEAST(${count}, ${parts.join(',')})`;
    },
    renderKeywordSearch: (kw, _cols, params) => {
      params.push(kw);
      return 'KW(?)';
    },
  };

  const baseRule: SigmaDetectionRule = {
    title: 'Minimal Render Config Rule',
    logsource: { product: 'windows', category: 'process_creation' },
    detection: {
      sel: { Image: 'cmd.exe' },
      condition: 'sel',
    },
  };
  const compiledNoRenderExpr = compileRuleToDialectQuery(
    {
      rule: baseRule,
      conditionAst: parseCondition('sel'),
      logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
      tableName: 'ocsf_events',
      indexName: 'ocsf_events',
      keywordColumns: ['raw_message'],
    },
    minimalRenderConfig,
  );
  assert.match(compiledNoRenderExpr.conditionClause, /process_name=\?/);
  assert.deepEqual(compiledNoRenderExpr.params, ['windows', 'process_creation', 'cmd.exe']);

  const runDirect = (
    detection: SigmaDetectionRule['detection'],
    condition = 'sel',
    keywordColumns: readonly string[] = ['raw_message'],
  ) =>
    compileRuleToDialectQuery(
      {
        rule: { title: 'Err Check', logsource: { product: 'windows' }, detection },
        conditionAst: parseCondition(condition),
        logsource: { product: 'windows', ocsfClassUid: 1000 },
        tableName: 'ocsf_events',
        indexName: 'ocsf_events',
        keywordColumns,
      },
      minimalRenderConfig,
    );

  assert.throws(
    () =>
      defineSigmaDialectPlugin({
        id: 'bad id',
        displayName: 'Bad',
        queryLanguage: 'BAD',
        compileDetectionRule: () => ({ query: '', params: [], referencedFields: [] }),
      }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_PLUGIN_INVALID),
  );
  assert.throws(
    () => runDirect({ sel: { '|all': ['a'] }, condition: 'sel' }, 'sel', []),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN),
  );
  assert.throws(
    () => runDirect({ sel: { CommandLine: [] }, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST),
  );
  assert.throws(
    () => runDirect({ sel: { 'CommandLine|exists': 'yes' }, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE),
  );
  assert.throws(
    () => runDirect({ sel: { 'DestinationPort|gt': true }, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE),
  );
  assert.throws(
    () => runDirect({ sel: { 'SourceIp|cidr': 123 }, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE),
  );
  assert.throws(
    () => runDirect({ sel: { 'CommandLine|re': 123 }, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE),
  );
  assert.throws(
    () => runDirect({ sel: { 'CommandLine|base64offset': '' }, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_BASE64OFFSET_EMPTY),
  );
  assert.throws(
    () => runDirect({ sel: {}, condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_MAP),
  );
  assert.throws(
    () => runDirect({ sel: [], condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_LIST),
  );
  assert.throws(
    () => runDirect({ sel: [null], condition: 'sel' }),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_NULL_KEYWORD),
  );
  assert.throws(
    () => runDirect({ sel: { Image: 'cmd.exe' }, condition: 'missing' }, 'missing'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_SELECTION),
  );
  assert.throws(
    () => runDirect({ sel: { Image: 'cmd.exe' }, condition: '1 of nomatch_*' }, '1 of nomatch_*'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_QUANTIFIER_EMPTY),
  );
  assert.throws(
    () => runDirect({ sel: { Image: 'cmd.exe' }, condition: '3 of sel*' }, '3 of sel*'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES),
  );
});

test('preserves single-level Splunk SPL like() paths, coalesces *, and selects anchored match() regexes on %/_', () => {
  const yaml = `
title: Splunk Single-Level Backslash And Anchored Match
id: spl-p06-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_like_path:
    Image|endswith: '\\whoami.exe'
    ParentImage|endswith|cased: '\\Explorer.EXE'
    CommandLine: 'foo**bar?baz'
  sel_pct_start:
    CommandLine|startswith: '100%_'
  sel_pct_end:
    CommandLine|endswith|cased: '%_tail'
  kw_path:
    - '\\bin\\sh'
  kw_pct:
    - '99%_match'
  condition: sel_like_path or sel_pct_start or sel_pct_end or kw_path or kw_pct
`;
  const spl = compileSigmaRuleWithPlugin(yaml, splunkSplDialectPlugin, { indexName: 'win_idx' });
  assert.equal(spl.valid, true, spl.errors.join('; '));
  assert.ok(spl.query.includes('like(lower(process_name), lower("%\\\\whoami.exe"))'), spl.query);
  assert.ok(spl.query.includes('like(parent_process_name, "%\\\\Explorer.EXE")'), spl.query);
  assert.ok(spl.query.includes('like(lower(process_cmd_line), lower("foo%bar_baz"))'), spl.query);
  assert.equal(spl.query.includes('\\\\\\\\whoami.exe'), false, `Unexpected double-escaped backslash: ${spl.query}`);
  assert.ok(spl.query.includes('match(process_cmd_line, "(?is)^100%_.*")'), spl.query);
  assert.ok(spl.query.includes('match(process_cmd_line, "(?s).*%_tail$")'), spl.query);
  assert.ok(spl.query.includes('like(lower(raw_message), lower("%\\\\bin\\\\sh%"))'), spl.query);
  assert.ok(spl.query.includes('match(raw_message, "(?is).*99%_match.*")'), spl.query);

  const startRxParam = spl.params.find((p) => typeof p === 'string' && p.startsWith('(?is)^100%_'));
  assert.ok(typeof startRxParam === 'string');
  const jsStartRx = new RegExp(startRxParam.slice(5), 'is');
  assert.equal(jsStartRx.test('100%_Line1\nLine2'), true);
  assert.equal(jsStartRx.test('prefix100%_'), false);
});

test('strips leading (?x) extended regex whitespace and comments in Sentinel KQL and QRadar AQL', () => {
  const yaml = `
title: Extended Mode Regex Normalization In KQL And AQL
id: p05-kql-aql-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_basic:
    CommandLine|re: "(?x)SECRET # trailing comment"
  sel_cased_ws:
    Image|re|i: "(?x)foo \\\\s+ bar # cmt"
  sel_multiline:
    ParentCommandLine|re: |
      (?x)(?m)
      ^SECRET$ # match single line
  condition: sel_basic and sel_cased_ws and sel_multiline
`;
  const kql = compileSigmaRuleWithPlugin(yaml, kqlDialectPlugin, { tableName: 'SecurityEvent' });
  assert.equal(kql.valid, true, kql.errors.join('; '));
  assert.ok(kql.query.includes('process_cmd_line matches regex "SECRET"'), kql.query);
  assert.ok(kql.query.includes('process_name matches regex "(?i)foo\\\\s+bar"'), kql.query);
  assert.ok(kql.query.includes('parent_cmd_line matches regex "(?m)^SECRET$"'), kql.query);
  assert.equal(kql.query.includes('(?x)'), false, kql.query);
  assert.equal(kql.query.includes('trailing comment'), false, kql.query);

  const aql = compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes(`process_cmd_line MATCHES '[\\s\\S]*(?:SECRET)[\\s\\S]*'`), aql.query);
  assert.ok(aql.query.includes(`process_name IMATCHES '[\\s\\S]*(?:foo\\s+bar)[\\s\\S]*'`), aql.query);
  assert.ok(aql.query.includes(`parent_cmd_line MATCHES '(?m)[\\s\\S]*(?:^SECRET$)[\\s\\S]*'`), aql.query);
  assert.equal(aql.query.includes('(?x)'), false, aql.query);
  assert.equal(aql.query.includes('trailing comment'), false, aql.query);
});

test('wraps QRadar AQL multiline (?m)^...$ with [\\s\\S]* while preserving \\A...\\z string anchors', () => {
  const yaml = `
title: QRadar Multiline Line-Anchor Wrapping
id: p12-aql-ml-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_inline_m:
    CommandLine|re: '(?m)^SECRET$'
  sel_mod_m:
    ParentCommandLine|re|m: '^foo.*bar$'
  sel_abs_az:
    Image|re|m: '\\ASECRET\\z'
  condition: sel_inline_m and sel_mod_m and sel_abs_az
`;
  const aql = compileSigmaRuleWithPlugin(yaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes(`process_cmd_line MATCHES '(?m)[\\s\\S]*(?:^SECRET$)[\\s\\S]*'`), aql.query);
  assert.ok(aql.query.includes(`parent_cmd_line MATCHES '(?m)[\\s\\S]*(?:^foo.*bar$)[\\s\\S]*'`), aql.query);
  assert.ok(aql.query.includes(`process_name MATCHES '(?m)\\ASECRET\\z'`), aql.query);

  const mlPattern = aql.params.find((p) => typeof p === 'string' && p.includes('(?:^SECRET$)'));
  assert.ok(typeof mlPattern === 'string' && mlPattern.startsWith('(?m)'));
  const matchesWholeInput = (patBody: string, input: string): boolean => {
    const rx = new RegExp(patBody, 'my');
    const m = rx.exec(input);
    return m !== null && m[0].length === input.length;
  };
  assert.equal(matchesWholeInput(mlPattern.slice(4), 'Line1\nSECRET\nLine3'), true);
  assert.equal(matchesWholeInput(mlPattern.slice(4), 'SECRET'), true);
  assert.equal(matchesWholeInput(mlPattern.slice(4), 'Line1\nXSECRET\nLine3'), false);
  assert.equal(matchesWholeInput(mlPattern.slice(4), 'Line1\nSECRETx\nLine3'), false);
});

test('handles NUL bytes, integer-to-string and unmapped numeric casts, and null-safe NOT across SPL/KQL/AQL', () => {
  const nulFieldYaml = `
title: NUL Byte Handling
id: p13-nul-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: "abc\\0def"
  condition: sel
`;
  const splNul = compileSigmaRuleWithPlugin(nulFieldYaml, splunkSplDialectPlugin, { indexName: 'sec' });
  assert.equal(splNul.valid, true, splNul.errors.join('; '));
  assert.ok(splNul.query.includes('"%abc\\0def%"'), splNul.query);

  const kqlNul = compileSigmaRuleWithPlugin(nulFieldYaml, kqlDialectPlugin, { tableName: 'SecEvents' });
  assert.equal(kqlNul.valid, true, kqlNul.errors.join('; '));
  assert.ok(kqlNul.query.includes('"abc\\u0000def"'), kqlNul.query);

  const aqlNul = compileSigmaRuleWithPlugin(nulFieldYaml, qradarAqlDialectPlugin, { tableName: 'events' });
  assert.equal(aqlNul.valid, false);
  assert.match(aqlNul.errors[0] ?? '', /ERR_SIGMA_MODIFIER_VALUE/);

  const aqlKwNul = compileSigmaRuleWithPlugin(
    `
title: AQL NUL Keyword Reject
logsource:
  product: windows
detection:
  kw:
    - "kw\\0nul"
  condition: kw
`,
    qradarAqlDialectPlugin,
  );
  assert.equal(aqlKwNul.valid, false);
  assert.match(aqlKwNul.errors[0] ?? '', /ERR_SIGMA_MODIFIER_VALUE/);

  const registry = createDefaultSchemaRegistry().extend({
    unmappedFields: ['CustomPort', 'Target'],
  });
  const castAndNotYaml = `
title: Type Coercion And Null-Safe NOT Across SIEM Plugins
id: p13-cast-not-01
logsource:
  product: windows
  category: network_connection
detection:
  sel_int_str:
    DestinationPort|contains: '44'
    DestinationPort|re: '^443$'
    DestinationPort: 443
  sel_num_unmapped:
    CustomPort|gt: 1024
    ProcessId|lte: 4096
    DestinationPort|gte: 80
  sel_neg:
    SourceIp|cidr: '10.0.0.0/8'
  sel_target_neq:
    Target|neq: 'ok'
  sel_fieldless_neq:
    '|neq': 'benign'
  condition: sel_int_str and sel_num_unmapped and sel_target_neq and sel_fieldless_neq and not sel_neg
`;

  const spl = compileSigmaRuleWithPlugin(castAndNotYaml, splunkSplDialectPlugin, {
    indexName: 'net_idx',
    schemaRegistry: registry,
  });
  assert.equal(spl.valid, true, spl.errors.join('; '));
  assert.ok(spl.query.includes('tonumber(unmapped.CustomPort)>1024'), spl.query);
  assert.ok(spl.query.includes('tonumber(process_id)<=4096'), spl.query);
  assert.ok(spl.query.includes('dst_port>=80'), spl.query);
  assert.equal(spl.query.includes('tonumber(dst_port)'), false, spl.query);
  assert.ok(spl.query.includes('(isnull(unmapped.Target) OR NOT ('), spl.query);
  assert.ok(spl.query.includes('(if((cidrmatch("10.0.0.0/8", src_ip)), false(), true()))'), spl.query);
  assert.ok(
    spl.query.includes('(if(((like(lower(raw_message), lower("%benign%")) OR like(lower(event_data), lower("%benign%")))), false(), true()))'),
    spl.query,
  );

  const kql = compileSigmaRuleWithPlugin(castAndNotYaml, kqlDialectPlugin, {
    tableName: 'DeviceNetworkEvents',
    schemaRegistry: registry,
  });
  assert.equal(kql.valid, true, kql.errors.join('; '));
  assert.ok(kql.query.includes('tostring(dst_port) contains "44"'), kql.query);
  assert.ok(kql.query.includes('tostring(dst_port) matches regex "^443$"'), kql.query);
  assert.ok(kql.query.includes('dst_port == 443'), kql.query);
  assert.ok(kql.query.includes('todouble(tostring(parse_json(unmapped_attrs)["CustomPort"])) > 1024'), kql.query);
  assert.ok(kql.query.includes('todouble(process_id) <= 4096'), kql.query);
  assert.ok(kql.query.includes('dst_port >= 80'), kql.query);
  assert.ok(kql.query.includes('(isnull(parse_json(unmapped_attrs)["Target"]) or not ('), kql.query);
  assert.ok(kql.query.includes('(not (coalesce((ipv4_is_in_range(src_ip, "10.0.0.0/8")), false)))'), kql.query);
  assert.ok(
    kql.query.includes('(not (coalesce(((raw_message contains "benign" or event_data contains "benign")), false)))'),
    kql.query,
  );

  const aql = compileSigmaRuleWithPlugin(castAndNotYaml, qradarAqlDialectPlugin, {
    tableName: 'events',
    schemaRegistry: registry,
  });
  assert.equal(aql.valid, true, aql.errors.join('; '));
  assert.ok(aql.query.includes(`STR(dst_port) ILIKE '%44%'`), aql.query);
  assert.ok(aql.query.includes(`STR(dst_port) MATCHES '^443$'`), aql.query);
  assert.ok(aql.query.includes('dst_port = 443'), aql.query);
  assert.ok(aql.query.includes(`DOUBLE("unmapped_attrs.CustomPort") > 1024`), aql.query);
  assert.ok(aql.query.includes('DOUBLE(process_id) <= 4096'), aql.query);
  assert.ok(aql.query.includes('dst_port >= 80'), aql.query);
  assert.equal(aql.query.includes('DOUBLE(dst_port)'), false, aql.query);
  assert.ok(aql.query.includes(`("unmapped_attrs.Target" IS NULL OR NOT (`), aql.query);
  assert.ok(aql.query.includes(`((CASE WHEN (INCIDR('10.0.0.0/8', src_ip)) THEN 0 ELSE 1 END) = 1)`), aql.query);
  assert.ok(
    aql.query.includes(`((CASE WHEN ((raw_message ILIKE '%benign%' OR event_data ILIKE '%benign%')) THEN 0 ELSE 1 END) = 1)`),
    aql.query,
  );
});
